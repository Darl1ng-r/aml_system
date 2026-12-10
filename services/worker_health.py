"""
Shared Worker Liveness / Readiness File, Signal & Optional Metrics Helpers
==========================================================================
Provides lightweight Kubernetes `exec` probe markers and an opt-in Prometheus
HTTP scrape server for standalone background workers (`job_worker`,
`outbox_relay`, `scoring_worker`, `sync_worker`):
  - Liveness heartbeat file (`/tmp/<worker>.hb`): epoch seconds written each loop tick
    and mirrored to `aml_worker_last_heartbeat_timestamp_seconds{worker=...}`.
  - Readiness marker file (`/tmp/<worker>.ready`): created once dependencies are
    connected, and immediately unlinked on `SIGTERM`/`SIGINT` so Kubernetes stops
    counting the pod as ready while it drains in-flight work.
  - Opt-in metrics HTTP server: enabled ONLY when `WORKER_METRICS_PORT > 0`
    (default `0` = disabled in local dev & tests), enforcing `METRICS_SECRET`
    via `verify_metrics_scrape_auth()` on `/metrics`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

logger = logging.getLogger("aml.worker_health")


def touch_heartbeat(path: str | Path, *, worker_name: str | None = None) -> None:
    """Atomically writes current Unix epoch timestamp to the worker heartbeat file and gauge."""
    now = time.time()
    p = Path(path)
    try:
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(str(int(now)), encoding="utf-8")
        os.replace(tmp, p)
    except OSError as exc:
        logger.debug("Worker heartbeat write failed (%s): %s", path, exc)
    try:
        from observability.prometheus import set_worker_heartbeat

        set_worker_heartbeat(worker_name or p.stem, now)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Worker heartbeat metric update skipped: %s", exc)


def mark_worker_ready(path: str | Path) -> None:
    """Marks a background worker as ready for Kubernetes readinessProbe checks."""
    try:
        p = Path(path)
        p.write_text(str(int(time.time())), encoding="utf-8")
    except OSError as exc:
        logger.debug("Worker readiness marker write failed (%s): %s", path, exc)


def clear_worker_ready(path: str | Path) -> None:
    """Clears the worker readiness marker on graceful drain or fatal exit."""
    with contextlib.suppress(OSError):
        Path(path).unlink(missing_ok=True)


def install_shutdown_signal_handlers(
    shutdown_event: asyncio.Event,
    *,
    ready_path: str | Path | None = None,
    worker_logger: logging.Logger | None = None,
    worker_name: str = "worker",
) -> None:
    """Registers SIGTERM/SIGINT handlers that clear readiness immediately and trigger drain."""
    log = worker_logger or logger
    loop = asyncio.get_running_loop()

    def _on_signal(sig_name: str) -> None:
        log.info("Received %s — clearing readiness and initiating graceful %s drain...", sig_name, worker_name)
        if ready_path is not None:
            clear_worker_ready(ready_path)
        shutdown_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _on_signal, sig.name)
        except (NotImplementedError, RuntimeError):
            with contextlib.suppress(ValueError, OSError):
                signal.signal(sig, lambda _s, _f, name=sig.name: _on_signal(name))


class WorkerMetricsServer:
    """Lightweight daemon HTTP server serving authenticated `/metrics` and `/healthz`."""

    def __init__(self, worker_name: str, server: ThreadingHTTPServer, thread: threading.Thread) -> None:
        self.worker_name = worker_name
        self._server = server
        self._thread = thread
        self.port = int(server.server_address[1])

    def stop(self) -> None:
        """Cleanly shuts down the daemon HTTP server and releases its socket."""
        with contextlib.suppress(Exception):
            self._server.shutdown()
        with contextlib.suppress(Exception):
            self._server.server_close()
        with contextlib.suppress(Exception):
            self._thread.join(timeout=2.0)


def start_worker_metrics_server(
    worker_name: str,
    *,
    port: int | None = None,
    host: str | None = None,
) -> WorkerMetricsServer | None:
    """
    Starts an opt-in Prometheus scrape server when `port` (or `WORKER_METRICS_PORT`) > 0.
    Passing `port=None` reads `WORKER_METRICS_PORT` / `settings.worker_metrics_port` (default 0 = off).
    """
    from config import settings

    if port is None:
        env_raw = os.getenv("WORKER_METRICS_PORT", "").strip()
        if env_raw:
            try:
                resolved_port = int(env_raw)
            except ValueError:
                logger.warning("Invalid WORKER_METRICS_PORT=%r; disabling worker metrics server.", env_raw)
                return None
        else:
            resolved_port = int(getattr(settings, "worker_metrics_port", 0) or 0)
        if resolved_port <= 0:
            return None
    else:
        resolved_port = int(port)
        if resolved_port < 0:
            return None

    bind_host = host or os.getenv("WORKER_METRICS_HOST") or getattr(settings, "worker_metrics_host", "127.0.0.1")

    class _MetricsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = (self.path or "").split("?", 1)[0]
            if path in ("/healthz", "/health/live"):
                body = f'{{"status":"UP","worker":"{worker_name}"}}'.encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/metrics":
                from observability.prometheus import generate_metrics_text, verify_metrics_scrape_auth

                auth_hdr = self.headers.get("Authorization")
                tok_hdr = self.headers.get("X-Metrics-Token")
                if not verify_metrics_scrape_auth(auth_hdr, tok_hdr):
                    body = b'{"detail":"Unauthorized metrics scrape access."}'
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", "Bearer")
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                payload = generate_metrics_text().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            logger.debug("worker_metrics[%s] " + format, worker_name, *args)

    try:
        httpd = ThreadingHTTPServer((bind_host, resolved_port), _MetricsHandler)
        httpd.daemon_threads = True
    except OSError as exc:
        logger.warning("Could not bind worker metrics server on %s:%s: %s", bind_host, resolved_port, exc)
        return None

    t = threading.Thread(
        target=httpd.serve_forever,
        name=f"metrics-{worker_name}",
        daemon=True,
    )
    t.start()
    actual_port = int(httpd.server_address[1])
    logger.info("Worker metrics server listening on %s:%d (%s)", bind_host, actual_port, worker_name)
    return WorkerMetricsServer(worker_name=worker_name, server=httpd, thread=t)
