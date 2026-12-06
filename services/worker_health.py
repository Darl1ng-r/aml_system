"""
Shared Worker Liveness / Readiness File & Signal Lifecycle Helpers
==================================================================
Provides lightweight, zero-port Kubernetes `exec` probe markers for standalone
background workers (`job_worker`, `outbox_relay`, `scoring_worker`, `sync_worker`):
  - Liveness heartbeat file (`/tmp/<worker>.hb`): epoch seconds written each loop tick.
  - Readiness marker file (`/tmp/<worker>.ready`): created once dependencies are
    connected, and immediately unlinked on `SIGTERM`/`SIGINT` so Kubernetes stops
    counting the pod as ready while it drains in-flight work.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import time
from pathlib import Path

logger = logging.getLogger("aml.worker_health")


def touch_heartbeat(path: str | Path) -> None:
    """Atomically writes current Unix epoch timestamp to the worker heartbeat file."""
    try:
        p = Path(path)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(str(int(time.time())), encoding="utf-8")
        os.replace(tmp, p)
    except OSError as exc:
        logger.debug("Worker heartbeat write failed (%s): %s", path, exc)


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
