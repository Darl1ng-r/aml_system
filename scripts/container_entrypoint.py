#!/usr/bin/env python3
"""
Shell-Less Pure-Python Container Entrypoint & Healthcheck (Section 11)
======================================================================
Allows running AML Sentinel inside a Distroless (`gcr.io/distroless/python3-debian12:nonroot`)
or minimal hardened container with ZERO `/bin/sh` dependency:
  - Prepares `PROMETHEUS_MULTIPROC_DIR` with owner-only `0o700` permissions.
  - Builds hardened Uvicorn arguments (`--no-server-header`, `--proxy-headers`,
    `--forwarded-allow-ips`, `--timeout-keep-alive`, `--timeout-graceful-shutdown`,
    `--limit-concurrency`, `--limit-max-requests`).
  - Supports `--healthcheck` (loopback-only `/health/live` probe replacing `curl`).
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import urllib.error
import urllib.request


def _int_env(name: str, default: int, *, minimum: int = 1, maximum: int = 100_000) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, val))


def prepare_multiproc_dir(path: str | None = None) -> str:
    """Ensures the Prometheus multiprocess tmpfs directory exists with `0o700` mode."""
    default_dir = os.path.join(tempfile.gettempdir(), "prometheus_multiproc")
    target = (path or os.getenv("PROMETHEUS_MULTIPROC_DIR", default_dir)).strip()
    if not target or ".." in target.split("/"):
        target = default_dir
    os.makedirs(target, mode=0o700, exist_ok=True)
    return target


def build_uvicorn_args(
    *,
    app_target: str | None = None,
    port: int | None = None,
    workers: int | None = None,
    forwarded_allow_ips: str | None = None,
) -> list[str]:
    """Constructs the hardened Uvicorn CLI argument list."""
    target = (app_target or os.getenv("ASGI_APP", "main:app")).strip() or "main:app"
    bind_port = port if port is not None else _int_env("PORT", 8000, minimum=1024, maximum=65535)
    worker_count = workers if workers is not None else _int_env("WEB_CONCURRENCY", 2, minimum=1, maximum=32)
    trusted_proxies = (
        forwarded_allow_ips
        if forwarded_allow_ips is not None
        else (os.getenv("TRUSTED_PROXY_CIDRS", "127.0.0.1").strip() or "127.0.0.1")
    )
    limit_concurrency = _int_env("UVICORN_LIMIT_CONCURRENCY", 500, minimum=10, maximum=10_000)
    limit_max_requests = _int_env("UVICORN_LIMIT_MAX_REQUESTS", 10_000, minimum=100, maximum=1_000_000)
    # Container bind host inside isolated Kubernetes pod / Docker bridge network
    bind_host = os.getenv("BIND_HOST", "0.0.0.0")  # nosec B104

    return [
        target,
        "--host",
        bind_host,
        "--port",
        str(bind_port),
        "--workers",
        str(worker_count),
        "--proxy-headers",
        "--forwarded-allow-ips",
        trusted_proxies,
        "--no-server-header",
        "--timeout-keep-alive",
        "75",
        "--timeout-graceful-shutdown",
        "25",
        "--limit-concurrency",
        str(limit_concurrency),
        "--limit-max-requests",
        str(limit_max_requests),
    ]


def run_healthcheck(*, port: int = 8000, path: str = "/health/live", timeout: float = 3.0) -> int:
    """Performs a loopback-only HTTP liveness check without invoking curl or a shell."""
    safe_port = max(1, min(65535, int(port)))
    safe_path = "/" + str(path or "/health/live").lstrip("/")
    url = f"http://127.0.0.1:{safe_port}{safe_path}"
    req = urllib.request.Request(url, method="GET")
    try:
        # Hardcoded loopback 127.0.0.1 HTTP liveness probe only
        with urllib.request.urlopen(req, timeout=max(0.5, float(timeout))) as resp:  # nosec B310
            return 0 if int(getattr(resp, "status", 0)) == 200 else 1
    except (urllib.error.URLError, TimeoutError, OSError):
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AML Sentinel shell-less container entrypoint")
    parser.add_argument("--healthcheck", action="store_true", help="Run loopback HTTP /health/live probe")
    parser.add_argument("--app", default=None, help="ASGI app import path (default: main:app)")
    parser.add_argument("--port", type=int, default=None, help="Bind or probe port (default: 8000)")
    parser.add_argument("--path", default="/health/live", help="Healthcheck path (default: /health/live)")
    args = parser.parse_args(argv)

    if args.healthcheck:
        probe_port = args.port if args.port is not None else _int_env("PORT", 8000, minimum=1, maximum=65535)
        return run_healthcheck(port=probe_port, path=args.path)

    prepare_multiproc_dir()
    uvicorn_args = build_uvicorn_args(app_target=args.app, port=args.port)
    # Fixed sys.executable -m uvicorn launch with validated CLI flags
    os.execvp(sys.executable, [sys.executable, "-m", "uvicorn", *uvicorn_args])  # nosec B606
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
