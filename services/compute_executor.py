"""
Bounded Bulkhead Compute Executors
==================================
Isolates CPU-bound workloads from the single-threaded FastAPI `asyncio` event loop
using dedicated, bounded ThreadPoolExecutors with hard per-call deadlines so a
slow backtest, graph traversal, or ZIP export can never starve authentication or
live transaction scoring:

  - `ml`        : XGBoost / SHAP / IsolationForest inference (default 2.0s deadline)
  - `crypto`    : Argon2id hashing, RS256 manifest signing, ZIP_DEFLATED packets (default 3.0s)
  - `analytics` : Tarjan SCC, Brandes centrality, historical backtests, NumPy stats (default 10.0s)
"""

from __future__ import annotations

import asyncio
import functools
import logging
import os
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

from observability.prometheus import _get_or_create_counter, update_executor_active_tasks

logger = logging.getLogger(__name__)

T = TypeVar("T")

try:
    COMPUTE_BULKHEAD_REJECTED: Any = _get_or_create_counter(
        "aml_bulkhead_rejected_total",
        "Total calls fast-failed because a bulkhead concurrency/queue limit was reached",
        ["pool"],
    )
except Exception:  # noqa: BLE001  # pragma: no cover
    COMPUTE_BULKHEAD_REJECTED = None


class BulkheadFullError(RuntimeError):
    """Raised when a compute bulkhead executor's bounded worker + queue capacity is exhausted."""

    def __init__(self, pool_name: str, limit: int) -> None:
        self.pool_name = pool_name
        self.limit = limit
        super().__init__(f"Compute bulkhead '{pool_name}' saturated (max pending={limit}).")


_CPU_COUNT = max(2, os.cpu_count() or 2)
_POOL_SIZES = {
    "ml": min(4, _CPU_COUNT),
    "crypto": min(4, _CPU_COUNT),
    "analytics": 2,
}
_POOL_MAX_PENDING = {
    "ml": _POOL_SIZES["ml"] + 16,
    "crypto": _POOL_SIZES["crypto"] + 16,
    "analytics": _POOL_SIZES["analytics"] + 8,
}

_lock = threading.Lock()
_executors: dict[str, ThreadPoolExecutor] = {}
_in_flight_counts: dict[str, int] = {}
_rejected_counts: dict[str, int] = {}


def _get_executor(pool_name: str) -> ThreadPoolExecutor:
    with _lock:
        ex = _executors.get(pool_name)
        if ex is None or getattr(ex, "_shutdown", False):
            max_workers = _POOL_SIZES.get(pool_name, 2)
            ex = ThreadPoolExecutor(
                max_workers=max_workers,
                thread_name_prefix=f"aml-{pool_name}",
            )
            _executors[pool_name] = ex
        return ex


def _try_acquire_slot(pool_name: str, max_pending: int) -> bool:
    with _lock:
        cur = _in_flight_counts.get(pool_name, 0)
        if cur >= max_pending:
            return False
        _in_flight_counts[pool_name] = cur + 1
        return True


def _release_slot(pool_name: str) -> None:
    with _lock:
        cur = _in_flight_counts.get(pool_name, 0)
        _in_flight_counts[pool_name] = max(0, cur - 1)


def _record_rejection(pool_name: str) -> None:
    with _lock:
        _rejected_counts[pool_name] = _rejected_counts.get(pool_name, 0) + 1
    if COMPUTE_BULKHEAD_REJECTED is not None:
        try:
            COMPUTE_BULKHEAD_REJECTED.labels(pool=f"compute:{pool_name}").inc()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Compute bulkhead rejection metric skipped: %s", exc)


async def run_in_bulkhead(
    pool_name: str,
    fn: Callable[..., T],
    *args: Any,
    timeout: float | None = None,
    queue_timeout: float = 0.25,
    max_pending: int | None = None,
    **kwargs: Any,
) -> T:
    """
    Offloads a synchronous CPU-bound callable into a dedicated bounded bulkhead pool
    with an explicit maximum in-flight + queued admission ceiling (`BulkheadFullError`
    fast-fail preventing unbounded ThreadPoolExecutor queue growth).
    """
    limit = max(1, int(max_pending if max_pending is not None else _POOL_MAX_PENDING.get(pool_name, 10)))
    acquired = _try_acquire_slot(pool_name, limit)
    if not acquired and queue_timeout > 0:
        deadline = time.monotonic() + float(queue_timeout)
        while time.monotonic() < deadline:
            await asyncio.sleep(0.01)
            if _try_acquire_slot(pool_name, limit):
                acquired = True
                break
    if not acquired:
        _record_rejection(pool_name)
        logger.warning("Compute bulkhead '%s' saturated (limit=%d); rejecting call fast.", pool_name, limit)
        raise BulkheadFullError(pool_name, limit)

    loop = asyncio.get_running_loop()
    executor = _get_executor(pool_name)
    bound_fn = functools.partial(fn, *args, **kwargs) if kwargs else functools.partial(fn, *args)

    update_executor_active_tasks(pool_name, +1)
    try:
        fut = loop.run_in_executor(executor, bound_fn)
        if timeout is not None and timeout > 0:
            return await asyncio.wait_for(fut, timeout=timeout)
        return await fut
    finally:
        update_executor_active_tasks(pool_name, -1)
        _release_slot(pool_name)


async def run_ml_compute(
    fn: Callable[..., T],
    *args: Any,
    timeout: float = 2.0,
    **kwargs: Any,
) -> T:
    return await run_in_bulkhead("ml", fn, *args, timeout=timeout, **kwargs)


async def run_crypto_compute(
    fn: Callable[..., T],
    *args: Any,
    timeout: float = 3.0,
    **kwargs: Any,
) -> T:
    return await run_in_bulkhead("crypto", fn, *args, timeout=timeout, **kwargs)


async def run_analytics_compute(
    fn: Callable[..., T],
    *args: Any,
    timeout: float = 10.0,
    **kwargs: Any,
) -> T:
    return await run_in_bulkhead("analytics", fn, *args, timeout=timeout, **kwargs)


def shutdown_compute_executors(wait: bool = False) -> None:
    """Gracefully shuts down all bulkhead compute executors on application lifespan exit."""
    with _lock:
        pools = list(_executors.items())
        _executors.clear()
    for name, ex in pools:
        try:
            ex.shutdown(wait=wait, cancel_futures=True)
            logger.info("Compute bulkhead executor '%s' shut down cleanly.", name)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Compute bulkhead executor '%s' shutdown error: %s", name, exc)


def get_executor_status() -> dict[str, dict[str, Any]]:
    """Returns diagnostic configuration and bulkhead queue telemetry for health/observability endpoints."""
    with _lock:
        return {
            name: {
                "max_workers": size,
                "max_pending": _POOL_MAX_PENDING.get(name, size + 8),
                "in_flight": _in_flight_counts.get(name, 0),
                "rejected_total": _rejected_counts.get(name, 0),
                "active": name in _executors and not getattr(_executors[name], "_shutdown", False),
            }
            for name, size in _POOL_SIZES.items()
        }


def reset_executor_counters() -> None:
    """Resets in-flight and rejection diagnostic counters (intended for unit tests)."""
    with _lock:
        _in_flight_counts.clear()
        _rejected_counts.clear()
