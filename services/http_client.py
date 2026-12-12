"""
Shared Outbound HTTP Client Pool, Circuit Breakers & Backoff Utilities
======================================================================
Centralizes outbound HTTP connection pooling, split connect/read/write/pool
timeouts, per-host/endpoint circuit breakers, full-jitter exponential backoff,
Prometheus telemetry, and safe lifecycle cleanup.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import math
import os
import random
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, TypeVar
from urllib.parse import urlparse

import httpx

_T = TypeVar("_T")
_IDEMPOTENT_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})

_ORIGINAL_ASYNC_CLIENT = httpx.AsyncClient
_ORIGINAL_ASYNC_METHODS = {
    "GET": httpx.AsyncClient.get,
    "POST": httpx.AsyncClient.post,
    "PUT": httpx.AsyncClient.put,
    "DELETE": httpx.AsyncClient.delete,
    "PATCH": httpx.AsyncClient.patch,
    "HEAD": httpx.AsyncClient.head,
}

logger = logging.getLogger(__name__)

# ── Prometheus Outbound Telemetry (graceful fallback if unavailable) ─────────
OUTBOUND_REQUEST_DURATION: Any
CIRCUIT_BREAKER_STATE_GAUGE: Any
CIRCUIT_BREAKER_TRANSITIONS: Any
OUTBOUND_RETRY_COUNTER: Any
OUTBOUND_RETRY_BUDGET_REJECTED: Any
OUTBOUND_BULKHEAD_IN_FLIGHT: Any
OUTBOUND_BULKHEAD_REJECTED: Any
try:
    from observability.prometheus import _get_or_create_counter, _get_or_create_gauge, _get_or_create_histogram

    OUTBOUND_REQUEST_DURATION = _get_or_create_histogram(
        "aml_outbound_request_duration_seconds",
        "Duration of outbound HTTP requests by logical target and status",
        ["target", "status"],
    )
    CIRCUIT_BREAKER_STATE_GAUGE = _get_or_create_gauge(
        "aml_outbound_circuit_breaker_state",
        "Circuit breaker state per target (0=closed, 1=half_open, 2=open)",
        ["target"],
    )
    CIRCUIT_BREAKER_TRANSITIONS = _get_or_create_counter(
        "aml_outbound_circuit_breaker_transitions_total",
        "Total circuit breaker state transitions by target",
        ["target", "from_state", "to_state"],
    )
    OUTBOUND_RETRY_COUNTER = _get_or_create_counter(
        "aml_outbound_retries_total",
        "Total outbound HTTP retries by target",
        ["target"],
    )
    OUTBOUND_RETRY_BUDGET_REJECTED = _get_or_create_counter(
        "aml_outbound_retry_budget_rejected_total",
        "Outbound retries suppressed because the rolling retry budget was exhausted",
        ["target"],
    )
    OUTBOUND_BULKHEAD_IN_FLIGHT = _get_or_create_gauge(
        "aml_bulkhead_in_flight",
        "Current in-flight concurrent operations inside a bulkhead pool",
        ["pool"],
    )
    OUTBOUND_BULKHEAD_REJECTED = _get_or_create_counter(
        "aml_bulkhead_rejected_total",
        "Total calls fast-failed because a bulkhead concurrency/queue limit was reached",
        ["pool"],
    )
except Exception:  # noqa: BLE001  # pragma: no cover
    OUTBOUND_REQUEST_DURATION = None
    CIRCUIT_BREAKER_STATE_GAUGE = None
    CIRCUIT_BREAKER_TRANSITIONS = None
    OUTBOUND_RETRY_COUNTER = None
    OUTBOUND_RETRY_BUDGET_REJECTED = None
    OUTBOUND_BULKHEAD_IN_FLIGHT = None
    OUTBOUND_BULKHEAD_REJECTED = None


DEFAULT_HTTP_TIMEOUT = httpx.Timeout(connect=2.0, read=10.0, write=10.0, pool=2.0)
DEFAULT_HTTP_LIMITS = httpx.Limits(max_connections=100, max_keepalive_connections=20, keepalive_expiry=30.0)


def full_jitter_backoff(base: float, attempt: int, cap: float = 60.0) -> float:
    """
    AWS Full Jitter exponential backoff: Uniform(0, min(cap, base * 2^attempt)).
    Eliminates thundering-herd synchronized retries after dependency recovery.
    """
    ceiling = min(cap, max(0.01, base) * (2 ** max(0, int(attempt))))
    return random.uniform(0.0, ceiling)


def decorrelated_jitter_backoff(
    base: float,
    previous_delay: float | None = None,
    cap: float = 60.0,
) -> float:
    """
    AWS Decorrelated Jitter exponential backoff:
      sleep = min(cap, Uniform(base, max(base, previous_delay * 3))).
    Produces smoother latency spread than full jitter for contended dependencies.
    """
    safe_base = max(0.01, float(base))
    safe_cap = max(safe_base, float(cap))
    prev = safe_base if previous_delay is None else max(safe_base, float(previous_delay))
    upper = max(safe_base, prev * 3.0)
    return min(safe_cap, random.uniform(safe_base, upper))


def parse_retry_after_seconds(header_value: str | None, *, cap: float = 10.0) -> float | None:
    """
    Parses an RFC 7231 / RFC 9110 `Retry-After` HTTP header (integer/float delta-seconds
    or HTTP-date string) and clamps the delay to `[0.0, cap]`. Returns None if invalid/absent.
    """
    if not header_value:
        return None
    raw = str(header_value).strip()
    if not raw:
        return None
    safe_cap = max(0.0, float(cap))
    try:
        secs = float(raw)
        if not math.isfinite(secs):
            return None
        return max(0.0, min(safe_cap, secs))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        delta = (dt - datetime.now(UTC)).total_seconds()
        return max(0.0, min(safe_cap, delta))
    except (TypeError, ValueError, OverflowError):
        return None


async def retry_async(
    fn: Callable[[], Awaitable[_T]],
    *,
    retries: int = 3,
    base_delay: float = 0.1,
    cap: float = 5.0,
    max_elapsed_seconds: float | None = None,
    retry_on: tuple[type[Exception], ...] = (Exception,),
    backoff: str = "full_jitter",
) -> _T:
    """
    Reusable async retry wrapper for non-HTTP transient operations (DB/Redis/storage/broker).
    Respects `max_elapsed_seconds` total deadline and never swallows `asyncio.CancelledError`.
    """
    attempts = max(1, int(retries) + 1)
    start = time.monotonic()
    prev_delay: float | None = None
    last_exc: Exception | None = None
    for attempt in range(attempts):
        try:
            return await fn()
        except retry_on as exc:
            last_exc = exc
            if attempt + 1 >= attempts:
                raise
            delay = (
                decorrelated_jitter_backoff(base_delay, prev_delay, cap=cap)
                if backoff == "decorrelated_jitter"
                else full_jitter_backoff(base_delay, attempt, cap=cap)
            )
            prev_delay = delay
            if max_elapsed_seconds is not None:
                remaining = float(max_elapsed_seconds) - (time.monotonic() - start)
                if remaining <= 0:
                    raise
                delay = min(delay, remaining)
            await asyncio.sleep(delay)
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("retry_async exited without result or exception")


class BulkheadRejectedError(RuntimeError):
    """Raised when an outbound target's per-host concurrency bulkhead is full."""

    def __init__(self, target: str, max_concurrent: int) -> None:
        self.target = target
        self.max_concurrent = max_concurrent
        super().__init__(f"Outbound bulkhead full for target '{target}' (max_concurrent={max_concurrent})")


class AsyncBulkhead:
    """
    Loop-agnostic bounded concurrency bulkhead per logical target.
    Uses a threading.Lock-guarded counter so multi-event-loop test suites never fail
    with cross-loop `asyncio.Semaphore` binding errors.
    """

    def __init__(self, target: str, max_concurrent: int = 20) -> None:
        self.target = target
        self.max_concurrent = max(1, int(max_concurrent))
        self._lock = threading.Lock()
        self._in_flight = 0
        self._rejected = 0

    def _emit_in_flight(self, val: int) -> None:
        if OUTBOUND_BULKHEAD_IN_FLIGHT is not None:
            try:
                OUTBOUND_BULKHEAD_IN_FLIGHT.labels(pool=f"http:{self.target}").set(val)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Bulkhead in-flight gauge skipped: %s", exc)

    def _try_acquire(self) -> bool:
        with self._lock:
            if self._in_flight >= self.max_concurrent:
                return False
            self._in_flight += 1
            cur = self._in_flight
        self._emit_in_flight(cur)
        return True

    def _release(self) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            cur = self._in_flight
        self._emit_in_flight(cur)

    @asynccontextmanager
    async def acquire(self, timeout: float = 0.0) -> AsyncIterator[None]:
        got = self._try_acquire()
        if not got and timeout > 0:
            deadline = time.monotonic() + float(timeout)
            while time.monotonic() < deadline:
                await asyncio.sleep(0.005)
                if self._try_acquire():
                    got = True
                    break
        if not got:
            with self._lock:
                self._rejected += 1
            if OUTBOUND_BULKHEAD_REJECTED is not None:
                try:
                    OUTBOUND_BULKHEAD_REJECTED.labels(pool=f"http:{self.target}").inc()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Bulkhead rejected counter skipped: %s", exc)
            raise BulkheadRejectedError(self.target, self.max_concurrent)
        try:
            yield
        finally:
            self._release()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "target": self.target,
                "max_concurrent": self.max_concurrent,
                "in_flight": self._in_flight,
                "rejected_total": self._rejected,
            }


class CircuitOpenError(RuntimeError):
    """Raised when an outbound target's circuit breaker is open."""

    def __init__(self, target: str, retry_after: float) -> None:
        self.target = target
        self.retry_after = max(0.0, retry_after)
        super().__init__(f"Circuit breaker open for target '{target}' (retry after {self.retry_after:.1f}s)")


@dataclass
class CircuitBreaker:
    """
    Sliding-window async circuit breaker per target with optional half-open
    success hysteresis (`success_threshold`) and cancellation-safe `release_probe()`.
    """

    target: str
    failure_threshold: int = 5
    window_seconds: float = 30.0
    recovery_timeout: float = 30.0
    success_threshold: int = 1
    _state: str = field(default="closed", init=False)
    _failures: deque[float] = field(default_factory=deque, init=False)
    _opened_at: float = field(default=0.0, init=False)
    _half_open_probe_in_flight: bool = field(default=False, init=False)
    _half_open_successes: int = field(default=0, init=False)

    def _emit_state(self) -> None:
        if CIRCUIT_BREAKER_STATE_GAUGE is not None:
            val = {"closed": 0.0, "half_open": 1.0, "open": 2.0}.get(self._state, 0.0)
            try:
                CIRCUIT_BREAKER_STATE_GAUGE.labels(target=self.target).set(val)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Circuit breaker gauge update skipped: %s", exc)

    def _transition(self, new_state: str) -> None:
        old_state = self._state
        if old_state != new_state:
            self._state = new_state
            if CIRCUIT_BREAKER_TRANSITIONS is not None:
                try:
                    CIRCUIT_BREAKER_TRANSITIONS.labels(
                        target=self.target,
                        from_state=old_state,
                        to_state=new_state,
                    ).inc()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Circuit breaker transition metric skipped: %s", exc)
        self._emit_state()

    @property
    def state(self) -> str:
        now = time.monotonic()
        if self._state == "open" and (now - self._opened_at) >= self.recovery_timeout:
            self._half_open_probe_in_flight = False
            self._half_open_successes = 0
            self._transition("half_open")
        return self._state

    def allow_request(self) -> bool:
        st = self.state
        if st == "closed":
            return True
        if st == "half_open":
            if not self._half_open_probe_in_flight:
                self._half_open_probe_in_flight = True
                return True
            return False
        return False

    def release_probe(self) -> None:
        """Releases an in-flight half-open probe slot (e.g. on asyncio.CancelledError)."""
        self._half_open_probe_in_flight = False

    def retry_after_seconds(self) -> float:
        if self._state != "open":
            return 0.0
        return max(0.0, self.recovery_timeout - (time.monotonic() - self._opened_at))

    def record_success(self) -> None:
        self._half_open_probe_in_flight = False
        if self._state == "half_open":
            self._half_open_successes += 1
            needed = max(1, int(self.success_threshold))
            if self._half_open_successes < needed:
                self._emit_state()
                return
            self._failures.clear()
            self._half_open_successes = 0
            self._transition("closed")
            logger.info(
                "Circuit breaker closed for target '%s' after %d consecutive probe success(es).",
                self.target,
                needed,
            )
            return
        self._failures.clear()
        self._half_open_successes = 0
        self._emit_state()

    def record_failure(self) -> None:
        now = time.monotonic()
        self._half_open_probe_in_flight = False
        self._half_open_successes = 0
        if self._state == "half_open":
            self._opened_at = now
            self._transition("open")
            logger.warning("Circuit breaker re-opened for target '%s' after failed half-open probe.", self.target)
            return

        cutoff = now - self.window_seconds
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()
        self._failures.append(now)

        if len(self._failures) >= self.failure_threshold:
            self._opened_at = now
            self._transition("open")
            logger.warning(
                "Circuit breaker tripped OPEN for target '%s' (%d failures in %.0fs).",
                self.target,
                len(self._failures),
                self.window_seconds,
            )
        else:
            self._emit_state()

    def snapshot(self) -> dict[str, Any]:
        st = self.state
        return {
            "target": self.target,
            "state": st,
            "failures_in_window": len(self._failures),
            "failure_threshold": self.failure_threshold,
            "success_threshold": self.success_threshold,
            "half_open_successes": self._half_open_successes,
            "probe_in_flight": self._half_open_probe_in_flight,
            "retry_after_seconds": round(self.retry_after_seconds(), 2),
        }


@dataclass
class RetryBudget:
    """
    Rolling-window fleet retry budget preventing retry storms from amplifying
    degraded downstream dependencies into metastable collapse (Stage 3).
    Allows retries up to `max_retry_ratio` (default 20%) of total requests in
    `window_seconds`, with a small `min_retries_per_window` floor for low-QPS targets.
    """

    target: str
    window_seconds: float = 10.0
    max_retry_ratio: float = 0.20
    min_retries_per_window: int = 3
    _requests: deque[float] = field(default_factory=deque, init=False)
    _retries: deque[float] = field(default_factory=deque, init=False)

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._requests and self._requests[0] < cutoff:
            self._requests.popleft()
        while self._retries and self._retries[0] < cutoff:
            self._retries.popleft()

    def record_request(self) -> None:
        now = time.monotonic()
        self._prune(now)
        self._requests.append(now)

    def allow_retry(self) -> bool:
        now = time.monotonic()
        self._prune(now)
        budget_limit = max(
            self.min_retries_per_window,
            int(len(self._requests) * self.max_retry_ratio),
        )
        if len(self._retries) >= budget_limit:
            if OUTBOUND_RETRY_BUDGET_REJECTED is not None:
                try:
                    OUTBOUND_RETRY_BUDGET_REJECTED.labels(target=self.target).inc()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Retry budget metric update skipped: %s", exc)
            return False
        self._retries.append(now)
        return True

    def snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        self._prune(now)
        req_count = len(self._requests)
        retry_count = len(self._retries)
        return {
            "target": self.target,
            "requests_in_window": req_count,
            "retries_in_window": retry_count,
            "max_retry_ratio": self.max_retry_ratio,
            "budget_limit": max(self.min_retries_per_window, int(req_count * self.max_retry_ratio)),
        }


_breakers: dict[str, CircuitBreaker] = {}
_retry_budgets: dict[str, RetryBudget] = {}
_bulkheads: dict[str, AsyncBulkhead] = {}
_MAX_BREAKERS = 512


def get_retry_budget(
    target: str,
    *,
    window_seconds: float = 10.0,
    max_retry_ratio: float = 0.20,
    min_retries_per_window: int = 3,
) -> RetryBudget:
    """Returns or creates a bounded per-target RetryBudget instance."""
    key = (target or "unknown").strip().lower()[:128]
    rb = _retry_budgets.get(key)
    if rb is None:
        if len(_retry_budgets) >= _MAX_BREAKERS:
            oldest = next(iter(_retry_budgets))
            _retry_budgets.pop(oldest, None)
        rb = RetryBudget(
            target=key,
            window_seconds=window_seconds,
            max_retry_ratio=max_retry_ratio,
            min_retries_per_window=min_retries_per_window,
        )
        _retry_budgets[key] = rb
    return rb


def reset_all_retry_budgets() -> None:
    """Clears all retry budget state (intended for tests)."""
    _retry_budgets.clear()


def get_circuit_breaker(
    target: str,
    *,
    failure_threshold: int = 5,
    window_seconds: float = 30.0,
    recovery_timeout: float = 30.0,
    success_threshold: int = 1,
) -> CircuitBreaker:
    """Returns or creates a bounded per-target CircuitBreaker instance."""
    key = (target or "unknown").strip().lower()[:128]
    cb = _breakers.get(key)
    if cb is None:
        if len(_breakers) >= _MAX_BREAKERS:
            # Evict oldest entry to prevent unbounded cardinality from arbitrary tenant URLs
            oldest = next(iter(_breakers))
            _breakers.pop(oldest, None)
        cb = CircuitBreaker(
            target=key,
            failure_threshold=failure_threshold,
            window_seconds=window_seconds,
            recovery_timeout=recovery_timeout,
            success_threshold=success_threshold,
        )
        _breakers[key] = cb
    return cb


def get_outbound_bulkhead(
    target: str,
    *,
    max_concurrent: int | None = None,
) -> AsyncBulkhead:
    """Returns or creates a bounded per-target outbound AsyncBulkhead."""
    key = (target or "unknown").strip().lower()[:128]
    bh = _bulkheads.get(key)
    if bh is None or (max_concurrent is not None and bh.max_concurrent != max(1, int(max_concurrent))):
        if bh is None and len(_bulkheads) >= _MAX_BREAKERS:
            oldest = next(iter(_bulkheads))
            _bulkheads.pop(oldest, None)
        default_limit = 20
        if max_concurrent is None:
            try:
                from config import settings

                default_limit = max(1, int(getattr(settings, "outbound_bulkhead_max_concurrent", 20)))
            except Exception as exc:  # noqa: BLE001
                logger.debug("Bulkhead default limit lookup skipped: %s", exc)
        bh = AsyncBulkhead(target=key, max_concurrent=max_concurrent if max_concurrent is not None else default_limit)
        _bulkheads[key] = bh
    return bh


def get_circuit_breakers_snapshot() -> dict[str, Any]:
    """Summarizes active outbound circuit breakers for health/system telemetry."""
    open_targets: list[dict[str, Any]] = []
    half_open_targets: list[dict[str, Any]] = []
    for cb in _breakers.copy().values():
        snap = cb.snapshot()
        if snap["state"] == "open":
            open_targets.append(snap)
        elif snap["state"] == "half_open":
            half_open_targets.append(snap)
    return {
        "total_tracked": len(_breakers),
        "open_count": len(open_targets),
        "half_open_count": len(half_open_targets),
        "open_targets": open_targets[:25],
        "half_open_targets": half_open_targets[:25],
    }


def get_bulkheads_snapshot() -> dict[str, dict[str, Any]]:
    """Returns diagnostic utilization snapshot for active outbound bulkheads."""
    return {k: bh.snapshot() for k, bh in list(_bulkheads.items())[:50]}


def reset_all_bulkheads() -> None:
    """Clears all outbound bulkhead state (intended for tests)."""
    _bulkheads.clear()


def reset_all_circuit_breakers() -> None:
    """Clears all circuit breaker, retry budget, and bulkhead state (intended for tests)."""
    _breakers.clear()
    _retry_budgets.clear()
    _bulkheads.clear()


# ── Shared Pooled httpx.AsyncClient ──────────────────────────────────────────

_shared_client: httpx.AsyncClient | None = None
_shared_client_loop_id: int | None = None


def is_http2_enabled() -> bool:
    """Returns True when the `h2` HTTP/2 transport library is available for httpx multiplexing."""
    import importlib.util

    return importlib.util.find_spec("h2") is not None


def get_http_client() -> httpx.AsyncClient:
    """
    Returns an application-scoped pooled httpx.AsyncClient bound to the current
    running event loop, with split timeouts, HTTP/2 multiplexing (when `h2` is installed),
    keep-alive connection pooling, and follow_redirects=False by default.
    """
    global _shared_client, _shared_client_loop_id
    try:
        current_loop_id = id(asyncio.get_running_loop())
    except RuntimeError:
        current_loop_id = None

    if (
        _shared_client is None
        or _shared_client.is_closed
        or (_shared_client_loop_id is not None and current_loop_id is not None and _shared_client_loop_id != current_loop_id)
    ):
        _shared_client = httpx.AsyncClient(
            timeout=DEFAULT_HTTP_TIMEOUT,
            limits=DEFAULT_HTTP_LIMITS,
            http2=is_http2_enabled(),
            follow_redirects=False,
        )
        _shared_client_loop_id = current_loop_id
    return _shared_client


async def close_http_client() -> None:
    """Closes the shared pooled httpx.AsyncClient cleanly on application shutdown."""
    global _shared_client, _shared_client_loop_id
    if _shared_client is not None and not _shared_client.is_closed:
        try:
            await _shared_client.aclose()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Error closing shared HTTP client: %s", exc)
    _shared_client = None
    _shared_client_loop_id = None


def _inject_trace_headers(headers: dict[str, str] | None) -> dict[str, str]:
    try:
        from observability.tracing import inject_trace_and_correlation_headers

        return inject_trace_and_correlation_headers(headers)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Trace/correlation header injection skipped: %s", exc)
        return dict(headers or {})


def is_outbound_egress_allowed(target: str) -> bool:
    """
    Central kill-switch for non-production outbound egress.
    Set OUTBOUND_EGRESS_ENABLED=false in dev/staging/test to block external webhooks/APIs.
    """
    from config import settings

    if settings.is_production:
        return True
    env_override = os.getenv("OUTBOUND_EGRESS_ENABLED")
    if env_override is not None:
        return env_override.strip().lower() not in {"0", "false", "no", "off"}
    return bool(getattr(settings, "outbound_egress_enabled", True))


def target_from_url(url: str, prefix: str = "http") -> str:
    try:
        host = urlparse(url).hostname or "unknown"
        return f"{prefix}:{host}"
    except (ValueError, TypeError, AttributeError):
        return f"{prefix}:unknown"


def is_httpx_patched(method: str | None = None) -> bool:
    """Returns True when unit tests have monkeypatched httpx.AsyncClient or one of its verb methods."""
    if httpx.AsyncClient is not _ORIGINAL_ASYNC_CLIENT:
        return True
    if method:
        m_upper = method.upper()
        orig = _ORIGINAL_ASYNC_METHODS.get(m_upper)
        if orig is not None and getattr(httpx.AsyncClient, m_upper.lower(), None) is not orig:
            return True
    else:
        for m_upper, orig in _ORIGINAL_ASYNC_METHODS.items():
            if getattr(httpx.AsyncClient, m_upper.lower(), None) is not orig:
                return True
    return False


def _filter_callable_kwargs(fn: Any, call_kwargs: dict[str, Any]) -> dict[str, Any]:
    """Filters keyword arguments to those accepted by a patched test double."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return call_kwargs
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return call_kwargs
    allowed = set(sig.parameters.keys())
    return {k: v for k, v in call_kwargs.items() if k in allowed}


async def _send_http_attempt(
    http_client: httpx.AsyncClient | None,
    method_upper: str,
    url: str,
    req_headers: dict[str, str],
    req_timeout: httpx.Timeout,
    follow_redirects: bool,
    kwargs: dict[str, Any],
) -> httpx.Response:
    method_lower = method_upper.lower()
    if http_client is None and httpx.AsyncClient is not _ORIGINAL_ASYNC_CLIENT:
        async with httpx.AsyncClient(timeout=req_timeout, follow_redirects=follow_redirects) as patched_client:
            verb: Any = getattr(patched_client, method_lower, None)
            if callable(verb):
                call_kw = _filter_callable_kwargs(verb, {"headers": req_headers, **kwargs})
                pending_resp: Any = verb(url, **call_kw)
                return await pending_resp
            return await patched_client.request(
                method_upper,
                url,
                headers=req_headers,
                timeout=req_timeout,
                follow_redirects=follow_redirects,
                **kwargs,
            )

    active_client = http_client or get_http_client()
    orig_method = _ORIGINAL_ASYNC_METHODS.get(method_upper)
    if (
        http_client is None
        and orig_method is not None
        and getattr(httpx.AsyncClient, method_lower, None) is not orig_method
    ):
        verb = getattr(active_client, method_lower)
        call_kw = _filter_callable_kwargs(
            verb,
            {
                "headers": req_headers,
                "timeout": req_timeout,
                "follow_redirects": follow_redirects,
                **kwargs,
            },
        )
        return await verb(url, **call_kw)

    return await active_client.request(
        method_upper,
        url,
        headers=req_headers,
        timeout=req_timeout,
        follow_redirects=follow_redirects,
        **kwargs,
    )


def _has_idempotency_header(headers: dict[str, str]) -> bool:
    for k, v in headers.items():
        if k.lower() in {"idempotency-key", "x-idempotency-key"} and str(v or "").strip():
            return True
    return False


def _compute_retry_delay(
    *,
    retry_base: float,
    attempt: int,
    prev_delay: float | None,
    cap: float,
    backoff_strategy: str,
    retry_after_header: str | None = None,
) -> float:
    parsed_ra = parse_retry_after_seconds(retry_after_header, cap=cap)
    if parsed_ra is not None:
        return parsed_ra
    if backoff_strategy == "decorrelated_jitter":
        return decorrelated_jitter_backoff(retry_base, prev_delay, cap=cap)
    return full_jitter_backoff(retry_base, attempt, cap=cap)


async def request_with_resilience(
    method: str,
    url: str,
    *,
    target: str | None = None,
    timeout: httpx.Timeout | float | None = None,
    follow_redirects: bool = False,
    retries: int = 0,
    retry_base: float = 0.25,
    retry_statuses: tuple[int, ...] = (429, 502, 503, 504),
    retry_non_idempotent: bool = False,
    max_elapsed_seconds: float | None = None,
    backoff_strategy: str = "full_jitter",
    use_circuit_breaker: bool = True,
    use_bulkhead: bool = True,
    max_concurrent: int | None = None,
    bulkhead_timeout: float = 0.0,
    headers: dict[str, str] | None = None,
    client: httpx.AsyncClient | None = None,
    **kwargs: Any,
) -> httpx.Response:
    """
    Executes an outbound HTTP request through the shared connection pool with:
      - Cancellation-safe per-target circuit breaker protection
      - Per-target bounded concurrency bulkhead (`AsyncBulkhead`)
      - Split connect/read/write/pool timeouts
      - Explicit follow_redirects (False by default)
      - Safe retry guard (skips retrying non-idempotent POST/PATCH unless
        `Idempotency-Key` is set or `retry_non_idempotent=True`)
      - `Retry-After` honoring + full/decorrelated jitter backoff + retry budget + total deadline
      - Opt-in non-production chaos fault injection hook
      - W3C traceparent propagation + Prometheus metrics
    """
    from services.cert_pinning import has_configured_pins_for_url, verify_tls_peer_pin_for_url
    from services.chaos import maybe_inject_http_fault

    logical_target = target or target_from_url(url)
    if has_configured_pins_for_url(url):
        await verify_tls_peer_pin_for_url(url, target=logical_target)
    cb = get_circuit_breaker(logical_target) if use_circuit_breaker else None
    budget = get_retry_budget(logical_target)
    bulkhead = get_outbound_bulkhead(logical_target, max_concurrent=max_concurrent) if use_bulkhead else None

    if cb is not None and not cb.allow_request():
        raise CircuitOpenError(logical_target, cb.retry_after_seconds())

    budget.record_request()

    req_timeout = (
        httpx.Timeout(connect=min(2.0, float(timeout)), read=float(timeout), write=float(timeout), pool=2.0)
        if isinstance(timeout, (int, float))
        else (timeout or DEFAULT_HTTP_TIMEOUT)
    )
    req_headers = _inject_trace_headers(headers)
    method_upper = method.upper()

    requested_retries = max(0, int(retries))
    if (
        requested_retries > 0
        and method_upper not in _IDEMPOTENT_HTTP_METHODS
        and not retry_non_idempotent
        and not _has_idempotency_header(req_headers)
    ):
        logger.debug(
            "Suppressing %d retry attempt(s) for non-idempotent %s '%s' without Idempotency-Key.",
            requested_retries,
            method_upper,
            logical_target,
        )
        requested_retries = 0

    last_exc: Exception | None = None
    attempts = 1 + requested_retries
    overall_start = time.monotonic()
    prev_delay: float | None = None
    retry_cap = 5.0
    settled = False

    def _remaining_deadline() -> float | None:
        if max_elapsed_seconds is None:
            return None
        return float(max_elapsed_seconds) - (time.monotonic() - overall_start)

    async def _dispatch_once() -> httpx.Response:
        injected = await maybe_inject_http_fault(logical_target, method_upper, url)
        if injected is not None:
            return injected
        return await _send_http_attempt(
            client,
            method_upper,
            url,
            req_headers,
            req_timeout,
            follow_redirects,
            kwargs,
        )

    try:
        for attempt in range(attempts):
            started = time.monotonic()
            try:
                if bulkhead is not None:
                    async with bulkhead.acquire(timeout=bulkhead_timeout):
                        resp = await _dispatch_once()
                else:
                    resp = await _dispatch_once()
                elapsed = time.monotonic() - started
                if OUTBOUND_REQUEST_DURATION is not None:
                    try:
                        OUTBOUND_REQUEST_DURATION.labels(target=logical_target, status=str(resp.status_code)).observe(elapsed)
                    except Exception as m_exc:  # noqa: BLE001
                        logger.debug("Outbound duration metric skipped: %s", m_exc)

                if resp.status_code in retry_statuses:
                    if cb is not None:
                        cb.record_failure()
                        settled = True
                    rem = _remaining_deadline()
                    can_retry_deadline = rem is None or rem > 0.0
                    if attempt + 1 < attempts and can_retry_deadline and budget.allow_retry():
                        if OUTBOUND_RETRY_COUNTER is not None:
                            try:
                                OUTBOUND_RETRY_COUNTER.labels(target=logical_target).inc()
                            except Exception as m_exc:  # noqa: BLE001
                                logger.debug("Outbound retry metric skipped: %s", m_exc)
                        delay = _compute_retry_delay(
                            retry_base=retry_base,
                            attempt=attempt,
                            prev_delay=prev_delay,
                            cap=retry_cap,
                            backoff_strategy=backoff_strategy,
                            retry_after_header=resp.headers.get("retry-after"),
                        )
                        prev_delay = delay
                        if rem is not None:
                            delay = min(delay, max(0.0, rem))
                        await asyncio.sleep(delay)
                        continue
                    if attempt + 1 < attempts:
                        logger.warning(
                            "Outbound retry suppressed (%s) for target '%s' (HTTP %d).",
                            "deadline exhausted" if not can_retry_deadline else "retry budget exhausted",
                            logical_target,
                            resp.status_code,
                        )
                    return resp

                if resp.status_code >= 500:
                    if cb is not None:
                        cb.record_failure()
                        settled = True
                elif cb is not None:
                    cb.record_success()
                    settled = True
                return resp

            except (httpx.TimeoutException, httpx.RequestError) as exc:
                elapsed = time.monotonic() - started
                if OUTBOUND_REQUEST_DURATION is not None:
                    try:
                        OUTBOUND_REQUEST_DURATION.labels(target=logical_target, status="error").observe(elapsed)
                    except Exception as m_exc:  # noqa: BLE001
                        logger.debug("Outbound error duration metric skipped: %s", m_exc)
                if cb is not None:
                    cb.record_failure()
                    settled = True
                last_exc = exc
                rem = _remaining_deadline()
                can_retry_deadline = rem is None or rem > 0.0
                if attempt + 1 < attempts and can_retry_deadline and budget.allow_retry():
                    if OUTBOUND_RETRY_COUNTER is not None:
                        try:
                            OUTBOUND_RETRY_COUNTER.labels(target=logical_target).inc()
                        except Exception as m_exc:  # noqa: BLE001
                            logger.debug("Outbound retry metric skipped: %s", m_exc)
                    delay = _compute_retry_delay(
                        retry_base=retry_base,
                        attempt=attempt,
                        prev_delay=prev_delay,
                        cap=retry_cap,
                        backoff_strategy=backoff_strategy,
                    )
                    prev_delay = delay
                    if rem is not None:
                        delay = min(delay, max(0.0, rem))
                    await asyncio.sleep(delay)
                    continue
                if attempt + 1 < attempts:
                    logger.warning(
                        "Outbound retry suppressed (%s) for target '%s' (%s).",
                        "deadline exhausted" if not can_retry_deadline else "retry budget exhausted",
                        logical_target,
                        type(exc).__name__,
                    )
                raise
    finally:
        if cb is not None and not settled:
            cb.release_probe()

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("HTTP request failed without capturing an exception")
