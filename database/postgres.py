import asyncio
import logging
import os
import random
import re
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any, TypeVar

import asyncpg

from config import settings
from services.secrets_manager import (
    get_outbox_postgres_dsn,
    get_postgres_dsn,
    get_postgres_replica_dsns,
)
from services.tls_manager import get_ssl_context

logger = logging.getLogger(__name__)

_T = TypeVar("_T")
_WHITESPACE_RE = re.compile(r"\s+")
_TRANSIENT_PG_SQLSTATES: frozenset[str] = frozenset({"40P01", "40001"})


def _extract_pg_sqlstate(exc: BaseException) -> str:
    state = getattr(exc, "sqlstate", None)
    if isinstance(state, str) and state:
        return state
    if isinstance(exc, asyncpg.exceptions.DeadlockDetectedError):
        return "40P01"
    if isinstance(exc, asyncpg.exceptions.SerializationError):
        return "40001"
    return ""


async def run_with_deadlock_retry(
    operation: Callable[[], Awaitable[_T]],
    *,
    operation_name: str = "db_tx",
    max_attempts: int = 3,
    base_delay_seconds: float = 0.05,
    max_delay_seconds: float = 0.4,
) -> _T:
    """
    Executes an idempotent transactional coroutine with automatic full-jitter exponential
    backoff retry on PostgreSQL deadlocks (`40P01`) and serialization failures (`40001`).
    Never retries constraint violations or application HTTPExceptions.
    """
    from observability.middleware import correlation_id_var
    from observability.prometheus import record_db_deadlock_retry

    attempts = max(1, int(max_attempts))
    for attempt in range(1, attempts + 1):
        try:
            result = await operation()
            if attempt > 1:
                record_db_deadlock_retry(operation_name, "recovered", "success")
            return result
        except (asyncpg.exceptions.DeadlockDetectedError, asyncpg.exceptions.SerializationError) as exc:
            sqlstate = _extract_pg_sqlstate(exc) or "40P01"
            if attempt >= attempts:
                record_db_deadlock_retry(operation_name, sqlstate, "exhausted")
                logger.error(
                    "PostgreSQL %s persisted after %d attempts in '%s' (cid=%s).",
                    sqlstate,
                    attempts,
                    operation_name,
                    correlation_id_var.get(""),
                )
                raise
            record_db_deadlock_retry(operation_name, sqlstate, "retry")
            cap = min(max_delay_seconds, base_delay_seconds * (2 ** (attempt - 1)))
            delay = random.uniform(0.0, cap)  # nosec B311  # non-cryptographic jitter
            logger.warning(
                "PostgreSQL %s detected in '%s' (attempt %d/%d, cid=%s); retrying in %.3fs.",
                sqlstate,
                operation_name,
                attempt,
                attempts,
                correlation_id_var.get(""),
                delay,
            )
            await asyncio.sleep(delay)
    raise RuntimeError(f"Unreachable retry state for {operation_name}")


class _SlowQueryConnectionProxy:
    """
    Lightweight proxy around asyncpg connections that detects slow queries exceeding
    `settings.db_slow_query_threshold_ms` and records Prometheus latency telemetry
    without ever logging bind parameter values (zero PII exposure).
    """

    __slots__ = ("_conn", "_threshold_ms")

    def __init__(self, conn: Any, threshold_ms: float | None = None) -> None:
        self._conn = conn
        self._threshold_ms = (
            float(threshold_ms)
            if threshold_ms is not None
            else float(getattr(settings, "db_slow_query_threshold_ms", 250.0))
        )

    def _observe(self, method: str, sql: str, elapsed_seconds: float) -> None:
        elapsed_ms = elapsed_seconds * 1000.0
        if self._threshold_ms <= 0 or elapsed_ms < self._threshold_ms:
            return
        from observability.middleware import correlation_id_var
        from observability.prometheus import record_db_slow_query

        record_db_slow_query(method, elapsed_seconds)
        sql_preview = _WHITESPACE_RE.sub(" ", str(sql or "").strip())[:140]
        logger.warning(
            "Slow PostgreSQL query detected (method=%s duration_ms=%.1f threshold_ms=%.1f cid=%s sql=%s)",
            method,
            elapsed_ms,
            self._threshold_ms,
            correlation_id_var.get(""),
            sql_preview,
        )

    async def fetch(self, query: str, *args: Any, **kwargs: Any) -> Any:
        t0 = time.monotonic()
        try:
            return await self._conn.fetch(query, *args, **kwargs)
        finally:
            self._observe("fetch", query, time.monotonic() - t0)

    async def fetchrow(self, query: str, *args: Any, **kwargs: Any) -> Any:
        t0 = time.monotonic()
        try:
            return await self._conn.fetchrow(query, *args, **kwargs)
        finally:
            self._observe("fetchrow", query, time.monotonic() - t0)

    async def fetchval(self, query: str, *args: Any, **kwargs: Any) -> Any:
        t0 = time.monotonic()
        try:
            return await self._conn.fetchval(query, *args, **kwargs)
        finally:
            self._observe("fetchval", query, time.monotonic() - t0)

    async def execute(self, query: str, *args: Any, **kwargs: Any) -> Any:
        t0 = time.monotonic()
        try:
            return await self._conn.execute(query, *args, **kwargs)
        finally:
            self._observe("execute", query, time.monotonic() - t0)

    async def executemany(self, command: str, args: Any, **kwargs: Any) -> Any:
        t0 = time.monotonic()
        try:
            return await self._conn.executemany(command, args, **kwargs)
        finally:
            self._observe("executemany", command, time.monotonic() - t0)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

db_pool: asyncpg.Pool | None = None
db_replica_pool: asyncpg.Pool | None = None
db_outbox_pool: asyncpg.Pool | None = None
db_replica_pools: list[asyncpg.Pool] = []
_replica_rr_index: int = 0
_replica_breakers: dict[str, Any] = {}
_configured_replica_dsns: list[str] = []
_replica_pool_by_slot: dict[int, asyncpg.Pool] = {}
_last_replica_reinit_ts: float = 0.0
_pool_init_lock: asyncio.Lock | None = None
_pool_init_lock_loop: asyncio.AbstractEventLoop | None = None

try:
    from observability.prometheus import _get_or_create_counter

    DB_REPLICA_FAILOVER_COUNTER: Any = _get_or_create_counter(
        "aml_db_replica_failover_total",
        "Total PostgreSQL read-replica failover events by reason",
        ["reason"],
    )
except Exception:  # noqa: BLE001  # pragma: no cover
    DB_REPLICA_FAILOVER_COUNTER = None


def _record_replica_failover(reason: str) -> None:
    if DB_REPLICA_FAILOVER_COUNTER is not None:
        try:
            DB_REPLICA_FAILOVER_COUNTER.labels(reason=reason).inc()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Replica failover metric skipped: %s", exc)


def _get_replica_breaker(slot_key: str) -> Any:
    """Returns or creates a per-replica CircuitBreaker protecting read latency."""
    cb = _replica_breakers.get(slot_key)
    if cb is None:
        from services.http_client import CircuitBreaker

        cb = CircuitBreaker(
            target=f"pg_replica:{slot_key}",
            failure_threshold=max(1, int(getattr(settings, "pg_replica_cb_failure_threshold", 3))),
            window_seconds=30.0,
            recovery_timeout=max(0.01, float(getattr(settings, "pg_replica_cb_recovery_seconds", 15.0))),
            success_threshold=max(1, int(getattr(settings, "pg_replica_cb_success_threshold", 2))),
        )
        _replica_breakers[slot_key] = cb
    return cb


def reset_replica_failover_state() -> None:
    """Clears replica circuit breaker and re-init throttle state (intended for tests)."""
    global _last_replica_reinit_ts
    _replica_breakers.clear()
    _replica_pool_by_slot.clear()
    _configured_replica_dsns.clear()
    _last_replica_reinit_ts = 0.0


def get_db_failover_status() -> dict[str, Any]:
    """Returns diagnostic failover & per-replica circuit breaker telemetry."""
    active_pools = [p for p in db_replica_pools if p is not None and p is not db_pool]
    replicas_snap = [
        {"slot": slot_key, **cb.snapshot()}
        for slot_key, cb in sorted(_replica_breakers.items())
    ]
    return {
        "primary_initialized": not _pool_needs_init(db_pool),
        "configured_replica_count": len(_configured_replica_dsns),
        "active_replica_count": len(active_pools),
        "open_replica_circuits": sum(1 for r in replicas_snap if r["state"] == "open"),
        "replicas": replicas_snap,
    }


def _get_pool_lock() -> asyncio.Lock:
    global _pool_init_lock, _pool_init_lock_loop
    current_loop = asyncio.get_running_loop()
    if _pool_init_lock is None or _pool_init_lock_loop is not current_loop:
        _pool_init_lock = asyncio.Lock()
        _pool_init_lock_loop = current_loop
    return _pool_init_lock


def _pool_needs_init(pool) -> bool:
    return pool is None or getattr(pool, "_loop", None) is None or pool._loop.is_closed()


async def init_db_pool():
    """Initializes primary and one or more read-replica asyncpg pools safely under asyncio.Lock."""
    global db_pool, db_replica_pool, db_replica_pools, _replica_rr_index
    async with _get_pool_lock():
        pgbouncer_enabled = os.getenv("PGBOUNCER_ENABLED", "false").lower() == "true"
        pool_kwargs: dict[str, Any] = {}
        if pgbouncer_enabled:
            # Transaction-mode PgBouncer requires disabling per-connection prepared statement caches
            pool_kwargs["statement_cache_size"] = 0

        if _pool_needs_init(db_pool):
            dsn = get_postgres_dsn()
            ssl_ctx = get_ssl_context()
            min_sz = max(1, int(getattr(settings, "postgres_pool_min_size", 2)))
            max_sz = max(min_sz, int(getattr(settings, "postgres_pool_max_size", 15)))
            acq_timeout = max(1.0, float(getattr(settings, "postgres_acquire_timeout_seconds", 5.0)))
            db_pool = await asyncpg.create_pool(
                dsn=dsn,
                ssl=ssl_ctx,
                min_size=min_sz,
                max_size=max_sz,
                timeout=acq_timeout,
                command_timeout=15.0,
                max_inactive_connection_lifetime=300.0,
                max_queries=50000,
                **pool_kwargs,
            )
            logger.info(
                "Primary asyncpg connection pool initialized (min=%d max=%d timeout=%.1fs pgbouncer=%s).",
                min_sz,
                max_sz,
                acq_timeout,
                pgbouncer_enabled,
            )

        if _pool_needs_init(db_replica_pool):
            global _last_replica_reinit_ts
            replica_dsns = get_postgres_replica_dsns()
            _configured_replica_dsns.clear()
            _configured_replica_dsns.extend(replica_dsns)
            _replica_pool_by_slot.clear()
            ssl_ctx = get_ssl_context()
            rep_max = max(1, int(getattr(settings, "postgres_replica_pool_max_size", 4)))
            per_replica_max = max(1, rep_max // max(1, len(replica_dsns))) if len(replica_dsns) > 1 else rep_max
            acq_timeout = max(1.0, float(getattr(settings, "postgres_acquire_timeout_seconds", 5.0)))
            initialized_replicas = []
            for idx, replica_dsn in enumerate(replica_dsns):
                try:
                    r_pool = await asyncpg.create_pool(
                        dsn=replica_dsn,
                        ssl=ssl_ctx,
                        min_size=1,
                        max_size=per_replica_max,
                        timeout=acq_timeout,
                        command_timeout=15.0,
                        max_inactive_connection_lifetime=300.0,
                        max_queries=50000,
                        **pool_kwargs,
                    )
                    initialized_replicas.append(r_pool)
                    _replica_pool_by_slot[idx] = r_pool
                except Exception as e:  # noqa: BLE001
                    logger.warning("Read replica #%d pool initialization failed: %s", idx + 1, e)
            _last_replica_reinit_ts = time.monotonic()

            if initialized_replicas:
                db_replica_pools = initialized_replicas
                db_replica_pool = initialized_replicas[0]
                _replica_rr_index = 0
                logger.info(
                    "Read replica asyncpg pool(s) initialized (count=%d, max_per_replica=%d).",
                    len(initialized_replicas),
                    per_replica_max,
                )
            else:
                logger.warning("All read replica pools unavailable; falling back to primary pool.")
                db_replica_pools = []
                db_replica_pool = db_pool

        return db_pool


async def get_db_pool():
    """Returns the active asyncpg connection pool, initializing it if necessary."""
    if _pool_needs_init(db_pool):
        await init_db_pool()
    return db_pool


async def get_outbox_db_pool():
    """
    Returns the dedicated least-privilege `aml_outbox_worker` pool (BYPASSRLS scoped
    to `transactional_outbox`) when `OUTBOX_DATABASE_URL` / `AML_OUTBOX_WORKER_PASSWORD`
    is configured; falls back to the primary pool in local dev/superuser setups.
    """
    global db_outbox_pool
    outbox_dsn = get_outbox_postgres_dsn()
    if not outbox_dsn:
        return await get_db_pool()
    async with _get_pool_lock():
        if _pool_needs_init(db_outbox_pool):
            pgbouncer_enabled = os.getenv("PGBOUNCER_ENABLED", "false").lower() == "true"
            pool_kwargs: dict[str, Any] = {"statement_cache_size": 0} if pgbouncer_enabled else {}
            db_outbox_pool = await asyncpg.create_pool(
                dsn=outbox_dsn,
                ssl=get_ssl_context(),
                min_size=1,
                max_size=4,
                timeout=max(1.0, float(getattr(settings, "postgres_acquire_timeout_seconds", 5.0))),
                command_timeout=15.0,
                **pool_kwargs,
            )
            logger.info("Dedicated aml_outbox_worker asyncpg pool initialized.")
        return db_outbox_pool


async def close_db_pool():
    global db_pool, db_replica_pool, db_outbox_pool, db_replica_pools, _replica_rr_index
    if db_outbox_pool and db_outbox_pool is not db_pool:
        try:
            await db_outbox_pool.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Error closing dedicated outbox pool: %s", exc)
    db_outbox_pool = None
    closed_ids: set[int] = set()
    for r_pool in list(db_replica_pools):
        if r_pool and r_pool is not db_pool and id(r_pool) not in closed_ids:
            await r_pool.close()
            closed_ids.add(id(r_pool))
    if db_replica_pool and db_replica_pool is not db_pool and id(db_replica_pool) not in closed_ids:
        await db_replica_pool.close()
        closed_ids.add(id(db_replica_pool))
    if closed_ids:
        logger.info("Closed %d read replica asyncpg connection pool(s).", len(closed_ids))
    db_replica_pools = []
    db_replica_pool = None
    _replica_rr_index = 0
    _replica_pool_by_slot.clear()
    _replica_breakers.clear()
    _configured_replica_dsns.clear()
    if db_pool:
        await db_pool.close()
        db_pool = None
        logger.info("Primary asyncpg connection pool closed.")


async def _apply_rls_tenant_context(
    conn,
    tenant_id: str | None,
    auth_lookup: bool = False,
) -> None:
    """Sets transaction-scoped PostgreSQL RLS tenant context & safety lock/statement timeouts in 1 round-trip."""
    import uuid

    if tenant_id:
        try:
            uuid.UUID(str(tenant_id))
            effective_tenant = str(tenant_id)
        except (ValueError, TypeError):
            raise ValueError(f"Invalid tenant_id format: '{tenant_id}'")
    else:
        effective_tenant = "00000000-0000-0000-0000-000000000000"

    # Transaction-scoped lock_timeout & statement_timeout (PgBouncer transaction-mode safe!)
    lock_ms = max(500, int(getattr(settings, "db_lock_timeout_ms", 5000)))
    stmt_ms = max(1000, int(getattr(settings, "db_statement_timeout_ms", 15000)))
    if auth_lookup:
        await conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true), "
            "set_config('app.auth_lookup', 'true', true), "
            "set_config('lock_timeout', $2, true), "
            "set_config('statement_timeout', $3, true);",
            effective_tenant,
            f"{lock_ms}ms",
            f"{stmt_ms}ms",
        )
    else:
        await conn.execute(
            "SELECT set_config('app.current_tenant_id', $1, true), "
            "set_config('lock_timeout', $2, true), "
            "set_config('statement_timeout', $3, true);",
            effective_tenant,
            f"{lock_ms}ms",
            f"{stmt_ms}ms",
        )


def _emit_pool_metrics(pool_name: str, pool_obj, acquire_elapsed: float) -> None:
    try:
        from observability.prometheus import record_db_pool_acquire

        size = pool_obj.get_size() if hasattr(pool_obj, "get_size") else None
        idle = pool_obj.get_idle_size() if hasattr(pool_obj, "get_idle_size") else None
        max_sz = pool_obj.get_max_size() if hasattr(pool_obj, "get_max_size") else None
        in_use = (size - idle) if (size is not None and idle is not None) else None
        record_db_pool_acquire(
            pool_name,
            acquire_elapsed,
            in_use=in_use,
            idle=idle,
            max_size=max_sz,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Pool metrics emission skipped: %s", exc)


@asynccontextmanager
async def maybe_transaction(conn):
    """Enters a real asyncpg transaction/savepoint when available, or yields cleanly for AsyncMock connections."""
    import inspect as _inspect

    tx_factory = getattr(conn, "transaction", None)
    if callable(tx_factory) and not _inspect.iscoroutinefunction(tx_factory):
        tx_cm = tx_factory()
        if hasattr(tx_cm, "__aenter__") and hasattr(tx_cm, "__aexit__"):
            async with tx_cm:
                yield
            return
    yield


@asynccontextmanager
async def get_async_db_conn(tenant_id: str | None = None, auth_lookup: bool = False):
    if _pool_needs_init(db_pool):
        await init_db_pool()
    pool = db_pool
    if pool is None:
        raise RuntimeError("Primary asyncpg connection pool is not initialized")
    acq_timeout = max(1.0, float(getattr(settings, "postgres_acquire_timeout_seconds", 5.0)))
    t0 = time.monotonic()
    async with pool.acquire(timeout=acq_timeout) as conn:
        _emit_pool_metrics("primary", pool, time.monotonic() - t0)
        async with conn.transaction():
            await _apply_rls_tenant_context(conn, tenant_id, auth_lookup=auth_lookup)
            yield _SlowQueryConnectionProxy(conn)


async def _maybe_reinit_missing_replicas(*, force: bool = False) -> int:
    """
    Lazily attempts to initialize any configured read replicas that failed during pod
    startup so recovered standbys automatically rejoin read rotation without restarting
    FastAPI pods. Rate-limited by `settings.pg_replica_reinit_interval_seconds`.
    """
    global db_replica_pool, db_replica_pools, _last_replica_reinit_ts
    if not _configured_replica_dsns:
        return 0
    if len(_replica_pool_by_slot) >= len(_configured_replica_dsns):
        return 0
    if not force:
        if os.getenv("PYTEST_CURRENT_TEST"):
            return 0
        interval = max(5.0, float(getattr(settings, "pg_replica_reinit_interval_seconds", 30.0)))
        if (time.monotonic() - _last_replica_reinit_ts) < interval:
            return 0

    lock = _get_pool_lock()
    if lock.locked() and not force:
        return 0

    added = 0
    async with lock:
        if not force:
            interval = max(5.0, float(getattr(settings, "pg_replica_reinit_interval_seconds", 30.0)))
            if (time.monotonic() - _last_replica_reinit_ts) < interval:
                return 0
        _last_replica_reinit_ts = time.monotonic()
        pgbouncer_enabled = os.getenv("PGBOUNCER_ENABLED", "false").lower() == "true"
        pool_kwargs: dict[str, Any] = {"statement_cache_size": 0} if pgbouncer_enabled else {}
        ssl_ctx = get_ssl_context()
        rep_max = max(1, int(getattr(settings, "postgres_replica_pool_max_size", 4)))
        total_dsns = max(1, len(_configured_replica_dsns))
        per_replica_max = max(1, rep_max // total_dsns) if total_dsns > 1 else rep_max
        acq_timeout = min(2.0, max(1.0, float(getattr(settings, "postgres_acquire_timeout_seconds", 5.0))))
        for idx, replica_dsn in enumerate(list(_configured_replica_dsns)):
            existing = _replica_pool_by_slot.get(idx)
            if existing is not None and not _pool_needs_init(existing):
                continue
            try:
                r_pool = await asyncpg.create_pool(
                    dsn=replica_dsn,
                    ssl=ssl_ctx,
                    min_size=1,
                    max_size=per_replica_max,
                    timeout=acq_timeout,
                    command_timeout=15.0,
                    max_inactive_connection_lifetime=300.0,
                    max_queries=50000,
                    **pool_kwargs,
                )
                _replica_pool_by_slot[idx] = r_pool
                _replica_breakers.pop(str(idx), None)
                added += 1
                logger.info("Recovered PostgreSQL read replica #%d pool rejoined rotation.", idx + 1)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Deferred read replica #%d recovery attempt failed: %s", idx + 1, exc)
        if added > 0:
            ordered = [_replica_pool_by_slot[i] for i in sorted(_replica_pool_by_slot.keys())]
            db_replica_pools = ordered
            db_replica_pool = ordered[0]
    return added


def _candidate_replica_pools() -> list:
    """Returns ordered replica pools starting from the next round-robin slot."""
    global _replica_rr_index
    active = [p for p in db_replica_pools if p is not None and p is not db_pool]
    # Honor direct test monkeypatching of `db_replica_pool`
    if db_replica_pool is not None and db_replica_pool is not db_pool and db_replica_pool not in active:
        return [db_replica_pool]
    if not active:
        return []
    start = _replica_rr_index % len(active)
    _replica_rr_index = (start + 1) % len(active)
    return active[start:] + active[:start]


def _slot_key_for_replica_pool(r_pool: Any) -> str:
    for idx, mapped in _replica_pool_by_slot.items():
        if mapped is r_pool:
            return str(idx)
    for idx, listed in enumerate(db_replica_pools):
        if listed is r_pool:
            return str(idx)
    return f"ext_{id(r_pool)}"


@asynccontextmanager
async def get_async_db_read_conn(
    tenant_id: str | None = None,
    auth_lookup: bool = False,
    prefer_primary: bool = False,
):
    """
    Acquires a read-only database connection with multi-replica round-robin load balancing,
    Read-After-Write (RAW) primary stickiness, and streaming replication lag failover:
      - Routes to Primary when `prefer_primary=True`, active RAW stickiness is set
        in `force_primary_read_var`, or observed replica lag exceeds
        `settings.replica_max_lag_seconds`.
      - Otherwise rotates across configured read-replica pools, failing over to sibling
        replicas first and then Primary if all replicas fail.
    """
    if _pool_needs_init(db_replica_pool) or _pool_needs_init(db_pool):
        await init_db_pool()
    elif _configured_replica_dsns and len(_replica_pool_by_slot) < len(_configured_replica_dsns):
        await _maybe_reinit_missing_replicas()
    primary_pool = db_pool
    if primary_pool is None:
        raise RuntimeError("Primary asyncpg connection pool is not initialized")

    from database.read_after_write import force_primary_read_var, read_routing_reason_var
    from observability.prometheus import record_db_read_routing
    from observability.storage_monitor import get_observed_replica_lag_seconds

    acq_timeout = max(1.0, float(getattr(settings, "postgres_acquire_timeout_seconds", 5.0)))
    max_lag = max(0.1, float(getattr(settings, "replica_max_lag_seconds", 2.0)))
    observed_lag = get_observed_replica_lag_seconds()
    replica_candidates = _candidate_replica_pools()

    use_primary = False
    routing_reason = "replica"
    if prefer_primary:
        use_primary = True
        routing_reason = "primary_explicit"
    elif force_primary_read_var.get(False):
        use_primary = True
        routing_reason = read_routing_reason_var.get("primary_raw_stickiness") or "primary_raw_stickiness"
    elif observed_lag > max_lag:
        use_primary = True
        routing_reason = "primary_replica_lag"
    elif not replica_candidates:
        use_primary = True
        routing_reason = "primary_shared_pool"

    target_pool = primary_pool
    conn = None
    if use_primary:
        t0 = time.monotonic()
        conn = await primary_pool.acquire(timeout=acq_timeout)
        _emit_pool_metrics("primary", primary_pool, time.monotonic() - t0)
        record_db_read_routing("primary", routing_reason)
    else:
        last_err: Exception | None = None
        skipped_open = 0
        for r_pool in replica_candidates:
            slot_key = _slot_key_for_replica_pool(r_pool)
            cb = _get_replica_breaker(slot_key)
            if not cb.allow_request():
                skipped_open += 1
                _record_replica_failover("circuit_open")
                continue
            settled = False
            t0 = time.monotonic()
            try:
                conn = await r_pool.acquire(timeout=acq_timeout)
                cb.record_success()
                settled = True
                target_pool = r_pool
                _emit_pool_metrics("replica", r_pool, time.monotonic() - t0)
                record_db_read_routing("replica", routing_reason)
                break
            except Exception as e:  # noqa: BLE001
                cb.record_failure()
                settled = True
                last_err = e
                _record_replica_failover("acquire_error")
                logger.warning(
                    "Read replica #%s acquire failed (state=%s), trying next standby/primary: %s",
                    slot_key,
                    cb.state,
                    e,
                )
            finally:
                if not settled:
                    cb.release_probe()

        if conn is None:
            fallback_reason = "all_circuits_open" if (skipped_open and last_err is None) else "all_replicas_down"
            _record_replica_failover(fallback_reason)
            logger.warning(
                "All read replicas unavailable (reason=%s, open=%d, last_err=%s); falling back to primary pool.",
                fallback_reason,
                skipped_open,
                last_err,
            )
            target_pool = primary_pool
            t0 = time.monotonic()
            conn = await primary_pool.acquire(timeout=acq_timeout)
            _emit_pool_metrics("primary", primary_pool, time.monotonic() - t0)
            record_db_read_routing("primary", "primary_fallback")

    try:
        async with conn.transaction(readonly=True):
            await _apply_rls_tenant_context(conn, tenant_id, auth_lookup=auth_lookup)
            yield _SlowQueryConnectionProxy(conn)
    finally:
        if conn:
            await target_pool.release(conn)
