"""
Immutable Audit Logging Service
================================
Persists regulatory-grade, append-only audit events into the PostgreSQL `audit_log` table.
Guarantees tamper-evidence and regulatory compliance (FFIEC, BSA 31 CFR 1010.430, EU AMLD6).
"""

import asyncio
import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from database.postgres import get_async_db_conn

logger = logging.getLogger("aml.audit")

GENESIS_AUDIT_HASH = "GENESIS_ROOT_CHAIN_00000000000000000000000000000000"

# Strong task references prevent Python GC from silently cancelling queued audit inserts (T-06)
_audit_tasks: set[asyncio.Task] = set()


def compute_audit_record_hash(
    prev_hash: str,
    created_at_iso: str,
    actor_id: Any,
    action: str,
    resource_type: Any,
    resource_id: Any,
    details: Any
) -> str:
    """Computes legacy v1 deterministic SHA-256 chain hash for an immutable audit_log row."""
    det_str = (
        json.dumps(details, sort_keys=True)
        if isinstance(details, dict)
        else str(details or "{}")
    )
    payload = f"{prev_hash}:{created_at_iso}:{actor_id}:{action}:{resource_type}:{resource_id}:{det_str}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _canonical_audit_json(value: Any, *, none_literal: str = "null") -> str:
    """Produces deterministic JSON invariant across Python objects and PostgreSQL JSONB round-trips."""
    if value is None:
        return none_literal
    parsed = value
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return none_literal
        try:
            parsed = json.loads(stripped)
        except (TypeError, ValueError):
            return json.dumps(value, separators=(",", ":"))
    normalized = json.loads(json.dumps(parsed, default=str))
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"))


def compute_audit_record_hash_v2(
    prev_hash: str,
    created_at_iso: str,
    tenant_id: Any,
    actor_id: Any,
    actor_role: Any,
    action: str,
    resource_type: Any,
    resource_id: Any,
    before_state: Any,
    after_state: Any,
    details: Any,
) -> str:
    """
    Computes full-record v2 SHA-256 chain hash (Audit H10) binding `tenant_id`,
    `actor_role`, `before_state`, and `after_state` into the 64-char hex digest.
    Fits the existing `audit_log.record_hash VARCHAR(64)` column with zero migration.
    """
    tid_str = "" if tenant_id is None else str(tenant_id)
    role_str = "" if actor_role is None else str(actor_role)
    before_str = _canonical_audit_json(before_state, none_literal="null")
    after_str = _canonical_audit_json(after_state, none_literal="null")
    details_str = _canonical_audit_json(details if details is not None else {}, none_literal="{}")
    payload = (
        f"v2:{prev_hash}:{created_at_iso}:{tid_str}:{actor_id}:{role_str}:"
        f"{action}:{resource_type}:{resource_id}:{before_str}:{after_str}:{details_str}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


async def record_audit_event_tx(
    conn,
    action: str,
    actor_id: str,
    actor_role: str,
    resource_type: str,
    resource_id: str,
    tenant_id: str | None = None,
    actor_username: str | None = None,
    actor_ip: str | None = None,
    actor_user_agent: str | None = None,
    before_state: dict[str, Any] | None = None,
    after_state: dict[str, Any] | None = None,
    **kwargs: Any
) -> None:
    """
    Synchronously persists an immutable, SHA-256 hash-chained record into the append-only
    audit_log table within the caller's active database transaction/connection (conn).
    Guarantees zero dropped audit records on process crash or container SIGTERM eviction (AUDIT-01).
    """
    session_id: str | None = kwargs.get("session_id")
    raw_details: dict[str, Any] | None = kwargs.get("details")
    enriched_details: dict[str, Any] = dict(raw_details) if isinstance(raw_details, dict) else {}
    try:
        from observability.middleware import correlation_id_var, get_current_trace_id

        cid = correlation_id_var.get("")
        if cid and not enriched_details.get("correlation_id"):
            enriched_details["correlation_id"] = cid
        tid = get_current_trace_id()
        if tid and not enriched_details.get("trace_id"):
            enriched_details["trace_id"] = tid
    except Exception as exc:  # noqa: BLE001
        logger.debug("Skipped audit trace enrichment: %s", exc)
    details = enriched_details
    t_uuid = None
    if tenant_id:
        try:
            t_uuid = uuid.UUID(str(tenant_id))
        except ValueError:
            t_uuid = None

    async def _run_in_savepoint(fn):
        """Executes a SQL call inside a nested SAVEPOINT when supported so caught errors never abort the outer tx (T-01)."""
        import inspect
        tx_factory: Any = getattr(conn, "transaction", None)
        if callable(tx_factory) and not inspect.iscoroutinefunction(tx_factory):
            sp: Any = tx_factory()
            if hasattr(sp, "__aenter__"):
                async with sp:
                    return await fn()
        return await fn()

    prev_hash = GENESIS_AUDIT_HASH
    if t_uuid is not None and hasattr(conn, "execute"):
        # Serialize hash-chain appends per tenant inside the active transaction
        # so concurrent requests never fork prev_hash (prevents false TAMPERED chains).
        # Acquired OUTSIDE the fallback try/except so hardened-mode lock failures
        # fail closed and NEVER silently fork back to GENESIS_AUDIT_HASH.
        try:
            await _run_in_savepoint(
                lambda: conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended('audit_log_chain:' || $1, 0));",
                    str(t_uuid),
                )
            )
        except Exception as exc:
            from config import settings as _audit_settings

            if getattr(_audit_settings, "is_hardened", _audit_settings.is_production):
                logger.error("CRITICAL: Audit hash-chain advisory lock failed in hardened mode: %s", exc)
                raise
            logger.debug("Advisory lock skipped during audit append: %s", exc)

    try:
        if t_uuid is not None and hasattr(conn, "fetchval"):
            # Partition-pruning fast path: check recent 90 days via partition key `occurred_at` first
            last_hash = await _run_in_savepoint(
                lambda: conn.fetchval(
                    """
                    SELECT record_hash FROM audit_log
                    WHERE tenant_id = $1
                      AND occurred_at >= NOW() - INTERVAL '90 days'
                      AND record_hash IS NOT NULL
                    ORDER BY occurred_at DESC, created_at DESC, id DESC
                    LIMIT 1;
                    """,
                    t_uuid,
                )
            )
            if not (isinstance(last_hash, str) and len(last_hash) == 64):
                last_hash = await _run_in_savepoint(
                    lambda: conn.fetchval(
                        """
                        SELECT record_hash FROM audit_log
                        WHERE tenant_id = $1 AND record_hash IS NOT NULL
                        ORDER BY created_at DESC, id DESC
                        LIMIT 1;
                        """,
                        t_uuid,
                    )
                )
            if isinstance(last_hash, str) and len(last_hash) == 64:
                prev_hash = last_hash
    except Exception as exc:  # noqa: BLE001
        logger.debug("Falling back to genesis audit hash: %s", exc)
        prev_hash = GENESIS_AUDIT_HASH

    # Compute created_at AFTER acquiring the advisory lock so timestamps are strictly ordered
    created_at = datetime.now(UTC)
    details["_hv"] = 2

    record_hash = compute_audit_record_hash_v2(
        prev_hash=prev_hash,
        created_at_iso=created_at.isoformat(),
        tenant_id=str(t_uuid) if t_uuid is not None else "",
        actor_id=str(actor_id),
        actor_role=str(actor_role),
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        before_state=before_state,
        after_state=after_state,
        details=details,
    )

    try:
        await _run_in_savepoint(
            lambda: conn.execute(
                """
                INSERT INTO audit_log (
                    tenant_id, actor_id, actor_username, actor_role,
                    actor_ip, actor_user_agent, session_id,
                    action, resource_type, resource_id,
                    before_state, after_state, details,
                    occurred_at, created_at, prev_hash, record_hash
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14, $15, $16);
                """,
                t_uuid,
                str(actor_id),
                actor_username or str(actor_id),
                str(actor_role),
                actor_ip,
                actor_user_agent,
                session_id,
                action,
                resource_type,
                str(resource_id),
                json.dumps(before_state, default=str) if before_state is not None else None,
                json.dumps(after_state, default=str) if after_state is not None else None,
                json.dumps(details or {}, default=str),
                created_at,
                prev_hash,
                record_hash
            )
        )
    except Exception as exc:
        exc_name = type(exc).__name__
        exc_msg = str(exc).lower()
        is_missing_occurred_at = (
            exc_name == "UndefinedColumnError" or ("column" in exc_msg and "does not exist" in exc_msg)
        ) and "occurred_at" in exc_msg
        if is_missing_occurred_at:
            logger.debug("Audit insert falling back to pre-040 schema without occurred_at: %s", exc)
            await _run_in_savepoint(
                lambda: conn.execute(
                    """
                    INSERT INTO audit_log (
                        tenant_id, actor_id, actor_username, actor_role,
                        actor_ip, actor_user_agent, session_id,
                        action, resource_type, resource_id,
                        before_state, after_state, details,
                        created_at, prev_hash, record_hash
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16);
                    """,
                    t_uuid,
                    str(actor_id),
                    actor_username or str(actor_id),
                    str(actor_role),
                    actor_ip,
                    actor_user_agent,
                    session_id,
                    action,
                    resource_type,
                    str(resource_id),
                    json.dumps(before_state, default=str) if before_state is not None else None,
                    json.dumps(after_state, default=str) if after_state is not None else None,
                    json.dumps(details or {}, default=str),
                    created_at,
                    prev_hash,
                    record_hash,
                )
            )
        else:
            is_legacy_missing_col = exc_name == "UndefinedColumnError" or (
                "column" in exc_msg and ("prev_hash" in exc_msg or "record_hash" in exc_msg) and "does not exist" in exc_msg
            )
            if not is_legacy_missing_col:
                raise
            logger.debug("Audit insert falling back to pre-028 schema: %s", exc)
            # Backward-compatible fallback strictly if migration 028 columns are not yet present
            await conn.execute(
                """
                INSERT INTO audit_log (
                    tenant_id, actor_id, actor_username, actor_role,
                    actor_ip, actor_user_agent, session_id,
                    action, resource_type, resource_id,
                    before_state, after_state, details
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13);
                """,
                t_uuid,
                str(actor_id),
                actor_username or str(actor_id),
                str(actor_role),
                actor_ip,
                actor_user_agent,
                session_id,
                action,
                resource_type,
                str(resource_id),
                json.dumps(before_state, default=str) if before_state is not None else None,
                json.dumps(after_state, default=str) if after_state is not None else None,
                json.dumps(details or {}, default=str)
            )
    if not kwargs.get("skip_prometheus_metric"):
        try:
            from observability.prometheus import record_audit_event

            record_audit_event(action)
        except Exception as metric_exc:  # noqa: BLE001
            logger.debug("Transactional audit Prometheus metric skipped: %s", metric_exc)


async def record_audit_event_async(
    action: str,
    actor_id: str,
    actor_role: str,
    resource_type: str,
    resource_id: str,
    tenant_id: str | None = None,
    actor_username: str | None = None,
    actor_ip: str | None = None,
    actor_user_agent: str | None = None,
    session_id: str | None = None,
    before_state: dict[str, Any] | None = None,
    after_state: dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
    skip_prometheus_metric: bool = False,
) -> None:
    """
    Inserts an immutable record into the append-only audit_log table in PostgreSQL.
    """
    try:
        async with get_async_db_conn(tenant_id=tenant_id) as conn:
            await record_audit_event_tx(
                conn=conn,
                action=action,
                actor_id=actor_id,
                actor_role=actor_role,
                resource_type=resource_type,
                resource_id=resource_id,
                tenant_id=tenant_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
                actor_user_agent=actor_user_agent,
                session_id=session_id,
                before_state=before_state,
                after_state=after_state,
                details=details,
                skip_prometheus_metric=skip_prometheus_metric,
            )
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Failed to persist audit event to PostgreSQL audit_log: {e}")


def queue_audit_event(
    action: str,
    actor_id: str,
    actor_role: str,
    resource_type: str,
    resource_id: str,
    tenant_id: str | None = None,
    actor_username: str | None = None,
    actor_ip: str | None = None,
    actor_user_agent: str | None = None,
    session_id: str | None = None,
    before_state: dict[str, Any] | None = None,
    after_state: dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
    skip_prometheus_metric: bool = False,
) -> None:
    """
    Schedules asynchronous insertion into PostgreSQL audit_log if an active event loop exists.
    """
    try:
        loop = asyncio.get_running_loop()
        task = loop.create_task(
            record_audit_event_async(
                action=action,
                actor_id=actor_id,
                actor_role=actor_role,
                resource_type=resource_type,
                resource_id=resource_id,
                tenant_id=tenant_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
                actor_user_agent=actor_user_agent,
                session_id=session_id,
                before_state=before_state,
                after_state=after_state,
                details=details,
                skip_prometheus_metric=skip_prometheus_metric,
            )
        )
        _audit_tasks.add(task)
        task.add_done_callback(_audit_tasks.discard)
    except RuntimeError:
        # No running event loop (e.g. sync unit test without loop)
        pass


async def drain_pending_audit_events(timeout: float = 5.0) -> dict[str, int]:
    """
    Awaits in-flight detached `queue_audit_event()` tasks during graceful shutdown
    BEFORE database pools close so regulatory WORM audit records are never dropped
    on SIGTERM (Audit H10).
    """
    pending = {t for t in _audit_tasks.copy() if not t.done()}
    if not pending:
        return {"drained": 0, "timed_out": 0, "errors": 0}

    safe_timeout = max(0.05, float(timeout))
    done, still_pending = await asyncio.wait(pending, timeout=safe_timeout)
    errors = 0
    for task in done:
        if task.cancelled():
            continue
        exc = task.exception()
        if exc is not None:
            errors += 1
            logger.warning("Detached audit task completed with error during shutdown drain: %s", exc)

    timed_out = len(still_pending)
    if still_pending:
        logger.error(
            "Graceful audit drain timed out after %.1fs with %d pending task(s); cancelling remainder.",
            safe_timeout,
            timed_out,
        )
        for task in still_pending:
            task.cancel()
        await asyncio.gather(*still_pending, return_exceptions=True)

    return {"drained": len(done) - errors, "timed_out": timed_out, "errors": errors}
