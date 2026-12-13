"""
Async Background Jobs Repository (Scale Pillar Stage 2)
=======================================================
Encapsulates ACID persistence, Transactional Outbox publishing, keyset
pagination, idempotency deduplication, and atomic job claiming for
queue-leveled exports, analytics, and notifications.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any

from database.outbox import record_outbox_event
from database.pagination import decode_keyset_cursor, encode_keyset_cursor
from database.postgres import get_async_db_conn, get_async_db_read_conn

logger = logging.getLogger(__name__)

_ASYNC_JOB_COLUMNS = (
    "id, tenant_id, job_type, status, idempotency_key, requested_by, requested_role, "
    "payload, result_meta, artifact_storage_key, artifact_sha256, artifact_content_type, "
    "artifact_filename, error_message, retry_count, created_at, started_at, completed_at, updated_at"
)


def _serialize_job_row(row: Any) -> dict[str, Any]:
    if row is None:
        return {}
    payload = row["payload"]
    result_meta = row["result_meta"]
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (TypeError, ValueError):
            payload = {}
    if isinstance(result_meta, str):
        try:
            result_meta = json.loads(result_meta)
        except (TypeError, ValueError):
            result_meta = {}
    return {
        "job_id": str(row["id"]),
        "tenant_id": str(row["tenant_id"]),
        "job_type": row["job_type"],
        "status": row["status"],
        "idempotency_key": row["idempotency_key"],
        "requested_by": row["requested_by"],
        "requested_role": row["requested_role"],
        "payload": payload or {},
        "result_meta": result_meta or {},
        "artifact_storage_key": row["artifact_storage_key"],
        "artifact_sha256": row["artifact_sha256"],
        "artifact_content_type": row["artifact_content_type"],
        "artifact_filename": row["artifact_filename"],
        "error_message": row["error_message"],
        "retry_count": int(row["retry_count"] or 0),
        "created_at": row["created_at"].isoformat() if row["created_at"] else None,
        "started_at": row["started_at"].isoformat() if row["started_at"] else None,
        "completed_at": row["completed_at"].isoformat() if row["completed_at"] else None,
        "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
    }


async def enqueue_async_job_atomic(
    *,
    tenant_id: str,
    job_type: str,
    payload: dict[str, Any],
    requested_by: str,
    requested_role: str,
    topic: str,
    idempotency_key: str | None = None,
    correlation_id: str | None = None,
    conn_factory: Any = None,
) -> tuple[dict[str, Any], bool]:
    """
    Atomically inserts an `async_jobs` row and its `transactional_outbox` dispatch event.
    If `idempotency_key` already exists for the tenant, returns `(existing_job, True)`
    without duplicating the queued work item.
    """
    factory = conn_factory or get_async_db_conn
    tenant_uuid = uuid.UUID(str(tenant_id))
    clean_idem = idempotency_key.strip()[:255] if idempotency_key and idempotency_key.strip() else None

    async with factory(tenant_id=str(tenant_id)) as conn:
        if clean_idem:
            existing = await conn.fetchrow(
                f"""
                SELECT {_ASYNC_JOB_COLUMNS} FROM async_jobs
                WHERE tenant_id = $1 AND idempotency_key = $2;
                """,  # nosec B608  # static column allowlist
                tenant_uuid,
                clean_idem,
            )
            if existing:
                return _serialize_job_row(existing), True

        job_id = uuid.uuid4()
        try:
            tx_factory = getattr(conn, "transaction", None)
            use_sp = callable(tx_factory) and hasattr(tx_factory(), "__aenter__")
            if use_sp:
                async with conn.transaction():
                    row = await conn.fetchrow(
                        f"""
                        INSERT INTO async_jobs (
                            id, tenant_id, job_type, status, idempotency_key,
                            requested_by, requested_role, payload
                        )
                        VALUES ($1, $2, $3, 'QUEUED', $4, $5, $6, $7::jsonb)
                        RETURNING {_ASYNC_JOB_COLUMNS};
                        """,  # nosec B608  # static column allowlist
                        job_id,
                        tenant_uuid,
                        job_type,
                        clean_idem,
                        requested_by,
                        requested_role,
                        json.dumps(payload or {}, default=str),
                    )
            else:
                row = await conn.fetchrow(
                    f"""
                    INSERT INTO async_jobs (
                        id, tenant_id, job_type, status, idempotency_key,
                        requested_by, requested_role, payload
                    )
                    VALUES ($1, $2, $3, 'QUEUED', $4, $5, $6, $7::jsonb)
                    RETURNING {_ASYNC_JOB_COLUMNS};
                    """,  # nosec B608  # static column allowlist
                    job_id,
                    tenant_uuid,
                    job_type,
                    clean_idem,
                    requested_by,
                    requested_role,
                    json.dumps(payload or {}, default=str),
                )
        except Exception as ins_err:
            # Handle concurrent duplicate (tenant_id, idempotency_key) UniqueViolationError cleanly (Audit H-14)
            is_unique = (
                type(ins_err).__name__ == "UniqueViolationError"
                or getattr(ins_err, "sqlstate", None) == "23505"
            )
            if clean_idem and is_unique:
                existing = await conn.fetchrow(
                    f"""
                    SELECT {_ASYNC_JOB_COLUMNS} FROM async_jobs
                    WHERE tenant_id = $1 AND idempotency_key = $2;
                    """,  # nosec B608  # static column allowlist
                    tenant_uuid,
                    clean_idem,
                )
                if existing:
                    return _serialize_job_row(existing), True
            raise

        outbox_headers: dict[str, str] = {"topic": topic}
        if correlation_id:
            outbox_headers["correlation_id"] = correlation_id

        await record_outbox_event(
            conn=conn,
            aggregate_type="ASYNC_JOB_DISPATCH",
            aggregate_id=str(job_id),
            event_type=f"aml.jobs.{job_type.lower()}.queued.v1",
            payload={
                "job_id": str(job_id),
                "tenant_id": str(tenant_id),
                "job_type": job_type,
                "requested_by": requested_by,
                "requested_role": requested_role,
                "payload": payload or {},
            },
            tenant_id=str(tenant_id),
            headers=outbox_headers,
        )

    return _serialize_job_row(row), False


async def get_async_job_repo(
    *,
    tenant_id: str,
    job_id: uuid.UUID,
    read_conn_factory: Any = None,
) -> dict[str, Any] | None:
    factory = read_conn_factory or get_async_db_read_conn
    tenant_uuid = uuid.UUID(str(tenant_id))
    async with factory(tenant_id=str(tenant_id)) as conn:
        row = await conn.fetchrow(
            f"SELECT {_ASYNC_JOB_COLUMNS} FROM async_jobs WHERE id = $1 AND tenant_id = $2;",  # nosec B608  # static column allowlist
            job_id,
            tenant_uuid,
        )
    return _serialize_job_row(row) if row else None


async def list_async_jobs_repo(
    *,
    tenant_id: str,
    limit: int = 25,
    cursor: str | None = None,
    status_filter: str | None = None,
    requested_by_values: list[str] | None = None,
    read_conn_factory: Any = None,
) -> tuple[list[dict[str, Any]], str | None, bool]:
    factory = read_conn_factory or get_async_db_read_conn
    tenant_uuid = uuid.UUID(str(tenant_id))
    safe_limit = max(1, min(100, int(limit)))

    async with factory(tenant_id=str(tenant_id)) as conn:
        where_clauses = ["tenant_id = $1"]
        params: list[Any] = [tenant_uuid]
        idx = 2

        if requested_by_values is not None:
            if not requested_by_values:
                return [], None, False
            where_clauses.append(f"requested_by = ANY(${idx}::text[])")
            params.append(requested_by_values)
            idx += 1

        if status_filter and status_filter.upper() != "ALL":
            where_clauses.append(f"status = ${idx}")
            params.append(status_filter.upper())
            idx += 1

        if cursor:
            c_ts, c_id = decode_keyset_cursor(cursor)
            where_clauses.append(f"(created_at, id) < (${idx}, ${idx + 1})")
            params.extend([c_ts, c_id])
            idx += 2

        where_sql = " AND ".join(where_clauses)
        rows = await conn.fetch(
            f"""
            SELECT {_ASYNC_JOB_COLUMNS} FROM async_jobs
            WHERE {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT ${idx};
            """,  # nosec B608  # static SQL clauses with bound asyncpg $N parameters
            *params,
            safe_limit + 1,
        )

    has_more = len(rows) > safe_limit
    page_rows = rows[:safe_limit]
    next_cursor = (
        encode_keyset_cursor(page_rows[-1]["created_at"], page_rows[-1]["id"])
        if has_more and page_rows
        else None
    )
    return [_serialize_job_row(r) for r in page_rows], next_cursor, has_more


async def claim_async_job_for_processing_repo(
    *,
    tenant_id: str,
    job_id: uuid.UUID,
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    """
    Idempotently claims a QUEUED or FAILED job for execution.
    Returns `None` if the job is already COMPLETED, DEAD_LETTERED, or in-flight PROCESSING.
    """
    factory = conn_factory or get_async_db_conn
    tenant_uuid = uuid.UUID(str(tenant_id))
    async with factory(tenant_id=str(tenant_id)) as conn:
        row = await conn.fetchrow(
            """
            UPDATE async_jobs
            SET status = 'PROCESSING',
                started_at = COALESCE(started_at, NOW()),
                updated_at = NOW()
            WHERE id = $1
              AND tenant_id = $2
              AND (
                  status IN ('QUEUED', 'FAILED')
                  OR (status = 'PROCESSING' AND updated_at < NOW() - INTERVAL '5 minutes')
              )
            RETURNING *;
            """,
            job_id,
            tenant_uuid,
        )
    return _serialize_job_row(row) if row else None


async def complete_async_job_repo(
    *,
    tenant_id: str,
    job_id: uuid.UUID,
    result_meta: dict[str, Any],
    artifact_storage_key: str | None = None,
    artifact_sha256: str | None = None,
    artifact_content_type: str | None = None,
    artifact_filename: str | None = None,
    conn_factory: Any = None,
) -> None:
    factory = conn_factory or get_async_db_conn
    tenant_uuid = uuid.UUID(str(tenant_id))
    async with factory(tenant_id=str(tenant_id)) as conn:
        await conn.execute(
            """
            UPDATE async_jobs
            SET status = 'COMPLETED',
                result_meta = $3::jsonb,
                artifact_storage_key = $4,
                artifact_sha256 = $5,
                artifact_content_type = $6,
                artifact_filename = $7,
                error_message = NULL,
                completed_at = NOW(),
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2
              AND status IN ('PROCESSING', 'QUEUED');
            """,
            job_id,
            tenant_uuid,
            json.dumps(result_meta or {}, default=str),
            artifact_storage_key,
            artifact_sha256,
            artifact_content_type,
            artifact_filename,
        )


async def fail_async_job_repo(
    *,
    tenant_id: str,
    job_id: uuid.UUID,
    error_message: str,
    dead_lettered: bool = False,
    increment_retry: bool = True,
    conn_factory: Any = None,
) -> None:
    factory = conn_factory or get_async_db_conn
    tenant_uuid = uuid.UUID(str(tenant_id))
    target_status = "DEAD_LETTERED" if dead_lettered else "FAILED"
    retry_delta = 1 if increment_retry else 0
    async with factory(tenant_id=str(tenant_id)) as conn:
        await conn.execute(
            """
            UPDATE async_jobs
            SET status = $3,
                retry_count = retry_count + $5,
                error_message = $4,
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2
              AND status NOT IN ('COMPLETED', 'CANCELLED');
            """,
            job_id,
            tenant_uuid,
            target_status,
            str(error_message)[:2000],
            retry_delta,
        )


async def cancel_async_job_atomic(
    *,
    tenant_id: str,
    job_id: uuid.UUID,
    actor_id: str,
    actor_role: str,
    actor_username: str | None = None,
    conn_factory: Any = None,
) -> tuple[dict[str, Any] | None, str]:
    """
    Atomically transitions a `QUEUED` job to `CANCELLED` with row-level `FOR UPDATE` locking
    and transactional WORM audit recording.
    Returns `(job_dict, outcome)` where outcome is `'CANCELLED'`, `'NOT_FOUND'`, or `'CONFLICT'`.
    """
    from services.audit import record_audit_event_tx

    factory = conn_factory or get_async_db_conn
    tenant_uuid = uuid.UUID(str(tenant_id))
    async with factory(tenant_id=str(tenant_id)) as conn:
        existing = await conn.fetchrow(
            f"SELECT {_ASYNC_JOB_COLUMNS} FROM async_jobs WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",  # nosec B608
            job_id,
            tenant_uuid,
        )
        if not existing:
            return None, "NOT_FOUND"
        if str(existing["status"]).upper() != "QUEUED":
            return _serialize_job_row(existing), "CONFLICT"

        updated = await conn.fetchrow(
            f"""
            UPDATE async_jobs
            SET status = 'CANCELLED',
                completed_at = NOW(),
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $2 AND status = 'QUEUED'
            RETURNING {_ASYNC_JOB_COLUMNS};
            """,  # nosec B608  # static column allowlist
            job_id,
            tenant_uuid,
        )
        if not updated:
            return _serialize_job_row(existing), "CONFLICT"

        try:
            await record_audit_event_tx(
                conn=conn,
                action="ASYNC_JOB_CANCELLED",
                actor_id=str(actor_id),
                actor_role=str(actor_role),
                actor_username=actor_username,
                resource_type="ASYNC_JOB",
                resource_id=str(job_id),
                tenant_id=str(tenant_id),
                before_state={"status": "QUEUED"},
                after_state={"status": "CANCELLED"},
            )
        except Exception as audit_exc:  # noqa: BLE001
            logger.debug("Optional audit log skipped on job cancellation: %s", audit_exc)
        return _serialize_job_row(updated), "CANCELLED"
