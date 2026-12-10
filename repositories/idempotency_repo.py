"""
Durable PostgreSQL L2 Idempotency Repository
============================================
Backs Redis fast-path idempotency with an RLS-enforced PostgreSQL `idempotency_records`
table so Redis evictions, restarts, or failovers can never permit duplicate financial
mutations or compliance filings.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any

from database.postgres import get_async_db_conn

logger = logging.getLogger(__name__)


def _parse_tenant_uuid(tenant_id: str | None) -> uuid.UUID | None:
    if not tenant_id:
        return None
    try:
        return uuid.UUID(str(tenant_id))
    except (ValueError, TypeError):
        return None


async def try_reserve_db_idempotency(
    *,
    tenant_id: str | None,
    scope: str,
    idempotency_key: str,
    request_hash: str,
    ttl_seconds: int = 86400,
    in_flight_stale_seconds: int | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """
    Atomically reserves `(tenant_id, scope, idempotency_key)` in PostgreSQL.

    Returns `(outcome, record)`:
      - `("RESERVED", None)`        : Fresh reservation acquired; caller may proceed.
      - `("STALE_RECLAIMED", None)` : Expired/crashed `IN_FLIGHT` zombie atomically reclaimed.
      - `("COMPLETED", payload)`    : Durable completed response found; caller should replay.
      - `("IN_FLIGHT", None)`       : Concurrent request with same key is still running (HTTP 409).
      - `("HASH_MISMATCH", None)`   : Key was already used with a different body hash (HTTP 422).
      - `("SKIPPED", None)`         : Non-UUID tenant or DB unavailable (caller relies on L1).
    """
    from config import settings

    tenant_uuid = _parse_tenant_uuid(tenant_id)
    if tenant_uuid is None or not idempotency_key:
        return "SKIPPED", None

    norm_scope = (scope or "default")[:64]
    norm_key = str(idempotency_key)[:128]
    req_hash = str(request_hash or "")[:64]
    stale_secs = max(
        30,
        int(
            in_flight_stale_seconds
            if in_flight_stale_seconds is not None
            else getattr(settings, "idempotency_in_flight_stale_seconds", 300)
        ),
    )

    try:
        async with get_async_db_conn(tenant_id=str(tenant_uuid)) as conn:
            # Bounded retry loop handles the race where a concurrent writer rolled back/released
            # between INSERT ON CONFLICT DO NOTHING and SELECT ... FOR UPDATE (Audit CRIT-10 / C-2).
            row = None
            for _attempt in range(3):
                inserted = await conn.fetchval(
                    """
                    INSERT INTO idempotency_records (
                        tenant_id, scope, idempotency_key, request_hash, status, expires_at
                    )
                    VALUES (
                        $1::uuid, $2, $3, $4, 'IN_FLIGHT',
                        NOW() + ($5 * INTERVAL '1 second')
                    )
                    ON CONFLICT (tenant_id, scope, idempotency_key) DO NOTHING
                    RETURNING idempotency_key;
                    """,
                    tenant_uuid,
                    norm_scope,
                    norm_key,
                    req_hash,
                    int(max(60, ttl_seconds)),
                )
                if inserted is not None:
                    return "RESERVED", None

                row = await conn.fetchrow(
                    """
                    SELECT request_hash, status, response_status, response_body,
                           (expires_at <= NOW()) AS is_expired,
                           (
                               status = 'IN_FLIGHT'
                               AND COALESCE(updated_at, created_at) <= NOW() - ($4 * INTERVAL '1 second')
                           ) AS is_stale_in_flight
                    FROM idempotency_records
                    WHERE tenant_id = $1::uuid
                      AND scope = $2
                      AND idempotency_key = $3
                    FOR UPDATE;
                    """,
                    tenant_uuid,
                    norm_scope,
                    norm_key,
                    stale_secs,
                )
                if row is not None:
                    break

            if not row:
                # Could not atomically insert or observe a row after 3 attempts; treat as contention
                return "IN_FLIGHT", None

            if bool(row["is_expired"]):
                await conn.execute(
                    """
                    UPDATE idempotency_records
                    SET request_hash = $4,
                        status = 'IN_FLIGHT',
                        response_status = NULL,
                        response_body = NULL,
                        updated_at = NOW(),
                        expires_at = NOW() + ($5 * INTERVAL '1 second')
                    WHERE tenant_id = $1::uuid
                      AND scope = $2
                      AND idempotency_key = $3;
                    """,
                    tenant_uuid,
                    norm_scope,
                    norm_key,
                    req_hash,
                    int(max(60, ttl_seconds)),
                )
                return "RESERVED", None

            existing_hash = row["request_hash"] or ""
            if req_hash and existing_hash and existing_hash != req_hash:
                return "HASH_MISMATCH", None

            if row["status"] == "IN_FLIGHT":
                is_stale = bool(row.get("is_stale_in_flight")) if hasattr(row, "get") else bool(row["is_stale_in_flight"])
                if is_stale:
                    await conn.execute(
                        """
                        UPDATE idempotency_records
                        SET request_hash = COALESCE(NULLIF($4, ''), request_hash),
                            status = 'IN_FLIGHT',
                            updated_at = NOW(),
                            expires_at = NOW() + ($5 * INTERVAL '1 second')
                        WHERE tenant_id = $1::uuid
                          AND scope = $2
                          AND idempotency_key = $3
                          AND status = 'IN_FLIGHT';
                        """,
                        tenant_uuid,
                        norm_scope,
                        norm_key,
                        req_hash,
                        int(max(60, ttl_seconds)),
                    )
                    logger.warning(
                        "Reclaimed stale IN_FLIGHT idempotency record (scope=%s, age>%ds).",
                        norm_scope,
                        stale_secs,
                    )
                    return "STALE_RECLAIMED", None
                return "IN_FLIGHT", None

            if row["status"] == "COMPLETED":
                body = row["response_body"]
                if isinstance(body, str):
                    try:
                        body = json.loads(body)
                    except (json.JSONDecodeError, TypeError, ValueError):
                        body = {}
                return "COMPLETED", {
                    "status": "COMPLETED",
                    "status_code": int(row["response_status"] or 200),
                    "body": body if body is not None else {},
                    "request_hash": existing_hash,
                }

            return "RESERVED", None
    except Exception as exc:  # noqa: BLE001
        logger.debug("PostgreSQL L2 idempotency reserve skipped/unavailable: %s", exc)
        return "SKIPPED", None


async def complete_db_idempotency(
    *,
    tenant_id: str | None,
    scope: str,
    idempotency_key: str,
    status_code: int,
    body: Any,
    request_hash: str,
    ttl_seconds: int = 86400,
) -> bool:
    """Marks a durable idempotency record COMPLETED with its canonical JSON response."""
    tenant_uuid = _parse_tenant_uuid(tenant_id)
    if tenant_uuid is None or not idempotency_key:
        return False

    norm_scope = (scope or "default")[:64]
    norm_key = str(idempotency_key)[:128]
    req_hash = str(request_hash or "")[:64]
    body_json = json.dumps(body, default=str)

    try:
        async with get_async_db_conn(tenant_id=str(tenant_uuid)) as conn:
            await conn.execute(
                """
                INSERT INTO idempotency_records (
                    tenant_id, scope, idempotency_key, request_hash,
                    status, response_status, response_body, expires_at
                )
                VALUES (
                    $1::uuid, $2, $3, $4,
                    'COMPLETED', $5, $6::jsonb,
                    NOW() + ($7 * INTERVAL '1 second')
                )
                ON CONFLICT (tenant_id, scope, idempotency_key) DO UPDATE SET
                    status = 'COMPLETED',
                    request_hash = COALESCE(NULLIF(idempotency_records.request_hash, ''), EXCLUDED.request_hash),
                    response_status = EXCLUDED.response_status,
                    response_body = EXCLUDED.response_body,
                    updated_at = NOW(),
                    expires_at = EXCLUDED.expires_at
                WHERE idempotency_records.status = 'IN_FLIGHT';
                """,
                tenant_uuid,
                norm_scope,
                norm_key,
                req_hash,
                int(status_code),
                body_json,
                int(max(60, ttl_seconds)),
            )
            return True
    except Exception as exc:  # noqa: BLE001
        logger.debug("PostgreSQL L2 idempotency complete skipped/unavailable: %s", exc)
        return False


async def release_in_flight_db_idempotency(
    *,
    tenant_id: str | None,
    scope: str,
    idempotency_key: str,
) -> bool:
    """Deletes an IN_FLIGHT record on handler failure without ever removing COMPLETED records."""
    tenant_uuid = _parse_tenant_uuid(tenant_id)
    if tenant_uuid is None or not idempotency_key:
        return False

    norm_scope = (scope or "default")[:64]
    norm_key = str(idempotency_key)[:128]

    try:
        async with get_async_db_conn(tenant_id=str(tenant_uuid)) as conn:
            await conn.execute(
                """
                DELETE FROM idempotency_records
                WHERE tenant_id = $1::uuid
                  AND scope = $2
                  AND idempotency_key = $3
                  AND status = 'IN_FLIGHT';
                """,
                tenant_uuid,
                norm_scope,
                norm_key,
            )
            return True
    except Exception as exc:  # noqa: BLE001
        logger.debug("PostgreSQL L2 idempotency release skipped/unavailable: %s", exc)
        return False


async def purge_expired_idempotency_records_repo(
    *,
    batch_size: int = 5000,
    max_batches: int = 20,
    conn: Any = None,
) -> int:
    """
    Deletes expired `idempotency_records` rows in bounded `ctid` chunks so large TTL
    cleanups never acquire long table locks or spike WAL/autovacuum. Intended for
    periodic execution under a privileged maintenance connection (`maintain_partitions.py`).
    """
    limit = max(1, min(50_000, int(batch_size)))
    rounds = max(1, min(100, int(max_batches)))
    delete_sql = """
        WITH doomed AS (
            SELECT ctid
            FROM idempotency_records
            WHERE expires_at <= NOW()
            LIMIT $1
        )
        DELETE FROM idempotency_records
        WHERE ctid IN (SELECT ctid FROM doomed);
    """

    async def _run_on(db_conn: Any) -> int:
        total = 0
        for _ in range(rounds):
            status_tag = await db_conn.execute(delete_sql, limit)
            deleted = 0
            if isinstance(status_tag, str):
                parts = status_tag.split()
                if parts and parts[-1].isdigit():
                    deleted = int(parts[-1])
            total += deleted
            if deleted < limit:
                break
        return total

    if conn is not None:
        return await _run_on(conn)

    async with get_async_db_conn(tenant_id=None) as managed_conn:
        return await _run_on(managed_conn)
