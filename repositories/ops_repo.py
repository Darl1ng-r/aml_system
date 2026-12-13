"""
Operations, Webhooks, QA Sampling, Notifications, Watchlist & Health Repository
===============================================================================
Encapsulates all PostgreSQL queries and `FOR UPDATE` row locking for
core-banking webhooks, Four-Eyes QA sampling, in-app notifications,
system/queue health probes, PEP watchlist counts, and PEP screening fallbacks.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from collections.abc import Callable, Mapping
from typing import Any

from fastapi import HTTPException, status

import database.postgres as _pg
from database.postgres import maybe_transaction
from services.audit import record_audit_event_tx

logger = logging.getLogger(__name__)

SQL_PING_QUERY = "SELECT 1"


def _write_factory(conn_factory: Any = None) -> Any:
    return conn_factory or _pg.get_async_db_conn


def _read_factory(read_conn_factory: Any = None) -> Any:
    return read_conn_factory or _pg.get_async_db_read_conn


# ── Core-Banking Webhooks ─────────────────────────────────────────────────────

async def list_webhooks_repo(*, tenant_id: str, read_conn_factory: Any = None) -> list[Any]:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return list(
            await conn.fetch(
                """
                SELECT id, name, url, subscribed_events, enabled, created_by, created_at, updated_at,
                       previous_secret_expires_at
                FROM tenant_webhooks
                ORDER BY created_at DESC;
                """
            )
            or []
        )


async def create_webhook_repo(
    *,
    tenant_id: str,
    safe_name: str,
    safe_url: str,
    encrypted_secret: str,
    normalized_events: list[str],
    enabled: bool,
    username: str,
    conn_factory: Any = None,
) -> uuid.UUID:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return await conn.fetchval(
            """
            INSERT INTO tenant_webhooks (
                tenant_id, name, url, signing_secret_enc, subscribed_events, enabled, created_by
            )
            VALUES ($1::uuid, $2, $3, $4, $5, $6, $7)
            RETURNING id;
            """,
            str(tenant_id),
            safe_name,
            safe_url,
            encrypted_secret,
            normalized_events,
            enabled,
            username,
        )


async def delete_webhook_atomic(
    *,
    hook_uuid: uuid.UUID,
    tenant_id: str,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> None:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        deleted = await conn.fetchval(
            "DELETE FROM tenant_webhooks WHERE id = $1 AND tenant_id = $2::uuid RETURNING id;",
            hook_uuid,
            str(tenant_id),
        )
        if not deleted:
            raise HTTPException(status_code=404, detail="Webhook not found.")
        try:
            await record_audit_event_tx(
                conn=conn,
                action="DELETE_WEBHOOK",
                actor_id=str(current_user.get("id") or current_user.get("username") or "unknown"),
                actor_username=current_user.get("username", "admin"),
                actor_role=current_user.get("role", "ADMIN"),
                resource_type="WEBHOOK",
                resource_id=str(hook_uuid),
                tenant_id=str(tenant_id),
                details={"deleted": True},
            )
        except Exception as audit_err:  # noqa: BLE001
            logger.warning("Transactional audit write skipped in delete_webhook: %s", audit_err)


async def list_webhook_deliveries_repo(
    *,
    hook_uuid: uuid.UUID,
    tenant_id: str,
    limit: int,
    read_conn_factory: Any = None,
) -> list[Any]:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return list(
            await conn.fetch(
                """
                SELECT id, event_type, status, http_status, attempts, last_error, delivered_at, created_at
                FROM webhook_deliveries
                WHERE webhook_id = $1
                ORDER BY created_at DESC
                LIMIT $2;
                """,
                hook_uuid,
                limit,
            )
            or []
        )


async def fetch_webhook_for_test_repo(
    *,
    hook_uuid: uuid.UUID,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> Any:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return await conn.fetchrow(
            """
            SELECT id, url, signing_secret_enc, previous_secret_enc, previous_secret_expires_at
            FROM tenant_webhooks
            WHERE id = $1;
            """,
            hook_uuid,
        )


async def rotate_webhook_secret_atomic(
    *,
    hook_uuid: uuid.UUID,
    tenant_id: str,
    new_encrypted_secret: str,
    grace_period_hours: int,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    """Atomically shifts signing_secret_enc -> previous_secret_enc with grace window and persists new secret."""
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        row = await conn.fetchrow(
            """
            UPDATE tenant_webhooks
            SET previous_secret_enc = signing_secret_enc,
                previous_secret_expires_at = NOW() + make_interval(hours => $3),
                signing_secret_enc = $2,
                updated_at = NOW()
            WHERE id = $1 AND tenant_id = $4::uuid
            RETURNING id, previous_secret_expires_at;
            """,
            hook_uuid,
            new_encrypted_secret,
            int(grace_period_hours),
            str(tenant_id),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Webhook not found.")

        try:
            await record_audit_event_tx(
                conn=conn,
                action="ROTATE_WEBHOOK_SECRET",
                actor_id=str(current_user.get("id") or current_user.get("username") or "unknown"),
                actor_username=current_user.get("username", "admin"),
                actor_role=current_user.get("role", "ADMIN"),
                resource_type="WEBHOOK",
                resource_id=str(hook_uuid),
                tenant_id=str(tenant_id),
                details={"grace_period_hours": int(grace_period_hours)},
            )
        except Exception as audit_err:  # noqa: BLE001
            logger.warning("Transactional audit write skipped in rotate_webhook_secret: %s", audit_err)

        return {
            "id": str(row["id"]),
            "previous_secret_expires_at": (
                row["previous_secret_expires_at"].isoformat() if row.get("previous_secret_expires_at") else ""
            ),
        }


async def fetch_webhook_delivery_for_replay_repo(
    *,
    delivery_uuid: uuid.UUID,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> Any:
    """Fetches a tenant-scoped webhook delivery and its parent webhook signing config for dead-letter replay."""
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return await conn.fetchrow(
            """
            SELECT d.id AS delivery_id, d.webhook_id, d.event_type, d.payload, d.status,
                   d.attempts, w.url, w.enabled, w.signing_secret_enc,
                   w.previous_secret_enc, w.previous_secret_expires_at
            FROM webhook_deliveries d
            JOIN tenant_webhooks w ON w.id = d.webhook_id
            WHERE d.id = $1 AND d.tenant_id = $2::uuid;
            """,
            delivery_uuid,
            str(tenant_id),
        )


async def record_webhook_replay_outcome_repo(
    *,
    delivery_uuid: uuid.UUID,
    tenant_id: str,
    delivered: bool,
    http_status: int | None,
    last_error: str | None,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> int:
    """Atomically updates delivery replay status/attempt count and writes a WORM audit record."""
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        attempts = await conn.fetchval(
            """
            UPDATE webhook_deliveries
            SET status = $3::varchar,
                http_status = $4,
                last_error = $5,
                attempts = COALESCE(attempts, 0) + 1,
                delivered_at = CASE WHEN $3::varchar = 'DELIVERED' THEN NOW() ELSE delivered_at END
            WHERE id = $1 AND tenant_id = $2::uuid
            RETURNING attempts;
            """,
            delivery_uuid,
            str(tenant_id),
            "DELIVERED" if delivered else "FAILED",
            http_status,
            last_error,
        )
        try:
            await record_audit_event_tx(
                conn=conn,
                action="REPLAY_WEBHOOK_DELIVERY",
                actor_id=str(current_user.get("id") or current_user.get("username") or "unknown"),
                actor_username=current_user.get("username", "admin"),
                actor_role=current_user.get("role", "ADMIN"),
                resource_type="WEBHOOK_DELIVERY",
                resource_id=str(delivery_uuid),
                tenant_id=str(tenant_id),
                after_state={"delivered": bool(delivered), "http_status": http_status, "attempts": int(attempts or 1)},
                details={"last_error": last_error},
            )
        except Exception as audit_err:  # noqa: BLE001
            logger.warning("Transactional audit write skipped in webhook delivery replay: %s", audit_err)
    return int(attempts or 1)


# ── Quality Assurance (Four-Eyes Sampling) ────────────────────────────────────

async def create_qa_sample_repo(
    *,
    tenant_id: str,
    sampled_by_username: str,
    sample_rate: float,
    max_samples: int,
    sample_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return await sample_fn(
            conn=conn,
            tenant_id=tenant_id,
            sampled_by_username=sampled_by_username,
            sample_rate=sample_rate,
            max_samples=max_samples,
        )


async def fetch_qa_queue_repo(
    *,
    tenant_id: str,
    status_filter: str | None,
    limit: int,
    cursor: str | None = None,
    read_conn_factory: Any = None,
) -> tuple[list[Any], Any]:
    from database.pagination import decode_keyset_cursor

    factory = _read_factory(read_conn_factory)
    clauses: list[str] = []
    params: list[Any] = []
    idx = 1

    if status_filter:
        clauses.append(f"q.status = ${idx}")
        params.append(status_filter)
        idx += 1

    if cursor:
        c_ts, c_id = decode_keyset_cursor(cursor)
        clauses.append(f"(q.sampled_at, q.id) < (${idx}, ${idx + 1})")
        params.extend([c_ts, c_id])
        idx += 2

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    async with factory(tenant_id=tenant_id) as conn:
        rows = await conn.fetch(
            f"""
            SELECT q.*, a.rule_name, a.threat_level, a.ai_risk_score
            FROM qa_reviews q
            LEFT JOIN alerts a ON q.alert_id = a.id
            {where_sql}
            ORDER BY q.sampled_at DESC, q.id DESC
            LIMIT ${idx};
            """,  # nosec B608  # static SQL clauses with bound asyncpg $N parameters
            *params,
            int(limit) + 1,
        )

        stats = await conn.fetchrow(
            """
            SELECT
                COUNT(*) FILTER (WHERE status = 'PENDING') AS pending_count,
                COUNT(*) FILTER (WHERE status = 'PASSED') AS passed_count,
                COUNT(*) FILTER (WHERE status = 'FAILED_REOPENED') AS failed_count
            FROM qa_reviews;
            """
        )
    return list(rows or []), stats


async def submit_qa_review_atomic(
    *,
    rev_uuid: uuid.UUID,
    tenant_id: str,
    decision: str,
    notes: str,
    reviewer_username: str,
    reviewer_id: str,
    current_user: Mapping[str, Any],
    notify_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        row = await conn.fetchrow(
            "SELECT * FROM qa_reviews WHERE id = $1 AND tenant_id = $2::uuid FOR UPDATE;",
            rev_uuid,
            str(tenant_id),
        )
        if not row:
            raise HTTPException(status_code=404, detail="QA review item not found.")
        if row["status"] != "PENDING":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"QA review is already finalized ({row['status']}).",
            )

        orig_analyst = str(row["original_analyst_username"] or "").strip()
        orig_analyst_id = str(row.get("original_analyst_id") or "").strip() if hasattr(row, "get") else ""
        if (orig_analyst_id and reviewer_id and orig_analyst_id == reviewer_id) or (
            orig_analyst and orig_analyst.lower() == reviewer_username.lower()
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Segregation of Duties Violation: QA reviewer cannot audit their own dismissed alert.",
            )

        await conn.execute(
            """
            UPDATE qa_reviews
            SET status = $1,
                qa_reviewer_username = $2,
                qa_notes = $3,
                reviewed_at = NOW()
            WHERE id = $4 AND tenant_id = $5::uuid;
            """,
            decision,
            reviewer_username,
            notes,
            rev_uuid,
            str(tenant_id),
        )

        reopened = False
        if decision == "FAILED_REOPENED":
            reopened = True
            await conn.execute(
                "UPDATE alerts SET status = 'OPEN', resolved_by = NULL WHERE id = $1 AND tenant_id = $2::uuid AND status = 'CLOSED_FALSE_POSITIVE';",
                row["alert_id"],
                str(tenant_id),
            )
            await notify_fn(
                conn=conn,
                tenant_id=tenant_id,
                category="QA_REOPEN",
                severity="CRITICAL",
                recipient_role="MLRO",
                title=f"QA Audit Reopened Alert {str(row['alert_id'])[:8]}",
                body=f"Reviewer {reviewer_username} failed QA on dismissed alert: {notes}",
                link_url=f"/alerts/triage?search={str(row['alert_id'])[:8]}",
                resource_type="ALERT",
                resource_id=str(row["alert_id"]),
                dedup_hours=0,
            )

        try:
            await record_audit_event_tx(
                conn=conn,
                action=f"QA_REVIEW_{decision}",
                actor_id=str(current_user.get("id") or reviewer_username),
                actor_username=reviewer_username,
                actor_role=current_user.get("role", "QA_REVIEWER"),
                resource_type="QA_REVIEW",
                resource_id=str(rev_uuid),
                tenant_id=str(tenant_id),
                details={"alert_id": str(row["alert_id"]), "decision": decision, "reopened": reopened},
            )
        except Exception as audit_err:  # noqa: BLE001
            logger.warning("Transactional audit write skipped in submit_qa_review: %s", audit_err)

    return {"alert_id": str(row["alert_id"]), "reopened": reopened}


# ── In-App Notifications & SLA Escalations ────────────────────────────────────

async def list_notifications_repo(
    *,
    tenant_id: str,
    user_uuid: uuid.UUID | None,
    user_role: str,
    unread_only: bool,
    limit: int,
    cursor: str | None = None,
    read_conn_factory: Any = None,
) -> tuple[list[Any], int]:
    from database.pagination import decode_keyset_cursor

    factory = _read_factory(read_conn_factory)
    cursor_clause = ""
    params: list[Any] = [user_uuid, user_role, unread_only]
    limit_idx = 4
    if cursor:
        c_ts, c_id = decode_keyset_cursor(cursor)
        cursor_clause = " AND (n.created_at, n.id) < ($4, $5)"
        params.extend([c_ts, c_id])
        limit_idx = 6

    async with factory(tenant_id=tenant_id) as conn:
        rows = await conn.fetch(
            f"""
            SELECT n.id, n.category, n.severity, n.title, n.body, n.link_url,
                   n.resource_type, n.resource_id,
                   CASE
                       WHEN n.recipient_user_id IS NULL THEN (nr.read_at IS NOT NULL OR n.is_read)
                       ELSE n.is_read
                   END AS is_read,
                   n.created_at
            FROM notifications n
            LEFT JOIN notification_reads nr
                   ON nr.notification_id = n.id
                  AND nr.user_id = $1
            WHERE (n.recipient_user_id IS NULL OR n.recipient_user_id = $1)
              AND (n.recipient_role IS NULL OR n.recipient_role = $2 OR $2 IN ('ADMIN', 'TENANT_ADMIN', 'SUPER_ADMIN'))
              AND (
                  $3 = FALSE
                  OR (
                      CASE
                          WHEN n.recipient_user_id IS NULL THEN (nr.read_at IS NULL AND n.is_read = FALSE)
                          ELSE n.is_read = FALSE
                      END
                  )
              ){cursor_clause}
            ORDER BY n.created_at DESC, n.id DESC
            LIMIT ${limit_idx};
            """,  # nosec B608  # static SQL clauses with bound asyncpg $N parameters
            *params,
            int(limit) + 1,
        )
        unread_count = await conn.fetchval(
            """
            SELECT COUNT(*)
            FROM notifications n
            LEFT JOIN notification_reads nr
                   ON nr.notification_id = n.id
                  AND nr.user_id = $1
            WHERE (
                    CASE
                        WHEN n.recipient_user_id IS NULL THEN (nr.read_at IS NULL AND n.is_read = FALSE)
                        ELSE n.is_read = FALSE
                    END
                  )
              AND (n.recipient_user_id IS NULL OR n.recipient_user_id = $1)
              AND (n.recipient_role IS NULL OR n.recipient_role = $2 OR $2 IN ('ADMIN', 'TENANT_ADMIN', 'SUPER_ADMIN'));
            """,
            user_uuid,
            user_role,
        )
    return list(rows or []), int(unread_count or 0)


async def mark_notification_read_repo(
    *,
    nid: uuid.UUID,
    tenant_id: str,
    user_uuid: uuid.UUID | None,
    user_role: str,
    conn_factory: Any = None,
) -> Any:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        target = await conn.fetchrow(
            """
            SELECT id, recipient_user_id
            FROM notifications
            WHERE id = $1
              AND tenant_id = $4::uuid
              AND (recipient_user_id IS NULL OR recipient_user_id = $2)
              AND (recipient_role IS NULL OR recipient_role = $3 OR $3 IN ('ADMIN', 'TENANT_ADMIN', 'SUPER_ADMIN'));
            """,
            nid,
            user_uuid,
            user_role,
            str(tenant_id),
        )
        if not target:
            return None

        if target["recipient_user_id"] is None and user_uuid is not None:
            # Broadcast notification: record per-user read receipt so peers still see it unread.
            await conn.execute(
                """
                INSERT INTO notification_reads (notification_id, user_id, tenant_id)
                VALUES ($1, $2, $3::uuid)
                ON CONFLICT (notification_id, user_id) DO NOTHING;
                """,
                nid,
                user_uuid,
                str(tenant_id),
            )
            return nid

        return await conn.fetchval(
            """
            UPDATE notifications
            SET is_read = TRUE
            WHERE id = $1
              AND tenant_id = $4::uuid
              AND (recipient_user_id IS NULL OR recipient_user_id = $2)
              AND (recipient_role IS NULL OR recipient_role = $3 OR $3 IN ('ADMIN', 'TENANT_ADMIN', 'SUPER_ADMIN'))
            RETURNING id;
            """,
            nid,
            user_uuid,
            user_role,
            str(tenant_id),
        )


async def mark_all_notifications_read_repo(
    *,
    tenant_id: str,
    user_uuid: uuid.UUID | None,
    user_role: str,
    conn_factory: Any = None,
) -> None:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        # 1. Mark direct user-addressed notifications read directly on the row.
        if user_uuid is not None:
            await conn.execute(
                """
                UPDATE notifications
                SET is_read = TRUE
                WHERE is_read = FALSE
                  AND tenant_id = $3::uuid
                  AND recipient_user_id = $1
                  AND (recipient_role IS NULL OR recipient_role = $2 OR $2 IN ('ADMIN', 'TENANT_ADMIN', 'SUPER_ADMIN'));
                """,
                user_uuid,
                user_role,
                str(tenant_id),
            )
            # 2. Record per-user read receipts for broadcast notifications (never mutating shared is_read!).
            await conn.execute(
                """
                INSERT INTO notification_reads (notification_id, user_id, tenant_id)
                SELECT n.id, $1, $3::uuid
                FROM notifications n
                WHERE n.tenant_id = $3::uuid
                  AND n.recipient_user_id IS NULL
                  AND n.is_read = FALSE
                  AND (n.recipient_role IS NULL OR n.recipient_role = $2 OR $2 IN ('ADMIN', 'TENANT_ADMIN', 'SUPER_ADMIN'))
                ON CONFLICT (notification_id, user_id) DO NOTHING;
                """,
                user_uuid,
                user_role,
                str(tenant_id),
            )
        else:
            await conn.execute(
                """
                UPDATE notifications
                SET is_read = TRUE
                WHERE is_read = FALSE
                  AND tenant_id = $2::uuid
                  AND recipient_user_id IS NULL
                  AND (recipient_role IS NULL OR recipient_role = $1 OR $1 IN ('ADMIN', 'TENANT_ADMIN', 'SUPER_ADMIN'));
                """,
                user_role,
                str(tenant_id),
            )


async def trigger_sla_sweep_repo(
    *,
    tenant_id: str,
    sweep_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return await sweep_fn(conn=conn, tenant_id=tenant_id)


# ── Health Probes & Queue Telemetry ───────────────────────────────────────────

async def ping_postgres_pool_repo(*, timeout: float = 2.0) -> dict[str, Any]:
    """Pings the active PostgreSQL pool with explicit acquire + query timeout."""
    pool: Any = _pg.db_pool
    if pool is None:
        raise RuntimeError("Connection pool not initialised")
    t0 = time.monotonic()
    async with pool.acquire(timeout=timeout) as conn:
        await asyncio.wait_for(conn.fetchval(SQL_PING_QUERY), timeout=timeout)
    latency_ms = round((time.monotonic() - t0) * 1000, 1)
    pool_size = (
        pool.get_size()
        if callable(getattr(pool, "get_size", None))
        else getattr(pool, "_size", None)
    )
    free_conns = (
        pool.get_idle_size()
        if callable(getattr(pool, "get_idle_size", None))
        else getattr(pool, "_free", None)
    )
    return {
        "latency_ms": latency_ms,
        "pool_size": pool_size,
        "free_connections": free_conns,
    }


async def fetch_queue_health_counts_repo(
    *,
    tenant_id: str,
    conn_factory: Any = None,
) -> tuple[int, float, float]:
    factory = _write_factory(conn_factory)
    tx_rate_per_sec = 0.0
    alert_rate_per_sec = 0.0
    async with factory(tenant_id=tenant_id) as conn:
        pending_outbox = await conn.fetchval(
            "SELECT COUNT(*) FROM transactional_outbox WHERE tenant_id = $1::uuid AND status IN ('PENDING', 'PROCESSING');",
            str(tenant_id),
        )
        pending_outbox = int(pending_outbox or 0)
        try:
            async with conn.transaction():
                published_60s = await conn.fetchval(
                    """
                    SELECT COUNT(*) FROM transactional_outbox
                    WHERE tenant_id = $1::uuid AND status = 'PUBLISHED' AND published_at >= NOW() - INTERVAL '60 seconds';
                    """,
                    str(tenant_id),
                )
                if isinstance(published_60s, (int, float)):
                    tx_rate_per_sec = round(float(published_60s) / 60.0, 2)
                alerts_60s = await conn.fetchval(
                    "SELECT COUNT(*) FROM alerts WHERE tenant_id = $1::uuid AND created_at >= NOW() - INTERVAL '60 seconds';",
                    str(tenant_id),
                )
                if isinstance(alerts_60s, (int, float)):
                    alert_rate_per_sec = round(float(alerts_60s) / 60.0, 2)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Health throughput query degraded: %s", exc)
    return pending_outbox, tx_rate_per_sec, alert_rate_per_sec


# ── Watchlist & Screening PG Fallbacks ────────────────────────────────────────

async def fetch_pep_watchlist_status_repo(
    *,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> tuple[int, Any]:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        pg_pep_count = int(await conn.fetchval("SELECT COUNT(*) FROM pep_entities;") or 0)
        pg_last_sync = await conn.fetchval("SELECT MAX(created_at) FROM pep_entities;")
    return pg_pep_count, pg_last_sync


_ALLOWED_PEP_COLUMNS = frozenset({"id", "tenant_id", "name", "tier", "position", "country", "source_database"})


async def query_pep_entities_pg_repo(
    *,
    name: str,
    tenant_id: str | None,
    columns: str,
    read_conn_factory: Any = None,
) -> list[Any]:
    selected_cols = [c.strip() for c in columns.split(",") if c.strip()]
    if not selected_cols or any(c not in _ALLOWED_PEP_COLUMNS for c in selected_cols):
        raise ValueError(f"Unsupported pep_entities column selection: {columns!r}")
    safe_columns = ", ".join(selected_cols)
    factory = _read_factory(read_conn_factory)
    clean_name = name.strip()
    search_pattern = f"%{clean_name}%"
    async with factory(tenant_id=tenant_id) as conn:
        t_uuid = None
        if tenant_id:
            try:
                t_uuid = uuid.UUID(str(tenant_id))
            except ValueError:
                t_uuid = None

        async def _run_trgm_query():
            if t_uuid is not None:
                return list(
                    await conn.fetch(
                        f"""
                        SELECT {safe_columns}
                        FROM pep_entities
                        WHERE (tenant_id = $1 OR tenant_id IS NULL)
                          AND (
                              name % $2
                              OR name ILIKE $3
                              OR $2 ILIKE '%' || name || '%'
                          )
                        ORDER BY similarity(name, $2) DESC
                        LIMIT 100;
                        """,  # nosec B608  # allowlisted column identifiers + bound asyncpg $N params
                        t_uuid,
                        clean_name,
                        search_pattern,
                    )
                    or []
                )
            return list(
                await conn.fetch(
                    f"""
                    SELECT {safe_columns}
                    FROM pep_entities
                    WHERE tenant_id IS NULL
                      AND (
                          name % $1
                          OR name ILIKE $2
                          OR $1 ILIKE '%' || name || '%'
                      )
                    ORDER BY similarity(name, $1) DESC
                    LIMIT 100;
                    """,  # nosec B608  # allowlisted column identifiers + bound asyncpg $N params
                    clean_name,
                    search_pattern,
                )
                or []
            )

        try:
            async with maybe_transaction(conn):
                return await _run_trgm_query()
        except Exception as trgm_exc:  # noqa: BLE001
            logger.debug("pg_trgm pep_entities query fallback to ILIKE: %s", trgm_exc)

        if t_uuid is not None:
            return list(
                await conn.fetch(
                    f"""
                    SELECT {safe_columns}
                    FROM pep_entities
                    WHERE (tenant_id = $1 OR tenant_id IS NULL)
                      AND (name ILIKE $2 OR $3 ILIKE '%' || name || '%')
                    LIMIT 100;
                    """,  # nosec B608  # allowlisted column identifiers + bound asyncpg $N params
                    t_uuid,
                    search_pattern,
                    clean_name,
                )
                or []
            )
        return list(
            await conn.fetch(
                f"""
                SELECT {safe_columns}
                FROM pep_entities
                WHERE tenant_id IS NULL
                  AND (name ILIKE $1 OR $2 ILIKE '%' || name || '%')
                LIMIT 100;
                """,  # nosec B608  # allowlisted column identifiers + bound asyncpg $N params
                search_pattern,
                clean_name,
            )
            or []
        )


async def query_sanctions_entries_pg_repo(
    *,
    norm_name: str,
    tenant_id: str | None = None,
    limit: int = 50,
    read_conn_factory: Any = None,
) -> list[Any]:
    """
    Fuzzy PostgreSQL `pg_trgm` candidate lookup against `sanctions_entries`
    (covering both `normalized_name` and `aliases_text` via GIN trigram indexes).
    """
    clean = (norm_name or "").strip().lower()
    if not clean:
        return []
    pattern = f"%{clean}%"
    safe_limit = max(1, min(int(limit), 200))
    factory = _read_factory(read_conn_factory)
    t_uuid = None
    if tenant_id:
        try:
            t_uuid = uuid.UUID(str(tenant_id))
        except ValueError:
            t_uuid = None

    async with factory(tenant_id=tenant_id) as conn:
        try:
            async with maybe_transaction(conn):
                if t_uuid is not None:
                    return list(
                        await conn.fetch(
                            """
                            SELECT name, normalized_name, aliases, source_list, entity_type, program, country
                            FROM sanctions_entries
                            WHERE (tenant_id = $1 OR tenant_id IS NULL)
                              AND is_active = TRUE
                              AND (
                                  normalized_name % $2
                                  OR aliases_text % $2
                                  OR normalized_name ILIKE $3
                                  OR aliases_text ILIKE $3
                              )
                            ORDER BY GREATEST(
                                similarity(normalized_name, $2),
                                similarity(aliases_text, $2)
                            ) DESC
                            LIMIT $4;
                            """,
                            t_uuid,
                            clean,
                            pattern,
                            safe_limit,
                        )
                        or []
                    )
                return list(
                    await conn.fetch(
                        """
                        SELECT name, normalized_name, aliases, source_list, entity_type, program, country
                        FROM sanctions_entries
                        WHERE tenant_id IS NULL
                          AND is_active = TRUE
                          AND (
                              normalized_name % $1
                              OR aliases_text % $1
                              OR normalized_name ILIKE $2
                              OR aliases_text ILIKE $2
                          )
                        ORDER BY GREATEST(
                            similarity(normalized_name, $1),
                            similarity(aliases_text, $1)
                        ) DESC
                        LIMIT $3;
                        """,
                        clean,
                        pattern,
                        safe_limit,
                    )
                    or []
                )
        except Exception as exc:  # noqa: BLE001
            logger.debug("PostgreSQL sanctions_entries pg_trgm query skipped: %s", exc)
            return []


async def upsert_sanctions_entries_pg_repo(
    *,
    records: list[dict[str, Any]],
    tenant_id: str | None = None,
    conn_factory: Any = None,
) -> int:
    """Bulk upserts normalized OFAC/UN/EU/custom sanctions records into PostgreSQL `sanctions_entries`."""
    if not records:
        return 0
    import json

    factory = _write_factory(conn_factory)
    t_uuid = None
    if tenant_id:
        try:
            t_uuid = uuid.UUID(str(tenant_id))
        except ValueError:
            t_uuid = None

    rows: list[tuple[Any, ...]] = []
    for rec in records:
        name = str(rec.get("name") or "").strip()
        if not name:
            continue
        source_list = str(rec.get("source_list") or "Unknown List").strip()[:128]
        uid = str(rec.get("uid") or "").strip()[:128]
        norm_name = str(rec.get("normalized_name") or name).strip().lower()
        if not uid:
            import hashlib

            uid = hashlib.sha256(f"{source_list.lower()}:{norm_name}".encode()).hexdigest()[:32]
        aliases = rec.get("aliases") or []
        if isinstance(aliases, str):
            aliases = [aliases]
        clean_aliases = [str(a).strip() for a in aliases if str(a).strip()]
        aliases_text = " ".join(a.lower() for a in clean_aliases)[:4000]
        rows.append(
            (
                t_uuid,
                uid,
                name,
                norm_name,
                json.dumps(clean_aliases),
                aliases_text,
                source_list,
                str(rec.get("entity_type") or "Individual")[:64],
                str(rec.get("program") or "")[:255],
                str(rec.get("country") or "")[:16] or None,
            )
        )

    if not rows:
        return 0

    async with factory(tenant_id=tenant_id) as conn:
        await conn.executemany(
            """
            INSERT INTO sanctions_entries (
                tenant_id, external_uid, name, normalized_name,
                aliases, aliases_text, source_list, entity_type, program, country,
                is_active, indexed_at
            ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, TRUE, NOW())
            ON CONFLICT (external_uid, source_list) DO UPDATE SET
                name = EXCLUDED.name,
                normalized_name = EXCLUDED.normalized_name,
                aliases = EXCLUDED.aliases,
                aliases_text = EXCLUDED.aliases_text,
                entity_type = EXCLUDED.entity_type,
                program = EXCLUDED.program,
                country = EXCLUDED.country,
                is_active = TRUE,
                indexed_at = NOW();
            """,
            rows,
        )
    return len(rows)
