"""
Currency Transaction Report (CTR) Repository
============================================
Enforces row-level locking (`FOR UPDATE`), deterministic CTR state-machine guards
(`PENDING -> FILED`), and atomic cryptographic WORM `audit_log` persistence inside
a single PostgreSQL ACID transaction.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from database.postgres import get_async_db_conn, get_async_db_read_conn
from domain.state_machine import CTRFilingStatus, validate_ctr_transition_pure
from services.audit import record_audit_event_tx

logger = logging.getLogger(__name__)


async def list_ctr_filings_repo(
    *,
    tenant_id: Any,
    limit: int,
    offset: int,
    status_filter: str | None = None,
    cursor: str | None = None,
) -> list[Any]:
    from database.pagination import decode_keyset_cursor, validate_legacy_offset

    tenant_uuid = uuid.UUID(str(tenant_id))
    async with get_async_db_read_conn(tenant_id=str(tenant_uuid)) as conn:
        if cursor:
            c_ts, c_id = decode_keyset_cursor(cursor)
            if status_filter:
                return await conn.fetch(
                    """
                    SELECT c.*, a.account_number, a.owner_name
                    FROM ctr_filings c
                    JOIN accounts a ON c.account_id = a.id
                    WHERE c.tenant_id = $1 AND c.status = $2 AND (c.created_at, c.id) < ($3, $4)
                    ORDER BY c.created_at DESC, c.id DESC
                    LIMIT $5;
                    """,
                    tenant_uuid,
                    status_filter.upper(),
                    c_ts,
                    c_id,
                    limit + 1,
                )
            return await conn.fetch(
                """
                SELECT c.*, a.account_number, a.owner_name
                FROM ctr_filings c
                JOIN accounts a ON c.account_id = a.id
                WHERE c.tenant_id = $1 AND (c.created_at, c.id) < ($2, $3)
                ORDER BY c.created_at DESC, c.id DESC
                LIMIT $4;
                """,
                tenant_uuid,
                c_ts,
                c_id,
                limit + 1,
            )

        safe_offset = validate_legacy_offset(offset)
        if status_filter:
            return await conn.fetch(
                """
                SELECT c.*, a.account_number, a.owner_name
                FROM ctr_filings c
                JOIN accounts a ON c.account_id = a.id
                WHERE c.tenant_id = $1 AND c.status = $2
                ORDER BY c.created_at DESC, c.id DESC
                LIMIT $3 OFFSET $4;
                """,
                tenant_uuid,
                status_filter.upper(),
                limit,
                safe_offset,
            )
        return await conn.fetch(
            """
            SELECT c.*, a.account_number, a.owner_name
            FROM ctr_filings c
            JOIN accounts a ON c.account_id = a.id
            WHERE c.tenant_id = $1
            ORDER BY c.created_at DESC, c.id DESC
            LIMIT $2 OFFSET $3;
            """,
            tenant_uuid,
            limit,
            safe_offset,
        )


async def submit_ctr_filing_atomic(
    *,
    ctr_uuid: uuid.UUID,
    tenant_id: Any,
    current_user: Mapping[str, Any],
) -> dict[str, Any] | None:
    """
    Atomically locks the CTR record `FOR UPDATE`, validates `PENDING -> FILED` via
    the pure domain FSM, assigns an immutable FinCEN CTR tracking ID, and writes a
    cryptographic WORM `audit_log` event in the same PostgreSQL transaction.

    Returns None if CTR record is not found within tenant scope.
    Raises `CorruptedDomainStateError` or `DomainStateTransitionError` on illegal transitions.
    """
    tenant_uuid = uuid.UUID(str(tenant_id))
    now_utc = datetime.now(UTC)
    tracking_id = f"CTR-{now_utc.year}-{uuid.uuid4().hex[:10].upper()}"
    user_uuid = uuid.UUID(str(current_user["id"])) if current_user.get("id") else None
    username = str(current_user.get("username") or "mlro")
    role = str(current_user.get("role") or "MLRO")

    async with get_async_db_conn(tenant_id=str(tenant_uuid)) as conn:
        ctr = await conn.fetchrow(
            """
            SELECT c.*, a.account_number, a.owner_name
            FROM ctr_filings c
            LEFT JOIN accounts a ON c.account_id = a.id
            WHERE c.id = $1 AND c.tenant_id = $2
            FOR UPDATE OF c;
            """,
            ctr_uuid,
            tenant_uuid,
        )
        if not ctr:
            return None

        # Pure deterministic FSM guard — prevents overwriting already-FILED tracking IDs
        validate_ctr_transition_pure(str(ctr["status"]), CTRFilingStatus.FILED.value)

        import hashlib

        from services.fincen_efiling import fincen_client
        from services.regulatory_xml import generate_fincen_ctrx_xml
        from services.sar_validator import validate_regulatory_xml

        ctr_xml = generate_fincen_ctrx_xml(
            ctr_id=str(ctr_uuid),
            tracking_id=tracking_id,
            account_number=str(ctr.get("account_number") or ctr["account_id"] or "UNKNOWN"),
            owner_name=str(ctr.get("owner_name") or "UNKNOWN"),
            amount=ctr.get("aggregate_amount_usd") or ctr["amount"],
            currency=str(ctr.get("currency") or "USD"),
            cash_direction=str(ctr.get("cash_in_out") or "CASH_IN"),
            transaction_date=ctr.get("created_at") or now_utc,
            transmitter_tin=str(getattr(fincen_client, "tin", "") or "UNCONFIGURED"),
        )
        ok_xml, xml_errors = validate_regulatory_xml(ctr_xml, fiu_format="FINCEN_BSABATCH")
        if not ok_xml:
            raise ValueError(f"Generated FinCEN CTRX XML failed structural validation: {'; '.join(xml_errors)}")
        ctr_xml_sha256 = hashlib.sha256(ctr_xml.encode("utf-8")).hexdigest()

        await conn.execute(
            """
            UPDATE ctr_filings
            SET status = 'FILED',
                fincen_tracking_id = $1,
                filed_at = $2,
                filed_by = $3,
                filed_by_username = $4,
                updated_at = $2
            WHERE id = $5 AND tenant_id = $6;
            """,
            tracking_id,
            now_utc,
            user_uuid,
            username,
            ctr_uuid,
            tenant_uuid,
        )

        await record_audit_event_tx(
            conn=conn,
            action="FINCEN_CTR_FILED",
            actor_id=str(user_uuid or username),
            actor_username=username,
            actor_role=role,
            resource_type="CTR_FILING",
            resource_id=str(ctr_uuid),
            tenant_id=str(tenant_uuid),
            details={
                "fincen_tracking_id": tracking_id,
                "transaction_id": str(ctr["transaction_id"]) if ctr["transaction_id"] else None,
                "account_id": str(ctr["account_id"]) if ctr["account_id"] else None,
                "amount": str(ctr["amount"]),
                "currency": ctr["currency"],
                "ctr_xml_sha256": ctr_xml_sha256,
                "filed_at": now_utc.isoformat(),
            },
        )

    logger.info("FinCEN CTR filed for record %s: Tracking ID %s by %s", ctr_uuid, tracking_id, username)
    return {
        "ctr_id": str(ctr_uuid),
        "status": CTRFilingStatus.FILED.value,
        "fincen_tracking_id": tracking_id,
        "ctr_xml_sha256": ctr_xml_sha256,
        "ctr_xml": ctr_xml,
        "filed_at": now_utc.isoformat(),
        "message": "Currency Transaction Report (CTR) compiled to FinCEN CTRX XML and filed.",
    }


async def get_ctr_filing_xml_repo(
    *,
    ctr_uuid: uuid.UUID,
    tenant_id: Any,
) -> tuple[str, str] | None:
    """Fetches a tenant-scoped CTR record and compiles official FinCEN CTRX XML."""
    tenant_uuid = uuid.UUID(str(tenant_id))
    async with get_async_db_read_conn(tenant_id=str(tenant_uuid)) as conn:
        ctr = await conn.fetchrow(
            """
            SELECT c.*, a.account_number, a.owner_name
            FROM ctr_filings c
            LEFT JOIN accounts a ON c.account_id = a.id
            WHERE c.id = $1 AND c.tenant_id = $2;
            """,
            ctr_uuid,
            tenant_uuid,
        )
        if not ctr:
            return None

    from services.fincen_efiling import fincen_client
    from services.regulatory_xml import generate_fincen_ctrx_xml

    tracking = str(ctr.get("fincen_tracking_id") or f"CTR-DRAFT-{str(ctr_uuid)[:8].upper()}")
    xml_str = generate_fincen_ctrx_xml(
        ctr_id=str(ctr_uuid),
        tracking_id=tracking,
        account_number=str(ctr.get("account_number") or ctr["account_id"] or "UNKNOWN"),
        owner_name=str(ctr.get("owner_name") or "UNKNOWN"),
        amount=ctr["amount"],
        currency=str(ctr.get("currency") or "USD"),
        cash_direction=str(ctr.get("cash_in_out") or "CASH_IN"),
        transaction_date=ctr.get("created_at"),
        transmitter_tin=str(getattr(fincen_client, "tin", "") or "UNCONFIGURED"),
    )
    return tracking, xml_str
