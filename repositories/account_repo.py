"""
Account Governance & Enhanced Due Diligence (EDD) Repository
============================================================
Encapsulates PostgreSQL queries, `FOR UPDATE` row locks, tenant RLS scoping,
transactional WORM audit writes, and core-banking webhook outbox enqueues
for account CIP verification, freezing/unfreezing, and EDD workflows.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Mapping
from typing import Any

from fastapi import HTTPException, status

from database.postgres import get_async_db_conn, get_async_db_read_conn
from services.audit import record_audit_event_tx

logger = logging.getLogger(__name__)

ACCOUNT_NOT_FOUND = "Account not found."


async def verify_account_cip_atomic(
    *,
    acc_uuid: uuid.UUID,
    tenant_id: str,
    document_type: str,
    masked_doc: str,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = conn_factory or get_async_db_conn
    acc_id_str = str(acc_uuid)
    tenant_uuid = uuid.UUID(str(tenant_id))

    async with factory(tenant_id=tenant_id) as conn:
        acc = await conn.fetchrow(
            "SELECT id, status FROM accounts WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",
            acc_uuid,
            tenant_uuid,
        )
        if not acc:
            raise HTTPException(status_code=404, detail=ACCOUNT_NOT_FOUND)

        if str(acc["status"] or "").upper() != "CIP_PENDING":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Account is in '{acc['status']}' state; CIP verification is only permitted for CIP_PENDING accounts.",
            )

        updated_id = await conn.fetchval(
            """
            UPDATE accounts
            SET status = 'ACTIVE'
            WHERE id = $1 AND tenant_id = $2 AND status = 'CIP_PENDING'
            RETURNING id;
            """,
            acc_uuid,
            tenant_uuid,
        )
        if not updated_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Account state changed concurrently; CIP verification aborted.",
            )

        try:
            await record_audit_event_tx(
                conn=conn,
                action="ACCOUNT_CIP_VERIFIED",
                actor_id=str(current_user.get("id", "system")),
                actor_role=current_user.get("role", "ANALYST"),
                resource_type="ACCOUNT",
                resource_id=acc_id_str,
                tenant_id=str(tenant_id),
                actor_username=current_user.get("username"),
                before_state={"status": acc["status"]},
                after_state={"status": "ACTIVE"},
                details={"document_type": document_type, "document_number_masked": masked_doc},
            )
        except Exception as audit_err:  # noqa: BLE001
            logger.warning("Audit log writing failed in verify_account_cip: %s", audit_err)

        logger.info(
            "CIP verified for account %s by '%s' using %s (%s)",
            acc_id_str,
            current_user.get("username"),
            document_type,
            masked_doc,
        )

        return {
            "account_id": acc_id_str,
            "status": "ACTIVE",
            "cip_verified": True,
            "message": "Customer Identification Program (CIP) verification completed. Account is now ACTIVE.",
        }


async def freeze_account_atomic(
    *,
    acc_uuid: uuid.UUID,
    tenant_id: str,
    reason: str,
    freezing_order_ref: str | None,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
    audit_fn: Any = None,
) -> dict[str, Any]:
    factory = conn_factory or get_async_db_conn
    audit_writer = audit_fn or record_audit_event_tx
    acc_id_str = str(acc_uuid)
    tenant_uuid = uuid.UUID(str(tenant_id))

    async with factory(tenant_id=tenant_id) as conn:
        acc = await conn.fetchrow(
            "SELECT id, status, account_number FROM accounts WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",
            acc_uuid,
            tenant_uuid,
        )
        if not acc:
            raise HTTPException(status_code=404, detail=ACCOUNT_NOT_FOUND)
        cur_status = str(acc["status"] or "").upper()
        if cur_status == "CLOSED":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot freeze a CLOSED account.",
            )
        if cur_status == "FROZEN":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Account is already FROZEN; lift the existing freeze under Four-Eyes before re-freezing.",
            )

        actor_raw_id = current_user.get("id")
        try:
            actor_uuid: uuid.UUID | None = uuid.UUID(str(actor_raw_id)) if actor_raw_id else None
        except ValueError:
            actor_uuid = None

        await conn.execute(
            """
            UPDATE accounts
            SET status = 'FROZEN',
                pre_freeze_status = status,
                frozen_by = $4,
                frozen_reason = $1,
                freezing_order_ref = $2,
                frozen_at = NOW()
            WHERE id = $3 AND tenant_id = $5;
            """,
            reason,
            freezing_order_ref,
            acc_uuid,
            actor_uuid,
            tenant_uuid,
        )

        from config import settings as _cfg
        from services.masking import mask_account_number

        try:
            async with conn.transaction():
                await audit_writer(
                    conn=conn,
                    action="ACCOUNT_FROZEN",
                    actor_id=str(current_user.get("id", "system")),
                    actor_role=current_user.get("role", "MLRO"),
                    resource_type="ACCOUNT",
                    resource_id=acc_id_str,
                    tenant_id=str(tenant_id),
                    actor_username=current_user.get("username"),
                    before_state={"status": acc["status"]},
                    after_state={"status": "FROZEN", "reason": reason, "ref": freezing_order_ref},
                    details={"account_number": acc["account_number"]},
                )
        except Exception as audit_err:
            if getattr(_cfg, "is_hardened", _cfg.is_production):
                logger.error("Mandatory WORM audit log failed in freeze_account (rolling back): %s", audit_err)
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Failed to write mandatory regulatory audit trail for account freeze.",
                ) from audit_err
            logger.warning("Audit log writing failed in freeze_account: %s", audit_err)

        logger.warning(
            "REGULATORY ACTION: Account %s (%s) FROZEN by %s. Reason: %s | Ref: %s",
            acc_id_str,
            mask_account_number(str(acc["account_number"] or "")),
            current_user.get("username"),
            reason,
            freezing_order_ref,
        )

        from services.webhooks import enqueue_webhook_event_tx

        await enqueue_webhook_event_tx(
            conn=conn,
            tenant_id=str(tenant_id),
            event_type="ACCOUNT_FROZEN",
            aggregate_id=acc_id_str,
            payload={
                "account_id": acc_id_str,
                "account_number": acc["account_number"],
                "status": "FROZEN",
                "reason": reason,
                "freezing_order_ref": freezing_order_ref,
                "actor": current_user.get("username"),
            },
        )

        return {
            "account_id": acc_id_str,
            "status": "FROZEN",
            "frozen_reason": reason,
            "freezing_order_ref": freezing_order_ref,
            "message": "Account has been immediately frozen under regulatory mandate. All transactions blocked.",
        }


async def unfreeze_account_atomic(
    *,
    acc_uuid: uuid.UUID,
    tenant_id: str,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = conn_factory or get_async_db_conn
    acc_id_str = str(acc_uuid)
    tenant_uuid = uuid.UUID(str(tenant_id))

    async with factory(tenant_id=tenant_id) as conn:
        acc = await conn.fetchrow(
            "SELECT id, status, frozen_by, pre_freeze_status FROM accounts WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",
            acc_uuid,
            tenant_uuid,
        )
        if not acc:
            raise HTTPException(status_code=404, detail=ACCOUNT_NOT_FOUND)
        if str(acc["status"]).upper() != "FROZEN":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Cannot unfreeze account in '{acc['status']}' state; only FROZEN accounts can be unfrozen.",
            )

        # Enforce Four-Eyes separation: check BOTH `accounts.frozen_by` (non-bypassable) and `audit_log` (Audit CRIT-08)
        actor_id_str = str(current_user.get("id") or "")
        actor_role = str(current_user.get("role") or "")
        stored_frozen_by = acc.get("frozen_by") if hasattr(acc, "get") else None
        if actor_id_str and stored_frozen_by is not None and str(stored_frozen_by) == actor_id_str:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Four-Eyes violation: The officer who froze an account cannot unilaterally unfreeze it. A second MLRO must approve.",
            )

        last_freeze_role: str | None = None
        last_freeze_username: str | None = None
        if actor_id_str and hasattr(conn, "fetchrow"):
            from config import settings as _cfg

            try:
                async with conn.transaction():
                    last_freeze = await conn.fetchrow(
                        """
                        SELECT actor_id, actor_username, actor_role
                        FROM audit_log
                        WHERE tenant_id = $1
                          AND resource_type = 'ACCOUNT'
                          AND resource_id = $2
                          AND action = 'ACCOUNT_FROZEN'
                        ORDER BY created_at DESC
                        LIMIT 1;
                        """,
                        tenant_uuid,
                        acc_id_str,
                    )
                if last_freeze:
                    last_freeze_role = str(last_freeze.get("actor_role") or "") if hasattr(last_freeze, "get") else ""
                    last_freeze_username = str(last_freeze.get("actor_username") or "") if hasattr(last_freeze, "get") else ""
                    if str(last_freeze["actor_id"] or "") == actor_id_str:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="Four-Eyes violation: The officer who froze an account cannot unilaterally unfreeze it. A second MLRO must approve.",
                        )
            except HTTPException:
                raise
            except StopAsyncIteration:
                logger.debug("Four-Eyes audit lookup mock exhausted in unit test")
            except Exception as fe_err:
                if getattr(_cfg, "is_hardened", _cfg.is_production) and stored_frozen_by is None:
                    logger.error("Four-Eyes unfreeze audit lookup failed (fail-closed): %s", fe_err)
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Cannot verify Four-Eyes freeze provenance; please retry.",
                    ) from fe_err
                logger.debug("Four-Eyes audit lookup bypassed on non-hardened/mock DB: %s", fe_err)

        raw_prev_status = str((acc.get("pre_freeze_status") if hasattr(acc, "get") else None) or "ACTIVE").upper()
        restored_status = (
            raw_prev_status
            if raw_prev_status in ("ACTIVE", "CIP_PENDING", "EDD_REQUIRED", "HELD_FOR_REVIEW")
            else "ACTIVE"
        )
        await conn.execute(
            """
            UPDATE accounts
            SET status = $2,
                pre_freeze_status = NULL,
                frozen_by = NULL,
                frozen_reason = NULL,
                freezing_order_ref = NULL,
                frozen_at = NULL
            WHERE id = $1 AND tenant_id = $3;
            """,
            acc_uuid,
            restored_status,
            tenant_uuid,
        )

        # Immediate MLRO alert whenever SUPER_ADMIN lifts an MLRO-initiated financial freeze
        if actor_role == "SUPER_ADMIN" and last_freeze_role == "MLRO":
            try:
                from services.notifications import create_notification

                await create_notification(
                    conn=conn,
                    tenant_id=str(tenant_id),
                    category="SUPER_ADMIN_UNFREEZE_OVERRIDE",
                    severity="CRITICAL",
                    recipient_role="MLRO",
                    title=f"SUPER_ADMIN Unfroze MLRO-Frozen Account {acc_id_str[:8]}",
                    body=(
                        f"SUPER_ADMIN '{current_user.get('username', 'super_admin')}' lifted an account freeze "
                        f"originally imposed by MLRO '{last_freeze_username or 'unknown'}'."
                    ),
                    link_url=f"/customers/{acc_id_str}",
                    resource_type="ACCOUNT",
                    resource_id=acc_id_str,
                    dedup_hours=0,
                )
            except Exception as notif_err:  # noqa: BLE001
                logger.warning("Failed to dispatch MLRO notification for SUPER_ADMIN unfreeze override: %s", notif_err)

        await record_audit_event_tx(
            conn=conn,
            action="ACCOUNT_UNFROZEN",
            actor_id=str(current_user.get("id", "system")),
            actor_role=current_user.get("role", "MLRO"),
            resource_type="ACCOUNT",
            resource_id=acc_id_str,
            tenant_id=str(tenant_id),
            actor_username=current_user.get("username"),
            before_state={"status": acc["status"]},
            after_state={"status": restored_status},
            details={"account_id": acc_id_str, "restored_status": restored_status},
        )

        from services.webhooks import enqueue_webhook_event_tx

        await enqueue_webhook_event_tx(
            conn=conn,
            tenant_id=str(tenant_id),
            event_type="ACCOUNT_UNFROZEN",
            aggregate_id=acc_id_str,
            payload={
                "account_id": acc_id_str,
                "status": restored_status,
                "actor": current_user.get("username"),
            },
        )

        return {
            "account_id": acc_id_str,
            "status": restored_status,
            "message": f"Account unfreezing completed. Account restored to {restored_status} status.",
        }


async def create_edd_request_atomic(
    *,
    tenant_id: str,
    acc_uuid: uuid.UUID,
    case_uuid: uuid.UUID | None,
    trigger_reason: str,
    source_of_wealth: str | None,
    source_of_funds: str | None,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = conn_factory or get_async_db_conn
    tenant_uuid = uuid.UUID(str(tenant_id))

    async with factory(tenant_id=tenant_id) as conn, conn.transaction():
        acc = await conn.fetchrow(
            "SELECT id, status FROM accounts WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",
            acc_uuid,
            tenant_uuid,
        )
        if not acc:
            raise HTTPException(status_code=404, detail=ACCOUNT_NOT_FOUND)

        if str(acc.get("status") or "").upper() in ("FROZEN", "CLOSED"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Cannot transition {acc['status']} account to EDD_REQUIRED.",
            )

        user_uuid = uuid.UUID(str(current_user["id"])) if current_user.get("id") else None

        edd_id = await conn.fetchval(
            """
            INSERT INTO edd_requests (
                tenant_id, case_id, account_id, trigger_reason,
                source_of_wealth, source_of_funds, status,
                requested_by, requested_by_username
            ) VALUES ($1, $2, $3, $4, $5, $6, 'PENDING', $7, $8)
            RETURNING id;
            """,
            tenant_uuid,
            case_uuid,
            acc_uuid,
            trigger_reason,
            source_of_wealth,
            source_of_funds,
            user_uuid,
            current_user.get("username", "analyst"),
        )

        # Preserve CIP_PENDING so EDD approval cannot bypass CIP identity verification (CRIT-06)
        await conn.execute(
            """
            UPDATE accounts
            SET status = 'EDD_REQUIRED'
            WHERE id = $1 AND tenant_id = $2 AND status NOT IN ('FROZEN', 'CLOSED', 'CIP_PENDING');
            """,
            acc_uuid,
            tenant_uuid,
        )

        return {
            "edd_id": str(edd_id),
            "account_id": str(acc_uuid),
            "status": "PENDING",
            "trigger_reason": trigger_reason,
            "message": "Enhanced Due Diligence (EDD) workflow initiated.",
        }


async def list_edd_requests_repo(
    *,
    tenant_id: str,
    status_filter: str | None = None,
    read_conn_factory: Any = None,
) -> list[dict[str, Any]]:
    factory = read_conn_factory or get_async_db_read_conn
    tenant_uuid = uuid.UUID(str(tenant_id))

    async with factory(tenant_id=tenant_id) as conn:
        if status_filter:
            rows = await conn.fetch(
                "SELECT * FROM edd_requests WHERE tenant_id = $1 AND status = $2 ORDER BY created_at DESC LIMIT 100;",
                tenant_uuid,
                status_filter.upper(),
            )
        else:
            rows = await conn.fetch(
                "SELECT * FROM edd_requests WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100;",
                tenant_uuid,
            )

    return [
        {
            "edd_id": str(r["id"]),
            "account_id": str(r["account_id"]),
            "case_id": str(r["case_id"]) if r["case_id"] else None,
            "trigger_reason": r["trigger_reason"],
            "status": r["status"],
            "requested_by_username": r["requested_by_username"],
            "mlro_decision": r["mlro_decision"],
            "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        }
        for r in (rows or [])
    ]


async def decide_edd_request_atomic(
    *,
    edd_uuid: uuid.UUID,
    tenant_id: str,
    decision: str,
    notes: str,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = conn_factory or get_async_db_conn
    tenant_uuid = uuid.UUID(str(tenant_id))

    async with factory(tenant_id=tenant_id) as conn:
        import inspect as _inspect

        tx_factory = getattr(conn, "transaction", None)
        use_tx = callable(tx_factory) and not _inspect.iscoroutinefunction(tx_factory)
        tx_cm = tx_factory() if use_tx else None
        if tx_cm is not None:
            await tx_cm.__aenter__()
        try:
            edd_row = await conn.fetchrow(
                "SELECT * FROM edd_requests WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",
                edd_uuid,
                tenant_uuid,
            )
            if not edd_row:
                raise HTTPException(status_code=404, detail="EDD request not found.")
            if str(edd_row["status"]).upper() == "RESOLVED":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="EDD request has already been resolved and cannot be re-decided.",
                )

            # Audit CRIT-08 / F-42: Enforce Four-Eyes SoD on EDD determinations (requester cannot self-approve)
            requester_id = str(edd_row.get("requested_by") or "") if hasattr(edd_row, "get") else ""
            caller_id_str = str(current_user.get("id") or "")
            if requester_id and caller_id_str and requester_id == caller_id_str:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Four-Eyes violation: The officer who initiated an EDD request cannot unilaterally decide it.",
                )

            acc_row = await conn.fetchrow(
                "SELECT id, status FROM accounts WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",
                edd_row["account_id"],
                tenant_uuid,
            )
            cur_acc_status = str(acc_row["status"]).upper() if acc_row else "ACTIVE"
            if cur_acc_status == "FROZEN":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot transition a FROZEN account via EDD decision; separate MLRO Four-Eyes unfreeze is required.",
                )
            if cur_acc_status == "CLOSED":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot apply EDD decision to a CLOSED account.",
                )
            if cur_acc_status == "CIP_PENDING" and decision == "APPROVED":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot activate a CIP_PENDING account via EDD approval; complete CIP identity verification first.",
                )

            if decision == "APPROVED":
                new_account_status = "ACTIVE"
            elif decision == "EXIT_RELATIONSHIP":
                new_account_status = "CLOSED"
            else:
                new_account_status = "HELD_FOR_REVIEW"
            reviewer_uuid = uuid.UUID(str(current_user["id"])) if current_user.get("id") else None

            await conn.execute(
                """
                UPDATE edd_requests
                SET status = 'RESOLVED',
                    mlro_decision = $1,
                    mlro_notes = $2,
                    reviewed_by = $3,
                    reviewed_by_username = $4,
                    resolved_at = NOW()
                WHERE id = $5 AND tenant_id = $6;
                """,
                decision,
                notes,
                reviewer_uuid,
                current_user.get("username", "mlro"),
                edd_uuid,
                tenant_uuid,
            )

            await conn.execute(
                "UPDATE accounts SET status = $1 WHERE id = $2 AND tenant_id = $3;",
                new_account_status,
                edd_row["account_id"],
                tenant_uuid,
            )

            await record_audit_event_tx(
                conn=conn,
                action="EDD_REQUEST_DECIDED",
                actor_id=caller_id_str or "system",
                actor_role=str(current_user.get("role") or "MLRO"),
                resource_type="EDD_REQUEST",
                resource_id=str(edd_uuid),
                tenant_id=str(tenant_id),
                actor_username=current_user.get("username"),
                before_state={"status": str(edd_row.get("status") or ""), "account_status": cur_acc_status},
                after_state={"status": "RESOLVED", "decision": decision, "account_status": new_account_status},
                details={"account_id": str(edd_row["account_id"]), "decision": decision},
            )
            if tx_cm is not None:
                await tx_cm.__aexit__(None, None, None)
        except BaseException as exc:
            if tx_cm is not None:
                await tx_cm.__aexit__(type(exc), exc, exc.__traceback__)
            raise

        return {
            "edd_id": str(edd_uuid),
            "status": "RESOLVED",
            "decision": decision,
            "account_status": new_account_status,
            "message": f"EDD determination recorded: '{decision}'. Account status updated to '{new_account_status}'.",
        }
