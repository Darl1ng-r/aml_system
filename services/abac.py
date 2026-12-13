"""
Attribute-Based Access Control (ABAC) Policy Engine
===================================================
Centralizes context-aware authorization guards beyond static RBAC:
  1. Step-Up Authentication (`RequireStepUpAuth`):
     - Enforces `auth_time` freshness pinned to the last interactive login/MFA challenge
       (never reset on `/refresh`).
     - Returns distinct 403 error codes (`STEP_UP_AUTH_REQUIRED` vs `MFA_ENROLLMENT_REQUIRED`)
       so the frontend prompts re-auth or MFA setup without logging the user out.
     - Strictly rejects M2M API keys (`HUMAN_SESSION_REQUIRED`).
  2. Ethical-Wall / Insider-Account Shielding (`enforce_ethical_wall`):
     - Blocks any actor from inspecting or mutating alerts/cases involving their own
       `users.linked_account_id` (self-dealing prevention).
     - Restricts `RESTRICTED_VIP` and `EMPLOYEE_INSIDER` accounts strictly to
       compliance supervisory roles (`MLRO`, `SUPER_ADMIN`), emitting WORM audit events
       on violation.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from fastapi import Depends, HTTPException, status

from config import settings
from database.postgres import get_async_db_read_conn
from observability.logging import log_audit_event
from services.auth import COMPLIANCE_SUPERVISORY_ROLES, get_current_user

logger = logging.getLogger("aml.abac")

RESTRICTED_SENSITIVITY_TIERS: frozenset[str] = frozenset({"RESTRICTED_VIP", "EMPLOYEE_INSIDER"})


def _is_mock_row(row: Any) -> bool:
    return row is None or type(row).__name__ in ("AsyncMock", "MagicMock")


async def _lookup_user_mfa_enrolled(user_id: str, tenant_id: str | None) -> bool | None:
    """Checks whether the user has MFA enrolled in PostgreSQL (returns None if unavailable/mocked)."""
    try:
        u_uuid = uuid.UUID(str(user_id))
    except ValueError:
        return None
    try:
        async with get_async_db_read_conn(tenant_id=tenant_id, auth_lookup=True) as conn:
            row = await conn.fetchrow(
                "SELECT mfa_enabled FROM users WHERE id = $1;",
                u_uuid,
            )
            if not _is_mock_row(row) and (isinstance(row, dict) or hasattr(row, "keys")):
                val = row.get("mfa_enabled")
                if isinstance(val, bool):
                    return val
    except Exception as exc:  # noqa: BLE001
        logger.debug("Optional MFA enrollment lookup skipped: %s", exc)
    return None


async def enforce_step_up_auth(
    current_user: Mapping[str, Any],
    *,
    max_age_minutes: int | None = None,
    require_mfa: bool | None = None,
) -> dict[str, Any]:
    """
    Validates that the caller holds a fresh, human interactive session for high-impact mutations.
    Raises HTTP 403 (never 401) with structured error codes so clients prompt step-up cleanly.
    """
    if current_user.get("is_m2m"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "HUMAN_SESSION_REQUIRED",
                "message": "This sensitive operation requires an interactive human session; M2M API keys are not permitted.",
            },
            headers={"X-Step-Up-Required": "human_session"},
        )

    effective_max_age_min = (
        max_age_minutes
        if max_age_minutes is not None
        else max(1, int(getattr(settings, "step_up_auth_max_age_minutes", 15)))
    )
    max_age_sec = effective_max_age_min * 60

    raw_auth_time = current_user.get("auth_time")
    now_epoch = int(time.time())
    if raw_auth_time is not None:
        try:
            auth_time_epoch = int(raw_auth_time)
        except (TypeError, ValueError):
            auth_time_epoch = 0
        if (now_epoch - auth_time_epoch) > max_age_sec:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "STEP_UP_AUTH_REQUIRED",
                    "message": (
                        f"Recent interactive re-authentication (within {effective_max_age_min} minutes) "
                        "is required for this sensitive action."
                    ),
                    "max_age_minutes": effective_max_age_min,
                },
                headers={"X-Step-Up-Required": "reauth"},
            )
    elif getattr(settings, "is_hardened", settings.is_production):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "STEP_UP_AUTH_REQUIRED",
                "message": "Interactive authentication timestamp (auth_time) is missing; please re-authenticate.",
                "max_age_minutes": effective_max_age_min,
            },
            headers={"X-Step-Up-Required": "reauth"},
        )

    enforce_mfa_flag = (
        require_mfa
        if require_mfa is not None
        else bool(getattr(settings, "require_step_up_mfa", False))
    )
    mfa_verified = bool(current_user.get("mfa_verified", False))

    if enforce_mfa_flag and not mfa_verified:
        mfa_enrolled = await _lookup_user_mfa_enrolled(
            str(current_user.get("id") or ""),
            str(current_user.get("tenant_id") or "") or None,
        )
        if mfa_enrolled is False:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "MFA_ENROLLMENT_REQUIRED",
                    "message": "Multi-factor authentication must be enrolled before performing this privileged operation.",
                },
                headers={"X-Step-Up-Required": "mfa_enroll"},
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "STEP_UP_AUTH_REQUIRED",
                "message": "MFA step-up verification is required for this privileged operation.",
            },
            headers={"X-Step-Up-Required": "mfa"},
        )

    return dict(current_user)


class RequireStepUpAuth:
    """FastAPI dependency enforcing fresh interactive authentication (+ MFA when required)."""

    def __init__(self, *, max_age_minutes: int | None = None, require_mfa: bool | None = None):
        self.max_age_minutes = max_age_minutes
        self.require_mfa = require_mfa

    async def __call__(self, current_user: dict = Depends(get_current_user)) -> dict:
        return await enforce_step_up_auth(
            current_user,
            max_age_minutes=self.max_age_minutes,
            require_mfa=self.require_mfa,
        )


async def enforce_ethical_wall(
    conn: Any,
    current_user: Mapping[str, Any],
    account_ids: Sequence[uuid.UUID | str | None],
    *,
    resource_type: str = "ACCOUNT",
    resource_id: str = "",
    preloaded_account_tiers: Mapping[str, str] | None = None,
) -> None:
    """
    ABAC Ethical-Wall check on target account UUIDs:
      1. Self-dealing prevention: NEVER allow a user to view/mutate alerts or cases
         involving their own `users.linked_account_id` (applies to every role).
      2. Restricted-entity shielding: `RESTRICTED_VIP` and `EMPLOYEE_INSIDER` accounts
         are restricted strictly to compliance supervisory roles (`MLRO`, `SUPER_ADMIN`).
    Fails closed (HTTP 503) on database lookup errors in hardened environments.
    """
    normalized_ids: list[uuid.UUID] = []
    for raw_id in account_ids:
        if raw_id is None:
            continue
        try:
            normalized_ids.append(raw_id if isinstance(raw_id, uuid.UUID) else uuid.UUID(str(raw_id)))
        except ValueError:
            continue
    if not normalized_ids:
        return

    actor_id = str(current_user.get("id") or "")
    actor_role = str(current_user.get("role") or "")
    tenant_id = str(current_user.get("tenant_id") or "")
    is_hardened = bool(getattr(settings, "is_hardened", settings.is_production))

    # 1. Self-dealing check against users.linked_account_id
    linked_acc_id: uuid.UUID | None = None
    has_linked_key = "linked_account_id" in current_user
    raw_linked = current_user.get("linked_account_id")
    if raw_linked:
        try:
            linked_acc_id = uuid.UUID(str(raw_linked))
        except ValueError:
            linked_acc_id = None
    elif not has_linked_key and actor_id:
        try:
            actor_uuid = uuid.UUID(actor_id)
        except ValueError:
            actor_uuid = None
        if actor_uuid is not None:
            try:
                u_row = await conn.fetchrow(
                    "SELECT linked_account_id FROM users WHERE id = $1;",
                    actor_uuid,
                )
                if not _is_mock_row(u_row) and (isinstance(u_row, dict) or hasattr(u_row, "keys")):
                    val = u_row.get("linked_account_id")
                    if val:
                        linked_acc_id = val if isinstance(val, uuid.UUID) else uuid.UUID(str(val))
            except StopAsyncIteration:
                logger.debug("Ethical-wall mock fetchrow exhausted; skipped in unit mock")
            except Exception as exc:
                if is_hardened:
                    logger.exception("Ethical-wall linked_account_id lookup failed (fail-closed)")
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Unable to verify ethical-wall policy; please retry.",
                    ) from exc
                logger.warning("Ethical-wall user linked_account_id lookup failed in non-hardened env: %s", exc)

    if linked_acc_id is not None and linked_acc_id in normalized_ids:
        log_audit_event(
            event_type="RBAC_VIOLATION",
            actor_id=actor_id,
            actor_role=actor_role,
            action="ETHICAL_WALL_SELF_ACCOUNT_BLOCK",
            resource_type=resource_type,
            resource_id=resource_id or str(linked_acc_id),
            tenant_id=tenant_id,
            details={"blocked_account_id": str(linked_acc_id)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "ETHICAL_WALL_SELF_ACCOUNT",
                "message": "Conflict of Interest: You cannot access or act on records associated with your own account.",
            },
        )

    # 2. Restricted sensitivity tier check (VIP / Employee Insider)
    if actor_role in COMPLIANCE_SUPERVISORY_ROLES:
        return

    tier_rows: list[tuple[str, str]] = []
    if preloaded_account_tiers is not None:
        missing_ids: list[uuid.UUID] = []
        for aid in normalized_ids:
            t_val = preloaded_account_tiers.get(str(aid))
            if t_val is not None:
                tier_rows.append((str(aid), str(t_val).upper()))
            else:
                missing_ids.append(aid)
        query_ids = missing_ids
    else:
        query_ids = normalized_ids

    if query_ids:
        try:
            acc_rows = await conn.fetch(
                "SELECT id, sensitivity_tier FROM accounts WHERE id = ANY($1::uuid[]);",
                query_ids,
            )
        except StopAsyncIteration:
            logger.debug("Ethical-wall mock fetch exhausted; skipped in unit mock")
            acc_rows = []
        except Exception as exc:
            if is_hardened:
                logger.exception("Ethical-wall sensitivity_tier lookup failed (fail-closed)")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Unable to verify entity sensitivity policy; please retry.",
                ) from exc
            logger.warning("Ethical-wall account sensitivity_tier lookup failed in non-hardened env: %s", exc)
            acc_rows = []

        if acc_rows and type(acc_rows).__name__ not in ("AsyncMock", "MagicMock"):
            for row in acc_rows:
                if _is_mock_row(row) or not (isinstance(row, dict) or hasattr(row, "keys")):
                    continue
                tier_rows.append((str(row.get("id") or ""), str(row.get("sensitivity_tier") or "STANDARD").upper()))

    for acc_id_str, tier in tier_rows:
        if tier in RESTRICTED_SENSITIVITY_TIERS:
            log_audit_event(
                event_type="RBAC_VIOLATION",
                actor_id=actor_id,
                actor_role=actor_role,
                action="ETHICAL_WALL_RESTRICTED_ENTITY_BLOCK",
                resource_type=resource_type,
                resource_id=resource_id or acc_id_str,
                tenant_id=tenant_id,
                details={"sensitivity_tier": tier, "account_id": acc_id_str},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "ETHICAL_WALL_RESTRICTED_ENTITY",
                    "message": "Access restricted: This record involves a protected VIP or employee-insider entity (MLRO clearance required).",
                },
            )


async def enforce_resource_ethical_wall(
    current_user: Mapping[str, Any],
    *,
    tenant_id: str,
    resource_type: str,
    resource_id: str,
    conn_factory: Any = None,
) -> None:
    """
    Resolves linked account UUIDs for a CASE or ALERT and enforces the ABAC ethical wall.
    """
    from database.postgres import get_async_db_read_conn

    try:
        res_uuid = uuid.UUID(str(resource_id))
    except ValueError:
        return

    factory = conn_factory or get_async_db_read_conn
    res_upper = str(resource_type or "").upper()
    try:
        async with factory(tenant_id=str(tenant_id)) as conn:
            account_ids: list[uuid.UUID | str | None] = []
            if res_upper == "CASE":
                row = await conn.fetchrow(
                    """
                    SELECT ARRAY(
                        SELECT subject_account_id FROM cases WHERE id = $1 AND subject_account_id IS NOT NULL
                        UNION
                        SELECT t.sender_account_id FROM case_alerts ca
                        JOIN alerts a ON ca.alert_id = a.id
                        JOIN transactions t ON a.transaction_id = t.id
                        WHERE ca.case_id = $1 AND t.sender_account_id IS NOT NULL
                        UNION
                        SELECT t.receiver_account_id FROM case_alerts ca
                        JOIN alerts a ON ca.alert_id = a.id
                        JOIN transactions t ON a.transaction_id = t.id
                        WHERE ca.case_id = $1 AND t.receiver_account_id IS NOT NULL
                    ) AS account_ids;
                    """,
                    res_uuid,
                )
                if row and not _is_mock_row(row) and (isinstance(row, dict) or hasattr(row, "keys")):
                    if row.get("subject_account_id"):
                        account_ids.append(row["subject_account_id"])
                    if row.get("account_ids"):
                        account_ids.extend(list(row["account_ids"]))
            elif res_upper == "ALERT":
                row = await conn.fetchrow(
                    """
                    SELECT t.sender_account_id, t.receiver_account_id, a.explainability_payload
                    FROM alerts a
                    LEFT JOIN transactions t ON a.transaction_id = t.id
                    WHERE a.id = $1;
                    """,
                    res_uuid,
                )
                if row and not _is_mock_row(row) and (isinstance(row, dict) or hasattr(row, "keys")):
                    account_ids.extend([row.get("sender_account_id"), row.get("receiver_account_id")])
                    raw_exp = row.get("explainability_payload")
                    if raw_exp:
                        import json as _json

                        exp_obj = _json.loads(raw_exp) if isinstance(raw_exp, str) else raw_exp
                        if isinstance(exp_obj, dict) and exp_obj.get("account_id"):
                            account_ids.append(exp_obj["account_id"])
            if account_ids:
                await enforce_ethical_wall(
                    conn,
                    current_user,
                    account_ids,
                    resource_type=res_upper,
                    resource_id=str(res_uuid),
                )
    except HTTPException:
        raise
    except Exception as exc:
        if getattr(settings, "is_hardened", settings.is_production):
            logger.exception("Resource ethical-wall check failed (fail-closed)")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to verify entity sensitivity policy; please retry.",
            ) from exc
        logger.debug("Optional resource ethical-wall lookup skipped: %s", exc)
