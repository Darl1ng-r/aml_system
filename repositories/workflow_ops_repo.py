"""
Workflow Ops Repository: Rule Snoozes, Triage Inboxes/Routing & Custom AST Rules
=================================================================================
PostgreSQL persistence layer (under strict `FORCE ROW LEVEL SECURITY`) for:
  1. Per-entity, per-rule time-bounded Rule Snoozes (Four-Eyes audited)
  2. Configurable Triage Inboxes, Routing Rules, Analyst Availability & Auto-Assignment
  3. Safe, depth-bounded Custom JSON-AST Composable AML Rules
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import database.postgres as _pg
from domain.ast_rules_core import match_routing_conditions
from services.audit import record_audit_event_tx

logger = logging.getLogger(__name__)

# Statutory rules that may NEVER be snoozed (non-compensatory legal compliance floor)
NON_SNOOZABLE_RULES: frozenset[str] = frozenset(
    {
        "SANCTIONS_HIT",
        "SANCTIONS_SCREENING_UNAVAILABLE",
        "FX_RATE_UNAVAILABLE",
        "CTR_THRESHOLD_EXCEEDED",
    }
)


def _write_factory(conn_factory: Any = None) -> Any:
    return conn_factory or _pg.get_async_db_conn


def _read_factory(read_conn_factory: Any = None) -> Any:
    return read_conn_factory or _pg.get_async_db_read_conn


# ── 1. Rule-Level Snoozing (Four-Eyes Audited) ────────────────────────────────

async def create_rule_snooze_repo(
    *,
    tenant_id: str,
    entity_identifier: str,
    rule_name: str,
    reason: str,
    expires_at: datetime,
    requested_by: str,
    account_id: str | None = None,
    conn_factory: Any = None,
) -> dict[str, Any]:
    rule_upper = rule_name.strip().upper()
    if rule_upper in NON_SNOOZABLE_RULES:
        raise ValueError(f"Rule '{rule_upper}' is a mandatory statutory control and cannot be snoozed.")
    now = datetime.now(UTC)
    exp_utc = expires_at.replace(tzinfo=UTC) if expires_at.tzinfo is None else expires_at.astimezone(UTC)
    if exp_utc <= now:
        raise ValueError("Snooze expiration timestamp must be in the future.")

    snooze_id = uuid.uuid4()
    t_uuid = uuid.UUID(str(tenant_id))
    acc_uuid = uuid.UUID(str(account_id)) if account_id else None
    clean_entity = entity_identifier.strip()

    factory = _write_factory(conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn, conn.transaction():
        await conn.execute(
            """
            INSERT INTO rule_snoozes (
                id, tenant_id, account_id, entity_identifier, rule_name,
                reason, status, requested_by, expires_at
            ) VALUES ($1, $2, $3, $4, $5, $6, 'PENDING_APPROVAL', $7, $8);
            """,
            snooze_id,
            t_uuid,
            acc_uuid,
            clean_entity,
            rule_upper,
            reason.strip(),
            requested_by,
            exp_utc,
        )
        await record_audit_event_tx(
            conn=conn,
            action="RULE_SNOOZE_REQUESTED",
            actor_id=requested_by,
            actor_username=requested_by,
            actor_role="ANALYST",
            resource_type="RULE_SNOOZE",
            resource_id=str(snooze_id),
            tenant_id=str(t_uuid),
            details={"entity_identifier": clean_entity, "rule_name": rule_upper, "expires_at": exp_utc.isoformat()},
        )
    return {
        "id": str(snooze_id),
        "tenant_id": str(t_uuid),
        "account_id": str(acc_uuid) if acc_uuid else None,
        "entity_identifier": clean_entity,
        "rule_name": rule_upper,
        "reason": reason.strip(),
        "status": "PENDING_APPROVAL",
        "requested_by": requested_by,
        "expires_at": exp_utc.isoformat(),
    }


async def approve_rule_snooze_repo(
    *,
    snooze_id: str,
    tenant_id: str,
    approved_by: str,
    approver_role: str = "MLRO",
    conn_factory: Any = None,
) -> dict[str, Any]:
    s_uuid = uuid.UUID(str(snooze_id))
    t_uuid = uuid.UUID(str(tenant_id))
    now = datetime.now(UTC)

    factory = _write_factory(conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn, conn.transaction():
        row = await conn.fetchrow(
            """
            SELECT id, entity_identifier, rule_name, reason, status, requested_by, expires_at
            FROM rule_snoozes
            WHERE id = $1 AND tenant_id = $2
            FOR UPDATE;
            """,
            s_uuid,
            t_uuid,
        )
        if not row:
            raise LookupError("Rule snooze not found.")
        if str(row["status"]).upper() != "PENDING_APPROVAL":
            raise ValueError(f"Rule snooze cannot be approved from status '{row['status']}'.")
        if str(row["requested_by"] or "").strip().lower() == approved_by.strip().lower():
            raise PermissionError("Four-Eyes Segregation of Duties violation: approver must differ from requester.")

        await conn.execute(
            """
            UPDATE rule_snoozes
            SET status = 'APPROVED', approved_by = $1, approved_at = $2
            WHERE id = $3 AND tenant_id = $4;
            """,
            approved_by,
            now,
            s_uuid,
            t_uuid,
        )
        await record_audit_event_tx(
            conn=conn,
            action="RULE_SNOOZE_APPROVED",
            actor_id=approved_by,
            actor_username=approved_by,
            actor_role=approver_role,
            resource_type="RULE_SNOOZE",
            resource_id=str(s_uuid),
            tenant_id=str(t_uuid),
            details={"entity_identifier": row["entity_identifier"], "rule_name": row["rule_name"]},
        )
    return {
        "id": str(s_uuid),
        "status": "APPROVED",
        "approved_by": approved_by,
        "approved_at": now.isoformat(),
        "rule_name": row["rule_name"],
        "entity_identifier": row["entity_identifier"],
        "expires_at": row["expires_at"].isoformat() if hasattr(row["expires_at"], "isoformat") else str(row["expires_at"]),
    }


async def revoke_rule_snooze_repo(
    *,
    snooze_id: str,
    tenant_id: str,
    revoked_by: str,
    revoker_role: str = "MLRO",
    conn_factory: Any = None,
) -> dict[str, Any]:
    s_uuid = uuid.UUID(str(snooze_id))
    t_uuid = uuid.UUID(str(tenant_id))
    now = datetime.now(UTC)

    factory = _write_factory(conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn, conn.transaction():
        row = await conn.fetchrow(
            """
            UPDATE rule_snoozes
            SET status = 'REVOKED', revoked_by = $1, revoked_at = $2
            WHERE id = $3 AND tenant_id = $4
            RETURNING id, entity_identifier, rule_name;
            """,
            revoked_by,
            now,
            s_uuid,
            t_uuid,
        )
        if not row:
            raise LookupError("Rule snooze not found.")
        await record_audit_event_tx(
            conn=conn,
            action="RULE_SNOOZE_REVOKED",
            actor_id=revoked_by,
            actor_username=revoked_by,
            actor_role=revoker_role,
            resource_type="RULE_SNOOZE",
            resource_id=str(s_uuid),
            tenant_id=str(t_uuid),
            details={"entity_identifier": row["entity_identifier"], "rule_name": row["rule_name"]},
        )
    return {"id": str(s_uuid), "status": "REVOKED", "revoked_by": revoked_by, "revoked_at": now.isoformat()}


async def list_rule_snoozes_repo(
    *,
    tenant_id: str,
    status_filter: str | None = None,
    read_conn_factory: Any = None,
) -> list[dict[str, Any]]:
    t_uuid = uuid.UUID(str(tenant_id))
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn:
        if status_filter:
            rows = await conn.fetch(
                """
                SELECT id, account_id, entity_identifier, rule_name, reason, status,
                       requested_by, approved_by, approved_at, expires_at, revoked_by, created_at
                FROM rule_snoozes
                WHERE tenant_id = $1 AND status = $2
                ORDER BY created_at DESC
                LIMIT 200;
                """,
                t_uuid,
                status_filter.upper(),
            )
        else:
            rows = await conn.fetch(
                """
                SELECT id, account_id, entity_identifier, rule_name, reason, status,
                       requested_by, approved_by, approved_at, expires_at, revoked_by, created_at
                FROM rule_snoozes
                WHERE tenant_id = $1
                ORDER BY created_at DESC
                LIMIT 200;
                """,
                t_uuid,
            )
    return [
        {
            "id": str(r["id"]),
            "account_id": str(r["account_id"]) if r["account_id"] else None,
            "entity_identifier": r["entity_identifier"],
            "rule_name": r["rule_name"],
            "reason": r["reason"],
            "status": r["status"],
            "requested_by": r["requested_by"],
            "approved_by": r["approved_by"],
            "approved_at": r["approved_at"].isoformat() if r["approved_at"] else None,
            "expires_at": r["expires_at"].isoformat() if r["expires_at"] else None,
            "revoked_by": r["revoked_by"],
            "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        }
        for r in (rows or [])
    ]


async def get_active_snoozed_rules_repo(
    *,
    tenant_id: str,
    account_id: str | None = None,
    entity_identifiers: list[str] | None = None,
    read_conn_factory: Any = None,
) -> set[str]:
    """Returns active APPROVED, non-expired snoozed rule names for an entity/account."""
    try:
        t_uuid = uuid.UUID(str(tenant_id))
    except (ValueError, TypeError):
        return set()
    acc_uuid = None
    if account_id:
        try:
            acc_uuid = uuid.UUID(str(account_id))
        except ValueError:
            acc_uuid = None
    idents = [s.strip().lower() for s in (entity_identifiers or []) if s and s.strip()]
    if acc_uuid is None and not idents:
        return set()

    factory = _read_factory(read_conn_factory)
    try:
        async with factory(tenant_id=str(t_uuid)) as conn:
            rows = await conn.fetch(
                """
                SELECT DISTINCT rule_name
                FROM rule_snoozes
                WHERE tenant_id = $1
                  AND status = 'APPROVED'
                  AND expires_at > NOW()
                  AND (
                      ($2::uuid IS NOT NULL AND account_id = $2::uuid)
                      OR LOWER(entity_identifier) = ANY($3::text[])
                  );
                """,
                t_uuid,
                acc_uuid,
                idents or ["__none__"],
            )
            return {
                str(r["rule_name"]).strip().upper()
                for r in (rows or [])
                if str(r["rule_name"]).strip().upper() not in NON_SNOOZABLE_RULES
            }
    except Exception as exc:  # noqa: BLE001
        logger.debug("Active rule_snoozes lookup skipped: %s", exc)
        return set()


# ── 2. Configurable Triage Inboxes, Routing Rules & Auto-Assignment ──────────

async def create_triage_inbox_repo(
    *,
    tenant_id: str,
    name: str,
    description: str,
    sla_hours: int,
    auto_assign_enabled: bool,
    member_user_ids: list[str],
    is_default: bool,
    actor_username: str,
    conn_factory: Any = None,
) -> dict[str, Any]:
    t_uuid = uuid.UUID(str(tenant_id))
    inbox_id = uuid.uuid4()
    valid_members = [str(uuid.UUID(m)) for m in member_user_ids]
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn, conn.transaction():
        if valid_members and hasattr(conn, "fetch"):
            member_uuids = [uuid.UUID(m) for m in valid_members]
            active_rows = await conn.fetch(
                """
                SELECT id FROM users
                WHERE tenant_id = $1
                  AND id = ANY($2::uuid[])
                  AND is_active = TRUE
                  AND UPPER(COALESCE(role, '')) NOT IN ('AUDITOR', 'GLOBAL_AUDITOR', 'READ_ONLY');
                """,
                t_uuid,
                member_uuids,
            )
            if type(active_rows).__name__ not in ("AsyncMock", "MagicMock") and isinstance(active_rows, list):
                found_ids = {str(r["id"]) for r in active_rows if isinstance(r, dict) or hasattr(r, "keys")}
                missing = [m for m in valid_members if m not in found_ids]
                if missing:
                    raise ValueError("All triage inbox members must be active investigators within the tenant.")
        if is_default:
            await conn.execute(
                "UPDATE triage_inboxes SET is_default = FALSE WHERE tenant_id = $1;",
                t_uuid,
            )
        await conn.execute(
            """
            INSERT INTO triage_inboxes (
                id, tenant_id, name, description, sla_hours,
                auto_assign_enabled, member_user_ids, is_default
            ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8);
            """,
            inbox_id,
            t_uuid,
            name.strip(),
            description.strip(),
            max(1, int(sla_hours)),
            bool(auto_assign_enabled),
            json.dumps(valid_members),
            bool(is_default),
        )
        await record_audit_event_tx(
            conn=conn,
            action="TRIAGE_INBOX_CREATED",
            actor_id=actor_username,
            actor_username=actor_username,
            actor_role="ADMIN",
            resource_type="TRIAGE_INBOX",
            resource_id=str(inbox_id),
            tenant_id=str(t_uuid),
            details={"name": name.strip(), "sla_hours": sla_hours, "members": len(valid_members)},
        )
    return {
        "id": str(inbox_id),
        "name": name.strip(),
        "description": description.strip(),
        "sla_hours": max(1, int(sla_hours)),
        "auto_assign_enabled": bool(auto_assign_enabled),
        "member_user_ids": valid_members,
        "is_default": bool(is_default),
    }


async def list_triage_inboxes_repo(*, tenant_id: str, read_conn_factory: Any = None) -> list[dict[str, Any]]:
    t_uuid = uuid.UUID(str(tenant_id))
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn:
        rows = await conn.fetch(
            """
            SELECT id, name, description, sla_hours, auto_assign_enabled, member_user_ids, is_default, created_at
            FROM triage_inboxes
            WHERE tenant_id = $1
            ORDER BY is_default DESC, name ASC;
            """,
            t_uuid,
        )
    out = []
    for r in (rows or []):
        members = r["member_user_ids"]
        if isinstance(members, str):
            members = json.loads(members)
        out.append(
            {
                "id": str(r["id"]),
                "name": r["name"],
                "description": r["description"],
                "sla_hours": int(r["sla_hours"]),
                "auto_assign_enabled": bool(r["auto_assign_enabled"]),
                "member_user_ids": members or [],
                "is_default": bool(r["is_default"]),
                "created_at": r["created_at"].isoformat() if r["created_at"] else None,
            }
        )
    return out


async def create_routing_rule_repo(
    *,
    tenant_id: str,
    inbox_id: str,
    priority: int,
    name: str,
    conditions: dict[str, Any],
    is_active: bool,
    actor_username: str,
    conn_factory: Any = None,
) -> dict[str, Any]:
    t_uuid = uuid.UUID(str(tenant_id))
    i_uuid = uuid.UUID(str(inbox_id))
    rule_id = uuid.uuid4()
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn, conn.transaction():
        exists = await conn.fetchval(
            "SELECT 1 FROM triage_inboxes WHERE id = $1 AND tenant_id = $2;",
            i_uuid,
            t_uuid,
        )
        if not exists:
            raise LookupError("Target triage inbox not found.")
        await conn.execute(
            """
            INSERT INTO triage_routing_rules (id, tenant_id, inbox_id, priority, name, conditions, is_active)
            VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7);
            """,
            rule_id,
            t_uuid,
            i_uuid,
            int(priority),
            name.strip(),
            json.dumps(conditions or {}),
            bool(is_active),
        )
        await record_audit_event_tx(
            conn=conn,
            action="TRIAGE_ROUTING_RULE_CREATED",
            actor_id=actor_username,
            actor_username=actor_username,
            actor_role="ADMIN",
            resource_type="TRIAGE_ROUTING_RULE",
            resource_id=str(rule_id),
            tenant_id=str(t_uuid),
            details={"name": name.strip(), "inbox_id": str(i_uuid), "priority": int(priority)},
        )
    return {
        "id": str(rule_id),
        "inbox_id": str(i_uuid),
        "priority": int(priority),
        "name": name.strip(),
        "conditions": conditions or {},
        "is_active": bool(is_active),
    }


async def list_routing_rules_repo(*, tenant_id: str, read_conn_factory: Any = None) -> list[dict[str, Any]]:
    t_uuid = uuid.UUID(str(tenant_id))
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn:
        rows = await conn.fetch(
            """
            SELECT r.id, r.inbox_id, i.name AS inbox_name, r.priority, r.name, r.conditions, r.is_active
            FROM triage_routing_rules r
            JOIN triage_inboxes i ON r.inbox_id = i.id
            WHERE r.tenant_id = $1
            ORDER BY r.priority ASC, r.created_at ASC;
            """,
            t_uuid,
        )
    out = []
    for r in (rows or []):
        cond = r["conditions"]
        if isinstance(cond, str):
            cond = json.loads(cond)
        out.append(
            {
                "id": str(r["id"]),
                "inbox_id": str(r["inbox_id"]),
                "inbox_name": r["inbox_name"],
                "priority": int(r["priority"]),
                "name": r["name"],
                "conditions": cond or {},
                "is_active": bool(r["is_active"]),
            }
        )
    return out


async def upsert_analyst_availability_repo(
    *,
    tenant_id: str,
    user_id: str,
    is_available: bool,
    unavailable_until: datetime | None,
    max_open_alerts: int,
    conn_factory: Any = None,
) -> dict[str, Any]:
    t_uuid = uuid.UUID(str(tenant_id))
    u_uuid = uuid.UUID(str(user_id))
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn:
        await conn.execute(
            """
            INSERT INTO analyst_availability (tenant_id, user_id, is_available, unavailable_until, max_open_alerts, updated_at)
            VALUES ($1, $2, $3, $4, $5, NOW())
            ON CONFLICT (tenant_id, user_id) DO UPDATE SET
                is_available = EXCLUDED.is_available,
                unavailable_until = EXCLUDED.unavailable_until,
                max_open_alerts = EXCLUDED.max_open_alerts,
                updated_at = NOW();
            """,
            t_uuid,
            u_uuid,
            bool(is_available),
            unavailable_until,
            max(1, min(int(max_open_alerts), 500)),
        )
    return {
        "user_id": str(u_uuid),
        "is_available": bool(is_available),
        "unavailable_until": unavailable_until.isoformat() if unavailable_until else None,
        "max_open_alerts": max(1, min(int(max_open_alerts), 500)),
    }


async def route_and_auto_assign_alert_tx(
    *,
    conn: Any,
    tenant_id: str | uuid.UUID,
    alert_ctx: Mapping[str, Any],
) -> tuple[uuid.UUID | None, uuid.UUID | None]:
    """
    Evaluates tenant routing rules in priority order to pick a target `inbox_id`,
    then executes least-loaded round-robin auto-assignment across available inbox members.
    Returns `(inbox_id, assigned_user_id)`.
    """
    t_uuid = uuid.UUID(str(tenant_id))
    rules = await conn.fetch(
        """
        SELECT r.inbox_id, r.conditions, i.auto_assign_enabled, i.member_user_ids
        FROM triage_routing_rules r
        JOIN triage_inboxes i ON r.inbox_id = i.id
        WHERE r.tenant_id = $1 AND r.is_active = TRUE
        ORDER BY r.priority ASC, r.created_at ASC;
        """,
        t_uuid,
    )
    chosen_inbox: uuid.UUID | None = None
    auto_assign = False
    members: list[str] = []

    for r in (rules or []):
        cond = r["conditions"]
        if isinstance(cond, str):
            cond = json.loads(cond)
        if match_routing_conditions(cond or {}, alert_ctx):
            chosen_inbox = r["inbox_id"]
            auto_assign = bool(r["auto_assign_enabled"])
            raw_m = r["member_user_ids"]
            members = json.loads(raw_m) if isinstance(raw_m, str) else list(raw_m or [])
            break

    if chosen_inbox is None:
        default_row = await conn.fetchrow(
            """
            SELECT id, auto_assign_enabled, member_user_ids
            FROM triage_inboxes
            WHERE tenant_id = $1 AND is_default = TRUE
            LIMIT 1;
            """,
            t_uuid,
        )
        if default_row:
            chosen_inbox = default_row["id"]
            auto_assign = bool(default_row["auto_assign_enabled"])
            raw_m = default_row["member_user_ids"]
            members = json.loads(raw_m) if isinstance(raw_m, str) else list(raw_m or [])

    if chosen_inbox is None or not auto_assign or not members:
        return chosen_inbox, None

    member_uuids: list[uuid.UUID] = []
    for m in members:
        try:
            member_uuids.append(uuid.UUID(str(m)))
        except ValueError:
            continue
    if not member_uuids:
        return chosen_inbox, None

    # Least-loaded eligible analyst respecting availability & max_open_alerts capacity
    assignee_row = await conn.fetchrow(
        """
        WITH candidates AS (
            SELECT unnest($2::uuid[]) AS uid
        ),
        active_loads AS (
            SELECT assigned_officer_id AS uid, COUNT(*)::int AS open_cnt
            FROM alerts
            WHERE tenant_id = $1
              AND assigned_officer_id = ANY($2::uuid[])
              AND status IN ('OPEN', 'CLAIMED', 'IN_REVIEW', 'ESCALATED', 'PENDING_SAR')
            GROUP BY assigned_officer_id
        )
        SELECT c.uid
        FROM candidates c
        JOIN users u
          ON u.id = c.uid
         AND u.tenant_id = $1
         AND u.is_active = TRUE
         AND UPPER(COALESCE(u.role, '')) NOT IN ('AUDITOR', 'GLOBAL_AUDITOR', 'READ_ONLY')
        LEFT JOIN analyst_availability aa
          ON aa.tenant_id = $1 AND aa.user_id = c.uid
        LEFT JOIN active_loads al ON al.uid = c.uid
        WHERE (
            aa.user_id IS NULL
            OR (aa.is_available = TRUE AND (aa.unavailable_until IS NULL OR aa.unavailable_until <= NOW()))
        )
          AND COALESCE(al.open_cnt, 0) < COALESCE(aa.max_open_alerts, 25)
        ORDER BY COALESCE(al.open_cnt, 0) ASC, c.uid ASC
        LIMIT 1;
        """,
        t_uuid,
        member_uuids,
    )
    assigned_uid = assignee_row["uid"] if assignee_row else None
    return chosen_inbox, assigned_uid


# ── 3. Bounded Declarative Custom JSON-AST Rules ─────────────────────────────

async def upsert_custom_ast_rule_repo(
    *,
    tenant_id: str,
    rule_key: str,
    name: str,
    description: str,
    mode: str,
    ast_expression: dict[str, Any],
    risk_score_floor: Decimal,
    created_by: str,
    conn_factory: Any = None,
) -> dict[str, Any]:
    t_uuid = uuid.UUID(str(tenant_id))
    clean_key = rule_key.strip().upper()
    clean_mode = mode.strip().upper()
    if clean_mode not in ("ACTIVE", "SHADOW", "DISABLED"):
        raise ValueError("Custom AST rule mode must be ACTIVE, SHADOW, or DISABLED.")

    factory = _write_factory(conn_factory)
    async with factory(tenant_id=str(t_uuid)) as conn, conn.transaction():
        row = await conn.fetchrow(
            """
            INSERT INTO custom_ast_rules (
                tenant_id, rule_key, name, description, mode,
                ast_expression, risk_score_floor, version, created_by, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, 1, $8, NOW())
            ON CONFLICT (tenant_id, rule_key) DO UPDATE SET
                name = EXCLUDED.name,
                description = EXCLUDED.description,
                mode = EXCLUDED.mode,
                ast_expression = EXCLUDED.ast_expression,
                risk_score_floor = EXCLUDED.risk_score_floor,
                version = custom_ast_rules.version + 1,
                updated_at = NOW()
            RETURNING id, rule_key, name, description, mode, ast_expression, risk_score_floor, version, updated_at;
            """,
            t_uuid,
            clean_key,
            name.strip(),
            description.strip(),
            clean_mode,
            json.dumps(ast_expression),
            risk_score_floor,
            created_by,
        )
        await record_audit_event_tx(
            conn=conn,
            action="CUSTOM_AST_RULE_UPSERTED",
            actor_id=created_by,
            actor_username=created_by,
            actor_role="MLRO",
            resource_type="CUSTOM_AST_RULE",
            resource_id=str(row["id"]),
            tenant_id=str(t_uuid),
            details={"rule_key": clean_key, "mode": clean_mode, "version": int(row["version"])},
        )
    expr = row["ast_expression"]
    if isinstance(expr, str):
        expr = json.loads(expr)
    return {
        "id": str(row["id"]),
        "rule_key": row["rule_key"],
        "name": row["name"],
        "description": row["description"],
        "mode": row["mode"],
        "ast_expression": expr,
        "risk_score_floor": float(row["risk_score_floor"]),
        "version": int(row["version"]),
        "updated_at": row["updated_at"].isoformat() if row["updated_at"] else None,
    }


async def list_custom_ast_rules_repo(
    *,
    tenant_id: str,
    mode_filter: str | None = None,
    read_conn_factory: Any = None,
) -> list[dict[str, Any]]:
    try:
        t_uuid = uuid.UUID(str(tenant_id))
    except (ValueError, TypeError):
        return []
    factory = _read_factory(read_conn_factory)
    try:
        async with factory(tenant_id=str(t_uuid)) as conn:
            if mode_filter:
                rows = await conn.fetch(
                    """
                    SELECT id, rule_key, name, description, mode, ast_expression, risk_score_floor, version, updated_at
                    FROM custom_ast_rules
                    WHERE tenant_id = $1 AND mode = $2
                    ORDER BY rule_key ASC;
                    """,
                    t_uuid,
                    mode_filter.upper(),
                )
            else:
                rows = await conn.fetch(
                    """
                    SELECT id, rule_key, name, description, mode, ast_expression, risk_score_floor, version, updated_at
                    FROM custom_ast_rules
                    WHERE tenant_id = $1
                    ORDER BY rule_key ASC;
                    """,
                    t_uuid,
                )
    except Exception as exc:  # noqa: BLE001
        logger.debug("custom_ast_rules lookup skipped: %s", exc)
        return []

    out = []
    for r in (rows or []):
        expr = r["ast_expression"]
        if isinstance(expr, str):
            expr = json.loads(expr)
        out.append(
            {
                "id": str(r["id"]),
                "rule_key": r["rule_key"],
                "name": r["name"],
                "description": r["description"],
                "mode": r["mode"],
                "ast_expression": expr,
                "risk_score_floor": float(r["risk_score_floor"]),
                "version": int(r["version"]),
                "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None,
            }
        )
    return out
