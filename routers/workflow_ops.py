"""
Compliance Governance & Workflow Ops Router (Zero-SQL Thin Controller)
======================================================================
Exposes REST APIs for:
  - Four-Eyes Entity Whitelisting (`/api/v1/governance/whitelists`)
  - Four-Eyes Per-Entity Rule Snoozing (`/api/v1/governance/snoozes`)
  - Configurable Triage Inboxes, Priority Routing & Analyst Availability (`/api/v1/triage/*`)
  - Bounded Declarative JSON-AST Custom Rules (`/api/v1/rules/custom-ast/*`)
"""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import Field

from schemas.base import StrictBaseModel
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.rate_limiter import RateLimiter
from services.whitelisting import (
    approve_whitelist_entry,
    list_whitelist_entries,
    request_whitelist_entry,
    revoke_whitelist_entry,
)
from services.workflow_ops import (
    ASTValidationError,
    approve_rule_snooze_repo,
    create_custom_ast_rule,
    create_routing_rule_repo,
    create_rule_snooze_repo,
    create_triage_inbox_repo,
    dry_run_custom_ast_rule,
    list_custom_ast_rules_repo,
    list_routing_rules_repo,
    list_rule_snoozes_repo,
    list_triage_inboxes_repo,
    revoke_rule_snooze_repo,
    upsert_analyst_availability_repo,
)

router = APIRouter(prefix="/api/v1", tags=["Compliance Governance & Triage Workflows"])


# ── Schemas ──────────────────────────────────────────────────────────────────

class WhitelistRequestPayload(StrictBaseModel):
    matched_entity_name: str = Field(..., min_length=2, max_length=200)
    matched_rule: str = Field(..., min_length=1, max_length=128)
    customer_id: str | None = Field(default=None, max_length=128)
    expires_at: datetime | None = None
    notes: str | None = Field(default=None, max_length=1000)


class RuleSnoozeRequestPayload(StrictBaseModel):
    entity_identifier: str = Field(..., min_length=2, max_length=255)
    account_id: str | None = Field(default=None, max_length=64)
    rule_name: str = Field(..., min_length=2, max_length=128)
    reason: str = Field(..., min_length=10, max_length=1000)
    expires_at: datetime


class TriageInboxCreatePayload(StrictBaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str = Field(default="", max_length=500)
    sla_hours: int = Field(default=72, ge=1, le=720)
    auto_assign_enabled: bool = True
    member_user_ids: list[str] = Field(default_factory=list, max_length=100)
    is_default: bool = False


class RoutingRuleCreatePayload(StrictBaseModel):
    inbox_id: str = Field(..., min_length=36, max_length=36)
    priority: int = Field(default=100, ge=1, le=10000)
    name: str = Field(..., min_length=2, max_length=120)
    conditions: dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True


class AnalystAvailabilityPayload(StrictBaseModel):
    is_available: bool = True
    unavailable_until: datetime | None = None
    max_open_alerts: int = Field(default=25, ge=1, le=500)


class CustomASTRulePayload(StrictBaseModel):
    rule_key: str = Field(..., min_length=3, max_length=100, pattern=r"^[A-Za-z0-9_]+$")
    name: str = Field(..., min_length=3, max_length=200)
    description: str = Field(default="", max_length=1000)
    mode: str = Field(default="SHADOW", pattern=r"^(ACTIVE|SHADOW|DISABLED)$")
    ast_expression: dict[str, Any]
    risk_score_floor: float = Field(default=0.80, ge=0.0, le=1.0)


class CustomASTDryRunPayload(StrictBaseModel):
    ast_expression: dict[str, Any]
    sample_context: dict[str, Any]


# ── 1. Four-Eyes Entity Whitelisting ─────────────────────────────────────────

@router.get("/governance/whitelists")
async def list_whitelists(
    status_filter: str | None = Query(default=None),
    current_user: dict = Depends(RoleChecker(["ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_whitelist_entries(tenant_id=str(tenant_id), status_filter=status_filter)


@router.post("/governance/whitelists", status_code=status.HTTP_201_CREATED)
async def create_whitelist_request(
    payload: WhitelistRequestPayload,
    current_user: dict = Depends(RoleChecker(["ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await request_whitelist_entry(
        tenant_id=str(tenant_id),
        matched_entity_name=payload.matched_entity_name,
        matched_rule=payload.matched_rule,
        requested_by=str(current_user.get("username") or current_user.get("id")),
        customer_id=payload.customer_id,
        expires_at=payload.expires_at,
        notes=payload.notes,
    )


@router.post("/governance/whitelists/{entry_id}/approve")
async def approve_whitelist(
    entry_id: str,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await approve_whitelist_entry(
            entry_id=entry_id,
            tenant_id=str(tenant_id),
            approved_by=str(current_user.get("username") or current_user.get("id")),
            approver_role=str(current_user.get("role") or "MLRO"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/governance/whitelists/{entry_id}/revoke")
async def revoke_whitelist(
    entry_id: str,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await revoke_whitelist_entry(
            entry_id=entry_id,
            tenant_id=str(tenant_id),
            revoked_by=str(current_user.get("username") or current_user.get("id")),
            revoker_role=str(current_user.get("role") or "MLRO"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ── 2. Four-Eyes Per-Entity Rule Snoozing ────────────────────────────────────

@router.get("/governance/snoozes")
async def list_rule_snoozes(
    status_filter: str | None = Query(default=None),
    current_user: dict = Depends(RoleChecker(["ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_rule_snoozes_repo(tenant_id=str(tenant_id), status_filter=status_filter)


@router.post("/governance/snoozes", status_code=status.HTTP_201_CREATED)
async def request_rule_snooze(
    payload: RuleSnoozeRequestPayload,
    current_user: dict = Depends(RoleChecker(["ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await create_rule_snooze_repo(
            tenant_id=str(tenant_id),
            entity_identifier=payload.entity_identifier,
            account_id=payload.account_id,
            rule_name=payload.rule_name,
            reason=payload.reason,
            expires_at=payload.expires_at,
            requested_by=str(current_user.get("username") or current_user.get("id")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/governance/snoozes/{snooze_id}/approve")
async def approve_rule_snooze(
    snooze_id: str,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await approve_rule_snooze_repo(
            snooze_id=snooze_id,
            tenant_id=str(tenant_id),
            approved_by=str(current_user.get("username") or current_user.get("id")),
            approver_role=str(current_user.get("role") or "MLRO"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/governance/snoozes/{snooze_id}/revoke")
async def revoke_rule_snooze(
    snooze_id: str,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await revoke_rule_snooze_repo(
            snooze_id=snooze_id,
            tenant_id=str(tenant_id),
            revoked_by=str(current_user.get("username") or current_user.get("id")),
            revoker_role=str(current_user.get("role") or "MLRO"),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ── 3. Configurable Triage Inboxes, Routing Rules & Analyst Availability ─────

@router.get("/triage/inboxes")
async def list_inboxes(
    current_user: dict = Depends(RoleChecker(["ANALYST", "L1_ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_triage_inboxes_repo(tenant_id=str(tenant_id))


@router.post("/triage/inboxes", status_code=status.HTTP_201_CREATED)
async def create_inbox(
    payload: TriageInboxCreatePayload,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await create_triage_inbox_repo(
            tenant_id=str(tenant_id),
            name=payload.name,
            description=payload.description,
            sla_hours=payload.sla_hours,
            auto_assign_enabled=payload.auto_assign_enabled,
            member_user_ids=payload.member_user_ids,
            is_default=payload.is_default,
            actor_username=str(current_user.get("username") or current_user.get("id")),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/triage/routing-rules")
async def list_routing_rules(
    current_user: dict = Depends(RoleChecker(["ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_routing_rules_repo(tenant_id=str(tenant_id))


@router.post("/triage/routing-rules", status_code=status.HTTP_201_CREATED)
async def create_routing_rule(
    payload: RoutingRuleCreatePayload,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await create_routing_rule_repo(
            tenant_id=str(tenant_id),
            inbox_id=payload.inbox_id,
            priority=payload.priority,
            name=payload.name,
            conditions=payload.conditions,
            is_active=payload.is_active,
            actor_username=str(current_user.get("username") or current_user.get("id")),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/triage/availability")
async def update_my_availability(
    payload: AnalystAvailabilityPayload,
    current_user: dict = Depends(RoleChecker(["ANALYST", "L1_ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await upsert_analyst_availability_repo(
        tenant_id=str(tenant_id),
        user_id=str(current_user["id"]),
        is_available=payload.is_available,
        unavailable_until=payload.unavailable_until,
        max_open_alerts=payload.max_open_alerts,
    )


# ── 4. Bounded Declarative Custom JSON-AST Rules ─────────────────────────────

@router.get("/rules/custom-ast")
async def list_custom_ast_rules(
    mode: str | None = Query(default=None),
    current_user: dict = Depends(RoleChecker(["ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_custom_ast_rules_repo(tenant_id=str(tenant_id), mode_filter=mode)


@router.post("/rules/custom-ast", status_code=status.HTTP_201_CREATED)
async def upsert_custom_ast_rule(
    payload: CustomASTRulePayload,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        return await create_custom_ast_rule(
            tenant_id=str(tenant_id),
            rule_key=payload.rule_key,
            name=payload.name,
            description=payload.description,
            mode=payload.mode,
            ast_expression=payload.ast_expression,
            risk_score_floor=Decimal(str(payload.risk_score_floor)),
            created_by=str(current_user.get("username") or current_user.get("id")),
        )
    except (ASTValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/rules/custom-ast/dry-run")
async def dry_run_ast_rule(
    payload: CustomASTDryRunPayload,
    current_user: dict = Depends(RoleChecker(["ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    enforce_tenant_data_scope(current_user)
    try:
        return dry_run_custom_ast_rule(
            ast_expression=payload.ast_expression,
            sample_context=payload.sample_context,
        )
    except ASTValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
