"""
Enterprise Platform Control-Plane Router (Section 15)
=====================================================
Thin HTTP controller for all 12 Enterprise Features:
  - Unified Admin Dashboard Overview (`/api/v1/enterprise/admin/overview`)
  - Organizations & Members (`/api/v1/enterprise/organizations`)
  - Tenant Lifecycle Management (`/api/v1/enterprise/tenants`)
  - Feature Flags (`/api/v1/enterprise/feature-flags`)
  - A/B Testing & Experimentation (`/api/v1/enterprise/experiments`)
  - Subscription Plans & Management (`/api/v1/enterprise/plans`, `/subscription`)
  - Fixed-Point Billing Invoices (`/api/v1/enterprise/billing/invoices`)
  - Usage & API Quotas (`/api/v1/enterprise/quotas`)
  - Sandboxed Plugin Architecture (`/api/v1/enterprise/plugins`)

Architectural Invariants:
  - ZERO raw SQL and ZERO direct DB connections in this file (100% delegated
    to `repositories/enterprise_repo.py`).
  - All inputs validated via `StrictBaseModel`; all outputs constrained via
    explicit `response_model`.
  - All state-changing endpoints write WORM `audit_log` entries transactionally.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import cast

from fastapi import APIRouter, Depends, HTTPException, Request, status

from database.postgres import get_async_db_conn, get_async_db_read_conn
from repositories.enterprise_repo import (
    add_organization_member_atomic,
    create_experiment_atomic,
    create_invoice_atomic,
    create_organization_atomic,
    delete_feature_flag_atomic,
    fetch_enterprise_admin_overview_repo,
    fetch_experiment_aggregates_repo,
    get_experiment_repo,
    get_feature_flag_repo,
    get_or_init_quota_usage_repo,
    get_subscription_plan_repo,
    get_tenant_subscription_repo,
    increment_quota_usage_repo,
    list_experiments_repo,
    list_feature_flags_repo,
    list_invoices_repo,
    list_organization_members_repo,
    list_organizations_repo,
    list_subscription_plans_repo,
    list_tenant_plugins_repo,
    list_tenants_repo,
    mark_invoice_paid_atomic,
    mark_quota_threshold_emitted_repo,
    patch_feature_flag_atomic,
    provision_tenant_atomic,
    record_experiment_event_repo,
    record_plugin_execution_repo,
    transition_tenant_status_atomic,
    update_experiment_status_atomic,
    update_tenant_atomic,
    update_tenant_subscription_atomic,
    upsert_feature_flag_atomic,
    upsert_tenant_plugin_atomic,
)
from schemas.enterprise import (
    EnterpriseAdminOverviewResponse,
    ExperimentAssignRequest,
    ExperimentAssignResponse,
    ExperimentCreateRequest,
    ExperimentEventRequest,
    ExperimentEventResponse,
    ExperimentResponse,
    ExperimentResultsResponse,
    ExperimentStatusUpdateRequest,
    FeatureFlagDeleteResponse,
    FeatureFlagEvaluateRequest,
    FeatureFlagEvaluationResponse,
    FeatureFlagPatchRequest,
    FeatureFlagResponse,
    FeatureFlagUpsertRequest,
    InvoiceGenerateRequest,
    InvoicePayRequest,
    InvoiceResponse,
    OrganizationCreateRequest,
    OrganizationMemberResponse,
    OrganizationMemberUpsertRequest,
    OrganizationResponse,
    PluginCatalogItemResponse,
    PluginConfigUpdateRequest,
    PluginExecutionResponse,
    PluginTestRequest,
    QuotaUsageRecordRequest,
    SubscriptionPlanResponse,
    SubscriptionProrationRequest,
    SubscriptionProrationResponse,
    SubscriptionUpdateRequest,
    TenantProvisionRequest,
    TenantQuotasResponse,
    TenantResponse,
    TenantStatusActionRequest,
    TenantSubscriptionResponse,
    TenantUpdateRequest,
)
from services.ab_testing import (
    assign_variant,
    compute_experiment_results,
    hash_subject,
    validate_experiment_variants,
)
from services.abac import enforce_step_up_auth
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.billing import (
    calculate_invoice_totals,
    calculate_proration,
    get_billing_provider,
)
from services.feature_flags import (
    evaluate_flag,
    get_cached_flag,
    invalidate_tenant_flag_cache,
    set_cached_flag,
)
from services.idempotency import run_idempotent_operation
from services.plugins import plugin_registry
from services.quotas import (
    clear_api_quota_state,
    evaluate_tenant_quotas,
    set_tenant_api_quota_cache,
)
from services.rate_limiter import RateLimiter

router = APIRouter(prefix="/api/v1/enterprise", tags=["Enterprise Control Plane"])
_DEFAULT_REQUEST: Request = cast(Request, None)


def _is_global_overseer(current_user: dict) -> bool:
    return str(current_user.get("role") or "").upper() in {"SUPER_ADMIN", "GLOBAL_AUDITOR"}


def _validate_uuid(raw: str, label: str) -> str:
    try:
        return str(uuid.UUID(raw))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {label} UUID format.") from exc


# ═══════════════════════════════════════════════════════════════════════════════
# 1. UNIFIED ADMIN DASHBOARD OVERVIEW
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/admin/overview", response_model=EnterpriseAdminOverviewResponse)
async def get_enterprise_admin_overview(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    raw = await fetch_enterprise_admin_overview_repo(
        tenant_id=str(tenant_id),
        is_super_admin=_is_global_overseer(current_user),
        conn_factory=get_async_db_conn,
    )
    quotas = evaluate_tenant_quotas(raw["subscription"], raw["quota_usage"])
    set_tenant_api_quota_cache(
        str(tenant_id),
        raw["subscription"]["monthly_api_quota"],
        raw["subscription"]["plan_code"],
    )
    return {
        "tenant": raw["tenant"],
        "counts": raw["counts"],
        "billing_summary": raw["billing_summary"],
        "subscription": raw["subscription"],
        "quotas": quotas,
        "recent_audit_events": raw["recent_audit_events"],
    }


# ═══════════════════════════════════════════════════════════════════════════════
# 2. ORGANIZATIONS & MEMBERS
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/organizations", response_model=list[OrganizationResponse])
async def list_organizations(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_organizations_repo(
        tenant_id=str(tenant_id),
        is_super_admin=_is_global_overseer(current_user),
        read_conn_factory=get_async_db_read_conn,
    )


@router.post("/organizations", status_code=status.HTTP_201_CREATED, response_model=OrganizationResponse)
async def create_organization(
    payload: OrganizationCreateRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)

    async def _exec():
        return await create_organization_atomic(
            name=payload.name,
            slug=payload.slug,
            billing_email=payload.billing_email,
            country_code=payload.country_code,
            metadata=payload.metadata,
            actor_tenant_id=str(tenant_id),
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="enterprise:org:create",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
    )


@router.get("/organizations/{org_id}/members", response_model=list[OrganizationMemberResponse])
async def list_organization_members(
    org_id: str,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    valid_org = _validate_uuid(org_id, "organization_id")
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_organization_members_repo(
        organization_id=valid_org,
        tenant_id=str(tenant_id),
        actor_user_id=str(current_user.get("id") or ""),
        is_super_admin=_is_global_overseer(current_user),
        read_conn_factory=get_async_db_read_conn,
    )


@router.post(
    "/organizations/{org_id}/members",
    status_code=status.HTTP_201_CREATED,
    response_model=OrganizationMemberResponse,
)
async def upsert_organization_member(
    org_id: str,
    payload: OrganizationMemberUpsertRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    valid_org = _validate_uuid(org_id, "organization_id")
    valid_user = _validate_uuid(payload.user_id, "user_id")
    tenant_id = enforce_tenant_data_scope(current_user)
    return await add_organization_member_atomic(
        organization_id=valid_org,
        user_id=valid_user,
        email=payload.email,
        org_role=payload.org_role,
        actor_tenant_id=str(tenant_id),
        current_user=current_user,
        is_super_admin=_is_global_overseer(current_user),
        conn_factory=get_async_db_conn,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# 3. TENANT LIFECYCLE MANAGEMENT
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/tenants", response_model=list[TenantResponse])
async def list_tenants(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_tenants_repo(
        tenant_id=str(tenant_id),
        is_super_admin=_is_global_overseer(current_user),
        read_conn_factory=get_async_db_read_conn,
    )


@router.post("/tenants", status_code=status.HTTP_201_CREATED, response_model=TenantResponse)
async def provision_tenant(
    payload: TenantProvisionRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    org_id = _validate_uuid(payload.organization_id, "organization_id") if payload.organization_id else None

    async def _exec():
        return await provision_tenant_atomic(
            name=payload.name,
            slug=payload.slug,
            data_region=payload.data_region,
            organization_id=org_id,
            plan_code=payload.plan_code,
            settings_json=payload.settings_json,
            actor_tenant_id=str(tenant_id),
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="enterprise:tenant:provision",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
    )


@router.patch("/tenants/{target_tenant_id}", response_model=TenantResponse)
async def update_tenant(
    target_tenant_id: str,
    payload: TenantUpdateRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    valid_tid = _validate_uuid(target_tenant_id, "tenant_id")
    actor_tid = enforce_tenant_data_scope(current_user, target_tenant_id=valid_tid)
    is_super = _is_global_overseer(current_user)
    if payload.organization_id is not None and not is_super:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Only SUPER_ADMIN can reassign a tenant's organization_id.",
        )
    org_id = _validate_uuid(payload.organization_id, "organization_id") if payload.organization_id else None
    return await update_tenant_atomic(
        target_tenant_id=valid_tid,
        name=payload.name,
        data_region=payload.data_region,
        organization_id=org_id,
        settings_json=payload.settings_json,
        actor_tenant_id=str(actor_tid),
        current_user=current_user,
        is_super_admin=is_super,
        conn_factory=get_async_db_conn,
    )


@router.post("/tenants/{target_tenant_id}/suspend", response_model=TenantResponse)
async def suspend_tenant(
    target_tenant_id: str,
    payload: TenantStatusActionRequest,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=10, window=60)),
):
    await enforce_step_up_auth(current_user)
    valid_tid = _validate_uuid(target_tenant_id, "tenant_id")
    enforce_tenant_data_scope(current_user, target_tenant_id=valid_tid)
    actor_tid = str(current_user.get("tenant_id") or valid_tid)
    res = await transition_tenant_status_atomic(
        target_tenant_id=valid_tid,
        new_status="SUSPENDED",
        reason=payload.reason,
        actor_tenant_id=actor_tid,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    from services.auth import invalidate_tenant_status_cache

    invalidate_tenant_status_cache(valid_tid)
    return res


@router.post("/tenants/{target_tenant_id}/reactivate", response_model=TenantResponse)
async def reactivate_tenant(
    target_tenant_id: str,
    payload: TenantStatusActionRequest,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=10, window=60)),
):
    await enforce_step_up_auth(current_user)
    valid_tid = _validate_uuid(target_tenant_id, "tenant_id")
    enforce_tenant_data_scope(current_user, target_tenant_id=valid_tid)
    actor_tid = str(current_user.get("tenant_id") or valid_tid)
    res = await transition_tenant_status_atomic(
        target_tenant_id=valid_tid,
        new_status="ACTIVE",
        reason=payload.reason,
        actor_tenant_id=actor_tid,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    from services.auth import invalidate_tenant_status_cache

    invalidate_tenant_status_cache(valid_tid)
    return res


# ═══════════════════════════════════════════════════════════════════════════════
# 4. FEATURE FLAGS
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/feature-flags", response_model=list[FeatureFlagResponse])
async def list_feature_flags(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_feature_flags_repo(tenant_id=str(tenant_id), read_conn_factory=get_async_db_read_conn)


@router.post("/feature-flags", status_code=status.HTTP_201_CREATED, response_model=FeatureFlagResponse)
async def create_or_upsert_feature_flag(
    payload: FeatureFlagUpsertRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)

    async def _exec():
        flag = await upsert_feature_flag_atomic(
            tenant_id=str(tenant_id),
            flag_key=payload.flag_key,
            name=payload.name,
            description=payload.description,
            enabled=payload.enabled,
            rollout_percentage=payload.rollout_percentage,
            targeting_rules=payload.targeting_rules,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )
        invalidate_tenant_flag_cache(str(tenant_id), flag["flag_key"])
        return flag

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope=f"enterprise:flag:upsert:{payload.flag_key.lower()}",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
    )


@router.patch("/feature-flags/{flag_key}", response_model=FeatureFlagResponse)
async def patch_feature_flag(
    flag_key: str,
    payload: FeatureFlagPatchRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    updated = await patch_feature_flag_atomic(
        tenant_id=str(tenant_id),
        flag_key=flag_key,
        name=payload.name,
        description=payload.description,
        enabled=payload.enabled,
        rollout_percentage=payload.rollout_percentage,
        targeting_rules=payload.targeting_rules,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    invalidate_tenant_flag_cache(str(tenant_id), updated["flag_key"])
    return updated


@router.delete("/feature-flags/{flag_key}", response_model=FeatureFlagDeleteResponse)
async def delete_feature_flag(
    flag_key: str,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    await delete_feature_flag_atomic(
        tenant_id=str(tenant_id),
        flag_key=flag_key,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    invalidate_tenant_flag_cache(str(tenant_id), flag_key)
    return {"status": "DELETED", "flag_key": flag_key.strip().lower()}


@router.post("/feature-flags/{flag_key}/evaluate", response_model=FeatureFlagEvaluationResponse)
async def evaluate_feature_flag_endpoint(
    flag_key: str,
    payload: FeatureFlagEvaluateRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "ANALYST", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=120, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    hit, flag = get_cached_flag(str(tenant_id), flag_key)
    if not hit:
        flag = await get_feature_flag_repo(
            tenant_id=str(tenant_id),
            flag_key=flag_key,
            read_conn_factory=get_async_db_read_conn,
        )
        set_cached_flag(str(tenant_id), flag_key, flag)
    result = evaluate_flag(
        flag,
        subject_id=payload.subject_id,
        role=payload.role or current_user.get("role"),
        attributes=payload.attributes,
    )
    if not result["flag_key"]:
        result["flag_key"] = flag_key.strip().lower()
    return result


# ═══════════════════════════════════════════════════════════════════════════════
# 5. A/B TESTING & EXPERIMENTATION
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/experiments", response_model=list[ExperimentResponse])
async def list_experiments(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_experiments_repo(tenant_id=str(tenant_id), read_conn_factory=get_async_db_read_conn)


@router.post("/experiments", status_code=status.HTTP_201_CREATED, response_model=ExperimentResponse)
async def create_experiment(
    payload: ExperimentCreateRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        validated_variants = validate_experiment_variants([v.model_dump() for v in payload.variants])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    async def _exec():
        return await create_experiment_atomic(
            tenant_id=str(tenant_id),
            experiment_key=payload.experiment_key,
            name=payload.name,
            hypothesis=payload.hypothesis,
            variants=validated_variants,
            primary_metric=payload.primary_metric,
            initial_status=payload.status,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope=f"enterprise:exp:create:{payload.experiment_key.lower()}",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
    )


@router.patch("/experiments/{experiment_key}/status", response_model=ExperimentResponse)
async def update_experiment_status(
    experiment_key: str,
    payload: ExperimentStatusUpdateRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await update_experiment_status_atomic(
        tenant_id=str(tenant_id),
        experiment_key=experiment_key,
        new_status=payload.status,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )


@router.post("/experiments/{experiment_key}/assign", response_model=ExperimentAssignResponse)
async def assign_experiment_variant(
    experiment_key: str,
    payload: ExperimentAssignRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=120, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    exp = await get_experiment_repo(
        tenant_id=str(tenant_id),
        experiment_key=experiment_key,
        read_conn_factory=get_async_db_read_conn,
    )
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found.")
    assignment = assign_variant(exp, subject_id=payload.subject_id)
    exposure_event_id: str | None = None
    if payload.record_exposure and exp["status"] == "RUNNING":
        exposure_event_id = await record_experiment_event_repo(
            tenant_id=str(tenant_id),
            experiment_id=exp["id"],
            subject_hash=assignment["subject_hash"],
            variant_key=assignment["variant_key"],
            event_type="EXPOSURE",
            conn_factory=get_async_db_conn,
        )
    return {**assignment, "exposure_event_id": exposure_event_id}


@router.post(
    "/experiments/{experiment_key}/events",
    status_code=status.HTTP_201_CREATED,
    response_model=ExperimentEventResponse,
)
async def record_experiment_event(
    experiment_key: str,
    payload: ExperimentEventRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=180, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    exp = await get_experiment_repo(
        tenant_id=str(tenant_id),
        experiment_key=experiment_key,
        read_conn_factory=get_async_db_read_conn,
    )
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found.")

    if payload.variant_key:
        valid_keys = {str(v["key"]) for v in exp["variants"]}
        v_key = payload.variant_key.strip().lower()
        if v_key not in valid_keys:
            raise HTTPException(status_code=400, detail=f"Variant '{v_key}' is not defined in experiment.")
        subj_hash = hash_subject(str(tenant_id), exp["experiment_key"], payload.subject_id)
    else:
        assignment = assign_variant(exp, subject_id=payload.subject_id)
        v_key = assignment["variant_key"]
        subj_hash = assignment["subject_hash"]

    ev_id = await record_experiment_event_repo(
        tenant_id=str(tenant_id),
        experiment_id=exp["id"],
        subject_hash=subj_hash,
        variant_key=v_key,
        event_type=payload.event_type,
        metric_value=Decimal(str(payload.metric_value)),
        conn_factory=get_async_db_conn,
    )
    return {
        "event_id": ev_id,
        "experiment_key": exp["experiment_key"],
        "variant_key": v_key,
        "event_type": payload.event_type,
    }


@router.get("/experiments/{experiment_key}/results", response_model=ExperimentResultsResponse)
async def get_experiment_results(
    experiment_key: str,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    exp = await get_experiment_repo(
        tenant_id=str(tenant_id),
        experiment_key=experiment_key,
        read_conn_factory=get_async_db_read_conn,
    )
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found.")
    agg_rows = await fetch_experiment_aggregates_repo(
        tenant_id=str(tenant_id),
        experiment_id=exp["id"],
        read_conn_factory=get_async_db_read_conn,
    )
    return compute_experiment_results(exp, agg_rows)


# ═══════════════════════════════════════════════════════════════════════════════
# 6. SUBSCRIPTIONS & FIXED-POINT BILLING
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/plans", response_model=list[SubscriptionPlanResponse])
async def list_plans(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_subscription_plans_repo(tenant_id=str(tenant_id), read_conn_factory=get_async_db_read_conn)


@router.get("/subscription", response_model=TenantSubscriptionResponse)
async def get_subscription(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    sub = await get_tenant_subscription_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
    set_tenant_api_quota_cache(str(tenant_id), sub["monthly_api_quota"], sub["plan_code"])
    return sub


@router.put("/subscription", response_model=TenantSubscriptionResponse)
async def update_subscription(
    payload: SubscriptionUpdateRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=15, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    if not _is_global_overseer(current_user):
        cur_sub = await get_tenant_subscription_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
        req_plan = (payload.plan_code or "").strip().upper()
        cur_plan = str(cur_sub.get("plan_code") or "").strip().upper()
        if req_plan != cur_plan or payload.seat_limit is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Direct subscription tier or seat-limit overrides require SUPER_ADMIN or verified billing checkout.",
            )
    if payload.cancel_at_period_end is True:
        await enforce_step_up_auth(current_user)

    async def _exec():
        provider = get_billing_provider()
        ext_sub_id = provider.sync_subscription_ref(
            tenant_id=str(tenant_id),
            plan_code=payload.plan_code,
            billing_cycle=payload.billing_cycle,
        )
        sub = await update_tenant_subscription_atomic(
            tenant_id=str(tenant_id),
            plan_code=payload.plan_code,
            billing_cycle=payload.billing_cycle,
            seat_limit=payload.seat_limit,
            cancel_at_period_end=payload.cancel_at_period_end,
            provider=provider.name,
            external_subscription_id=ext_sub_id,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )
        clear_api_quota_state(str(tenant_id))
        set_tenant_api_quota_cache(str(tenant_id), sub["monthly_api_quota"], sub["plan_code"])
        return sub

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="enterprise:subscription:update",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_200_OK,
        required=False,
    )


@router.post("/subscription/preview-change", response_model=SubscriptionProrationResponse)
async def preview_subscription_change(
    payload: SubscriptionProrationRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    cur_sub = await get_tenant_subscription_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
    old_plan = await get_subscription_plan_repo(
        plan_code=cur_sub["plan_code"],
        tenant_id=str(tenant_id),
        read_conn_factory=get_async_db_read_conn,
    )
    new_plan = await get_subscription_plan_repo(
        plan_code=payload.target_plan_code,
        tenant_id=str(tenant_id),
        read_conn_factory=get_async_db_read_conn,
    )
    if not old_plan or not new_plan:
        raise HTTPException(status_code=404, detail="Subscription plan not found.")
    return calculate_proration(
        old_plan,
        new_plan,
        remaining_days=payload.remaining_days,
        total_days=payload.total_days,
        billing_cycle=payload.billing_cycle,
    )


@router.get("/billing/invoices", response_model=list[InvoiceResponse])
async def list_billing_invoices(
    limit: int = 50,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await list_invoices_repo(
        tenant_id=str(tenant_id),
        limit=limit,
        read_conn_factory=get_async_db_read_conn,
    )


@router.post("/billing/invoices", status_code=status.HTTP_201_CREATED, response_model=InvoiceResponse)
async def generate_billing_invoice(
    payload: InvoiceGenerateRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=15, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)

    async def _exec():
        sub = await get_tenant_subscription_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
        usage = await get_or_init_quota_usage_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
        totals = calculate_invoice_totals(
            sub,
            usage,
            billing_cycle=sub["billing_cycle"],
            tax_rate_pct=Decimal(str(payload.tax_rate_pct)),
        )
        now_utc = datetime.now(UTC)
        period_start = now_utc.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        period_days = 365 if str(sub.get("billing_cycle") or "MONTHLY").strip().upper() == "ANNUAL" else 30
        period_end = period_start + timedelta(days=period_days)

        provider = get_billing_provider()
        inv_number = provider.generate_invoice_number(str(tenant_id), period_start)
        ext_ref = provider.create_external_invoice_ref(
            tenant_id=str(tenant_id),
            invoice_number=inv_number,
            total_usd=totals["total_usd"],
        )
        return await create_invoice_atomic(
            tenant_id=str(tenant_id),
            invoice_number=inv_number,
            subscription_id=sub["id"],
            plan_code=sub["plan_code"],
            period_start=period_start,
            period_end=period_end,
            subtotal_usd=totals["subtotal_usd"],
            overage_usd=totals["overage_usd"],
            tax_usd=totals["tax_usd"],
            total_usd=totals["total_usd"],
            line_items=totals["line_items"],
            provider=provider.name,
            external_invoice_id=ext_ref,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="enterprise:billing:invoice:generate",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
    )


@router.post("/billing/invoices/{invoice_id}/pay", response_model=InvoiceResponse)
async def pay_billing_invoice(
    invoice_id: str,
    payload: InvoicePayRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    await enforce_step_up_auth(current_user)
    valid_inv = _validate_uuid(invoice_id, "invoice_id")
    tenant_id = enforce_tenant_data_scope(current_user)

    async def _exec():
        return await mark_invoice_paid_atomic(
            invoice_id=valid_inv,
            tenant_id=str(tenant_id),
            payment_reference=payload.payment_reference,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope=f"enterprise:billing:invoice:pay:{valid_inv}",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_200_OK,
        required=False,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# 7. USAGE & API QUOTAS
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/quotas", response_model=TenantQuotasResponse)
async def get_tenant_quotas(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    sub = await get_tenant_subscription_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
    usage = await get_or_init_quota_usage_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
    evaluated = evaluate_tenant_quotas(sub, usage)
    set_tenant_api_quota_cache(str(tenant_id), sub["monthly_api_quota"], sub["plan_code"])
    return evaluated


@router.post("/quotas/record", response_model=TenantQuotasResponse)
async def record_tenant_quota_usage(
    payload: QuotaUsageRecordRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)

    async def _exec():
        sub = await get_tenant_subscription_repo(tenant_id=str(tenant_id), conn_factory=get_async_db_conn)
        usage = await increment_quota_usage_repo(
            tenant_id=str(tenant_id),
            transactions_delta=payload.transactions_delta,
            api_calls_delta=payload.api_calls_delta,
            storage_bytes_delta=payload.storage_bytes_delta,
            conn_factory=get_async_db_conn,
        )
        evaluated = evaluate_tenant_quotas(sub, usage)
        if evaluated["breached_metrics"]:
            m = evaluated["breached_metrics"][0]
            await mark_quota_threshold_emitted_repo(
                tenant_id=str(tenant_id),
                period_month=evaluated["period_month"],
                metric=m,
                threshold_pct=100,
                utilization_pct=evaluated["metrics"][m]["utilization_pct"],
                conn_factory=get_async_db_conn,
            )
        elif evaluated["warning_metrics"]:
            m = evaluated["warning_metrics"][0]
            await mark_quota_threshold_emitted_repo(
                tenant_id=str(tenant_id),
                period_month=evaluated["period_month"],
                metric=m,
                threshold_pct=80,
                utilization_pct=evaluated["metrics"][m]["utilization_pct"],
                conn_factory=get_async_db_conn,
            )
        return evaluated

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="enterprise:quotas:record",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_200_OK,
        required=False,
    )


# ═══════════════════════════════════════════════════════════════════════════════
# 8. SANDBOXED PLUGIN ARCHITECTURE
# ═══════════════════════════════════════════════════════════════════════════════


@router.get("/plugins", response_model=list[PluginCatalogItemResponse])
async def list_plugins(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    tenant_cfgs = await list_tenant_plugins_repo(
        tenant_id=str(tenant_id),
        read_conn_factory=get_async_db_read_conn,
    )
    out: list[dict] = []
    for item in plugin_registry.list_catalog():
        t_cfg = tenant_cfgs.get(item["plugin_key"]) or {}
        out.append(
            {
                **item,
                "enabled": bool(t_cfg.get("enabled", False)),
                "config": t_cfg.get("config") or item["default_config"],
                "execution_count": int(t_cfg.get("execution_count", 0)),
                "error_count": int(t_cfg.get("error_count", 0)),
                "last_executed_at": t_cfg.get("last_executed_at"),
            }
        )
    return out


@router.put("/plugins/{plugin_key}", response_model=PluginCatalogItemResponse)
async def configure_plugin(
    plugin_key: str,
    payload: PluginConfigUpdateRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    plugin = plugin_registry.get(plugin_key)
    if not plugin:
        raise HTTPException(
            status_code=404,
            detail=f"Plugin '{plugin_key}' is not in the allowlisted registry.",
        )
    try:
        validated_cfg = plugin.validate_config(payload.config)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    saved = await upsert_tenant_plugin_atomic(
        tenant_id=str(tenant_id),
        plugin_key=plugin.key,
        enabled=payload.enabled,
        config=validated_cfg,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    meta = plugin.metadata()
    return {
        **meta,
        "enabled": saved["enabled"],
        "config": saved["config"],
        "execution_count": saved["execution_count"],
        "error_count": saved["error_count"],
        "last_executed_at": saved["last_executed_at"],
    }


@router.post("/plugins/{plugin_key}/test", response_model=PluginExecutionResponse)
async def test_plugin_execution(
    plugin_key: str,
    payload: PluginTestRequest,
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    plugin = plugin_registry.get(plugin_key)
    if not plugin:
        raise HTTPException(status_code=404, detail=f"Plugin '{plugin_key}' is not registered.")

    tenant_cfgs = await list_tenant_plugins_repo(
        tenant_id=str(tenant_id),
        read_conn_factory=get_async_db_read_conn,
    )
    saved = tenant_cfgs.get(plugin.key) or {}
    cfg = payload.config_override if payload.config_override is not None else (saved.get("config") or plugin.default_config)

    outcome = await plugin_registry.execute_plugin(
        plugin.key,
        payload.hook,
        payload.payload,
        cfg,
    )
    await record_plugin_execution_repo(
        tenant_id=str(tenant_id),
        plugin_key=plugin.key,
        succeeded=(outcome["status"] == "OK"),
        conn_factory=get_async_db_conn,
    )
    return outcome
