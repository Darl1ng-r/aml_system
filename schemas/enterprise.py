"""
Enterprise Control-Plane Pydantic Schemas (Section 15)
======================================================
All inbound payloads inherit `StrictBaseModel` (`extra="forbid"`) and all
responses inherit `ResponseBaseModel` to prevent mass assignment and undeclared
field leakage.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, model_validator

from schemas.base import StrictBaseModel
from schemas.responses import ResponseBaseModel

# ── Organizations ──────────────────────────────────────────────────────────────


class OrganizationCreateRequest(StrictBaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    slug: str | None = Field(default=None, min_length=2, max_length=90)
    billing_email: str = Field(default="billing@aml-sentinel.example.com", min_length=5, max_length=255)
    country_code: str = Field(default="US", min_length=2, max_length=2)
    metadata: dict[str, Any] = Field(default_factory=dict)


class OrganizationMemberUpsertRequest(StrictBaseModel):
    user_id: str = Field(..., min_length=32, max_length=64)
    email: str = Field(..., min_length=5, max_length=255)
    org_role: Literal["ORG_OWNER", "ORG_ADMIN", "ORG_BILLING", "ORG_AUDITOR"] = "ORG_AUDITOR"


class OrganizationResponse(ResponseBaseModel):
    id: str
    name: str
    slug: str
    billing_email: str
    country_code: str
    status: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    tenant_count: int = 0
    member_count: int = 0
    created_at: str | None = None
    updated_at: str | None = None


class OrganizationMemberResponse(ResponseBaseModel):
    id: str
    organization_id: str
    user_id: str
    email: str
    org_role: str
    created_at: str | None = None


# ── Tenants ────────────────────────────────────────────────────────────────────


class TenantProvisionRequest(StrictBaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    slug: str | None = Field(default=None, min_length=2, max_length=90)
    data_region: str = Field(default="us-east-1", min_length=2, max_length=50)
    organization_id: str | None = None
    plan_code: Literal["STARTER", "GROWTH", "ENTERPRISE", "SOVEREIGN"] = "STARTER"
    settings_json: dict[str, Any] = Field(default_factory=dict)


class TenantUpdateRequest(StrictBaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=100)
    data_region: str | None = Field(default=None, min_length=2, max_length=50)
    organization_id: str | None = None
    settings_json: dict[str, Any] | None = None


class TenantStatusActionRequest(StrictBaseModel):
    reason: str = Field(default="Administrative lifecycle transition", min_length=3, max_length=300)


class TenantResponse(ResponseBaseModel):
    id: str
    name: str
    slug: str | None = None
    status: str
    data_region: str
    organization_id: str | None = None
    organization_name: str | None = None
    plan_code: str | None = None
    settings_json: dict[str, Any] = Field(default_factory=dict)
    created_at: str | None = None
    updated_at: str | None = None


# ── Feature Flags ──────────────────────────────────────────────────────────────


class FeatureFlagUpsertRequest(StrictBaseModel):
    flag_key: str = Field(..., min_length=2, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    name: str = Field(..., min_length=2, max_length=150)
    description: str = Field(default="", max_length=500)
    enabled: bool = False
    rollout_percentage: int = Field(default=0, ge=0, le=100)
    targeting_rules: dict[str, Any] = Field(default_factory=dict)


class FeatureFlagPatchRequest(StrictBaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None
    rollout_percentage: int | None = Field(default=None, ge=0, le=100)
    targeting_rules: dict[str, Any] | None = None


class FeatureFlagEvaluateRequest(StrictBaseModel):
    subject_id: str = Field(..., min_length=1, max_length=150)
    role: str | None = Field(default=None, max_length=50)
    attributes: dict[str, Any] = Field(default_factory=dict)


class FeatureFlagResponse(ResponseBaseModel):
    id: str
    tenant_id: str
    flag_key: str
    name: str
    description: str
    enabled: bool
    rollout_percentage: int
    targeting_rules: dict[str, Any] = Field(default_factory=dict)
    updated_by: str
    created_at: str | None = None
    updated_at: str | None = None


class FeatureFlagEvaluationResponse(ResponseBaseModel):
    flag_key: str
    enabled: bool
    reason: str
    bucket: int | None = None
    rollout_percentage: int


class FeatureFlagDeleteResponse(ResponseBaseModel):
    status: str
    flag_key: str


# ── A/B Testing ────────────────────────────────────────────────────────────────


class ExperimentVariantSpec(StrictBaseModel):
    key: str = Field(..., min_length=1, max_length=50, pattern=r"^[a-zA-Z0-9_-]+$")
    weight: int = Field(..., ge=1, le=100)


class ExperimentCreateRequest(StrictBaseModel):
    experiment_key: str = Field(..., min_length=2, max_length=100, pattern=r"^[a-zA-Z0-9_.-]+$")
    name: str = Field(..., min_length=2, max_length=150)
    hypothesis: str = Field(default="", max_length=1000)
    variants: list[ExperimentVariantSpec] = Field(..., min_length=2, max_length=10)
    primary_metric: str = Field(default="alert_precision", min_length=2, max_length=100)
    status: Literal["DRAFT", "RUNNING", "PAUSED", "COMPLETED"] = "RUNNING"


class ExperimentStatusUpdateRequest(StrictBaseModel):
    status: Literal["DRAFT", "RUNNING", "PAUSED", "COMPLETED"]


class ExperimentAssignRequest(StrictBaseModel):
    subject_id: str = Field(..., min_length=1, max_length=150)
    record_exposure: bool = True


class ExperimentEventRequest(StrictBaseModel):
    subject_id: str = Field(..., min_length=1, max_length=150)
    variant_key: str | None = Field(default=None, max_length=50)
    event_type: Literal["EXPOSURE", "CONVERSION"] = "CONVERSION"
    metric_value: float = Field(default=1.0, ge=0.0, le=1_000_000.0)


class ExperimentResponse(ResponseBaseModel):
    id: str
    tenant_id: str
    experiment_key: str
    name: str
    hypothesis: str
    status: str
    variants: list[dict[str, Any]]
    primary_metric: str
    started_at: str | None = None
    ended_at: str | None = None
    created_by: str
    created_at: str | None = None
    updated_at: str | None = None


class ExperimentAssignResponse(ResponseBaseModel):
    experiment_key: str
    status: str
    variant_key: str
    subject_hash: str
    bucket: int
    exposure_event_id: str | None = None


class ExperimentEventResponse(ResponseBaseModel):
    event_id: str
    experiment_key: str
    variant_key: str
    event_type: str


class ExperimentVariantStatsResponse(ResponseBaseModel):
    variant_key: str
    is_control: bool
    exposures: int
    conversions: int
    conversion_rate: float
    uplift_pct: float
    z_score: float
    p_value: float
    is_significant: bool


class ExperimentResultsResponse(ResponseBaseModel):
    experiment_key: str
    status: str
    primary_metric: str
    control_variant: str
    winning_variant: str | None = None
    total_exposures: int
    total_conversions: int
    variants: list[ExperimentVariantStatsResponse]


# ── Subscriptions & Billing ────────────────────────────────────────────────────


class SubscriptionPlanResponse(ResponseBaseModel):
    code: str
    name: str
    description: str
    monthly_price_usd: str
    annual_price_usd: str
    monthly_tx_quota: int
    monthly_api_quota: int
    max_seats: int
    max_storage_bytes: int
    max_webhooks: int
    max_api_keys: int
    overage_per_1k_tx_usd: str
    features: dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True


class TenantSubscriptionResponse(ResponseBaseModel):
    id: str
    tenant_id: str
    plan_code: str
    plan_name: str
    status: str
    billing_cycle: str
    provider: str
    external_subscription_id: str | None = None
    seat_limit: int
    monthly_price_usd: str
    annual_price_usd: str
    monthly_tx_quota: int
    monthly_api_quota: int
    max_seats: int
    max_storage_bytes: int
    max_webhooks: int
    max_api_keys: int
    overage_per_1k_tx_usd: str
    features: dict[str, Any] = Field(default_factory=dict)
    current_period_start: str | None = None
    current_period_end: str | None = None
    trial_ends_at: str | None = None
    cancel_at_period_end: bool = False
    created_at: str | None = None
    updated_at: str | None = None


class SubscriptionUpdateRequest(StrictBaseModel):
    plan_code: Literal["STARTER", "GROWTH", "ENTERPRISE", "SOVEREIGN"]
    billing_cycle: Literal["MONTHLY", "ANNUAL"] = "MONTHLY"
    seat_limit: int | None = Field(default=None, ge=1, le=5000)
    cancel_at_period_end: bool | None = None


class SubscriptionProrationRequest(StrictBaseModel):
    target_plan_code: Literal["STARTER", "GROWTH", "ENTERPRISE", "SOVEREIGN"]
    billing_cycle: Literal["MONTHLY", "ANNUAL"] = "MONTHLY"
    remaining_days: int = Field(default=15, ge=0, le=365)
    total_days: int = Field(default=30, ge=1, le=365)

    @model_validator(mode="after")
    def _validate_days_bounds(self) -> SubscriptionProrationRequest:
        if self.remaining_days > self.total_days:
            raise ValueError("remaining_days cannot exceed total_days.")
        return self


class SubscriptionProrationResponse(ResponseBaseModel):
    from_plan: str
    to_plan: str
    billing_cycle: str
    remaining_days: int
    total_days: int
    unused_credit_usd: str
    prorated_charge_usd: str
    net_immediate_due_usd: str
    direction: str


class InvoiceGenerateRequest(StrictBaseModel):
    tax_rate_pct: float = Field(default=0.0, ge=0.0, le=40.0)


class InvoicePayRequest(StrictBaseModel):
    payment_reference: str = Field(default="WIRE-SETTLEMENT", min_length=2, max_length=120)


class InvoiceResponse(ResponseBaseModel):
    id: str
    tenant_id: str
    invoice_number: str
    subscription_id: str | None = None
    plan_code: str
    period_start: str | None = None
    period_end: str | None = None
    currency: str
    subtotal_usd: str
    overage_usd: str
    tax_usd: str
    total_usd: str
    status: str
    line_items: list[dict[str, Any]] = Field(default_factory=list)
    provider: str
    external_invoice_id: str | None = None
    issued_at: str | None = None
    due_at: str | None = None
    paid_at: str | None = None
    created_at: str | None = None


# ── Usage & API Quotas ─────────────────────────────────────────────────────────


class QuotaMetricResponse(ResponseBaseModel):
    used: int
    limit: int
    remaining: int
    utilization_pct: float
    status: str


class TenantQuotasResponse(ResponseBaseModel):
    tenant_id: str
    plan_code: str
    period_month: str
    reset_epoch: int
    enforcement_enabled: bool
    warning_metrics: list[str] = Field(default_factory=list)
    breached_metrics: list[str] = Field(default_factory=list)
    metrics: dict[str, QuotaMetricResponse]


class QuotaUsageRecordRequest(StrictBaseModel):
    transactions_delta: int = Field(default=0, ge=0, le=10_000_000)
    api_calls_delta: int = Field(default=0, ge=0, le=10_000_000)
    storage_bytes_delta: int = Field(default=0, ge=0, le=10_000_000_000)


# ── Sandboxed Plugins ──────────────────────────────────────────────────────────


class PluginConfigUpdateRequest(StrictBaseModel):
    enabled: bool
    config: dict[str, Any] = Field(default_factory=dict)


class PluginTestRequest(StrictBaseModel):
    hook: Literal["on_transaction_pre_score", "on_alert_created", "on_case_closed", "on_sar_drafted"]
    payload: dict[str, Any] = Field(default_factory=dict)
    config_override: dict[str, Any] | None = None


class PluginCatalogItemResponse(ResponseBaseModel):
    plugin_key: str
    name: str
    version: str
    description: str
    supported_hooks: list[str]
    default_config: dict[str, Any]
    enabled: bool
    config: dict[str, Any]
    execution_count: int = 0
    error_count: int = 0
    last_executed_at: str | None = None


class PluginExecutionResponse(ResponseBaseModel):
    plugin_key: str
    hook: str
    status: str
    output: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    duration_ms: float


# ── Unified Admin Dashboard Overview ───────────────────────────────────────────


class EnterpriseAdminOverviewResponse(ResponseBaseModel):
    tenant: dict[str, Any]
    counts: dict[str, int]
    billing_summary: dict[str, str]
    subscription: TenantSubscriptionResponse
    quotas: TenantQuotasResponse
    recent_audit_events: list[dict[str, Any]]
