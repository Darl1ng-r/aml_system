"""
Typed Pydantic v2 Response Models
=================================
Explicit response models for security-sensitive API endpoints so FastAPI automatically
validates output shapes and strips any undeclared/internal fields (preventing accidental
leaks of `hashed_password`, `hashed_secret`, `signing_secret_enc`, `mfa_secret_enc`, etc.).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class ResponseBaseModel(BaseModel):
    """Response model that strictly strips any undeclared extra fields during serialization."""

    model_config = ConfigDict(extra="ignore")


# ── API Keys (M2M) ────────────────────────────────────────────────────────────


class APIKeyScopesResponse(ResponseBaseModel):
    allowed_scopes: list[str]


class APIKeySummaryResponse(ResponseBaseModel):
    id: str
    tenant_id: str
    name: str
    key_prefix: str
    scopes: list[str]
    is_active: bool
    require_signing: bool = False
    created_by: str | None = None
    created_at: str
    expires_at: str | None = None
    last_used_at: str | None = None
    revoked_at: str | None = None


class APIKeyCreateResponse(ResponseBaseModel):
    id: str
    tenant_id: str
    name: str
    key_prefix: str
    scopes: list[str]
    is_active: bool
    require_signing: bool = False
    created_at: str
    expires_at: str | None = None
    api_key: str
    signing_secret: str | None = None
    rotated_from_id: str | None = None
    warning: str


class APIKeyListResponse(ResponseBaseModel):
    items: list[APIKeySummaryResponse]
    total: int


class APIKeyRevokeResponse(ResponseBaseModel):
    status: str
    id: str
    name: str
    key_prefix: str
    scopes: list[str]
    revoked_at: str | None = None


# ── Webhooks ──────────────────────────────────────────────────────────────────


class WebhookSummaryResponse(ResponseBaseModel):
    id: str
    name: str
    url: str
    subscribed_events: list[str]
    enabled: bool
    created_by: str
    created_at: str | None = None
    has_active_rotation_grace: bool = False
    previous_secret_expires_at: str | None = None


class WebhookCreateResponse(ResponseBaseModel):
    id: str
    name: str
    url: str
    subscribed_events: list[str]
    enabled: bool
    signing_secret: str
    warning: str


class WebhookDeleteResponse(ResponseBaseModel):
    status: str
    id: str


class WebhookRotateSecretResponse(ResponseBaseModel):
    id: str
    signing_secret: str
    previous_secret_expires_at: str
    grace_period_hours: int
    warning: str


class WebhookDeliveryResponse(ResponseBaseModel):
    id: str
    event_type: str
    status: str
    http_status: int | None = None
    attempts: int | None = None
    last_error: str | None = None
    delivered_at: str | None = None
    created_at: str | None = None


class WebhookTestResponse(ResponseBaseModel):
    delivered: bool
    http_status: int | None = None
    error: str | None = None
    target_url: str


class WebhookDeliveryReplayResponse(ResponseBaseModel):
    delivery_id: str
    webhook_id: str
    event_type: str
    replayed: bool
    delivered: bool
    http_status: int | None = None
    attempts: int
    error: str | None = None
    target_url: str


# ── Auth & Identity ───────────────────────────────────────────────────────────


class UserListItemResponse(ResponseBaseModel):
    id: str
    username: str
    role: str
    tenant_id: str | None = None
    mfa_enabled: bool = False
    created_at: str = ""


class UserSessionItemResponse(ResponseBaseModel):
    session_id: str
    device_name: str
    ip_address: str | None = None
    auth_method: str | None = None
    auth_time: str | None = None
    last_active_at: str | None = None
    expires_at: str | None = None
    is_current: bool = False


class UserSessionListResponse(ResponseBaseModel):
    sessions: list[UserSessionItemResponse]
    total: int


# ── Cases, Accounts & Jobs ────────────────────────────────────────────────────


class CaseNoteResponse(ResponseBaseModel):
    note_id: str
    message: str


class CaseUpdateResponse(ResponseBaseModel):
    case_id: str
    status: str
    etag: str
    message: str


class CaseReassignResponse(ResponseBaseModel):
    case_id: str
    assigned_to: str
    assigned_username: str
    reason: str
    message: str


class AccountFreezeResponse(ResponseBaseModel):
    account_id: str
    status: str
    frozen_reason: str | None = None
    freezing_order_ref: str | None = None
    message: str


class AsyncJobEnqueueResponse(ResponseBaseModel):
    job_id: str
    job_type: str
    status: str
    topic: str
    deduplicated: bool
    status_url: str


class AsyncJobDetailResponse(ResponseBaseModel):
    job_id: str
    tenant_id: str | None = None
    job_type: str
    status: str
    requested_by: str | None = None
    requested_role: str | None = None
    payload: dict[str, Any] | None = None
    result_summary: dict[str, Any] | None = None
    artifact_filename: str | None = None
    error_message: str | None = None
    attempts: int | None = None
    created_at: str | None = None
    updated_at: str | None = None
    completed_at: str | None = None
    download_url: str | None = None


class AsyncJobListResponse(ResponseBaseModel):
    items: list[dict[str, Any]]
    next_cursor: str | None = None
    has_more: bool
