"""
Architecture, Event Sourcing & Saga API Schemas (Section 16)
============================================================
Strict request DTOs (`extra="forbid"`) and explicit response schemas.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from schemas.base import StrictBaseModel
from schemas.responses import ResponseBaseModel


class CaseDomainEventRequest(StrictBaseModel):
    event_type: Literal[
        "CASE_OPENED",
        "CASE_ASSIGNED",
        "CASE_EVIDENCE_ATTACHED",
        "CASE_ESCALATED",
        "CASE_SAR_LINKED",
        "CASE_CLOSED",
    ]
    payload: dict[str, Any] = Field(default_factory=dict)
    expected_version: int | None = Field(default=None, ge=0, le=100_000)


class DomainEventResponse(ResponseBaseModel):
    event_id: str
    event_type: str
    aggregate_type: str
    aggregate_id: str
    tenant_id: str
    version: int
    actor_id: str
    payload: dict[str, Any] = Field(default_factory=dict)
    occurred_at: str
    schema_version: str = "1.0"
    metadata: dict[str, Any] = Field(default_factory=dict)


class CaseProjectedStateResponse(ResponseBaseModel):
    case_id: str
    tenant_id: str
    version: int
    status: str | None = None
    title: str = ""
    priority: str = "MEDIUM"
    assigned_to: str | None = None
    linked_alert_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    sar_draft_ids: list[str] = Field(default_factory=list)
    escalation_reason: str | None = None
    closure_disposition: str | None = None
    opened_at: str | None = None
    closed_at: str | None = None
    last_updated_at: str | None = None
    event_count: int = 0


class CaseEventAppendResponse(ResponseBaseModel):
    event: DomainEventResponse
    projected_state: CaseProjectedStateResponse
    snapshot_saved: bool


class CaseReplayResponse(ResponseBaseModel):
    case_id: str
    tenant_id: str
    as_of: str | None = None
    used_snapshot_version: int | None = None
    projected_state: CaseProjectedStateResponse
    events: list[DomainEventResponse] = Field(default_factory=list)


class AccountFreezeSagaRequest(StrictBaseModel):
    account_id: str = Field(..., min_length=2, max_length=128)
    reason: str = Field(..., min_length=3, max_length=400)
    previous_status: str = Field(default="ACTIVE", max_length=30)
    escalation_case_id: str | None = Field(default=None, max_length=128)
    simulate_failure_step: Literal[
        "validate_freeze_policy",
        "emit_account_frozen_event",
        "dispatch_core_banking_webhook",
        "open_regulatory_escalation_case",
    ] | None = None


class SagaExecutionResponse(ResponseBaseModel):
    saga_id: str
    tenant_id: str
    saga_name: str
    correlation_id: str | None = None
    idempotency_key: str | None = None
    status: str
    current_step: str | None = None
    completed_steps: list[str] = Field(default_factory=list)
    compensated_steps: list[str] = Field(default_factory=list)
    payload: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    updated_at: str | None = None


class BoundedContextDescriptor(ResponseBaseModel):
    name: str
    deployment_unit: str
    aggregates: list[str]
    anti_corruption_layers: list[str] = Field(default_factory=list)


class ArchitectureBlueprintResponse(ResponseBaseModel):
    architecture_style: str
    deployment_topology: dict[str, Any]
    hexagonal_bindings: dict[str, str]
    bounded_contexts: list[BoundedContextDescriptor]
    clean_architecture_fitness: dict[str, Any]
