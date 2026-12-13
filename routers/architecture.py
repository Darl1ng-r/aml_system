"""
Architecture Introspection, Event Sourcing Replay & Saga Router (Section 16)
============================================================================
Thin HTTP controller powered strictly by Dependency Injection (`Depends(get_container)`),
CQRS (`CommandBus` / `QueryBus`), Event Sourcing (`ComplianceCaseAggregate`),
and Durable Saga Orchestration (`SagaOrchestrator`).

Architectural Invariants:
  - ZERO raw SQL and ZERO direct DB connections in this file.
  - All requests validated via `StrictBaseModel`; all outputs constrained via
    explicit `response_model`.
  - Failure-step simulation in Saga endpoints is blocked fail-closed in
    hardened/production environments.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from typing import Any, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from architecture.container import ApplicationContainer, get_container
from architecture.cqrs import (
    ListSagasQuery,
    RecordCaseEventCommand,
    ReplayCaseStateQuery,
)
from architecture.fitness import run_all_architecture_fitness_checks
from architecture.saga import build_high_risk_account_freeze_saga_steps
from config import settings
from domain.events import DomainInvariantError, OptimisticConcurrencyError
from domain.state_machine import CorruptedDomainStateError, DomainStateTransitionError
from schemas.architecture import (
    AccountFreezeSagaRequest,
    ArchitectureBlueprintResponse,
    CaseDomainEventRequest,
    CaseEventAppendResponse,
    CaseReplayResponse,
    SagaExecutionResponse,
)
from services.abac import RequireStepUpAuth
from services.auth import PermissionChecker, RoleChecker, enforce_tenant_data_scope
from services.idempotency import run_idempotent_operation
from services.rate_limiter import RateLimiter

router = APIRouter(prefix="/api/v1/architecture", tags=["Architecture, Event Sourcing & Sagas"])
_DEFAULT_REQUEST: Request = cast(Request, None)

_FITNESS_CACHE_TTL_SECONDS = 60.0
_fitness_cache_lock = asyncio.Lock()
_fitness_cache: tuple[float, dict[str, Any]] | None = None


async def _get_cached_fitness_checks() -> dict[str, Any]:
    """Runs AST Clean Architecture fitness checks off the event loop with a 60s TTL cache."""
    global _fitness_cache
    now = time.monotonic()
    if _fitness_cache is not None and (now - _fitness_cache[0]) < _FITNESS_CACHE_TTL_SECONDS:
        return _fitness_cache[1]
    async with _fitness_cache_lock:
        now = time.monotonic()
        if _fitness_cache is not None and (now - _fitness_cache[0]) < _FITNESS_CACHE_TTL_SECONDS:
            return _fitness_cache[1]
        result = await asyncio.to_thread(run_all_architecture_fitness_checks)
        _fitness_cache = (time.monotonic(), result)
        return result

_BOUNDED_CONTEXTS = [
    {
        "name": "TransactionMonitoringContext",
        "deployment_unit": "Core Modular Monolith + scoring_worker",
        "aggregates": ["Transaction", "Alert", "CTRDecision"],
        "anti_corruption_layers": ["services/iso20022.py", "services/fx_rates.py"],
    },
    {
        "name": "ComplianceCaseContext",
        "deployment_unit": "Core Modular Monolith",
        "aggregates": ["ComplianceCaseAggregate", "ExternalRFI", "QAReview"],
        "anti_corruption_layers": ["services/evidence_storage.py"],
    },
    {
        "name": "RegulatoryFilingContext",
        "deployment_unit": "Core Modular Monolith + job_worker",
        "aggregates": ["SARDraft", "STRBatch", "CTRFiling"],
        "anti_corruption_layers": ["services/fincen_efiling.py", "services/goaml.py"],
    },
    {
        "name": "IdentityAccessContext",
        "deployment_unit": "Extracted IAM Microservice (services/iam/app.py behind Envoy)",
        "aggregates": ["User", "RefreshSession", "APIKey", "SSOProvider"],
        "anti_corruption_layers": ["services/sso.py", "services/iam/client.py"],
    },
    {
        "name": "EnterpriseControlPlaneContext",
        "deployment_unit": "Core Modular Monolith + outbox_relay",
        "aggregates": ["Organization", "Tenant", "Subscription", "BillingInvoice", "FeatureFlag"],
        "anti_corruption_layers": ["services/billing.py", "services/plugins.py"],
    },
]


@router.get("/blueprint", response_model=ArchitectureBlueprintResponse)
async def get_architecture_blueprint(
    container: ApplicationContainer = Depends(get_container),
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    enforce_tenant_data_scope(current_user)
    fitness = await _get_cached_fitness_checks()
    return {
        "architecture_style": "Modular Monolith Core + Strangler-Fig IAM Microservice + Event-Driven Workers",
        "deployment_topology": {
            "core_api": "main.py (Bounded-Context Modular Monolith)",
            "extracted_microservices": ["services/iam/app.py (Standalone IAM behind Envoy)"],
            "event_workers": [
                "workers/scoring_worker.py",
                "workers/outbox_relay.py",
                "workers/job_worker.py",
                "scripts/sync_worker.py",
            ],
            "patterns_active": [
                "SOLID",
                "Clean Architecture",
                "DDD",
                "CQRS",
                "Event Sourcing",
                "Saga Pattern",
                "Outbox Pattern",
                "Repository Pattern",
                "Dependency Injection",
                "Hexagonal Architecture",
                "Modular Monolith + Strangler Fig",
                "Event-Driven Architecture",
            ],
        },
        "hexagonal_bindings": container.describe_bindings(),
        "bounded_contexts": _BOUNDED_CONTEXTS,
        "clean_architecture_fitness": {
            "passed": fitness["passed"],
            "total_violations": fitness["total_violations"],
            "rings_checked": len(fitness["checks"]),
        },
    }


@router.post(
    "/cases/{case_id}/events",
    status_code=status.HTTP_201_CREATED,
    response_model=CaseEventAppendResponse,
)
async def append_case_domain_event(
    case_id: str,
    payload: CaseDomainEventRequest,
    request: Request = _DEFAULT_REQUEST,
    container: ApplicationContainer = Depends(get_container),
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "ANALYST"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    clean_case_id = case_id.strip()
    if not clean_case_id or len(clean_case_id) > 128:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="case_id must be between 1 and 128 characters.",
        )

    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=clean_case_id,
    )

    async def _exec():
        cmd = RecordCaseEventCommand(
            tenant_id=str(tenant_id),
            actor_id=str(current_user.get("id") or current_user.get("username") or "unknown"),
            actor_role=str(current_user.get("role") or "ANALYST"),
            case_id=clean_case_id,
            event_type=payload.event_type,
            payload=payload.payload,
            expected_version=payload.expected_version,
        )
        try:
            return await container.command_bus.dispatch(cmd)
        except OptimisticConcurrencyError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except CorruptedDomainStateError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except (DomainInvariantError, DomainStateTransitionError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope=f"arch:case-event:{case_id}",
        body=payload.model_dump(mode="json"),
        handler=_exec,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
    )


@router.get("/cases/{case_id}/replay", response_model=CaseReplayResponse)
async def replay_case_aggregate(
    case_id: str,
    as_of: str | None = Query(default=None, description="Optional ISO-8601 UTC timestamp for point-in-time replay"),
    include_events: bool = Query(default=True),
    container: ApplicationContainer = Depends(get_container),
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "ANALYST", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    clean_case_id = case_id.strip()
    if not clean_case_id or len(clean_case_id) > 128:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="case_id must be between 1 and 128 characters.",
        )
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=clean_case_id,
    )
    parsed_as_of: datetime | None = None
    if as_of:
        try:
            parsed_as_of = datetime.fromisoformat(as_of)
            if parsed_as_of.tzinfo is None:
                parsed_as_of = parsed_as_of.replace(tzinfo=UTC)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid ISO-8601 'as_of' timestamp.") from exc

    query = ReplayCaseStateQuery(
        tenant_id=str(tenant_id),
        case_id=case_id.strip(),
        as_of=parsed_as_of,
        include_events=include_events,
    )
    return await container.query_bus.dispatch(query)


def _is_hardened_env() -> bool:
    return bool(getattr(settings, "is_hardened", settings.is_production))


@router.post(
    "/sagas/account-freeze",
    status_code=status.HTTP_200_OK,
    response_model=SagaExecutionResponse,
)
async def run_account_freeze_saga(
    payload: AccountFreezeSagaRequest,
    request: Request = _DEFAULT_REQUEST,
    container: ApplicationContainer = Depends(get_container),
    current_user: dict = Depends(PermissionChecker("accounts:freeze")),
    _step_up: dict = Depends(RequireStepUpAuth(require_mfa=True)),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    if payload.simulate_failure_step and _is_hardened_env():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Saga failure-step simulation is disabled in hardened environments.",
        )

    steps = build_high_risk_account_freeze_saga_steps(
        event_store=container.event_store,
        event_publisher=container.event_publisher,
        clock=container.clock,
        simulate_failure_step=payload.simulate_failure_step,
    )
    raw_idem = request.headers.get("idempotency-key") if request is not None else None
    idem_key = raw_idem.strip() or None if isinstance(raw_idem, str) else None
    corr_id = request.headers.get("x-correlation-id") if request is not None else None

    try:
        return await container.saga_orchestrator.run(
            saga_name="HIGH_RISK_ACCOUNT_FREEZE",
            tenant_id=str(tenant_id),
            actor_id=str(current_user.get("id") or current_user.get("username") or "unknown"),
            payload={
                "account_id": payload.account_id,
                "reason": payload.reason,
                "previous_status": payload.previous_status,
                "escalation_case_id": payload.escalation_case_id,
            },
            steps=steps,
            correlation_id=corr_id,
            idempotency_key=idem_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("/sagas", response_model=list[SagaExecutionResponse])
async def list_saga_executions(
    limit: int = Query(default=50, ge=1, le=200),
    container: ApplicationContainer = Depends(get_container),
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "MLRO", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    return await container.query_bus.dispatch(ListSagasQuery(tenant_id=str(tenant_id), limit=limit))
