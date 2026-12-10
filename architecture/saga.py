"""
Durable Orchestrated Saga Engine & Compensating Transactions (Section 16)
=========================================================================
Executes multi-step distributed compliance workflows across PostgreSQL,
Event Store, Outbox Webhooks, and Case Management without distributed 2PC:
  - Persists every forward step transition to `SagaStorePort` (`saga_executions`)
  - On any downstream step failure, automatically executes **reverse-order
    compensating transactions** for every completed step and records the full
    compensation journal (`COMPENSATING` -> `COMPENSATED` or `FAILED`).
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from architecture.ports import (
    ClockPort,
    EventPublisherPort,
    EventStorePort,
    SagaAlreadyExistsError,
    SagaStorePort,
)
from domain.aggregates import ComplianceCaseAggregate
from domain.events import make_account_frozen_event, make_account_unfrozen_event
from observability.prometheus import record_saga_execution

logger = logging.getLogger("aml.architecture.saga")


@dataclass
class SagaContext:
    """Mutable shared state passed through forward steps and reverse compensations."""

    saga_id: str
    tenant_id: str
    actor_id: str
    payload: dict[str, Any]
    step_outputs: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass(frozen=True)
class SagaStep:
    """Single atomic forward action paired with its idempotent compensating rollback."""

    name: str
    execute: Callable[[SagaContext], Awaitable[dict[str, Any]]]
    compensate: Callable[[SagaContext], Awaitable[dict[str, Any] | None]] | None = None


class SagaOrchestrator:
    """Generic durable Saga Orchestrator with reverse-order automatic compensation."""

    def __init__(self, *, saga_store: SagaStorePort) -> None:
        self._saga_store = saga_store

    async def run(
        self,
        *,
        saga_name: str,
        tenant_id: str,
        actor_id: str,
        payload: dict[str, Any],
        steps: Sequence[SagaStep],
        correlation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        norm_idem = idempotency_key.strip()[:255] if isinstance(idempotency_key, str) and idempotency_key.strip() else None
        if norm_idem is not None:
            existing = await self._saga_store.get_saga_by_idempotency_key(
                tenant_id=tenant_id,
                idempotency_key=norm_idem,
            )
            if existing is not None:
                if existing.get("saga_name") != saga_name:
                    raise ValueError(
                        f"Idempotency key '{norm_idem}' is already bound to saga '{existing.get('saga_name')}'."
                    )
                return existing

        try:
            saga_rec = await self._saga_store.create_saga(
                tenant_id=tenant_id,
                saga_name=saga_name,
                payload=payload,
                correlation_id=correlation_id,
                idempotency_key=norm_idem,
            )
        except SagaAlreadyExistsError as dup:
            existing = dup.existing_saga
            if existing.get("saga_name") != saga_name:
                raise ValueError(
                    f"Idempotency key '{norm_idem}' is already bound to saga '{existing.get('saga_name')}'."
                ) from dup
            return existing

        ctx = SagaContext(
            saga_id=saga_rec["saga_id"],
            tenant_id=str(tenant_id),
            actor_id=str(actor_id),
            payload=dict(payload),
        )

        completed: list[SagaStep] = []
        completed_names: list[str] = []

        for step in steps:
            await self._saga_store.update_saga_state(
                tenant_id=tenant_id,
                saga_id=ctx.saga_id,
                status="RUNNING",
                current_step=step.name,
                completed_steps=completed_names,
            )
            try:
                out = await step.execute(ctx)
                ctx.step_outputs[step.name] = dict(out or {})
                completed.append(step)
                completed_names.append(step.name)
            except Exception as step_exc:  # noqa: BLE001
                err_msg = f"Step '{step.name}' failed: {step_exc}"
                logger.warning("Saga '%s' (%s) failed at '%s'; compensating %d completed step(s).", saga_name, ctx.saga_id, step.name, len(completed))
                await self._saga_store.update_saga_state(
                    tenant_id=tenant_id,
                    saga_id=ctx.saga_id,
                    status="COMPENSATING",
                    current_step=step.name,
                    completed_steps=completed_names,
                    error_message=err_msg,
                )
                compensated_names: list[str] = []
                comp_errors: list[str] = []
                for done_step in reversed(completed):
                    if done_step.compensate is None:
                        continue
                    try:
                        await done_step.compensate(ctx)
                        compensated_names.append(done_step.name)
                    except Exception as comp_exc:  # noqa: BLE001
                        logger.error(
                            "Compensation failed for step '%s' in saga '%s': %s",
                            done_step.name,
                            ctx.saga_id,
                            comp_exc,
                        )
                        comp_errors.append(f"{done_step.name}: {comp_exc}")

                final_status = "COMPENSATED" if not comp_errors else "FAILED"
                full_err = err_msg if not comp_errors else f"{err_msg}; compensation errors: {'; '.join(comp_errors)}"
                final_rec = await self._saga_store.update_saga_state(
                    tenant_id=tenant_id,
                    saga_id=ctx.saga_id,
                    status=final_status,
                    current_step=step.name,
                    completed_steps=completed_names,
                    compensated_steps=compensated_names,
                    result={"step_outputs": ctx.step_outputs},
                    error_message=full_err,
                    is_terminal=True,
                )
                record_saga_execution(saga_name, final_status)
                return final_rec

        final_rec = await self._saga_store.update_saga_state(
            tenant_id=tenant_id,
            saga_id=ctx.saga_id,
            status="COMPLETED",
            current_step=completed_names[-1] if completed_names else None,
            completed_steps=completed_names,
            compensated_steps=[],
            result={"step_outputs": ctx.step_outputs},
            is_terminal=True,
        )
        record_saga_execution(saga_name, "COMPLETED")
        return final_rec


def build_high_risk_account_freeze_saga_steps(
    *,
    event_store: EventStorePort,
    event_publisher: EventPublisherPort,
    clock: ClockPort,
    simulate_failure_step: str | None = None,
) -> list[SagaStep]:
    """
    Production Compliance Workflow Saga (`HIGH_RISK_ACCOUNT_FREEZE`):
      1. `validate_freeze_policy`         — validates account & freeze justification
      2. `emit_account_frozen_event`      — appends `ACCOUNT_FROZEN` (compensate: `ACCOUNT_UNFROZEN`)
      3. `dispatch_core_banking_webhook`  — publishes freeze event to Event Bus / Outbox
      4. `open_regulatory_escalation_case`— opens event-sourced `ComplianceCaseAggregate`
                                            (compensate: closes escalated case as rolled back)
    """
    fail_target = (simulate_failure_step or "").strip()

    async def _step_validate(ctx: SagaContext) -> dict[str, Any]:
        if fail_target == "validate_freeze_policy":
            raise RuntimeError("Simulated freeze policy validation failure")
        account_id = str(ctx.payload.get("account_id") or "").strip()
        reason = str(ctx.payload.get("reason") or "").strip()
        if not account_id or not reason:
            raise ValueError("account_id and reason are required for HighRiskAccountFreezeSaga.")
        return {"validated": True, "account_id": account_id, "previous_status": str(ctx.payload.get("previous_status") or "ACTIVE")}

    async def _step_freeze_event(ctx: SagaContext) -> dict[str, Any]:
        if fail_target == "emit_account_frozen_event":
            raise RuntimeError("Simulated account freeze persistence failure")
        account_id = str(ctx.payload["account_id"])
        existing = await event_store.load_events(
            tenant_id=ctx.tenant_id,
            aggregate_type="ACCOUNT",
            aggregate_id=account_id,
        )
        cur_ver = existing[-1].version if existing else 0
        ev = make_account_frozen_event(
            account_id=account_id,
            tenant_id=ctx.tenant_id,
            version=cur_ver + 1,
            actor_id=ctx.actor_id,
            reason=str(ctx.payload["reason"]),
            previous_status=str(ctx.payload.get("previous_status") or "ACTIVE"),
            occurred_at=clock.now_utc(),
        )
        await event_store.append_events(
            tenant_id=ctx.tenant_id,
            aggregate_type="ACCOUNT",
            aggregate_id=account_id,
            events=[ev],
            expected_version=cur_ver,
            publish_to_outbox=True,
        )
        return {"event_id": ev.event_id, "version": ev.version}

    async def _comp_unfreeze_event(ctx: SagaContext) -> dict[str, Any]:
        account_id = str(ctx.payload["account_id"])
        existing = await event_store.load_events(
            tenant_id=ctx.tenant_id,
            aggregate_type="ACCOUNT",
            aggregate_id=account_id,
        )
        cur_ver = existing[-1].version if existing else 0
        unfreeze_ev = make_account_unfrozen_event(
            account_id=account_id,
            tenant_id=ctx.tenant_id,
            version=cur_ver + 1,
            actor_id=ctx.actor_id,
            reason=f"Saga compensation rollback (saga_id={ctx.saga_id})",
            restored_status=str(ctx.payload.get("previous_status") or "ACTIVE"),
            occurred_at=clock.now_utc(),
        )
        await event_store.append_events(
            tenant_id=ctx.tenant_id,
            aggregate_type="ACCOUNT",
            aggregate_id=account_id,
            events=[unfreeze_ev],
            expected_version=cur_ver,
            publish_to_outbox=True,
        )
        await event_publisher.publish(unfreeze_ev)
        return {"compensated_event_id": unfreeze_ev.event_id, "version": unfreeze_ev.version}

    async def _step_dispatch_webhook(ctx: SagaContext) -> dict[str, Any]:
        if fail_target == "dispatch_core_banking_webhook":
            raise RuntimeError("Simulated core-banking webhook rail failure")
        account_id = str(ctx.payload["account_id"])
        freeze_info = ctx.step_outputs.get("emit_account_frozen_event") or {}
        ev = make_account_frozen_event(
            account_id=account_id,
            tenant_id=ctx.tenant_id,
            version=int(freeze_info.get("version") or 1),
            actor_id=ctx.actor_id,
            reason=str(ctx.payload["reason"]),
            occurred_at=clock.now_utc(),
        )
        pub = await event_publisher.publish(ev)
        return {"dispatched": True, "subscribers_notified": pub.get("subscribers_notified", 0)}

    async def _comp_dispatch_webhook(ctx: SagaContext) -> dict[str, Any]:
        return {"compensation_notice": f"Core-banking unfreeze advisory emitted for {ctx.payload['account_id']}"}

    async def _step_open_case(ctx: SagaContext) -> dict[str, Any]:
        if fail_target == "open_regulatory_escalation_case":
            raise RuntimeError("Simulated downstream compliance case management outage")
        case_id = str(ctx.payload.get("escalation_case_id") or f"freeze-case-{ctx.saga_id[:8]}")
        agg = ComplianceCaseAggregate(aggregate_id=case_id, tenant_id=ctx.tenant_id)
        ev = agg.open_case(
            actor_id=ctx.actor_id,
            title=f"Regulatory Freeze Escalation — Account {ctx.payload['account_id']}",
            priority="CRITICAL",
            occurred_at=clock.now_utc(),
        )
        await event_store.append_events(
            tenant_id=ctx.tenant_id,
            aggregate_type=ComplianceCaseAggregate.aggregate_type,
            aggregate_id=case_id,
            events=[ev],
            expected_version=0,
            publish_to_outbox=True,
        )
        return {"case_id": case_id, "case_event_id": ev.event_id}

    async def _comp_close_case(ctx: SagaContext) -> dict[str, Any]:
        case_out = ctx.step_outputs.get("open_regulatory_escalation_case") or {}
        case_id = case_out.get("case_id")
        if not case_id:
            return {"skipped": True}
        existing = await event_store.load_events(
            tenant_id=ctx.tenant_id,
            aggregate_type=ComplianceCaseAggregate.aggregate_type,
            aggregate_id=case_id,
        )
        agg = ComplianceCaseAggregate.rehydrate(
            aggregate_id=case_id,
            tenant_id=ctx.tenant_id,
            events=existing,
        )
        ev = agg.close_case(
            actor_id=ctx.actor_id,
            disposition="FALSE_POSITIVE",
            rationale=f"Compensating rollback of saga {ctx.saga_id}",
            occurred_at=clock.now_utc(),
        )
        await event_store.append_events(
            tenant_id=ctx.tenant_id,
            aggregate_type=ComplianceCaseAggregate.aggregate_type,
            aggregate_id=case_id,
            events=[ev],
            expected_version=len(existing),
            publish_to_outbox=True,
        )
        return {"closed_case_id": case_id}

    return [
        SagaStep(name="validate_freeze_policy", execute=_step_validate),
        SagaStep(name="emit_account_frozen_event", execute=_step_freeze_event, compensate=_comp_unfreeze_event),
        SagaStep(name="dispatch_core_banking_webhook", execute=_step_dispatch_webhook, compensate=_comp_dispatch_webhook),
        SagaStep(name="open_regulatory_escalation_case", execute=_step_open_case, compensate=_comp_close_case),
    ]
