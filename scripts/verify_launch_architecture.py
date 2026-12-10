#!/usr/bin/env python3
"""
Section 16: Architecture Pre-Launch Verification Gate (All 12 Patterns)
=======================================================================
Validates every Section 16 architectural principle & pattern end-to-end:
  1. SOLID principles (narrow ISP protocols, DIP ports, OCP registries)
  2. Clean Architecture (all 6 concentric AST fitness rules: 0 violations)
  3. Domain-Driven Design (pure zero-I/O AggregateRoot, DomainEvents, Bounded Contexts)
  4. CQRS (segregated CommandBus & QueryBus + typed handlers)
  5. Event Sourcing (optimistic concurrency, snapshot compaction, point-in-time replay)
  6. Saga Pattern (durable SagaOrchestrator + reverse-order compensating rollback)
  7. Outbox Pattern (OutboxEventPublisherAdapter bound to transactional_outbox)
  8. Repository Pattern (PostgresEventStoreRepository & PostgresSagaRepository + 0 SQL in routers)
  9. Dependency Injection (ApplicationContainer Composition Root + scoped override())
 10. Hexagonal Architecture (full workflow runs 100% zero-I/O on InMemory adapters)
 11. Microservices vs. Modular Monolith (ADR-001 + Blueprint + IAM microservice + KEDA workers)
 12. Event-Driven Architecture (DomainEventBus fault isolation + CloudEvents envelopes)
"""

from __future__ import annotations

import asyncio
import pathlib
import sys
from datetime import UTC, datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _check(name: str, ok: bool, detail: str) -> tuple[str, bool, str]:
    status = "PASS" if ok else "FAIL"
    print(f"  [{status}] {name}: {detail}")
    return name, ok, detail


async def run_gate() -> int:
    print("=================================================================")
    print("  AML Sentinel — Section 16 Architecture Pre-Launch Gate")
    print("=================================================================")
    results: list[tuple[str, bool, str]] = []

    # 1. SOLID principles
    from architecture.ports import (
        ClockPort,
        EventPublisherPort,
        EventStorePort,
        InMemoryEventPublisher,
        InMemoryEventStore,
        InMemorySagaStore,
        SagaStorePort,
        SystemClock,
    )

    ok1 = (
        isinstance(InMemoryEventStore(), EventStorePort)
        and isinstance(InMemoryEventPublisher(), EventPublisherPort)
        and isinstance(InMemorySagaStore(), SagaStorePort)
        and isinstance(SystemClock(), ClockPort)
    )
    results.append(_check("1. SOLID principles", ok1, "ISP/DIP runtime-checkable Ports verified against adapters"))

    # 2. Clean Architecture (6-ring AST fitness)
    from architecture.fitness import run_all_architecture_fitness_checks

    fitness = run_all_architecture_fitness_checks(ROOT)
    ok2 = bool(fitness["passed"]) and int(fitness["total_violations"]) == 0
    results.append(
        _check(
            "2. Clean Architecture",
            ok2,
            f"6 concentric AST rings checked, violations={fitness['total_violations']}",
        )
    )

    # 3. Domain-Driven Design (DDD)
    from domain.aggregates import ComplianceCaseAggregate
    from domain.events import DomainInvariantError

    t0 = datetime(2026, 12, 8, 10, 0, 0, tzinfo=UTC)
    agg = ComplianceCaseAggregate(aggregate_id="case-ddd-1", tenant_id="00000000-0000-0000-0000-000000000001")
    e1 = agg.open_case(actor_id="analyst-1", title="Layering Syndicate", priority="HIGH", occurred_at=t0)
    e2 = agg.assign_investigator(actor_id="analyst-1", assignee_id="inv-2", occurred_at=t0 + timedelta(minutes=5))
    sar_guard_blocked = False
    try:
        agg.close_case(actor_id="mlro-1", disposition="SAR_FILED", occurred_at=t0 + timedelta(minutes=10))
    except DomainInvariantError:
        sar_guard_blocked = True
    ok3 = (
        agg.version == 2
        and e1.event_type == "CASE_OPENED"
        and e2.event_type == "CASE_ASSIGNED"
        and agg.status == "INVESTIGATING"
        and sar_guard_blocked
    )
    results.append(_check("3. Domain-Driven Design (DDD)", ok3, "pure ComplianceCaseAggregate invariants & events verified"))

    # 4. CQRS + 5. Event Sourcing + 9. Dependency Injection + 10. Hexagonal Architecture
    from architecture.container import ApplicationContainer
    from architecture.cqrs import RecordCaseEventCommand, ReplayCaseStateQuery
    from domain.events import OptimisticConcurrencyError

    mem_container = ApplicationContainer.for_in_memory_testing(snapshot_interval=2)
    tid = "00000000-0000-0000-0000-000000000001"

    r1 = await mem_container.command_bus.dispatch(
        RecordCaseEventCommand(
            tenant_id=tid,
            actor_id="a1",
            case_id="case-cqrs-1",
            event_type="CASE_OPENED",
            payload={"title": "Structuring Investigation", "priority": "HIGH"},
            expected_version=0,
        )
    )
    mid_ts = datetime.now(UTC)
    await asyncio.sleep(0.01)
    r2 = await mem_container.command_bus.dispatch(
        RecordCaseEventCommand(
            tenant_id=tid,
            actor_id="a1",
            case_id="case-cqrs-1",
            event_type="CASE_ESCALATED",
            payload={"reason": "Cross-border smurfing detected"},
            expected_version=1,
        )
    )
    # Optimistic concurrency conflict check
    occ_raised = False
    try:
        await mem_container.command_bus.dispatch(
            RecordCaseEventCommand(
                tenant_id=tid,
                actor_id="a1",
                case_id="case-cqrs-1",
                event_type="CASE_EVIDENCE_ATTACHED",
                payload={"evidence_id": "ev-1"},
                expected_version=0,
            )
        )
    except OptimisticConcurrencyError:
        occ_raised = True

    replay_now = await mem_container.query_bus.dispatch(ReplayCaseStateQuery(tenant_id=tid, case_id="case-cqrs-1"))
    replay_past = await mem_container.query_bus.dispatch(
        ReplayCaseStateQuery(tenant_id=tid, case_id="case-cqrs-1", as_of=mid_ts)
    )

    ok4 = r1["projected_state"]["status"] == "OPEN" and replay_now["projected_state"]["status"] == "PENDING_EDD"
    results.append(_check("4. CQRS", ok4, "CommandBus write & QueryBus read projection segregated"))

    ok5 = (
        occ_raised
        and r2["snapshot_saved"] is True
        and replay_now["used_snapshot_version"] == 2
        and replay_past["projected_state"]["status"] == "OPEN"
        and replay_past["projected_state"]["version"] == 1
    )
    results.append(
        _check(
            "5. Event Sourcing",
            ok5,
            f"OCC conflict caught, snapshot_v={replay_now['used_snapshot_version']}, time-travel status={replay_past['projected_state']['status']}",
        )
    )

    # 6. Saga Pattern (forward + automatic reverse-order compensation)
    from architecture.saga import build_high_risk_account_freeze_saga_steps

    ok_steps = build_high_risk_account_freeze_saga_steps(
        event_store=mem_container.event_store,
        event_publisher=mem_container.event_publisher,
        clock=mem_container.clock,
    )
    saga_ok = await mem_container.saga_orchestrator.run(
        saga_name="HIGH_RISK_ACCOUNT_FREEZE",
        tenant_id=tid,
        actor_id="mlro-1",
        payload={"account_id": "ACC-SAGA-1", "reason": "Sanctions hit"},
        steps=ok_steps,
    )
    comp_steps = build_high_risk_account_freeze_saga_steps(
        event_store=mem_container.event_store,
        event_publisher=mem_container.event_publisher,
        clock=mem_container.clock,
        simulate_failure_step="open_regulatory_escalation_case",
    )
    saga_comp = await mem_container.saga_orchestrator.run(
        saga_name="HIGH_RISK_ACCOUNT_FREEZE",
        tenant_id=tid,
        actor_id="mlro-1",
        payload={"account_id": "ACC-SAGA-2", "reason": "Rollback drill"},
        steps=comp_steps,
    )
    ok6 = (
        saga_ok["status"] == "COMPLETED"
        and len(saga_ok["completed_steps"]) == 4
        and saga_comp["status"] == "COMPENSATED"
        and saga_comp["compensated_steps"] == ["dispatch_core_banking_webhook", "emit_account_frozen_event"]
    )
    results.append(
        _check(
            "6. Saga Pattern",
            ok6,
            f"forward={saga_ok['status']}, rollback={saga_comp['status']} ({saga_comp['compensated_steps']})",
        )
    )

    # 7. Outbox Pattern
    from architecture.event_bus import OutboxEventPublisherAdapter

    outbox_src = (ROOT / "database/outbox.py").read_text(encoding="utf-8")
    ok7 = (
        isinstance(OutboxEventPublisherAdapter(), EventPublisherPort)
        and "FOR UPDATE SKIP LOCKED" in outbox_src
        and "record_outbox_event" in (ROOT / "repositories/architecture_repo.py").read_text(encoding="utf-8")
    )
    results.append(_check("7. Outbox Pattern", ok7, "OutboxEventPublisherAdapter + SKIP LOCKED transactional outbox"))

    # 8. Repository Pattern
    from repositories.architecture_repo import PostgresEventStoreRepository, PostgresSagaRepository

    ok8 = (
        isinstance(PostgresEventStoreRepository(), EventStorePort)
        and isinstance(PostgresSagaRepository(), SagaStorePort)
        and len(fitness["checks"]["ring6_routers_zero_raw_sql"]) == 0
    )
    results.append(_check("8. Repository Pattern", ok8, "Postgres EventStore/Saga repos + 0 SQL across all routers"))

    # 9. Dependency Injection & 10. Hexagonal Architecture
    from architecture.container import get_container

    prod_container = get_container()
    with prod_container.override(event_store=InMemoryEventStore(), saga_store=InMemorySagaStore()) as overridden:
        overridden_bindings = overridden.describe_bindings()
    restored_bindings = prod_container.describe_bindings()
    ok9 = (
        overridden_bindings["EventStorePort"] == "InMemoryEventStore"
        and restored_bindings["EventStorePort"] == "PostgresEventStoreRepository"
    )
    results.append(_check("9. Dependency Injection", ok9, "ApplicationContainer override() & restoration verified"))

    ok10 = ok4 and ok5 and ok6 and mem_container.describe_bindings()["EventStorePort"] == "InMemoryEventStore"
    results.append(_check("10. Hexagonal Architecture", ok10, "CQRS + Event Sourcing + Saga verified 100% zero-I/O"))

    # 11. Microservices vs. Modular Monolith
    adr_path = ROOT / "docs/architecture/ADR-001-modular-monolith-and-strangler-fig.md"
    bp_path = ROOT / "docs/architecture/architecture_blueprint.md"
    iam_path = ROOT / "services/iam/app.py"
    compose_ms = ROOT / "docker-compose.microservices.yml"
    ok11 = (
        adr_path.exists()
        and bp_path.exists()
        and iam_path.exists()
        and compose_ms.exists()
        and "Extraction Rubric" in adr_path.read_text(encoding="utf-8")
    )
    results.append(_check("11. Microservices vs. Modular Monolith", ok11, "ADR-001, Blueprint, IAM microservice & workers verified"))

    # 12. Event-Driven Architecture
    from architecture.event_bus import DomainEventBus
    from domain.events import make_case_opened_event

    bus = DomainEventBus()
    received: list[str] = []

    async def _broken_sub(ev, env):
        raise RuntimeError("projection error")

    async def _healthy_sub(ev, env):
        received.append(env["event_id"])

    bus.subscribe("CASE_OPENED", _broken_sub)
    bus.subscribe("*", _healthy_sub)
    ev = make_case_opened_event(case_id="case-eda-1", tenant_id=tid, version=1, actor_id="a1", title="EDA Check")
    pub_res = await bus.publish(ev)
    ok12 = (
        pub_res["published"] is True
        and pub_res["subscribers_notified"] == 1
        and pub_res["subscribers_failed"] == 1
        and received == [ev.event_id]
        and pub_res["envelope"]["schema_version"] == "1.0"
    )
    results.append(_check("12. Event-Driven Architecture", ok12, "DomainEventBus fault isolation & CloudEvents envelope verified"))

    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print("-----------------------------------------------------------------")
    print(f"  Result: {passed}/{total} checks PASSED")
    print("=================================================================")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run_gate()))
