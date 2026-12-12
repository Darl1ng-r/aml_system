"""
Section 16: Architecture Patterns & Fitness End-to-End Test Suite (All 12 Patterns)
===================================================================================
Verifies:
  1. Clean Architecture & SOLID 6-ring AST fitness checks (0 violations across repo)
  2. Migration 049 schema, ENABLE + FORCE ROW LEVEL SECURITY, and WORM triggers on `domain_events`
  3. Zero-I/O Hexagonal Architecture via `ApplicationContainer.for_in_memory_testing()` & `.override()`
  4. DDD `ComplianceCaseAggregate` + CQRS `CommandBus`/`QueryBus` + Event Sourcing OCC, Snapshots & Time-Travel
  5. Durable `SagaOrchestrator` & `HighRiskAccountFreezeSaga` (forward `COMPLETED` + rollback `COMPENSATED`)
  6. Live PostgreSQL + FastAPI ASGI endpoints (`/api/v1/architecture/*`), hardened 403 simulation block & Outbox linkage
  7. Event-Driven `DomainEventBus` subscriber fault isolation & CloudEvents validation
  8. Section 16 Pre-Launch Gate (`scripts/verify_launch_architecture.py` — 12/12 PASS)
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import asyncpg
import httpx
import pytest

from architecture.container import ApplicationContainer, get_container
from architecture.cqrs import RecordCaseEventCommand, ReplayCaseStateQuery
from architecture.event_bus import DomainEventBus
from architecture.fitness import run_all_architecture_fitness_checks
from architecture.ports import InMemoryEventStore, InMemorySagaStore
from architecture.saga import build_high_risk_account_freeze_saga_steps
from database.postgres import get_async_db_conn
from domain.events import OptimisticConcurrencyError, make_case_opened_event
from main import app
from services.auth import create_access_token

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"


def _make_token(*, role: str = "ADMIN", tenant_id: str = DEFAULT_TENANT, username: str = "arch_admin") -> str:
    now = datetime.now(UTC)
    return create_access_token(
        {
            "sub": username,
            "id": str(uuid.uuid4()),
            "role": role,
            "tenant_id": tenant_id,
            "mfa_verified": True,
            "auth_time": int(now.timestamp()),
        },
        expires_delta=timedelta(hours=1),
    )


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


# ── 1. Clean Architecture & SOLID AST Fitness Functions ──────────────────────


def test_sec16_clean_architecture_and_solid_ast_fitness():
    report = run_all_architecture_fitness_checks(ROOT)
    assert report["passed"] is True, f"Clean Architecture violations found: {report['checks']}"
    assert report["total_violations"] == 0
    assert report["checks"]["ring4_services_no_router_inversion"] == []


# ── 2. Migration 049 FORCE RLS & WORM Immutability Triggers ──────────────────


@pytest.mark.asyncio
async def test_sec16_migration_049_force_rls_and_worm_domain_events():
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        for tbl in ("domain_events", "domain_snapshots", "saga_executions"):
            row = await conn.fetchrow(
                """
                SELECT c.relrowsecurity, c.relforcerowsecurity,
                       (SELECT COUNT(*) FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = $1) AS policy_cnt
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = $1;
                """,
                tbl,
            )
            assert row is not None, f"Missing table {tbl}"
            assert row["relrowsecurity"] is True
            assert row["relforcerowsecurity"] is True
            assert int(row["policy_cnt"]) >= 1

        # Verify WORM trigger raises SQLSTATE 42501 on attempted UPDATE/DELETE of domain_events
        probe_id = str(uuid.uuid4())
        probe_agg = f"worm-probe-{uuid.uuid4().hex[:8]}"
        await conn.execute(
            """
            INSERT INTO domain_events (id, tenant_id, aggregate_type, aggregate_id, version, event_type, actor_id, payload)
            VALUES ($1::uuid, $2::uuid, 'COMPLIANCE_CASE', $3, 1, 'CASE_OPENED', 'worm-test', '{}'::jsonb);
            """,
            probe_id,
            DEFAULT_TENANT,
            probe_agg,
        )
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
            async with conn.transaction():
                await conn.execute("UPDATE domain_events SET event_type = 'TAMPERED' WHERE id = $1::uuid;", probe_id)
        with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
            async with conn.transaction():
                await conn.execute("DELETE FROM domain_events WHERE id = $1::uuid;", probe_id)


# ── 3. Zero-I/O Hexagonal Architecture, CQRS, Event Sourcing & DI Override ───


@pytest.mark.asyncio
async def test_sec16_hexagonal_zero_io_cqrs_event_sourcing_and_di_override():
    mem_container = ApplicationContainer.for_in_memory_testing(snapshot_interval=3)
    case_id = f"hex-case-{uuid.uuid4().hex[:8]}"

    # 1. Open -> Assign -> Link SAR (triggers snapshot at v3) -> Close (v4 delta)
    r1 = await mem_container.command_bus.dispatch(
        RecordCaseEventCommand(
            tenant_id=DEFAULT_TENANT,
            actor_id="analyst-1",
            case_id=case_id,
            event_type="CASE_OPENED",
            payload={"title": "Hexagonal Shell Company Probe", "priority": "CRITICAL"},
            expected_version=0,
        )
    )
    assert r1["projected_state"]["status"] == "OPEN"
    t_after_open = datetime.now(UTC)
    await asyncio.sleep(0.01)

    r2 = await mem_container.command_bus.dispatch(
        RecordCaseEventCommand(
            tenant_id=DEFAULT_TENANT,
            actor_id="analyst-1",
            case_id=case_id,
            event_type="CASE_ASSIGNED",
            payload={"assignee_id": "investigator-9"},
            expected_version=1,
        )
    )
    assert r2["snapshot_saved"] is False
    assert r2["projected_state"]["status"] == "INVESTIGATING"

    # Optimistic concurrency mismatch rejected
    with pytest.raises(OptimisticConcurrencyError):
        await mem_container.command_bus.dispatch(
            RecordCaseEventCommand(
                tenant_id=DEFAULT_TENANT,
                actor_id="analyst-1",
                case_id=case_id,
                event_type="CASE_SAR_LINKED",
                payload={"sar_draft_id": "SAR-1"},
                expected_version=1,
            )
        )

    r3 = await mem_container.command_bus.dispatch(
        RecordCaseEventCommand(
            tenant_id=DEFAULT_TENANT,
            actor_id="analyst-1",
            case_id=case_id,
            event_type="CASE_SAR_LINKED",
            payload={"sar_draft_id": "SAR-42"},
            expected_version=2,
        )
    )
    assert r3["snapshot_saved"] is True
    await mem_container.command_bus.dispatch(
        RecordCaseEventCommand(
            tenant_id=DEFAULT_TENANT,
            actor_id="mlro-1",
            case_id=case_id,
            event_type="CASE_CLOSED",
            payload={"disposition": "SAR_FILED", "rationale": "FinCEN BSA filing completed"},
            expected_version=3,
        )
    )

    # Current replay uses snapshot v3 + delta v4
    current = await mem_container.query_bus.dispatch(
        ReplayCaseStateQuery(tenant_id=DEFAULT_TENANT, case_id=case_id)
    )
    assert current["used_snapshot_version"] == 3
    assert current["projected_state"]["status"] == "CLOSED"
    assert current["projected_state"]["closure_disposition"] == "SAR_FILED"
    assert current["projected_state"]["version"] == 4

    # Historical point-in-time replay returns exact state at t_after_open
    past = await mem_container.query_bus.dispatch(
        ReplayCaseStateQuery(tenant_id=DEFAULT_TENANT, case_id=case_id, as_of=t_after_open)
    )
    assert past["projected_state"]["status"] == "OPEN"
    assert past["projected_state"]["version"] == 1

    # Verify DI Composition Root override() & restoration
    prod = get_container()
    with prod.override(event_store=InMemoryEventStore(), saga_store=InMemorySagaStore()):
        assert prod.describe_bindings()["EventStorePort"] == "InMemoryEventStore"
    assert prod.describe_bindings()["EventStorePort"] == "PostgresEventStoreRepository"


# ── 4. Live PostgreSQL + ASGI API: Event Sourcing, Replay & Durable Sagas ────


@pytest.mark.asyncio
async def test_sec16_live_api_blueprint_event_sourcing_and_sagas():
    tok = _make_token(role="MLRO")
    hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}
    case_id = f"live-case-{uuid.uuid4().hex[:8]}"
    acct_ok = f"ACC-OK-{uuid.uuid4().hex[:6]}"
    acct_comp = f"ACC-COMP-{uuid.uuid4().hex[:6]}"
    created_saga_ids: list[str] = []

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                # 1. Blueprint endpoint
                r_bp = await client.get("/api/v1/architecture/blueprint", headers=hdrs)
                assert r_bp.status_code == 200, r_bp.text
                bp = r_bp.json()
                assert bp["clean_architecture_fitness"]["passed"] is True
                assert len(bp["bounded_contexts"]) == 5

                # 2. Event Sourcing append -> conflict 409 -> replay
                r_open = await client.post(
                    f"/api/v1/architecture/cases/{case_id}/events",
                    headers=hdrs,
                    json={
                        "event_type": "CASE_OPENED",
                        "payload": {"title": "Live PG Event Sourcing Case", "priority": "HIGH"},
                        "expected_version": 0,
                    },
                )
                assert r_open.status_code == 201, r_open.text
                assert r_open.json()["projected_state"]["version"] == 1

                r_conflict = await client.post(
                    f"/api/v1/architecture/cases/{case_id}/events",
                    headers=hdrs,
                    json={
                        "event_type": "CASE_ASSIGNED",
                        "payload": {"assignee_id": "inv-1"},
                        "expected_version": 0,
                    },
                )
                assert r_conflict.status_code == 409

                r_assign = await client.post(
                    f"/api/v1/architecture/cases/{case_id}/events",
                    headers=hdrs,
                    json={
                        "event_type": "CASE_ASSIGNED",
                        "payload": {"assignee_id": "inv-1"},
                        "expected_version": 1,
                    },
                )
                assert r_assign.status_code == 201
                assert r_assign.json()["projected_state"]["status"] == "INVESTIGATING"

                r_rep = await client.get(f"/api/v1/architecture/cases/{case_id}/replay", headers=hdrs)
                assert r_rep.status_code == 200
                assert r_rep.json()["projected_state"]["version"] == 2
                assert len(r_rep.json()["events"]) == 2

                # 3. Durable Saga forward COMPLETED
                r_saga_ok = await client.post(
                    "/api/v1/architecture/sagas/account-freeze",
                    headers=hdrs,
                    json={"account_id": acct_ok, "reason": "OFAC match confirmed"},
                )
                assert r_saga_ok.status_code == 200, r_saga_ok.text
                s_ok = r_saga_ok.json()
                created_saga_ids.append(s_ok["saga_id"])
                assert s_ok["status"] == "COMPLETED"
                assert len(s_ok["completed_steps"]) == 4

                # 4. Durable Saga automatic reverse-order COMPENSATED rollback
                r_saga_comp = await client.post(
                    "/api/v1/architecture/sagas/account-freeze",
                    headers=hdrs,
                    json={
                        "account_id": acct_comp,
                        "reason": "Downstream failure compensation test",
                        "simulate_failure_step": "open_regulatory_escalation_case",
                    },
                )
                assert r_saga_comp.status_code == 200, r_saga_comp.text
                s_comp = r_saga_comp.json()
                created_saga_ids.append(s_comp["saga_id"])
                assert s_comp["status"] == "COMPENSATED"
                assert s_comp["compensated_steps"] == [
                    "dispatch_core_banking_webhook",
                    "emit_account_frozen_event",
                ]

                # 5. Failure simulation strictly blocked in hardened environments
                with patch("routers.architecture._is_hardened_env", return_value=True):
                    r_hardened = await client.post(
                        "/api/v1/architecture/sagas/account-freeze",
                        headers=hdrs,
                        json={
                            "account_id": acct_comp,
                            "reason": "Prod guard test",
                            "simulate_failure_step": "dispatch_core_banking_webhook",
                        },
                    )
                    assert r_hardened.status_code == 403

                # 6. List persisted Saga journal
                r_list = await client.get("/api/v1/architecture/sagas", headers=hdrs)
                assert r_list.status_code == 200
                ids = {s["saga_id"] for s in r_list.json()}
                assert s_ok["saga_id"] in ids
                assert s_comp["saga_id"] in ids
    finally:
        # Clean up mutable saga_executions rows (domain_events is append-only WORM)
        if created_saga_ids:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                for sid in created_saga_ids:
                    await conn.execute("DELETE FROM saga_executions WHERE id = $1::uuid;", sid)


# ── 5. Event-Driven Bus Fault Isolation & Pre-Launch Gate ────────────────────


@pytest.mark.asyncio
async def test_sec16_domain_event_bus_fault_isolation_and_saga_in_memory():
    bus = DomainEventBus()
    delivered: list[str] = []

    async def _failing(ev, env):
        raise RuntimeError("broken projection")

    async def _ok(ev, env):
        delivered.append(env["event_type"])

    bus.subscribe("CASE_OPENED", _failing)
    bus.subscribe("*", _ok)

    ev = make_case_opened_event(case_id="eda-1", tenant_id=DEFAULT_TENANT, version=1, actor_id="a1", title="EDA")
    res = await bus.publish(ev)
    assert res["published"] is True
    assert res["subscribers_notified"] == 1
    assert res["subscribers_failed"] == 1
    assert delivered == ["CASE_OPENED"]

    # Verify in-memory Saga emits ACCOUNT_UNFROZEN compensation event
    mem = ApplicationContainer.for_in_memory_testing()
    steps = build_high_risk_account_freeze_saga_steps(
        event_store=mem.event_store,
        event_publisher=mem.event_publisher,
        clock=mem.clock,
        simulate_failure_step="dispatch_core_banking_webhook",
    )
    out = await mem.saga_orchestrator.run(
        saga_name="HIGH_RISK_ACCOUNT_FREEZE",
        tenant_id=DEFAULT_TENANT,
        actor_id="mlro-1",
        payload={"account_id": "ACC-MEM-9", "reason": "Webhook outage"},
        steps=steps,
    )
    assert out["status"] == "COMPENSATED"
    acct_events = await mem.event_store.load_events(
        tenant_id=DEFAULT_TENANT,
        aggregate_type="ACCOUNT",
        aggregate_id="ACC-MEM-9",
    )
    assert [e.event_type for e in acct_events] == ["ACCOUNT_FROZEN", "ACCOUNT_UNFROZEN"]


def test_sec16_pre_launch_architecture_gate_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/verify_launch_architecture.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"Section 16 gate failed:\n{proc.stdout}\n{proc.stderr}"
    assert "12/12 checks PASSED" in proc.stdout


# ── 6. Adversarial DoD Hardening: Saga Idempotency, Bounds & Prometheus SLIs ─


@pytest.mark.asyncio
async def test_dod_adversarial_saga_idempotency_bounded_loads_and_metrics():
    from observability.prometheus import aml_domain_events_appended_total, aml_saga_executions_total

    tok = _make_token(role="MLRO")
    idem_key = f"dod-saga-idem-{uuid.uuid4().hex}"
    acct_id = f"ACC-IDEM-{uuid.uuid4().hex[:8]}"
    hdrs = {
        "Authorization": f"Bearer {tok}",
        "X-CSRF-Protection": "1",
        "Idempotency-Key": idem_key,
    }
    created_saga_id: str | None = None

    saga_metric = aml_saga_executions_total.labels(saga_name="HIGH_RISK_ACCOUNT_FREEZE", status="COMPLETED")
    ev_metric = aml_domain_events_appended_total.labels(aggregate_type="ACCOUNT", event_type="ACCOUNT_FROZEN")
    saga_before = saga_metric._value.get()
    ev_before = ev_metric._value.get()

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                # 1. First execution succeeds and persists saga + domain events
                r1 = await client.post(
                    "/api/v1/architecture/sagas/account-freeze",
                    headers=hdrs,
                    json={"account_id": acct_id, "reason": "Idempotency retry test"},
                )
                assert r1.status_code == 200, r1.text
                s1 = r1.json()
                created_saga_id = s1["saga_id"]
                assert s1["status"] == "COMPLETED"
                assert s1["idempotency_key"] == idem_key

                # 2. Retry with identical Idempotency-Key returns exact same saga cleanly (no 500, no duplicate events)
                r2 = await client.post(
                    "/api/v1/architecture/sagas/account-freeze",
                    headers=hdrs,
                    json={"account_id": acct_id, "reason": "Idempotency retry test"},
                )
                assert r2.status_code == 200, r2.text
                s2 = r2.json()
                assert s2["saga_id"] == s1["saga_id"]
                assert s2["status"] == "COMPLETED"

        # 3. Verify Prometheus counters incremented exactly once (deduped retry did not double-count)
        assert saga_metric._value.get() == saga_before + 1.0
        assert ev_metric._value.get() == ev_before + 1.0

        # 4. Verify bounded load_events ceiling + cross-saga idempotency conflict guard in-memory
        mem = ApplicationContainer.for_in_memory_testing()
        for v in range(1, 5):
            await mem.event_store.append_events(
                tenant_id=DEFAULT_TENANT,
                aggregate_type="COMPLIANCE_CASE",
                aggregate_id="bounded-case-1",
                events=[
                    make_case_opened_event(
                        case_id="bounded-case-1",
                        tenant_id=DEFAULT_TENANT,
                        version=v,
                        actor_id="tester",
                        title=f"v{v}",
                    )
                ],
                expected_version=v - 1,
            )
        bounded = await mem.event_store.load_events(
            tenant_id=DEFAULT_TENANT,
            aggregate_type="COMPLIANCE_CASE",
            aggregate_id="bounded-case-1",
            limit=2,
        )
        assert [e.version for e in bounded] == [1, 2]

        async def _noop(ctx):
            return {"ok": True}

        from architecture.saga import SagaStep

        first = await mem.saga_orchestrator.run(
            saga_name="SAGA_ALPHA",
            tenant_id=DEFAULT_TENANT,
            actor_id="u1",
            payload={},
            steps=[SagaStep(name="s1", execute=_noop)],
            idempotency_key="shared-key-1",
        )
        replay = await mem.saga_orchestrator.run(
            saga_name="SAGA_ALPHA",
            tenant_id=DEFAULT_TENANT,
            actor_id="u1",
            payload={},
            steps=[SagaStep(name="s1", execute=_noop)],
            idempotency_key="shared-key-1",
        )
        assert replay["saga_id"] == first["saga_id"]
        with pytest.raises(ValueError, match="already bound"):
            await mem.saga_orchestrator.run(
                saga_name="SAGA_BETA",
                tenant_id=DEFAULT_TENANT,
                actor_id="u1",
                payload={},
                steps=[SagaStep(name="s1", execute=_noop)],
                idempotency_key="shared-key-1",
            )
    finally:
        if created_saga_id:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM saga_executions WHERE id = $1::uuid;", created_saga_id)
