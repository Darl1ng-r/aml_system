"""
Hostile QA Battery — Layer 2: Integration Testing (ACID, Concurrency & Async Failure)
=====================================================================================
Live PostgreSQL + async subsystem adversarial integration suite testing:
  1. Database constraints & ACID integrity (FK violations, unique collisions, forced
     mid-transaction rollback, WORM audit_log tamper protection, Migration 051 checks).
  2. Real parallel concurrency races (`asyncio.gather`) against live PostgreSQL row
     locks (`SELECT ... FOR UPDATE`) and optimistic concurrency (`expected_version`).
  3. Async hand-offs & failure modes (worker timeouts, DLQ retry exhaustion + lease
     fencing, mid-flight Redis/DB drops under idempotency & rate limiting).
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from unittest.mock import AsyncMock, patch

import asyncpg
import pytest
from fastapi import HTTPException

from config import settings
from database.outbox import (
    OutboxRelayEngine,
    fetch_pending_outbox_events,
    mark_outbox_event_failed,
    record_outbox_event,
)
from database.postgres import get_async_db_conn
from domain.events import DomainEvent, OptimisticConcurrencyError
from repositories.account_repo import create_edd_request_atomic, decide_edd_request_atomic
from repositories.architecture_repo import PostgresEventStoreRepository
from repositories.enterprise_repo import (
    create_invoice_atomic,
    delete_feature_flag_atomic,
    mark_invoice_paid_atomic,
    patch_feature_flag_atomic,
    upsert_feature_flag_atomic,
)
from services.idempotency import check_idempotency, clear_idempotency_key
from services.rate_limiter import RateLimiter

DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"


# ── 1. Database Constraints, ACID Rollback & WORM Immutability ────────────────


@pytest.mark.asyncio
async def test_integration_fk_unique_check_constraints_and_archive_default_partition():
    """Live PostgreSQL enforces FK, unique, billing CHECK, and Migration 051 default partition."""
    fake_case_id = uuid.uuid4()
    flag_key = f"hostile_dup_{uuid.uuid4().hex[:8]}"
    old_tx_id = uuid.uuid4()
    bad_inv_num = f"INV-BAD-{uuid.uuid4().hex[:6]}"
    now = datetime.now(UTC)

    try:
        # 1a. Foreign key / RLS tenant-integrity trigger violation: orphan case_notes referencing non-existent case_id
        with pytest.raises((asyncpg.ForeignKeyViolationError, asyncpg.InsufficientPrivilegeError, asyncpg.RaiseError)):
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute(
                    """
                    INSERT INTO case_notes (case_id, author_id, author_username, note)
                    VALUES ($1, $2, 'hostile_qa', 'orphan note');
                    """,
                    fake_case_id,
                    uuid.uuid4(),
                )

        # 1b. Unique index collision on feature_flags(tenant_id, flag_key)
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute(
                """
                INSERT INTO feature_flags (tenant_id, flag_key, name, description, enabled, rollout_percentage, targeting_rules, updated_by)
                VALUES ($1::uuid, $2, 'Hostile Flag', 'desc', TRUE, 50, '{}'::jsonb, 'qa');
                """,
                DEFAULT_TENANT,
                flag_key,
            )
        with pytest.raises(asyncpg.UniqueViolationError):
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute(
                    """
                    INSERT INTO feature_flags (tenant_id, flag_key, name, description, enabled, rollout_percentage, targeting_rules, updated_by)
                    VALUES ($1::uuid, $2, 'Duplicate Flag', 'desc', FALSE, 10, '{}'::jsonb, 'qa');
                    """,
                    DEFAULT_TENANT,
                    flag_key,
                )

        # 1c. Migration 051 CHECK constraint: billing_invoices period_end <= period_start MUST fail
        with pytest.raises(asyncpg.CheckViolationError):
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute(
                    """
                    INSERT INTO billing_invoices (
                        tenant_id, invoice_number, plan_code, period_start, period_end,
                        currency, subtotal_usd, overage_usd, tax_usd, total_usd,
                        status, line_items_json, provider
                    ) VALUES (
                        $1::uuid, $2, 'STARTER', $3, $4,
                        'USD', 100.00, 0.00, 0.00, 100.00,
                        'OPEN', '[]'::jsonb, 'manual'
                    );
                    """,
                    DEFAULT_TENANT,
                    bad_inv_num,
                    now,
                    now - timedelta(days=5),  # Inverted period!
                )

        # 1d. Migration 051 DEFAULT partition: archiving a 2-year-old transaction MUST succeed
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute(
                """
                INSERT INTO transactions_archive (id, tenant_id, amount, currency, timestamp, status)
                VALUES ($1, $2::uuid, 1234.56, 'USD', $3, 'COMPLETED');
                """,
                old_tx_id,
                DEFAULT_TENANT,
                now - timedelta(days=730),
            )
            found = await conn.fetchval("SELECT id FROM transactions_archive WHERE id = $1;", old_tx_id)
            assert found == old_tx_id
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute(
                "DELETE FROM feature_flags WHERE tenant_id = $1::uuid AND flag_key = $2;",
                DEFAULT_TENANT,
                flag_key,
            )
            await conn.execute("DELETE FROM transactions_archive WHERE id = $1;", old_tx_id)


@pytest.mark.asyncio
async def test_integration_forced_mid_transaction_exception_rolls_back_completely():
    """ACID atomicity: forced crash after inserting account + case MUST leave zero partial rows."""
    acc_id = uuid.uuid4()
    case_id = uuid.uuid4()
    acc_num = f"ACID-{uuid.uuid4().hex[:8].upper()}"
    case_num = f"CASE-ACID-{uuid.uuid4().hex[:6].upper()}"

    with pytest.raises(RuntimeError, match="Simulated mid-transaction crash"):
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute(
                """
                INSERT INTO accounts (id, tenant_id, account_number, owner_name, status, risk_score)
                VALUES ($1, $2::uuid, $3, 'ACID Rollback Subject', 'ACTIVE', 0.25);
                """,
                acc_id,
                DEFAULT_TENANT,
                acc_num,
            )
            await conn.execute(
                """
                INSERT INTO cases (id, tenant_id, case_number, title, status, priority, subject_account_id)
                VALUES ($1, $2::uuid, $3, 'ACID Rollback Case', 'OPEN', 'HIGH', $4);
                """,
                case_id,
                DEFAULT_TENANT,
                case_num,
                acc_id,
            )
            raise RuntimeError("Simulated mid-transaction crash")

    # Verify ZERO partial records persisted
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        assert await conn.fetchval("SELECT id FROM accounts WHERE id = $1;", acc_id) is None
        assert await conn.fetchval("SELECT id FROM cases WHERE id = $1;", case_id) is None


@pytest.mark.asyncio
async def test_integration_worm_audit_log_blocks_update_and_delete():
    """PostgreSQL WORM trigger MUST strictly block UPDATE and DELETE on audit_log."""
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        sample_id = await conn.fetchval(
            "SELECT id FROM audit_log WHERE tenant_id = $1::uuid ORDER BY created_at DESC LIMIT 1;",
            DEFAULT_TENANT,
        )
    assert sample_id is not None

    with pytest.raises(asyncpg.PostgresError):
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute("UPDATE audit_log SET action = 'TAMPERED' WHERE id = $1;", sample_id)

    with pytest.raises(asyncpg.PostgresError):
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute("DELETE FROM audit_log WHERE id = $1;", sample_id)


# ── 2. Parallel Concurrency & Race Conditions (Live PostgreSQL Locks) ─────────


@pytest.mark.asyncio
async def test_integration_concurrent_event_sourcing_occ_allows_exactly_one_writer():
    """8 parallel writers appending expected_version=0 on the same case_id: strictly 1 wins, 7 get OCC conflict."""
    repo = PostgresEventStoreRepository()
    case_id = f"race-es-{uuid.uuid4().hex[:10]}"
    now = datetime.now(UTC)

    async def _try_append(idx: int) -> str:
        ev = DomainEvent(
            event_id=str(uuid.uuid4()),
            aggregate_type="COMPLIANCE_CASE",
            aggregate_id=case_id,
            tenant_id=DEFAULT_TENANT,
            version=1,
            event_type="CASE_OPENED",
            actor_id=f"worker-{idx}",
            payload={"title": f"Race writer {idx}", "priority": "HIGH"},
            metadata={"actor_id": f"worker-{idx}"},
            occurred_at=now,
        )
        try:
            await repo.append_events(
                tenant_id=DEFAULT_TENANT,
                aggregate_type="COMPLIANCE_CASE",
                aggregate_id=case_id,
                events=[ev],
                expected_version=0,
                publish_to_outbox=False,
            )
            return "OK"
        except OptimisticConcurrencyError:
            return "CONFLICT"

    outcomes = await asyncio.gather(*(_try_append(i) for i in range(8)))
    assert outcomes.count("OK") == 1, f"Expected exactly 1 OCC winner, got {outcomes}"
    assert outcomes.count("CONFLICT") == 7, f"Expected 7 OCC conflicts, got {outcomes}"


@pytest.mark.asyncio
async def test_integration_concurrent_edd_decisions_allow_exactly_one_resolution():
    """6 parallel MLRO decisions on the same PENDING EDD request: strictly 1 wins, 5 get 409 Conflict."""
    acc_id = uuid.uuid4()
    edd_id: str | None = None
    analyst = {"id": str(uuid.uuid4()), "username": "race_analyst", "role": "ANALYST"}
    mlro = {"id": str(uuid.uuid4()), "username": "race_mlro", "role": "MLRO"}

    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        await conn.execute(
            """
            INSERT INTO accounts (id, tenant_id, account_number, owner_name, status, risk_score)
            VALUES ($1, $2::uuid, $3, 'EDD Race Subject', 'ACTIVE', 0.65);
            """,
            acc_id,
            DEFAULT_TENANT,
            f"EDD-RACE-{uuid.uuid4().hex[:8].upper()}",
        )

    try:
        edd = await create_edd_request_atomic(
            tenant_id=DEFAULT_TENANT,
            acc_uuid=acc_id,
            case_uuid=None,
            trigger_reason="Concurrency race test",
            source_of_wealth="Business",
            source_of_funds="Wire",
            current_user=analyst,
            conn_factory=get_async_db_conn,
        )
        edd_id = edd["edd_id"]

        async def _try_decide(idx: int) -> str:
            decision = "APPROVED" if idx % 2 == 0 else "EXIT_RELATIONSHIP"
            try:
                await decide_edd_request_atomic(
                    edd_uuid=uuid.UUID(edd_id),
                    tenant_id=DEFAULT_TENANT,
                    decision=decision,
                    notes=f"Concurrent decision {idx}",
                    current_user=mlro,
                    conn_factory=get_async_db_conn,
                )
                return "OK"
            except HTTPException as exc:
                return f"HTTP_{exc.status_code}"

        results = await asyncio.gather(*(_try_decide(i) for i in range(6)))
        assert results.count("OK") == 1, f"Double-decision race! Outcomes: {results}"
        assert results.count("HTTP_409") == 5, f"Expected 5 x 409 conflicts, got {results}"
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            if edd_id:
                await conn.execute("DELETE FROM edd_requests WHERE id = $1::uuid;", edd_id)
            await conn.execute("DELETE FROM accounts WHERE id = $1;", acc_id)


@pytest.mark.asyncio
async def test_integration_concurrent_invoice_payments_allow_exactly_one_settlement():
    """6 parallel settlements on the same OPEN invoice: strictly 1 succeeds, 5 fail with 409 Conflict."""
    super_actor = {"id": str(uuid.uuid4()), "username": "super_billing", "role": "SUPER_ADMIN"}
    inv_id: str | None = None
    now = datetime.now(UTC)

    try:
        inv = await create_invoice_atomic(
            tenant_id=DEFAULT_TENANT,
            invoice_number=f"INV-RACE-{uuid.uuid4().hex[:8].upper()}",
            subscription_id=None,
            plan_code="STARTER",
            period_start=now,
            period_end=now + timedelta(days=30),
            subtotal_usd=Decimal("499.00"),
            overage_usd=Decimal("0.00"),
            tax_usd=Decimal("0.00"),
            total_usd=Decimal("499.00"),
            line_items=[],
            provider="manual",
            external_invoice_id=None,
            current_user=super_actor,
            conn_factory=get_async_db_conn,
        )
        inv_id = inv["id"]

        async def _try_pay(idx: int) -> str:
            try:
                await mark_invoice_paid_atomic(
                    invoice_id=inv_id,
                    tenant_id=DEFAULT_TENANT,
                    payment_reference=f"WIRE-RACE-{idx}",
                    current_user=super_actor,
                    conn_factory=get_async_db_conn,
                )
                return "PAID"
            except HTTPException as exc:
                return f"HTTP_{exc.status_code}"

        results = await asyncio.gather(*(_try_pay(i) for i in range(6)))
        assert results.count("PAID") == 1, f"Double-pay race! Outcomes: {results}"
        assert results.count("HTTP_409") == 5, f"Expected 5 x 409 conflicts, got {results}"
    finally:
        if inv_id:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM billing_invoices WHERE id = $1::uuid;", inv_id)


@pytest.mark.asyncio
async def test_integration_concurrent_feature_flag_patches_preserve_disjoint_fields():
    """Parallel PATCHes on disjoint fields (enabled, rollout_percentage, name) must not clobber each other."""
    actor = {"id": str(uuid.uuid4()), "username": "flag_race_admin", "role": "ADMIN"}
    flag_key = f"race_flag_{uuid.uuid4().hex[:8]}"

    try:
        await upsert_feature_flag_atomic(
            tenant_id=DEFAULT_TENANT,
            flag_key=flag_key,
            name="Initial Name",
            description="Initial Desc",
            enabled=False,
            rollout_percentage=10,
            targeting_rules={},
            current_user=actor,
            conn_factory=get_async_db_conn,
        )

        await asyncio.gather(
            patch_feature_flag_atomic(
                tenant_id=DEFAULT_TENANT, flag_key=flag_key, enabled=True, current_user=actor, conn_factory=get_async_db_conn
            ),
            patch_feature_flag_atomic(
                tenant_id=DEFAULT_TENANT, flag_key=flag_key, rollout_percentage=75, current_user=actor, conn_factory=get_async_db_conn
            ),
            patch_feature_flag_atomic(
                tenant_id=DEFAULT_TENANT, flag_key=flag_key, name="Updated Name", current_user=actor, conn_factory=get_async_db_conn
            ),
            patch_feature_flag_atomic(
                tenant_id=DEFAULT_TENANT, flag_key=flag_key, description="Updated Desc", current_user=actor, conn_factory=get_async_db_conn
            ),
        )

        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            row = await conn.fetchrow(
                "SELECT name, description, enabled, rollout_percentage FROM feature_flags WHERE tenant_id = $1::uuid AND flag_key = $2;",
                DEFAULT_TENANT,
                flag_key,
            )
        assert row["enabled"] is True
        assert row["rollout_percentage"] == 75
        assert row["name"] == "Updated Name"
        assert row["description"] == "Updated Desc"
    finally:
        try:
            await delete_feature_flag_atomic(
                tenant_id=DEFAULT_TENANT, flag_key=flag_key, current_user=actor, conn_factory=get_async_db_conn
            )
        except HTTPException:
            pass


# ── 3. Async Hand-offs, Worker Timeouts, DLQ Exhaustion & Redis/DB Drops ─────


@pytest.mark.asyncio
async def test_integration_outbox_dlq_exhaustion_and_stale_lease_fencing():
    """Live PG outbox: retries backoff with next_retry_at, transitions to FAILED (DLQ) on exhaustion, ignores wrong lease_id."""
    ev_id: str | None = None
    try:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            ev_id = await record_outbox_event(
                conn,
                aggregate_type="HOSTILE_DLQ_TEST",
                aggregate_id=str(uuid.uuid4()),
                event_type="HOSTILE_EVENT",
                payload={"probe": True},
                tenant_id=DEFAULT_TENANT,
            )
            # Mark PROCESSING under worker-A lease
            await conn.execute(
                """
                UPDATE transactional_outbox
                SET status = 'PROCESSING',
                    headers = jsonb_set(COALESCE(headers, '{}'::jsonb), '{lease_id}', '"worker-A"'::jsonb)
                WHERE id = $1::uuid;
                """,
                ev_id,
            )
            # Stale worker-B lease MUST be fenced (cannot mutate worker-A's event)
            await mark_outbox_event_failed(conn, ev_id, "Stale worker overwrite", max_retries=2, lease_id="worker-B")
            st_after_stale = await conn.fetchrow(
                "SELECT status, retry_count FROM transactional_outbox WHERE id = $1::uuid;", ev_id
            )
            assert st_after_stale["status"] == "PROCESSING"
            assert st_after_stale["retry_count"] == 0

            # Valid worker-A failure #1 -> PENDING with backoff next_retry_at
            await mark_outbox_event_failed(conn, ev_id, "Transient broker timeout", max_retries=2, lease_id="worker-A")
            st1 = await conn.fetchrow(
                "SELECT status, retry_count, headers FROM transactional_outbox WHERE id = $1::uuid;", ev_id
            )
            assert st1["status"] == "PENDING"
            assert st1["retry_count"] == 1
            assert "next_retry_at" in str(st1["headers"])

            # Valid worker-A failure #2 (reaches max_retries=2) -> terminal FAILED (DLQ)
            await conn.execute("UPDATE transactional_outbox SET status = 'PROCESSING' WHERE id = $1::uuid;", ev_id)
            await mark_outbox_event_failed(conn, ev_id, "Permanent broker outage", max_retries=2, lease_id="worker-A")
            st2 = await conn.fetchrow(
                "SELECT status, retry_count FROM transactional_outbox WHERE id = $1::uuid;", ev_id
            )
            assert st2["status"] == "FAILED"
            assert st2["retry_count"] == 2

            # Verify fetch_pending_outbox_events does NOT re-lease the dead-lettered row
            leased = await fetch_pending_outbox_events(conn, limit=50, lease_id="worker-C")
            assert all(str(item["id"]) != str(ev_id) for item in leased)
    finally:
        if ev_id:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM transactional_outbox WHERE id = $1::uuid;", ev_id)


@pytest.mark.asyncio
async def test_integration_outbox_relay_isolates_hanging_worker_timeout():
    """Hanging publisher must time out cleanly without blocking sibling events in the same batch."""
    engine = OutboxRelayEngine(batch_size=10)
    fast_id = str(uuid.uuid4())
    hang_id = str(uuid.uuid4())
    captured_published: list[str] = []
    captured_failed: list[tuple[str, str]] = []

    async def _fake_publish(ev: dict) -> tuple[str, bool, str | None]:
        if ev["id"] == hang_id:
            await asyncio.sleep(5.0)
            return hang_id, True, None
        return fast_id, True, None

    async def _fake_persist(pool, pub_ids, fail_recs):
        captured_published.extend(pub_ids)
        captured_failed.extend(fail_recs)

    orig_wait_for = asyncio.wait_for

    async def _short_wait_for(coro, timeout=None):
        return await orig_wait_for(coro, timeout=0.05)

    with (
        patch.object(OutboxRelayEngine, "_publish_single_event", side_effect=_fake_publish),
        patch.object(engine, "_persist_event_statuses", side_effect=_fake_persist),
        patch("database.outbox.asyncio.wait_for", side_effect=_short_wait_for),
    ):
        processed = await engine._dispatch_events_batch(
            pool=None,
            events=[{"id": fast_id}, {"id": hang_id}],
        )

    assert processed == 1
    assert captured_published == [fast_id]
    assert len(captured_failed) == 1
    assert captured_failed[0][0] == hang_id
    assert "timed out" in captured_failed[0][1].lower()


@pytest.mark.asyncio
async def test_integration_mid_flight_redis_and_db_drops_fail_safe_and_fail_closed():
    """Mid-flight Redis outage falls back to PG L2; dual Redis+PG outage fails closed (503) in hardened mode."""
    idem_key = f"hostile:drop:{uuid.uuid4().hex}"
    req_hash = "abc123deadbeef"

    # 1. Redis drops mid-flight -> L2 PostgreSQL handles reservation cleanly
    try:
        with patch("services.idempotency.get_async_redis_client", side_effect=ConnectionError("Redis connection reset")):
            is_cached, payload = await check_idempotency(idem_key, tenant_id=DEFAULT_TENANT, request_hash=req_hash)
            assert is_cached is False
            assert payload is None

            # Second concurrent attempt while L2 is IN_FLIGHT -> 409 Conflict even with Redis down!
            with pytest.raises(HTTPException) as exc_409:
                await check_idempotency(idem_key, tenant_id=DEFAULT_TENANT, request_hash=req_hash)
            assert exc_409.value.status_code == 409
    finally:
        await clear_idempotency_key(idem_key, tenant_id=DEFAULT_TENANT)

    # 2. Dual Redis + PG drop in hardened environment -> fail closed 503
    with (
        patch.object(settings, "environment", "production"),
        patch("services.idempotency.get_async_redis_client", side_effect=ConnectionError("Redis down")),
        patch("services.idempotency.try_reserve_db_idempotency", new=AsyncMock(return_value=("SKIPPED", None))),
    ):
        with pytest.raises(HTTPException) as exc_503:
            await check_idempotency(f"hostile:dual:{uuid.uuid4().hex}", tenant_id=DEFAULT_TENANT, request_hash=req_hash)
        assert exc_503.value.status_code == 503

    # 3. RateLimiter under Redis drop in hardened mode (fail_closed=True) -> 503
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/login",
        "headers": [(b"host", b"api.example.com")],
        "client": ("198.51.100.50", 12345),
        "query_string": b"",
    }
    fake_req = Request(scope)
    limiter = RateLimiter(limit=5, window=60, fail_closed=True)
    with (
        patch.object(settings, "environment", "production"),
        patch("services.rate_limiter.get_async_redis_client", side_effect=ConnectionError("Redis crashed")),
    ):
        with pytest.raises(HTTPException) as rl_503:
            await limiter(fake_req)
        assert rl_503.value.status_code == 503
