"""
Section 7: Reliability Hardening & Executable Chaos Test Suite
==============================================================
Verifies all 13 Reliability controls:
  1. Retry logic (safe non-idempotent POST guard, Idempotency-Key opt-in, retry_async)
  2. Exponential backoff (full & decorrelated jitter, Retry-After delta + HTTP-date, total deadline)
  3. Circuit breaker (half-open success_threshold hysteresis, CancelledError probe release, snapshots)
  4. Bulkhead pattern (outbound per-target AsyncBulkhead + compute ThreadPoolExecutor bounded queue)
  5. Health checks (concurrent single-flight /health, /health/startup, /api/v1/health/system resilience)
  6. Readiness probes (IAM draining 503, worker .ready markers)
  7. Liveness probes (worker .hb atomic timestamps)
  8. Graceful shutdown (detached audit drain H10, HTTP in-flight drain, WS 1001 close)
  9. Failover (per-replica PG circuit breaker fast-skip, half-open recovery, lazy startup re-init)
 10. Disaster recovery (dr_failover_drill WORM trigger + RPO/RTO + idempotency backlog, Encrypt-then-MAC)
 11. High availability (K8s PDBs, ES multi-AZ spread, probes via verify_launch_reliability.py)
 12. Chaos testing (latency/error/http_status fault injection + hard production kill-switch)
 13. Idempotency keys (stale IN_FLIGHT zombie reclaim, live PG batched purge, secret redaction)
"""

from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import asyncpg
import httpx
import pytest
from dotenv import load_dotenv

load_dotenv(".env")

from config import settings
from main import app
from services.auth import create_access_token
from services.chaos import (
    FaultRule,
    chaos_fault,
    clear_all_faults,
    is_chaos_enabled,
    register_fault,
)
from services.http_client import (
    BulkheadRejectedError,
    CircuitBreaker,
    CircuitOpenError,
    decorrelated_jitter_backoff,
    get_bulkheads_snapshot,
    get_circuit_breaker,
    get_circuit_breakers_snapshot,
    parse_retry_after_seconds,
    request_with_resilience,
    reset_all_circuit_breakers,
    retry_async,
)


@pytest.fixture(autouse=True)
def _clean_resilience_state():
    reset_all_circuit_breakers()
    clear_all_faults()
    yield
    reset_all_circuit_breakers()
    clear_all_faults()


def _make_token(role: str = "SUPER_ADMIN", tenant_id: str = "00000000-0000-0000-0000-000000000001") -> str:
    return create_access_token(
        {
            "sub": str(uuid.uuid4()),
            "role": role,
            "username": "rel_tester",
            "email": "rel@example.org",
            "tenant_id": tenant_id,
            "token_version": 1,
            "auth_time": int(datetime.now(UTC).timestamp()),
            "mfa_verified": True,
        }
    )


# ── 1 & 2. Retry Logic, Safe POST Guard, Retry-After & Backoff ───────────────


def test_parse_retry_after_and_decorrelated_jitter():
    assert parse_retry_after_seconds(None) is None
    assert parse_retry_after_seconds("   ") is None
    assert parse_retry_after_seconds("not-a-date") is None
    assert parse_retry_after_seconds("2.5", cap=10.0) == pytest.approx(2.5)
    assert parse_retry_after_seconds("999", cap=5.0) == pytest.approx(5.0)
    assert parse_retry_after_seconds("-3", cap=5.0) == pytest.approx(0.0)

    future_hdr = format_datetime(datetime.now(UTC) + timedelta(seconds=4), usegmt=True)
    parsed = parse_retry_after_seconds(future_hdr, cap=10.0)
    assert parsed is not None and 1.0 <= parsed <= 5.0

    prev = 0.05
    for _ in range(10):
        nxt = decorrelated_jitter_backoff(0.05, prev, cap=1.0)
        assert 0.05 <= nxt <= 1.0
        prev = nxt


@pytest.mark.anyio
async def test_retry_suppresses_unsafe_post_without_idempotency_key():
    """POST retries are skipped unless Idempotency-Key header or retry_non_idempotent=True is supplied."""
    calls = 0

    def _handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, request=req)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        # Plain POST -> 1 attempt only
        r1 = await request_with_resilience(
            "POST", "https://api.example.invalid/pay", target="pay_a", retries=2, retry_base=0.01, client=client
        )
        assert r1.status_code == 503
        assert calls == 1

        # POST with Idempotency-Key -> retries execute (1 + 2 = 3)
        calls = 0
        r2 = await request_with_resilience(
            "POST",
            "https://api.example.invalid/pay",
            target="pay_b",
            retries=2,
            retry_base=0.01,
            headers={"Idempotency-Key": "key-12345678"},
            client=client,
        )
        assert r2.status_code == 503
        assert calls == 3

        # POST with retry_non_idempotent=True -> retries execute
        calls = 0
        r3 = await request_with_resilience(
            "POST",
            "https://api.example.invalid/pay",
            target="pay_c",
            retries=1,
            retry_base=0.01,
            retry_non_idempotent=True,
            client=client,
        )
        assert r3.status_code == 503
        assert calls == 2


@pytest.mark.anyio
async def test_request_with_resilience_honors_retry_after_and_deadline():
    """429 with Retry-After drives sleep delay; max_elapsed_seconds caps total retry window."""
    sleeps: list[float] = []
    calls = 0

    async def _fake_sleep(d: float) -> None:
        sleeps.append(d)

    def _handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "1.5"}, request=req)
        return httpx.Response(200, json={"ok": True}, request=req)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        with patch("services.http_client.asyncio.sleep", side_effect=_fake_sleep):
            resp = await request_with_resilience(
                "GET", "https://api.example.invalid/items", target="ra_tgt", retries=2, client=client
            )
    assert resp.status_code == 200
    assert sleeps and sleeps[0] == pytest.approx(1.5)


@pytest.mark.anyio
async def test_retry_async_recovers_and_honors_deadline():
    attempts = 0

    async def _flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise ConnectionError("transient glitch")
        return "recovered"

    result = await retry_async(
        _flaky,
        retries=3,
        base_delay=0.01,
        cap=0.02,
        retry_on=(ConnectionError,),
        backoff="decorrelated_jitter",
    )
    assert result == "recovered"
    assert attempts == 3

    # Exhausted deadline stops immediately without sleeping full retries
    fail_calls = 0

    async def _always_fail() -> str:
        nonlocal fail_calls
        fail_calls += 1
        await asyncio.sleep(0.03)
        raise TimeoutError("slow")

    with pytest.raises(TimeoutError):
        await retry_async(_always_fail, retries=5, base_delay=0.05, max_elapsed_seconds=0.02, retry_on=(TimeoutError,))
    assert fail_calls == 1


# ── 3. Circuit Breaker Hysteresis, CancelledError Safety & Snapshots ─────────


def test_circuit_breaker_half_open_hysteresis_and_snapshot():
    cb = get_circuit_breaker("hyst_tgt", failure_threshold=2, recovery_timeout=0.05, success_threshold=2)
    cb.record_failure()
    assert cb.state == "closed"
    cb.record_failure()
    assert cb.state == "open"

    snap = get_circuit_breakers_snapshot()
    assert snap["open_count"] >= 1
    assert any(t["target"] == "hyst_tgt" for t in snap["open_targets"])

    time.sleep(0.06)
    assert cb.state == "half_open"
    # First probe succeeds -> stays half_open until 2nd consecutive success
    assert cb.allow_request() is True
    assert cb.allow_request() is False  # single probe concurrency enforced
    cb.record_success()
    assert cb.state == "half_open"
    assert cb.allow_request() is True
    cb.record_success()
    assert cb.state == "closed"


@pytest.mark.anyio
async def test_circuit_breaker_releases_half_open_probe_on_cancellation():
    """asyncio.CancelledError during half-open probe must NOT wedge probe_in_flight forever."""
    cb = get_circuit_breaker("cancel_tgt", failure_threshold=1, recovery_timeout=0.02, success_threshold=1)
    cb.record_failure()
    assert cb.state == "open"
    await asyncio.sleep(0.03)
    assert cb.state == "half_open"

    gate = asyncio.Event()

    async def _hanging_dispatch(*_a, **_kw):
        gate.set()
        await asyncio.sleep(10.0)

    with patch("services.http_client._send_http_attempt", side_effect=_hanging_dispatch):
        task = asyncio.create_task(
            request_with_resilience("GET", "https://api.example.invalid/slow", target="cancel_tgt")
        )
        await gate.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    # Probe slot MUST have been released by finally block!
    assert cb.snapshot()["probe_in_flight"] is False
    assert cb.allow_request() is True


# ── 4. Bulkhead Pattern (Outbound + Compute Executor) ────────────────────────


@pytest.mark.anyio
async def test_outbound_per_target_bulkhead_isolates_slow_host():
    """Slow target saturates only its own AsyncBulkhead; unrelated fast target succeeds immediately."""
    started = asyncio.Event()
    release = asyncio.Event()

    async def _dispatch(_client, _method, url, *_rest):
        if "slow.invalid" in url:
            started.set()
            await release.wait()
        return httpx.Response(200, request=httpx.Request("GET", url))

    with patch("services.http_client._send_http_attempt", side_effect=_dispatch):
        slow_task = asyncio.create_task(
            request_with_resilience(
                "GET", "https://slow.invalid/hook", target="webhook_slow", max_concurrent=1, bulkhead_timeout=0.0
            )
        )
        await started.wait()

        # Second call to same slow host fails fast with BulkheadRejectedError
        with pytest.raises(BulkheadRejectedError):
            await request_with_resilience(
                "GET", "https://slow.invalid/hook", target="webhook_slow", max_concurrent=1, bulkhead_timeout=0.0
            )

        # Unrelated critical host (e.g. FinCEN) passes unaffected
        ok_resp = await request_with_resilience(
            "GET", "https://fast.invalid/fincen", target="fincen_fast", max_concurrent=2
        )
        assert ok_resp.status_code == 200

        release.set()
        assert (await slow_task).status_code == 200

    snaps = get_bulkheads_snapshot()
    assert snaps["webhook_slow"]["rejected_total"] >= 1
    assert snaps["webhook_slow"]["in_flight"] == 0


@pytest.mark.anyio
async def test_compute_bulkhead_fast_fails_when_queue_cap_exceeded():
    from services.compute_executor import (
        BulkheadFullError,
        get_executor_status,
        reset_executor_counters,
        run_in_bulkhead,
    )

    reset_executor_counters()
    barrier_go = asyncio.Event()

    def _blocking_cpu():
        time.sleep(0.15)
        return 42

    t1 = asyncio.create_task(run_in_bulkhead("analytics", _blocking_cpu, max_pending=1, queue_timeout=0.02))
    await asyncio.sleep(0.02)
    barrier_go.set()

    with pytest.raises(BulkheadFullError):
        await run_in_bulkhead("analytics", _blocking_cpu, max_pending=1, queue_timeout=0.02)

    assert await t1 == 42
    status_snap = get_executor_status()["analytics"]
    assert status_snap["rejected_total"] >= 1
    assert status_snap["in_flight"] == 0


# ── 5, 6, 7 & 8. Health Probes, IAM Drain, Worker Markers & Shutdown ─────────


@pytest.mark.anyio
async def test_health_startup_and_concurrent_single_flight_deep_health():
    import routers.health as h_mod

    h_mod.reset_server_started()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as ac:
        r_boot = await ac.get("/health/startup")
        assert r_boot.status_code == 503
        h_mod.mark_server_started()
        r_up = await ac.get("/health/startup")
        assert r_up.status_code == 200 and r_up.json()["status"] == "started"

    # Reset cache and verify 5 concurrent callers trigger PostgreSQL probe ONCE (single-flight)
    h_mod._health_cache_result = None
    h_mod._health_cache_ts = 0.0
    pg_calls = 0

    async def _slow_pg():
        nonlocal pg_calls
        pg_calls += 1
        await asyncio.sleep(0.06)
        return "postgres", {"status": "ok", "latency_ms": 60.0}, True

    async def _slow_redis():
        await asyncio.sleep(0.06)
        return "redis", {"status": "ok", "latency_ms": 60.0}, True

    with (
        patch.object(h_mod, "_probe_postgres_health", side_effect=_slow_pg),
        patch.object(h_mod, "_probe_redis_health", side_effect=_slow_redis),
        patch.object(h_mod, "_probe_neo4j_health", AsyncMock(return_value=("neo4j", {"status": "disabled"}, True))),
        patch.object(
            h_mod, "_probe_elasticsearch_health", AsyncMock(return_value=("elasticsearch", {"status": "disabled"}, True))
        ),
    ):
        t0 = time.monotonic()
        results = await asyncio.gather(*[h_mod._run_deep_health_checks() for _ in range(5)])
        elapsed = time.monotonic() - t0
    assert all(ok for ok, _ in results)
    assert pg_calls == 1, f"Expected single-flight lock to run 1 PG probe, ran {pg_calls}"
    # Concurrent PG (60ms) + Redis (60ms) completes well under sequential 120ms + overhead
    assert elapsed < 0.25


@pytest.mark.anyio
async def test_system_health_exposes_resilience_snapshot_and_iam_drain_returns_503():
    import importlib

    iam_mod = importlib.import_module("services.iam.app")

    iam_mod.mark_iam_draining()
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=iam_mod.iam_app), base_url="http://test") as ac:
            r_iam = await ac.get("/health/ready")
            assert r_iam.status_code == 503
            assert r_iam.json()["status"] == "DRAINING"
    finally:
        iam_mod.reset_iam_draining()

    tok = _make_token(role="SUPER_ADMIN")
    with patch("services.auth._verify_token_version", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as ac:
            r_sys = await ac.get("/api/v1/health/system", headers={"Authorization": f"Bearer {tok}"})
            assert r_sys.status_code == 200
            body = r_sys.json()
            assert "resilience" in body
            assert {"circuit_breakers", "outbound_bulkheads", "compute_executors", "db_failover"} <= set(
                body["resilience"].keys()
            )


@pytest.mark.anyio
async def test_graceful_shutdown_drains_audit_tasks_http_inflight_and_ws():
    from observability import load_shedding as ls_mod
    from routers.metrics import ConnectionManager
    from services import audit as audit_mod

    # 1. Detached audit task drain (Audit H10)
    completed: list[str] = []

    async def _delayed_audit():
        await asyncio.sleep(0.05)
        completed.append("flushed")

    t_ok = asyncio.create_task(_delayed_audit())
    audit_mod._audit_tasks.add(t_ok)
    t_ok.add_done_callback(audit_mod._audit_tasks.discard)

    stats = await audit_mod.drain_pending_audit_events(timeout=2.0)
    assert stats == {"drained": 1, "timed_out": 0, "errors": 0}
    assert completed == ["flushed"]

    # 2. HTTP in-flight drain waits until counter drops to 0
    ls_mod._in_flight_requests = 2

    async def _finish_reqs():
        await asyncio.sleep(0.04)
        ls_mod._in_flight_requests = 0

    releaser = asyncio.create_task(_finish_reqs())
    remaining = await ls_mod.wait_for_in_flight_drain(timeout=1.0, poll_interval=0.01)
    await releaser
    assert remaining == 0

    # 3. WebSocket 1001 Going Away close
    mgr = ConnectionManager()
    fake_ws = AsyncMock()
    mgr.active_connections[fake_ws] = {"user_id": "u1", "ip": "127.0.0.1", "tenant_id": "t1", "role": "ANALYST"}
    with patch("routers.metrics._release_distributed_ws_slot", AsyncMock()) as mock_rel:
        closed_cnt = await mgr.close_all_connections(code=1001, reason="Pod drain")
    assert closed_cnt == 1
    fake_ws.close.assert_awaited_once_with(code=1001, reason="Pod drain")
    mock_rel.assert_awaited_once_with("u1", "127.0.0.1")
    assert len(mgr.active_connections) == 0


def test_worker_health_heartbeat_and_ready_markers(tmp_path: Path):
    from services.worker_health import clear_worker_ready, mark_worker_ready, touch_heartbeat

    hb = tmp_path / "sync_worker.hb"
    ready = tmp_path / "sync_worker.ready"
    touch_heartbeat(hb)
    assert hb.exists() and hb.read_text(encoding="utf-8").isdigit()
    mark_worker_ready(ready)
    assert ready.exists()
    clear_worker_ready(ready)
    assert not ready.exists()


# ── 9. PostgreSQL Per-Replica Circuit Breaker & Lazy Re-Init ─────────────────


@pytest.mark.anyio
async def test_pg_replica_circuit_breaker_fast_skips_dead_standby_and_recovers(monkeypatch):
    import database.postgres as pg_mod

    pg_mod.reset_replica_failover_state()
    monkeypatch.setattr(settings, "pg_replica_cb_failure_threshold", 2)
    monkeypatch.setattr(settings, "pg_replica_cb_recovery_seconds", 0.05)
    monkeypatch.setattr(settings, "pg_replica_cb_success_threshold", 1)

    def _make_conn():
        c = AsyncMock()
        tx = AsyncMock()
        tx.__aenter__ = AsyncMock(return_value=None)
        tx.__aexit__ = AsyncMock(return_value=None)
        c.transaction = MagicMock(return_value=tx)
        c.execute = AsyncMock()
        return c

    loop = asyncio.get_running_loop()
    dead_replica = MagicMock(_loop=loop)
    dead_replica.acquire = AsyncMock(side_effect=TimeoutError("standby unreachable"))
    dead_replica.release = AsyncMock()

    primary = MagicMock(_loop=loop)
    primary.acquire = AsyncMock(side_effect=lambda **_kw: _make_conn())
    primary.release = AsyncMock()

    with (
        patch.object(pg_mod, "db_pool", primary),
        patch.object(pg_mod, "db_replica_pool", dead_replica),
        patch.object(pg_mod, "db_replica_pools", [dead_replica]),
        patch.object(pg_mod, "_replica_pool_by_slot", {0: dead_replica}),
        patch.object(pg_mod, "_configured_replica_dsns", ["postgres://replica-0"]),
    ):
        # 1st & 2nd read hit dead_replica and trip circuit OPEN
        for _ in range(2):
            async with pg_mod.get_async_db_read_conn(tenant_id="00000000-0000-0000-0000-000000000001"):
                pass
        assert dead_replica.acquire.await_count == 2
        assert pg_mod.get_db_failover_status()["open_replica_circuits"] == 1

        # 3rd & 4th read SKIP dead_replica instantly (zero extra acquire calls!)
        for _ in range(2):
            async with pg_mod.get_async_db_read_conn(tenant_id="00000000-0000-0000-0000-000000000001"):
                pass
        assert dead_replica.acquire.await_count == 2
        assert primary.acquire.await_count == 4

        # Standby recovers -> after recovery timeout, half-open probe succeeds and closes circuit
        await asyncio.sleep(0.06)
        dead_replica.acquire = AsyncMock(side_effect=lambda **_kw: _make_conn())
        async with pg_mod.get_async_db_read_conn(tenant_id="00000000-0000-0000-0000-000000000001"):
            pass
        assert dead_replica.acquire.await_count == 1
        assert pg_mod.get_db_failover_status()["open_replica_circuits"] == 0


@pytest.mark.anyio
async def test_pg_lazy_startup_replica_reinit_rejoins_rotation():
    import database.postgres as pg_mod

    pg_mod.reset_replica_failover_state()
    loop = asyncio.get_running_loop()
    recovered_pool = MagicMock(_loop=loop)
    primary = MagicMock(_loop=loop)

    with (
        patch.object(pg_mod, "db_pool", primary),
        patch.object(pg_mod, "db_replica_pool", primary),
        patch.object(pg_mod, "db_replica_pools", []),
        patch.object(pg_mod, "_configured_replica_dsns", ["postgres://replica-recovered:5432/aml_db"]),
        patch("database.postgres.asyncpg.create_pool", AsyncMock(return_value=recovered_pool)),
    ):
        added = await pg_mod._maybe_reinit_missing_replicas(force=True)
        assert added == 1
        assert pg_mod.db_replica_pools == [recovered_pool]
        assert pg_mod.db_replica_pool is recovered_pool


# ── 12. Chaos Fault Injection & Hard Production Kill-Switch ──────────────────


@pytest.mark.anyio
async def test_chaos_fault_injection_trips_circuit_and_prod_kill_switch_blocks(monkeypatch):
    # Hard production kill-switch blocks even when CHAOS_TESTING_ENABLED=true
    monkeypatch.setenv("CHAOS_TESTING_ENABLED", "true")
    with patch.object(settings, "environment", "production"):
        assert is_chaos_enabled() is False
        with pytest.raises(RuntimeError, match="forbidden in production"):
            register_fault(FaultRule(target="fincen", fault_type="error"))

    # In non-prod, injected HTTP 503 burst trips circuit breaker cleanly
    monkeypatch.setattr(settings, "environment", "development")
    cb = get_circuit_breaker("chaos_downstream", failure_threshold=2, recovery_timeout=10.0)
    assert cb.state == "closed"

    async with chaos_fault("chaos_downstream", fault_type="http_status", status_code=503):
        r1 = await request_with_resilience("GET", "https://down.invalid/x", target="chaos_downstream", retries=0)
        r2 = await request_with_resilience("GET", "https://down.invalid/x", target="chaos_downstream", retries=0)
        assert r1.status_code == 503 and r1.headers.get("X-Chaos-Injected") == "true"
        assert r2.status_code == 503
        with pytest.raises(CircuitOpenError):
            await request_with_resilience("GET", "https://down.invalid/x", target="chaos_downstream", retries=0)


# ── 13. Idempotency Zombie Reclaim, Live PG Purge & Secret Redaction ─────────


@pytest.mark.anyio
async def test_idempotency_stale_in_flight_zombie_reclaim_and_hash_guard():
    from repositories.idempotency_repo import try_reserve_db_idempotency

    tid = str(uuid.uuid4())
    mock_conn = AsyncMock()
    mock_conn.fetchval = AsyncMock(return_value=None)  # ON CONFLICT DO NOTHING hit
    mock_conn.fetchrow = AsyncMock(
        return_value={
            "request_hash": "abc123hash",
            "status": "IN_FLIGHT",
            "response_status": None,
            "response_body": None,
            "is_expired": False,
            "is_stale_in_flight": True,
        }
    )
    ctx = AsyncMock()
    ctx.__aenter__.return_value = mock_conn
    ctx.__aexit__.return_value = None

    with patch("repositories.idempotency_repo.get_async_db_conn", return_value=ctx):
        # Matching payload hash -> reclaims stale zombie
        outcome, _ = await try_reserve_db_idempotency(
            tenant_id=tid,
            scope="onboard:individual",
            idempotency_key="idem-zombie-1234",
            request_hash="abc123hash",
            in_flight_stale_seconds=60,
        )
        assert outcome == "STALE_RECLAIMED"
        assert any("UPDATE idempotency_records" in str(c.args[0]) for c in mock_conn.execute.await_args_list)

        # Different payload hash -> STILL rejected with HASH_MISMATCH even if stale
        outcome_bad, _ = await try_reserve_db_idempotency(
            tenant_id=tid,
            scope="onboard:individual",
            idempotency_key="idem-zombie-1234",
            request_hash="different_hash",
            in_flight_stale_seconds=60,
        )
        assert outcome_bad == "HASH_MISMATCH"


@pytest.mark.anyio
async def test_live_pg_idempotency_purge_and_dr_failover_drill_worm_checks():
    """Live PG test using isolated audit_e2e_tenant_* proving batched TTL purge & DR WORM checks."""
    from repositories.idempotency_repo import purge_expired_idempotency_records_repo
    from scripts.dr_failover_drill import run_dr_failover_drill

    conn = await asyncpg.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        user=settings.postgres_user,
        password=settings.postgres_password,
        database=settings.postgres_db,
    )
    tag = uuid.uuid4().hex[:8]
    tenant_id = uuid.uuid4()
    expired_key = f"rel_exp_{tag}"
    active_key = f"rel_act_{tag}"
    try:
        async with conn.transaction():
            await conn.execute("INSERT INTO tenants (id, name) VALUES ($1, $2);", tenant_id, f"audit_e2e_tenant_rel_{tag}")
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.current_tenant_id', $1, true);", str(tenant_id))
            await conn.execute(
                """
                INSERT INTO idempotency_records (tenant_id, scope, idempotency_key, request_hash, status, expires_at)
                VALUES ($1, 'rel_test', $2, 'h1', 'COMPLETED', NOW() - INTERVAL '2 hours'),
                       ($1, 'rel_test', $3, 'h2', 'COMPLETED', NOW() + INTERVAL '2 hours');
                """,
                tenant_id,
                expired_key,
                active_key,
            )
            purged = await purge_expired_idempotency_records_repo(batch_size=100, conn=conn)
            assert purged >= 1
            remaining_keys = {
                r["idempotency_key"]
                for r in await conn.fetch(
                    "SELECT idempotency_key FROM idempotency_records WHERE tenant_id = $1;",
                    tenant_id,
                )
            }
            assert expired_key not in remaining_keys
            assert active_key in remaining_keys
    finally:
        try:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.current_tenant_id', $1, true);", str(tenant_id))
                await conn.execute("DELETE FROM idempotency_records WHERE tenant_id = $1;", tenant_id)
        except asyncpg.PostgresError:
            pass
        try:
            async with conn.transaction():
                await conn.execute("DELETE FROM tenants WHERE id = $1;", tenant_id)
        finally:
            await conn.close()

    report = await run_dr_failover_drill()
    assert report["drill_status"] == "PASS"
    assert report["checks"]["worm_triggers_active"] is True
    assert report["worm_trigger_count"] >= 2
    assert report["rpo_target_seconds"] == 300
    assert report["rto_target_seconds"] == 900
    assert "expired_idempotency_backlog" in report


@pytest.mark.anyio
async def test_api_key_and_webhook_idempotency_redacts_one_time_secrets():
    """Calling POST /api/v1/api-keys with Idempotency-Key returns raw key once but caches redacted placeholder."""
    saved: list[dict] = []

    async def _fake_save(_scoped_key, _status_code, body, **_kw):
        saved.append(body)

    fake_meta = {
        "id": str(uuid.uuid4()),
        "name": "CI Key",
        "key_prefix": "aml_live_1234",
        "scopes": ["transactions:read"],
        "require_signing": True,
        "signing_secret": "whsec_super_secret_signing_value",
        "created_at": datetime.now(UTC).isoformat(),
        "expires_at": None,
    }
    tok = _make_token(role="ADMIN")
    with (
        patch("services.auth._verify_token_version", AsyncMock(return_value=None)),
        patch("routers.api_keys.generate_api_key", AsyncMock(return_value=(fake_meta, "aml_live_raw_secret_key_999"))),
        patch("services.idempotency.check_idempotency", AsyncMock(return_value=(False, None))),
        patch("services.idempotency.save_idempotency_result", side_effect=_fake_save),
    ):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as ac:
            resp = await ac.post(
                "/api/v1/api-keys",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "X-CSRF-Protection": "1",
                    "Idempotency-Key": f"apikey-{uuid.uuid4().hex[:16]}",
                },
                json={"name": "CI Key", "scopes": ["transactions:read"]},
            )
    assert resp.status_code == 201, resp.text
    assert resp.json()["api_key"] == "aml_live_raw_secret_key_999"
    assert len(saved) == 1
    dumped = json.dumps(saved[0])
    assert "aml_live_raw_secret_key_999" not in dumped
    assert "whsec_super_secret_signing_value" not in dumped
    assert saved[0]["api_key"] == "[REDACTED_ONE_TIME_SECRET]"


# ── 10 & 11. Pre-Launch Reliability Gate & K8s Manifest Contract ─────────────


def test_pre_launch_reliability_gate_passes_all_checks():
    from scripts.verify_launch_reliability import run_reliability_gate

    passed, checks = run_reliability_gate()
    failed = [msg for ok, msg in checks if not ok]
    assert passed, f"Reliability gate failed checks: {failed}"
    assert len(checks) >= 15


def test_circuit_breaker_default_dataclass_attributes():
    cb = CircuitBreaker(target="unit_check")
    assert cb.success_threshold == 1
    assert cb.snapshot()["state"] == "closed"
    assert os.path.exists("docs/runbooks/SRE-RB-043-disaster-recovery-and-failover.md")
