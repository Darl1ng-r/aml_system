"""Regression tests verifying Phase 1-4 deep technical audit remediations."""

from __future__ import annotations

import asyncio
import json
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


# ── Phase 1: Core Detection, Whitelisting, Sanctions, Travel Rule & CTR ──────


@pytest.mark.asyncio
async def test_whitelist_l2_redis_eviction_and_unicode_normalization():
    from services.whitelisting import _norm_wl_name, is_entity_whitelisted, revoke_whitelist_entry

    norm_a = _norm_wl_name("  Acme\u00a0Corp\u200b LLC ")
    norm_b = _norm_wl_name("acme corp llc")
    assert norm_a == norm_b == "acme corp llc"

    fake_redis = AsyncMock()
    fake_redis.get = AsyncMock(return_value=None)
    fake_redis.delete = AsyncMock(return_value=1)
    fake_redis.publish = AsyncMock(return_value=1)

    entry_uuid = str(uuid.uuid4())
    tenant_uuid = str(uuid.uuid4())
    revoked_row = {
        "id": uuid.UUID(entry_uuid),
        "matched_entity_name": "Acme\u00a0Corp LLC",
        "matched_rule": "STRUCTURING",
        "customer_id": None,
        "status": "REVOKED",
    }
    mock_conn = MagicMock()
    mock_conn.fetchrow = AsyncMock(return_value=revoked_row)

    @asynccontextmanager
    async def _tx_ctx():
        yield

    mock_conn.transaction = _tx_ctx

    @asynccontextmanager
    async def _conn_ctx(*_args, **_kwargs):
        yield mock_conn

    with (
        patch("services.whitelisting.get_async_db_conn", _conn_ctx),
        patch("services.audit.record_audit_event_tx", AsyncMock()),
        patch("services.whitelisting.get_async_redis_client", AsyncMock(return_value=fake_redis)),
    ):
        res = await revoke_whitelist_entry(
            entry_id=entry_uuid,
            tenant_id=tenant_uuid,
            revoked_by="mlro_1",
            revoker_role="MLRO",
        )
        assert res["status"] == "REVOKED"
        assert fake_redis.delete.await_count >= 1
        deleted_keys = [call.args[0] for call in fake_redis.delete.await_args_list]
        assert any("acme corp llc" in k for k in deleted_keys)

    # Expired L2 entry must not whitelist or re-populate L1
    expired_payload = json.dumps({"expires_at": (datetime.now(UTC) - timedelta(minutes=5)).isoformat()})
    fake_redis.get = AsyncMock(return_value=expired_payload)
    mock_conn_miss = MagicMock()
    mock_conn_miss.fetchrow = AsyncMock(return_value=None)

    @asynccontextmanager
    async def _read_ctx(*_args, **_kwargs):
        yield mock_conn_miss

    with (
        patch("services.whitelisting.get_async_redis_client", AsyncMock(return_value=fake_redis)),
        patch("services.whitelisting.get_async_db_read_conn", _read_ctx),
    ):
        allowed = await is_entity_whitelisted(tenant_uuid, "Acme Corp LLC", "STRUCTURING")
        assert allowed is False


def test_rules_core_high_risk_structuring_just_below_ctr_and_geo_sanctions():
    from domain.rules_core import (
        AccountRuleSnapshot,
        TransactionInput,
        check_structuring_extended_7d_pure,
        evaluate_all_rules_pure,
    )

    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    config = {
        "rules": {
            "GEOGRAPHIC_SANCTIONS": {"enabled": True, "high_risk_countries": ["KP", "IR"]},
            "STRUCTURING_EXTENDED_7D": {"enabled": True, "min_count": 3, "min_amount": 5000},
            "CTR_REPORTING": {"enabled": True, "threshold": 10000, "just_below_min": 8000, "just_below_max": 9999.99},
        }
    }

    # HIGH risk profile with 2 prior $6,000 sub-CTR txs + current $6,000 in 7d -> triggers structuring
    snap_struct = AccountRuleSnapshot(sub_7d_count=2, sub_7d_amount_usd=Decimal(12000))
    flags_7d = check_structuring_extended_7d_pure(config, Decimal(6000), Decimal("0.8"), snap_struct)
    assert "STRUCTURING_EXTENDED_7D" in flags_7d

    # $15,000 cash deposit is >= $10,000 so it must NOT trigger JUST_BELOW_CTR_THRESHOLD
    # while tx.country="IR" must fire GEOGRAPHIC_RISK via GEOGRAPHIC_SANCTIONS config even without metadata
    tx = TransactionInput(
        amount_original=Decimal(15000),
        currency="USD",
        amount_base_usd=Decimal(15000),
        fx_rate_applied=Decimal(1),
        sender_id="ACC_SENDER",
        receiver_id="ACC_RECV",
        tx_timestamp=now,
        evaluated_at=now,
        country="IR",
        channel="CASH",
        kyc_risk_tier="HIGH",
        metadata={},
    )
    prov = evaluate_all_rules_pure(tx, AccountRuleSnapshot(), config)
    assert "JUST_BELOW_CTR_THRESHOLD" not in prov.triggered_rules
    assert "GEOGRAPHIC_RISK" in prov.triggered_rules


def test_travel_rule_crypto_vasp_and_fail_closed_missing_metadata():
    from domain.rules_core import evaluate_travel_rule_pure

    # CRYPTO channel over $1,000 threshold with missing beneficiary info fails closed (compliant == False)
    compliant, missing = evaluate_travel_rule_pure(
        Decimal(3500),
        "USD",
        "CRYPTO",
        {"name": "Alice VASP", "account_number": "0xAAA", "address": "1 Main St"},
        {},
    )
    assert compliant is False
    assert "beneficiary_name" in missing

    # WIRE over $3,000 with empty metadata on both sides fails closed
    compliant2, missing2 = evaluate_travel_rule_pure(Decimal(5000), "USD", "WIRE", {}, {})
    assert compliant2 is False
    assert "originator_name" in missing2


def test_sanctions_unicode_nbsp_normalization_and_subset_length_penalty():
    from services.screening_engine import name_similarity_score, normalize_screening_name

    assert normalize_screening_name("Kim\u00a0Jong\u200b  Un") == "kim jong un"
    # Single common word against long multi-word sanctioned entity must be penalized below 0.80
    score = name_similarity_score("Committee", "Central Military Affairs Committee of the DPRK")
    assert score < 0.80


def test_isolation_forest_cold_pod_tenant_isolation():
    from services.isolation_forest import (
        IsolationForestScratch,
        _tenant_iforest_models,
        get_tenant_iforest_model,
        set_tenant_iforest_model,
    )

    _tenant_iforest_models.clear()
    model_a = IsolationForestScratch(n_estimators=8, max_samples=16, seed=1)
    set_tenant_iforest_model("tenant-a", model_a)
    assert get_tenant_iforest_model("tenant-a") is model_a
    # Tenant B must never inherit Tenant A's model on a cold pod
    assert get_tenant_iforest_model("tenant-b") is None
    _tenant_iforest_models.clear()


def test_challenger_promotion_gate_rejects_fp_regression_and_empty_eval():
    import numpy as np

    from services.feedback_loop import evaluate_challenger_promotion_gate
    from services.isolation_forest import IsolationForestScratch

    rng = np.random.default_rng(7)
    normal = rng.normal(0.0, 0.2, size=(40, 8))
    anomalous = rng.normal(5.0, 0.2, size=(20, 8))

    champ = IsolationForestScratch(n_estimators=10, max_samples=32, seed=1)
    champ.fit(normal)
    chal = IsolationForestScratch(n_estimators=10, max_samples=32, seed=2)
    chal.fit(normal)

    # Unfitted challenger must fail closed when a fitted champion exists
    unfitted_chal = IsolationForestScratch(n_estimators=10, max_samples=32, seed=3)
    ok_unfitted, info_unfitted = evaluate_challenger_promotion_gate(champ, unfitted_chal, normal, anomalous)
    assert ok_unfitted is False
    assert "unfitted" in info_unfitted["rejection_reason"].lower()

    # Artificially inflate challenger scores on FP matrix while keeping SAR score high
    with (
        patch.object(champ, "compute_anomaly_score", side_effect=lambda row: 0.90 if row[0] > 2.0 else 0.10),
        patch.object(chal, "compute_anomaly_score", side_effect=lambda row: 0.90 if row[0] > 2.0 else 0.60),
    ):
        ok_fp, info_fp = evaluate_challenger_promotion_gate(champ, chal, normal, anomalous)
        assert ok_fp is False
        assert "false positive" in info_fp["rejection_reason"].lower() or "fp anomaly score regressed" in info_fp["rejection_reason"].lower()


def test_non_usd_ctr_xml_populates_rounded_amount_usd():
    from services.regulatory_xml import generate_fincen_ctrx_xml

    xml_out = generate_fincen_ctrx_xml(
        ctr_id="CTR-001",
        tracking_id="TRK-001",
        account_number="ACC-999",
        owner_name="Test Owner",
        amount=Decimal("10000.005"),
        currency="EUR",
    )
    assert "<CurrencyCode>EUR</CurrencyCode>" in xml_out or 'CurrencyCode="EUR"' in xml_out or "EUR" in xml_out
    assert "<AmountUSD>10000.01</AmountUSD>" in xml_out


@pytest.mark.asyncio
async def test_rules_test_endpoint_uses_dry_run_true():
    from routers.rules import RuleTestPayload, test_rule_simulation

    payload = RuleTestPayload(sender_id="A", receiver_id="B", amount=Decimal(12000))
    user = {"id": str(uuid.uuid4()), "role": "ANALYST", "tenant_id": str(uuid.uuid4())}

    with patch(
        "routers.rules.RulesEngine.evaluate_transaction",
        AsyncMock(return_value=["CTR_REPORTABLE_THRESHOLD"]),
    ) as mock_eval:
        res = await test_rule_simulation(payload=payload, current_user=user)
        assert res["is_suspicious"] is True
        assert mock_eval.await_args.kwargs.get("dry_run") is True


# ── Phase 2: Evidence Quotas, Masking, ABAC Ethical Wall & PATCH Alerts ──────


@pytest.mark.asyncio
async def test_evidence_quota_accepts_non_mapping_record_and_blocks_exceeded():
    from repositories.case_repo import enforce_evidence_quotas_tx

    class _FakeAsyncpgRecord:
        """Simulates asyncpg.Record: has .get() and keys(), is NOT isinstance(..., Mapping)."""

        def __init__(self, data: dict):
            self._data = data

        def get(self, key: str, default=None):
            return self._data.get(key, default)

        def keys(self):
            return self._data.keys()

    conn = MagicMock()
    conn.execute = AsyncMock()
    conn.fetchrow = AsyncMock(
        return_value=_FakeAsyncpgRecord(
            {"case_file_count": 999999, "case_bytes": 100, "tenant_bytes": 100}
        )
    )

    with pytest.raises(HTTPException) as exc_info:
        await enforce_evidence_quotas_tx(
            conn,
            case_uuid=uuid.uuid4(),
            tenant_uuid=uuid.uuid4(),
            incoming_bytes=1024,
        )
    assert exc_info.value.status_code == 409


@pytest.mark.asyncio
async def test_auditor_pii_masking_in_examiner_packet_search_and_network():
    from routers.network import _mask_graph_payload
    from routers.search import global_search
    from services.async_jobs import execute_async_job

    # 1. Network _mask_graph_payload masks account_number & owner_name
    graph = {
        "nodes": [
            {
                "id": "n1",
                "label": "Jane Secret",
                "properties": {"owner_name": "Jane Secret", "account_number": "ACCT-987654321"},
            }
        ],
        "edges": [],
    }
    masked_graph = _mask_graph_payload(graph)
    props = masked_graph["nodes"][0]["properties"]
    assert "Jane Secret" not in props["owner_name"]
    assert "987654321" not in props["account_number"]

    # 2. Global search masks PII fields for AUDITOR
    auditor_user = {"id": str(uuid.uuid4()), "role": "AUDITOR", "tenant_id": str(uuid.uuid4())}
    with (
        patch(
            "routers.search.search_accounts_global_repo",
            AsyncMock(
                return_value=[
                    {
                        "id": "1",
                        "account_number": "1234567890",
                        "owner_name": "Alice Hidden",
                        "status": "ACTIVE",
                        "risk_score": 0.4,
                    }
                ]
            ),
        ),
        patch("routers.search.search_alerts_global_repo", AsyncMock(return_value=[])),
        patch("routers.search.search_cases_global_repo", AsyncMock(return_value=[])),
        patch("routers.search.search_sars_global_repo", AsyncMock(return_value=[])),
    ):
        search_res = await global_search(q="Alice", limit=5, current_user=auditor_user)
        acct_row = search_res["accounts"][0]
        assert "Alice Hidden" not in acct_row["title"]
        assert "1234567890" not in acct_row["subtitle"]
        assert "1234567890" not in acct_row["url"]

    # 3. Async EXAMINER_PACKET_ZIP forwards requested_role == AUDITOR to build_examiner_packet_repo
    tenant_id = str(uuid.uuid4())
    job_id = str(uuid.uuid4())
    case_id = str(uuid.uuid4())

    class _FakeStorage:
        backend_name = "local"

        async def put_object(self, *_args, **_kwargs):
            return "exports/k.zip"

    build_packet_mock = AsyncMock(return_value=(b"PK\x03\x04zip", {"case_number": "C-1"}, "0" * 64))
    with (
        patch(
            "services.async_jobs.claim_async_job_for_processing_repo",
            AsyncMock(
                return_value={
                    "id": job_id,
                    "status": "PROCESSING",
                    "job_type": "EXAMINER_PACKET_ZIP",
                    "payload": {"case_id": case_id},
                    "requested_by": "aud1",
                    "requested_role": "AUDITOR",
                }
            ),
        ),
        patch("services.async_jobs.complete_async_job_repo", AsyncMock()),
        patch("repositories.audit_repo.build_examiner_packet_repo", build_packet_mock),
        patch("services.evidence_storage.get_evidence_storage_backend", return_value=_FakeStorage()),
        patch("services.notifications.create_notification", AsyncMock()),
    ):
        res_job = await execute_async_job(
            {
                "job_id": job_id,
                "tenant_id": tenant_id,
                "job_type": "EXAMINER_PACKET_ZIP",
                "requested_by": "aud1",
                "requested_role": "AUDITOR",
                "payload": {"case_id": case_id},
            }
        )
    assert res_job["status"] == "COMPLETED"
    assert build_packet_mock.await_args.kwargs["caller_role"] == "AUDITOR"


@pytest.mark.asyncio
async def test_abac_ethical_wall_blocks_pkyc_and_linked_case_restricted_entities():
    from services.abac import enforce_resource_ethical_wall

    vip_account = uuid.uuid4()
    tenant_id = str(uuid.uuid4())
    analyst = {"id": str(uuid.uuid4()), "role": "ANALYST", "tenant_id": tenant_id}

    mock_conn = MagicMock()
    # Alert has null transaction_id -> sender/receiver None, explainability_payload carries top-level pKYC account_id
    mock_conn.fetchrow = AsyncMock(
        return_value={
            "sender_account_id": None,
            "receiver_account_id": None,
            "explainability_payload": json.dumps({"account_id": str(vip_account)}),
        }
    )
    mock_conn.fetch = AsyncMock(return_value=[{"id": vip_account, "sensitivity_tier": "RESTRICTED_VIP"}])

    @asynccontextmanager
    async def _conn_ctx(*_args, **_kwargs):
        yield mock_conn

    with pytest.raises(HTTPException) as exc_info:
        await enforce_resource_ethical_wall(
            analyst,
            tenant_id=tenant_id,
            resource_type="ALERT",
            resource_id=str(uuid.uuid4()),
            conn_factory=_conn_ctx,
        )
    assert exc_info.value.status_code == 403
    assert exc_info.value.detail["code"] == "ETHICAL_WALL_RESTRICTED_ENTITY"


def test_patch_alerts_unwrap_action_json_response_preserves_status():
    from routers.alerts import _unwrap_action_json_response

    inner = JSONResponse(
        status_code=200,
        content={"status": "CLOSED_FALSE_POSITIVE", "ok": True},
        headers={"X-Custom": "abc", "Content-Length": "42"},
    )
    out = _unwrap_action_json_response(inner, "alert-1", "CLOSE_FALSE_POSITIVE")
    assert isinstance(out, JSONResponse)
    body = json.loads(bytes(out.body).decode("utf-8"))
    assert body["alert_id"] == "alert-1"
    assert body["status"] == "CLOSE_FALSE_POSITIVE"
    assert body["detail"]["ok"] is True
    assert out.headers.get("X-Custom") == "abc"


# ── Phase 3: Math, Logic, SLO, SLA, UBO, AST, Graph Cycles, SHAP & goAML ─────


def test_slo_30_day_budget_math():
    from observability.slo import SLOTracker

    tracker = SLOTracker()
    # 10,000 requests with 4 errors -> 99.96% availability (> 99.95% 30d target)
    for _ in range(9996):
        tracker.record_request("/api/v1/transactions", 200, 0.012)
    for _ in range(4):
        tracker.record_request("/api/v1/transactions", 500, 0.020)

    ev = tracker.evaluate(window_days=30, publish_metrics=False)
    api_slo = ev["slos"]["api_availability"]
    assert api_slo["error_budget"]["remaining_percent"] > 0.0
    assert api_slo["error_budget"]["burn_rates"]["1h"] < 1.0
    assert ev["release_policy"] == "RELEASE_ALLOWED"


@pytest.mark.asyncio
async def test_sla_sweep_accepts_claimed_and_pending_sar_statuses():
    from services.notifications import run_sla_escalation_sweep

    mock_conn = MagicMock()
    mock_conn.execute = AsyncMock()
    executed_sqls: list[str] = []

    async def _capture_fetch(sql, *args):
        executed_sqls.append(sql)
        return []

    mock_conn.fetch = AsyncMock(side_effect=_capture_fetch)

    summary = await run_sla_escalation_sweep(mock_conn, str(uuid.uuid4()))

    assert isinstance(summary, dict)
    combined = "\n".join(executed_sqls)
    assert "CLAIMED" in combined
    assert "PENDING_SAR" in combined


def test_ubo_preserves_entity_type_and_solves_high_cycle_exact_decimal():
    from domain.ubo_core import resolve_ubo_ownership_tree_pure

    # Mutual 99.8% cycle between C1 and C2; P1 holds 0.2% of C1, P2 holds 0.2% of C2 -> total 100% external
    edges = [
        {"parent_entity_name": "P1", "child_company_name": "C1", "ownership_pct": "0.2", "parent_entity_type": "PERSON"},
        {"parent_entity_name": "P2", "child_company_name": "C2", "ownership_pct": "0.2", "parent_entity_type": "PERSON"},
        {"parent_entity_name": "C2", "child_company_name": "C1", "ownership_pct": "99.8", "parent_entity_type": "COMPANY"},
        {"parent_entity_name": "C1", "child_company_name": "C2", "ownership_pct": "99.8", "parent_entity_type": "COMPANY"},
    ]
    res = resolve_ubo_ownership_tree_pure(edges, "C1", threshold_pct=Decimal(25))
    assert res["ownership_loop_unresolved"] is False
    by_entity = {row["entity_name"]: row for row in res["ultimate_beneficial_owners"]}
    assert by_entity["P1"]["entity_type"] == "PERSON"
    # Exact analytical solution: P1 = 50.05%, P2 = 49.95% (total 100.00%)
    assert abs(float(by_entity["P1"]["effective_ownership_pct"]) - 50.05) < 0.01
    assert abs(float(by_entity["P2"]["effective_ownership_pct"]) - 49.95) < 0.01


def test_ast_rule_evaluator_handles_none_bool_and_decimal_in():
    from domain.ast_rules_core import evaluate_ast_expression

    # Numeric None must not trigger EQ against 0
    hit_none, _ = evaluate_ast_expression({"op": "==", "field": "today_count", "value": 0}, {"today_count": None})
    assert hit_none is False

    # bool True must NOT equal numeric 1
    hit_bool, _ = evaluate_ast_expression({"op": "==", "field": "today_count", "value": 1}, {"today_count": True})
    assert hit_bool is False

    # Decimal 10000.00 matches IN [10000, "5000"] cleanly
    hit_dec, _ = evaluate_ast_expression(
        {"op": "IN", "field": "amount_base_usd", "value": [10000, "5000"]},
        {"amount_base_usd": Decimal("10000.00")},
    )
    assert hit_dec is True


def test_graph_find_simple_cycle_in_scc_fast_and_canonical():
    from services.network_analysis import _find_simple_cycle_in_scc

    # Dense 12-node SCC where exponential DFS would blow up; BFS returns quickly
    nodes = [f"N{i}" for i in range(12)]
    graph = {u: [v for v in nodes if v != u] for u in nodes}
    cycle = _find_simple_cycle_in_scc(graph, nodes, max_cycle_len=10)
    assert cycle is not None
    assert len(cycle) >= 2


def test_shap_waterfall_reconciles_and_excludes_boolean_flags():
    from routers.ml_feedback import _build_waterfall_steps, _resolve_attributions

    parsed = {
        "dynamic_risk": {
            "reconciled_contributions": {
                "amount_zscore": 4.2,  # non-additive telemetry must be skipped
                "is_cross_border": True,  # bool must be skipped
                "velocity_spike": 0.35,
                "country_risk": 0.25,
            }
        }
    }
    attrs, base = _resolve_attributions(parsed, {})
    assert base == 0.0
    steps, top = _build_waterfall_steps(attrs, base)
    feats = {s["feature"] for s in steps}
    assert "Amount Zscore" not in feats
    assert "Is Cross Border" not in feats
    assert sum(s["impact"] for s in steps) == pytest.approx(0.60, rel=1e-4)
    assert top["feature"] == "Velocity Spike"


def test_goaml_validator_supports_multi_transaction_and_empty_currency():
    from services.sar_validator import validate_regulatory_xml

    bad_goaml = """<report>
        <rentity_id>1</rentity_id>
        <submission_code>E</submission_code>
        <report_code>STR</report_code>
        <transaction><transactionnumber>T1</transactionnumber><amount_local>1000</amount_local><currency_code/></transaction>
        <transaction><transactionnumber>T2</transactionnumber><amount_local>2000</amount_local><currency_code>USD</currency_code></transaction>
    </report>"""
    ok, errors = validate_regulatory_xml(bad_goaml, fiu_format="GOAML_5")
    assert ok is False
    assert any("currency" in e.lower() for e in errors)


# ── Phase 4: Locking Fallback, WS Concurrency, Jobs Reclaim & Auth Logout ────


@pytest.mark.asyncio
async def test_locking_falls_back_to_postgresql_when_redis_unavailable():
    from services.locking import acquire_resource_lock

    tenant_uuid = str(uuid.uuid4())
    user_uuid = str(uuid.uuid4())
    alert_uuid = str(uuid.uuid4())
    mock_conn = MagicMock()
    mock_conn.fetchrow = AsyncMock(return_value=None)
    mock_conn.fetchval = AsyncMock(return_value=user_uuid)

    @asynccontextmanager
    async def _db_ctx(*_args, **_kwargs):
        yield mock_conn

    with (
        patch("services.locking._safe_get_redis", AsyncMock(return_value=None)),
        patch("services.locking.get_async_db_conn", _db_ctx),
    ):
        acquired, info = await acquire_resource_lock("ALERT", alert_uuid, user_uuid, "analyst1", tenant_uuid)
        assert acquired is True
        assert info["locked_by_name"] == "analyst1"


@pytest.mark.asyncio
async def test_ws_manager_handles_concurrent_disconnect_during_broadcast():
    from routers.metrics import ws_manager

    ws_manager.active_connections.clear()
    good_ws = AsyncMock()
    good_ws.send_text = AsyncMock()
    bad_ws = AsyncMock()
    bad_ws.send_text = AsyncMock(side_effect=RuntimeError("socket closed"))

    ws_manager.active_connections[good_ws] = {"tenant_id": "t1", "peer_ip": "127.0.0.1"}
    ws_manager.active_connections[bad_ws] = {"tenant_id": "t1", "peer_ip": "127.0.0.2"}

    await asyncio.gather(
        ws_manager.broadcast({"event": "ping"}, target_tenant_id="t1"),
        ws_manager.close_all_connections(),
    )
    assert len(ws_manager.active_connections) == 0


@pytest.mark.asyncio
async def test_jobs_repo_claim_sql_reclaims_stale_processing_leases():
    from repositories.jobs_repo import claim_async_job_for_processing_repo

    executed_sql: list[str] = []
    mock_conn = MagicMock()

    async def _fetchrow(sql, *_args):
        executed_sql.append(sql)

    mock_conn.fetchrow = AsyncMock(side_effect=_fetchrow)

    @asynccontextmanager
    async def _ctx(*_args, **_kwargs):
        yield mock_conn

    await claim_async_job_for_processing_repo(
        tenant_id=str(uuid.uuid4()),
        job_id=uuid.uuid4(),
        conn_factory=_ctx,
    )
    assert executed_sql
    assert "INTERVAL '5 minutes'" in executed_sql[0]


@pytest.mark.asyncio
async def test_auth_logout_revokes_db_session_even_when_redis_is_none():
    from starlette.requests import Request
    from starlette.responses import Response

    from routers.auth import logout

    sid = str(uuid.uuid4())
    sub = str(uuid.uuid4())
    tid = str(uuid.uuid4())
    claims = {"sid": sid, "sub": sub, "tenant_id": tid, "jti": "j1", "exp": int(datetime.now(UTC).timestamp()) + 300}

    scope = {"type": "http", "method": "POST", "path": "/api/v1/auth/logout", "headers": []}
    req = Request(scope)
    req._cookies = {"refresh_token": "tok_r", "access_token": "tok_a"}  # type: ignore[attr-defined]
    resp = Response()

    revoke_db_mock = AsyncMock()
    with (
        patch("database.redis_db.get_async_redis_client", AsyncMock(return_value=None)),
        patch("services.secrets_manager.decode_jwt_with_rotation", return_value=claims),
        patch("routers.auth.revoke_single_user_session_repo", revoke_db_mock),
    ):
        out = await logout(request=req, response=resp)

    assert "logged out" in out["detail"].lower()
    revoke_db_mock.assert_awaited_once()
    assert revoke_db_mock.await_args.kwargs["session_id"] == sid
