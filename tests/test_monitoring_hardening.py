"""
Section 8: Monitoring & Observability Hardening Test Suite
==========================================================
Verifies all 13 monitoring controls:
  1. Metrics (new families, IAM /metrics fail-closed auth, opt-in worker metrics server)
  2. Tracing (OTel semantic Resource attributes, traced_span, shutdown_tracer)
  3. Distributed tracing (W3C traceparent/tracestate/baggage + correlation round-trip)
  4. Structured logging (canonical envelope, LOG_LEVEL, zero Python 3.12+ taskName noise)
  5. Error tracking (Sentry breadcrumb PII scrubber, resilience fingerprinting, exception counter)
  6. Alerting (PromQL live-registry check, fixed labels, multi-window burn, Alertmanager matchers)
  7. Dashboards (all 4 valid Grafana dashboards, rule_name fix)
  8. SLA monitoring (Prometheus metrics emitted during run_sla_escalation_sweep)
  9. SLO monitoring (recording rules + rolling multi-window evaluator)
 10. Error budgets (RELEASE_ALLOWED / CAUTION / DEPLOYMENT_FREEZE + GET /api/v1/health/slo RBAC)
 11. Audit logs (v2 full-record hash chain tamper detection, downgrade resistance, v1 compat)
 12. Log retention (1825d BSA WORM policy + export_audit_archive.py SHA-256 verification)
 13. Correlation IDs (X-Request-ID fallback, invalid ID rejection, X-Trace-ID echo, outbound propagation)
"""

from __future__ import annotations

import importlib
import json
import logging
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from main import app
from services.auth import create_access_token

ROOT = Path(__file__).resolve().parent.parent


def _token_for(role: str, tenant_id: str = "00000000-0000-0000-0000-000000000001") -> str:
    return create_access_token(
        data={
            "sub": f"user-{role.lower()}",
            "username": f"user_{role.lower()}",
            "role": role,
            "tenant_id": tenant_id,
        }
    )


# ── 1. Metrics: IAM /metrics & Worker Metrics Server ──────────────────────────

@pytest.mark.anyio
async def test_iam_metrics_endpoint_fail_closed_when_secret_configured(monkeypatch):
    iam_mod = importlib.import_module("services.iam.app")
    from config import settings

    monkeypatch.setattr(settings, "metrics_secret", "iam_super_secret_scrape_token_2026")
    transport = httpx.ASGITransport(app=iam_mod.iam_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        unauth = await ac.get("/metrics")
        assert unauth.status_code == 401

        wrong = await ac.get("/metrics", headers={"Authorization": "Bearer wrong"})
        assert wrong.status_code == 401

        ok_bearer = await ac.get(
            "/metrics",
            headers={"Authorization": "Bearer iam_super_secret_scrape_token_2026"},
        )
        assert ok_bearer.status_code == 200
        assert "http_requests_total" in ok_bearer.text
        assert "aml_unhandled_exceptions_total" in ok_bearer.text

        ok_hdr = await ac.get(
            "/metrics",
            headers={"X-Metrics-Token": "iam_super_secret_scrape_token_2026"},
        )
        assert ok_hdr.status_code == 200


def test_worker_metrics_server_opt_in_disabled_by_default(monkeypatch):
    from config import settings
    from services.worker_health import start_worker_metrics_server

    monkeypatch.delenv("WORKER_METRICS_PORT", raising=False)
    monkeypatch.setattr(settings, "worker_metrics_port", 0)
    assert start_worker_metrics_server("test_worker") is None


def test_worker_metrics_server_serves_healthz_and_authenticated_metrics(monkeypatch):
    from config import settings
    from services.worker_health import start_worker_metrics_server

    monkeypatch.setattr(settings, "metrics_secret", "worker_secret_token_12345678")
    srv = start_worker_metrics_server("unit_worker", port=0, host="127.0.0.1")
    assert srv is not None
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/healthz", timeout=3) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data == {"status": "UP", "worker": "unit_worker"}

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/metrics", timeout=3)
        assert exc_info.value.code == 401

        req = urllib.request.Request(
            f"http://127.0.0.1:{srv.port}/metrics",
            headers={"Authorization": "Bearer worker_secret_token_12345678"},
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "aml_worker_messages_processed_total" in body
    finally:
        srv.stop()


def test_touch_heartbeat_updates_file_and_prometheus_gauge(tmp_path):
    from observability.prometheus import aml_worker_last_heartbeat_timestamp_seconds
    from services.worker_health import touch_heartbeat

    hb = tmp_path / "outbox_relay.hb"
    touch_heartbeat(hb, worker_name="outbox_relay")
    assert hb.exists()
    ts = int(hb.read_text(encoding="utf-8"))
    assert ts > 1_700_000_000
    gauge_val = aml_worker_last_heartbeat_timestamp_seconds.labels(worker="outbox_relay")._value.get()
    assert abs(gauge_val - ts) < 5.0


# ── 2 & 3. Tracing & Distributed Tracing + Outbound Correlation ID ────────────

def test_otel_resource_contains_canonical_semantic_attributes():
    from observability.tracing import build_otel_resource

    res = build_otel_resource("aml-scoring-worker")
    attrs = dict(res.attributes)
    assert attrs["service.name"] == "aml-scoring-worker"
    assert attrs["service.version"]
    assert attrs["deployment.environment"]
    assert attrs["cloud.region"]
    assert attrs["aml.deployment_cell_id"]
    assert attrs["host.name"]


def test_traced_span_and_context_propagation_round_trip():
    from observability.middleware import correlation_id_var, tenant_id_var
    from observability.tracing import (
        bind_message_trace_context,
        extract_trace_and_correlation_context,
        inject_trace_and_correlation_headers,
        traced_span,
    )

    sample_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    tok = correlation_id_var.set("corr-roundtrip-12345")
    try:
        headers = inject_trace_and_correlation_headers({"Content-Type": "application/json"})
        assert headers["X-Correlation-ID"] == "corr-roundtrip-12345"

        # Does not duplicate when case-variant already exists
        existing = inject_trace_and_correlation_headers({"x-correlation-id": "existing-id-99999"})
        assert [k.lower() for k in existing].count("x-correlation-id") == 1
    finally:
        correlation_id_var.reset(tok)

    # Kafka tuple headers + payload fallback
    kafka_headers = [
        ("traceparent", sample_tp.encode("utf-8")),
        ("x-correlation-id", b"kafka-corr-98765432"),
    ]
    ctx, cid = extract_trace_and_correlation_context(kafka_headers)
    assert ctx is not None
    assert cid == "kafka-corr-98765432"

    # Malicious correlation ID is rejected
    _, bad_cid = extract_trace_and_correlation_context({"X-Correlation-ID": "<script>alert(1)</script>"})
    assert bad_cid == ""

    # bind_message_trace_context sets and resets ContextVars cleanly
    before_cid = correlation_id_var.get("")
    with bind_message_trace_context(
        None,
        payload={"_correlation_id": "payload-corr-55555", "_traceparent": sample_tp},
        span_name="test.consume",
        tenant_id="tenant-abc",
    ):
        assert correlation_id_var.get("") == "payload-corr-55555"
        assert tenant_id_var.get("") == "tenant-abc"
        with traced_span("test.child", attributes={"tx.id": "tx-1"}):
            pass
    assert correlation_id_var.get("") == before_cid


def test_http_client_injects_outbound_correlation_id():
    from observability.middleware import correlation_id_var
    from services.http_client import _inject_trace_headers

    tok = correlation_id_var.set("outbound-cid-abcdef12")
    try:
        hdrs = _inject_trace_headers({"Accept": "application/json"})
        assert hdrs["X-Correlation-ID"] == "outbound-cid-abcdef12"
        assert hdrs["Accept"] == "application/json"
    finally:
        correlation_id_var.reset(tok)


# ── 13. Correlation IDs & X-Trace-ID Response Echo ────────────────────────────

@pytest.mark.anyio
async def test_middleware_request_id_fallback_and_trace_id_echo():
    fake_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    with patch("observability.middleware.get_current_trace_id", return_value=fake_trace_id):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            # Explicit X-Request-ID fallback when X-Correlation-ID absent
            r1 = await ac.get("/health/live", headers={"X-Request-ID": "req-fallback-12345"})
            assert r1.status_code == 200
            assert r1.headers.get("X-Correlation-ID") == "req-fallback-12345"
            assert r1.headers.get("X-Trace-ID") == fake_trace_id

            # Explicit X-Correlation-ID wins over X-Request-ID
            r2 = await ac.get(
                "/health/live",
                headers={
                    "X-Correlation-ID": "explicit-cid-99999",
                    "X-Request-ID": "req-ignored-12345",
                },
            )
            assert r2.headers.get("X-Correlation-ID") == "explicit-cid-99999"

            # Malicious X-Correlation-ID is replaced by fresh UUID (does NOT trust bad value)
            r3 = await ac.get("/health/live", headers={"X-Correlation-ID": "bad\r\nid!!"})
            cid3 = r3.headers.get("X-Correlation-ID", "")
            assert cid3 != "bad\r\nid!!"
            assert len(cid3) >= 32


# ── 4. Structured Logging ─────────────────────────────────────────────────────

def test_json_formatter_includes_canonical_envelope_and_strips_taskname():
    from observability.logging import LOG_SCHEMA_VERSION, JsonFormatter, resolve_log_level

    fmt = JsonFormatter(service_name="aml-test-svc")
    rec = logging.LogRecord(
        name="aml.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=42,
        msg="Token Bearer eyJhbGciOiJIUzI1NiJ9.payload123456.sig1234567890",
        args=(),
        exc_info=None,
    )
    rec.taskName = None  # Python 3.12+/3.14 default attribute that previously leaked
    rec.custom_flag = "ok"

    parsed = json.loads(fmt.format(rec))
    assert parsed["schema_version"] == LOG_SCHEMA_VERSION
    assert parsed["service"] == "aml-test-svc"
    assert "environment" in parsed
    assert "cell_id" in parsed
    assert "region" in parsed
    assert "eyJhbGci" not in parsed["message"]
    assert "taskName" not in parsed.get("extra", {})
    assert parsed["extra"]["custom_flag"] == "ok"

    assert resolve_log_level("debug") == logging.DEBUG
    assert resolve_log_level("WARNING") == logging.WARNING
    assert resolve_log_level("bogus") == logging.INFO


# ── 5. Centralized Error Tracking ─────────────────────────────────────────────

def test_error_tracking_breadcrumb_scrubber_fingerprint_and_counter():
    from observability.error_tracking import (
        _before_send_with_fingerprint,
        capture_exception_safe,
        sentry_before_breadcrumb_scrubber,
    )
    from observability.prometheus import aml_unhandled_exceptions_total
    from services.http_client import CircuitOpenError

    crumb = {
        "category": "http",
        "message": "GET https://user:secretpass@api.example.com?api_key=supersecret123",
        "data": {
            "authorization": "Bearer top_secret_token_999",
            "ssn": "123-45-6789",
            "safe": "value",
        },
    }
    cleaned = sentry_before_breadcrumb_scrubber(crumb)
    assert "secretpass" not in cleaned["message"]
    assert "supersecret123" not in cleaned["message"]
    assert cleaned["data"]["authorization"] == "[REDACTED]"
    assert cleaned["data"]["ssn"] == "[REDACTED]"
    assert cleaned["data"]["safe"] == "value"

    cb_exc = CircuitOpenError("sanctions_feed", retry_after=12.0)
    ev = _before_send_with_fingerprint(
        {"message": "Circuit open"},
        {"exc_info": (CircuitOpenError, cb_exc, None)},
    )
    assert ev["fingerprint"] == ["resilience", "circuit-open", "sanctions_feed"]

    before = aml_unhandled_exceptions_total.labels(
        service="aml-unit-svc", exception_type="RuntimeError"
    )._value.get()
    capture_exception_safe(RuntimeError("boom"), service="aml-unit-svc")
    after = aml_unhandled_exceptions_total.labels(
        service="aml-unit-svc", exception_type="RuntimeError"
    )._value.get()
    assert after == before + 1.0


# ── 8. SLA Monitoring Metrics ─────────────────────────────────────────────────

@pytest.mark.anyio
async def test_sla_escalation_sweep_emits_prometheus_metrics_and_summary():
    from observability.prometheus import (
        aml_sar_deadline_days_remaining_min,
        aml_sla_active_breaches,
    )
    from services.notifications import get_last_sla_sweep_summary, run_sla_escalation_sweep

    tenant_id = str(uuid.uuid4())
    mock_conn = AsyncMock()
    mock_conn.fetch.side_effect = [
        [
            {
                "id": uuid.uuid4(),
                "rule_name": "HIGH_VALUE_WIRE",
                "threat_level": "CRITICAL",
                "status": "OPEN",
                "created_at": datetime.now(UTC) - timedelta(hours=30),
            }
        ],
        [
            {
                "id": uuid.uuid4(),
                "alert_id": uuid.uuid4(),
                "status": "PENDING_MLRO_REVIEW",
                "statutory_deadline_at": datetime.now(UTC) + timedelta(days=2, hours=5),
            }
        ],
    ]
    mock_conn.fetchval.side_effect = [None, uuid.uuid4(), None, uuid.uuid4()]

    with patch("services.notifications.enqueue_webhook_event_tx", new_callable=AsyncMock):
        res = await run_sla_escalation_sweep(mock_conn, tenant_id)

    assert res["active_alert_breaches"] == 1
    assert res["active_urgent_sars"] == 1
    assert res["min_sar_days_remaining"] == 2
    assert aml_sla_active_breaches.labels(category="alert_triage")._value.get() == 1.0
    assert aml_sla_active_breaches.labels(category="sar_deadline")._value.get() == 1.0
    assert aml_sar_deadline_days_remaining_min._value.get() == 2.0

    snap = get_last_sla_sweep_summary(tenant_id)
    assert snap is not None
    assert snap["min_sar_days_remaining"] == 2
    assert "notification_ids" not in snap


# ── 9 & 10. SLO Monitoring, Error Budgets & /api/v1/health/slo RBAC ───────────

def test_slo_tracker_policy_transitions_and_burn_rates():
    from observability.slo import SLOTracker

    tracker = SLOTracker(latency_target_seconds=0.5)
    t_now = 1_765_000_000.0

    # Healthy baseline -> RELEASE_ALLOWED
    for _ in range(1000):
        tracker.record_request("/api/v1/transactions/score", 200, 0.05, now=t_now)
    # 4xx client errors do NOT consume availability error budget
    for _ in range(20):
        tracker.record_request("/api/v1/transactions/score", 422, 0.02, now=t_now)
    s_ok = tracker.evaluate(availability_target=0.9995, window_days=30, now=t_now, publish_metrics=False)
    assert s_ok["release_policy"] == "RELEASE_ALLOWED"
    assert s_ok["slos"]["api_availability"]["error_budget"]["remaining_percent"] == 100.0
    assert s_ok["slos"]["api_availability"]["error_budget"]["budget_minutes_total"] == 21.6

    # Moderate burn (~2x on 99% target: budget=1%, error_rate=0.8% -> remaining=20% -> CAUTION)
    tracker2 = SLOTracker(latency_target_seconds=0.5)
    for _ in range(992):
        tracker2.record_request("/api/v1/alerts", 200, 0.05, now=t_now)
    for _ in range(8):
        tracker2.record_request("/api/v1/alerts", 500, 0.1, now=t_now)
    s_caut = tracker2.evaluate(availability_target=0.99, window_days=30, now=t_now, publish_metrics=False)
    assert s_caut["release_policy"] == "CAUTION"

    # Severe 5xx spike -> DEPLOYMENT_FREEZE
    for _ in range(50):
        tracker.record_request("/api/v1/transactions/score", 503, 0.8, now=t_now)
    s_freeze = tracker.evaluate(availability_target=0.9995, window_days=30, now=t_now, publish_metrics=False)
    assert s_freeze["release_policy"] == "DEPLOYMENT_FREEZE"
    assert s_freeze["slos"]["api_availability"]["error_budget"]["burn_rates"]["5m"] > 14.4


@pytest.mark.anyio
async def test_health_slo_endpoint_rbac_and_contract():
    analyst_hdr = {"Authorization": f"Bearer {_token_for('ANALYST')}"}
    auditor_hdr = {"Authorization": f"Bearer {_token_for('AUDITOR')}"}

    with patch(
        "repositories.analytics_repo.fetch_sla_breaches_repo",
        new_callable=AsyncMock,
        return_value={"breach_24h": 0, "breach_48h": 0},
    ):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r_unauth = await ac.get("/api/v1/health/slo")
            assert r_unauth.status_code == 401

            r_forbidden = await ac.get("/api/v1/health/slo", headers=analyst_hdr)
            assert r_forbidden.status_code == 403

            r_ok = await ac.get("/api/v1/health/slo", headers=auditor_hdr)
            assert r_ok.status_code == 200
            body = r_ok.json()
            assert body["release_policy"] in {"RELEASE_ALLOWED", "CAUTION", "DEPLOYMENT_FREEZE"}
            assert "api_availability" in body["slos"]
            assert "transaction_scoring" in body["slos"]
            assert body["compliance_sla"]["sar_statutory_filing_days"] == 30
            assert body["compliance_sla"]["alert_triage_targets_hours"]["CRITICAL"] == 24


# ── 11. Audit Logs v2 Full-Record Hash Chain (Audit H10) ──────────────────────

@pytest.mark.anyio
async def test_audit_hash_chain_v2_mixed_compat_tamper_and_downgrade_resistance():
    from services.audit import (
        GENESIS_AUDIT_HASH,
        compute_audit_record_hash,
        compute_audit_record_hash_v2,
    )

    tenant_id = "00000000-0000-0000-0000-000000000001"
    t1 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 2, 10, 0, 0, tzinfo=UTC)

    # Row 1: legacy v1 row (no _hv)
    h1 = compute_audit_record_hash(
        prev_hash=GENESIS_AUDIT_HASH,
        created_at_iso=t1.isoformat(),
        actor_id="legacy-user",
        action="RULE_UPDATE",
        resource_type="RULE",
        resource_id="R1",
        details={"threshold": 10000},
    )
    row1 = {
        "id": uuid.uuid4(),
        "tenant_id": uuid.UUID(tenant_id),
        "created_at": t1,
        "actor_id": "legacy-user",
        "actor_role": "ADMIN",
        "action": "RULE_UPDATE",
        "resource_type": "RULE",
        "resource_id": "R1",
        "before_state": None,
        "after_state": None,
        "details": {"threshold": 10000},
        "prev_hash": GENESIS_AUDIT_HASH,
        "record_hash": h1,
    }

    # Row 2: v2 full-record row (chaining on h1, including actor_role, tenant_id, before/after state)
    v2_details = {"_hv": 2, "reason": "Confirmed structuring"}
    h2 = compute_audit_record_hash_v2(
        prev_hash=h1,
        created_at_iso=t2.isoformat(),
        tenant_id=tenant_id,
        actor_id="mlro-1",
        actor_role="MLRO",
        action="SAR_APPROVED",
        resource_type="SAR",
        resource_id="SAR-99",
        before_state={"status": "PENDING_MLRO_REVIEW"},
        after_state={"status": "APPROVED"},
        details=v2_details,
    )
    assert len(h2) == 64

    row2_valid = {
        "id": uuid.uuid4(),
        "tenant_id": uuid.UUID(tenant_id),
        "created_at": t2,
        "actor_id": "mlro-1",
        "actor_role": "MLRO",
        "action": "SAR_APPROVED",
        "resource_type": "SAR",
        "resource_id": "SAR-99",
        "before_state": json.dumps({"status": "PENDING_MLRO_REVIEW"}),
        "after_state": json.dumps({"status": "APPROVED"}),
        "details": json.dumps(v2_details),
        "prev_hash": h1,
        "record_hash": h2,
    }

    headers = {"Authorization": f"Bearer {_token_for('AUDITOR', tenant_id=tenant_id)}"}
    transport = httpx.ASGITransport(app=app)

    async def _verify(rows_payload):
        with patch("routers.audit.fetch_audit_chain_rows_repo", new_callable=AsyncMock, return_value=rows_payload):
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                resp = await ac.get("/api/v1/audit/verify-chain", headers=headers)
                assert resp.status_code == 200
                return resp.json()

    # Mixed v1 + v2 valid chain
    res_ok = await _verify([row1, row2_valid])
    assert res_ok["status"] == "VALID"
    assert res_ok["tampered"] is False
    assert res_ok["hash_versions"] == {"v1": 1, "v2": 1}

    # Tampering after_state is caught by v2
    tampered_after = {**row2_valid, "after_state": json.dumps({"status": "DISMISSED"})}
    assert (await _verify([row1, tampered_after]))["status"] == "TAMPERED"

    # Tampering actor_role is caught by v2
    tampered_role = {**row2_valid, "actor_role": "ANALYST"}
    assert (await _verify([row1, tampered_role]))["status"] == "TAMPERED"

    # Tampering tenant_id is caught by v2
    tampered_tenant = {**row2_valid, "tenant_id": uuid.uuid4()}
    assert (await _verify([row1, tampered_tenant]))["status"] == "TAMPERED"

    # Stripping _hv: 2 (downgrade attempt) is still caught
    downgraded = {**row2_valid, "details": json.dumps({"reason": "Confirmed structuring"})}
    assert (await _verify([row1, downgraded]))["status"] == "TAMPERED"


# ── 12. Log Retention & Audit Archive Exporter ────────────────────────────────

def test_export_audit_archive_generates_and_verifies_sha256_manifest(tmp_path):
    from scripts.export_audit_archive import (
        export_rows_to_ndjson_gz,
        is_partition_eligible_for_archive,
        verify_archive_manifest,
    )

    ref_now = datetime(2026, 12, 6, tzinfo=UTC)
    assert is_partition_eligible_for_archive("audit_log_2025_01", hot_days=365, now=ref_now) is True
    assert is_partition_eligible_for_archive("audit_log_2026_11", hot_days=365, now=ref_now) is False
    assert is_partition_eligible_for_archive("audit_log_bad;DROP", hot_days=365, now=ref_now) is False

    rows = [
        {"id": "1", "action": "LOGIN", "record_hash": "a" * 64},
        {"id": "2", "action": "SAR_FILED", "record_hash": "b" * 64},
    ]
    arc, man, manifest = export_rows_to_ndjson_gz(rows, tmp_path, "audit_log_2025_01", retention_days=1825)
    assert manifest["record_count"] == 2
    assert manifest["first_record_hash"] == "a" * 64
    assert manifest["last_record_hash"] == "b" * 64
    assert manifest["object_lock_mode"] == "COMPLIANCE"
    assert manifest["retention_days"] == 1825
    assert verify_archive_manifest(arc, man) is True

    # Corrupting 1 byte invalidates SHA-256 verification
    arc.write_bytes(arc.read_bytes() + b"x")
    assert verify_archive_manifest(arc, man) is False


# ── Worker Correlation Binding Check ──────────────────────────────────────────

@pytest.mark.anyio
async def test_job_worker_binds_correlation_id_from_kafka_headers():
    from observability.middleware import correlation_id_var
    from workers.job_worker import MessageOutcome, process_job_message_with_outcome

    observed_cids: list[str] = []

    async def _fake_exec(payload):
        observed_cids.append(correlation_id_var.get(""))

    msg = MagicMock()
    msg.offset = 7
    msg.headers = [("x-correlation-id", b"job-corr-id-87654321")]
    msg.value = json.dumps({"job_id": str(uuid.uuid4()), "tenant_id": "t1", "job_type": "EXPORT"}).encode("utf-8")
    tp = MagicMock(topic="aml.jobs.exports")
    consumer = AsyncMock()
    dlq_prod = AsyncMock()

    with patch("workers.job_worker.execute_async_job", side_effect=_fake_exec):
        outcome = await process_job_message_with_outcome(msg, tp, dlq_prod, consumer)

    assert outcome == MessageOutcome.COMMITTED
    assert observed_cids == ["job-corr-id-87654321"]
    assert correlation_id_var.get("") == ""


# ── 6 & 7. Pre-Launch Monitoring Gate End-to-End ──────────────────────────────

def test_verify_launch_monitoring_gate_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_launch_monitoring.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Monitoring gate failed:\n{proc.stdout}\n{proc.stderr}"
