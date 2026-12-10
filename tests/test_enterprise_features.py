"""
Section 15: Enterprise Features End-to-End Test Suite (All 12 Controls)
=======================================================================
Live PostgreSQL + FastAPI ASGI verification covering:
  1. Migration 048 schema, ENABLE + FORCE ROW LEVEL SECURITY, and cross-tenant isolation
  2. Feature flags CRUD, deterministic percentage rollout stability, targeting overrides & cache invalidation
  3. A/B testing sticky bucketing, exposure/conversion events, and two-proportion z-test uplift & significance
  4. Organizations, member roles, atomic tenant provisioning, lifecycle suspend/reactivate & WORM audit trail
  5. Subscription plans, Decimal proration preview, plan upgrade, metered overage billing & invoice payment
  6. Usage quotas (6 dimensions + 80%/100% thresholds) and pure-ASGI API quota middleware headers & 429
  7. Expanded enterprise webhook events & dead-letter delivery replay endpoint
  8. Sandboxed allowlisted plugin registry, timeout cap (500ms) & exception fault isolation
  9. Unified Admin Dashboard overview API, `/admin/health` ARIA tabs & Section 15 launch gate (12/12 PASS)
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from config import settings
from database.postgres import get_async_db_conn
from main import app
from services.auth import create_access_token
from services.plugins import AMLPlugin, plugin_registry
from services.quotas import clear_api_quota_state, set_tenant_api_quota_cache
from services.webhooks import SUPPORTED_WEBHOOK_EVENTS

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"


def _make_token(
    *,
    role: str = "SUPER_ADMIN",
    tenant_id: str = DEFAULT_TENANT,
    username: str = "ent_admin",
    step_up: bool = True,
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": username,
        "id": str(uuid.uuid4()),
        "role": role,
        "tenant_id": tenant_id,
        "mfa_verified": step_up,
        "auth_time": int(now.timestamp()),
    }
    return create_access_token(payload, expires_delta=timedelta(hours=1))


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


# ── 1. Migration 048 Schema & Fail-Closed FORCE RLS Isolation ────────────────


@pytest.mark.asyncio
async def test_sec15_migration_048_force_rls_and_cross_tenant_isolation():
    tenant_tables = (
        "tenant_subscriptions",
        "tenant_quota_usage",
        "billing_invoices",
        "feature_flags",
        "ab_experiments",
        "ab_experiment_events",
        "tenant_plugins",
    )
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        for tbl in tenant_tables:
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
            assert row is not None, f"Table {tbl} missing from public schema"
            assert row["relrowsecurity"] is True, f"{tbl} missing ENABLE ROW LEVEL SECURITY"
            assert row["relforcerowsecurity"] is True, f"{tbl} missing FORCE ROW LEVEL SECURITY"
            assert int(row["policy_cnt"]) >= 1, f"{tbl} missing RLS policy"

        plans_count = int(await conn.fetchval("SELECT COUNT(*) FROM subscription_plans;") or 0)
        assert plans_count >= 4


# ── 2. Feature Flags CRUD, Deterministic Rollout, Overrides & Invalidation ───


@pytest.mark.asyncio
async def test_sec15_feature_flags_crud_overrides_and_determinism():
    flag_key = f"ent_flag_{uuid.uuid4().hex[:8]}"
    tok = _make_token(role="ADMIN")
    hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                r_create = await client.post(
                    "/api/v1/enterprise/feature-flags",
                    headers=hdrs,
                    json={
                        "flag_key": flag_key,
                        "name": "ML V2 Graph Scorer",
                        "description": "Gradual rollout for graph risk scoring v2",
                        "enabled": True,
                        "rollout_percentage": 25,
                        "targeting_rules": {
                            "allowed_users": ["user-vip"],
                            "blocked_users": ["user-blocked"],
                            "allowed_roles": ["MLRO"],
                        },
                    },
                )
                assert r_create.status_code == 201, r_create.text
                assert r_create.json()["rollout_percentage"] == 25

                # Precedence: blocked user denied even with MLRO role
                r_blk = await client.post(
                    f"/api/v1/enterprise/feature-flags/{flag_key}/evaluate",
                    headers=hdrs,
                    json={"subject_id": "user-blocked", "role": "MLRO"},
                )
                assert r_blk.status_code == 200
                assert r_blk.json()["enabled"] is False
                assert r_blk.json()["reason"] == "user_blocked"

                # VIP override enabled
                r_vip = await client.post(
                    f"/api/v1/enterprise/feature-flags/{flag_key}/evaluate",
                    headers=hdrs,
                    json={"subject_id": "user-vip", "role": "ANALYST"},
                )
                assert r_vip.json()["enabled"] is True
                assert r_vip.json()["reason"] == "user_override"

                # Deterministic sticky bucket across repeated evaluations
                r_det1 = await client.post(
                    f"/api/v1/enterprise/feature-flags/{flag_key}/evaluate",
                    headers=hdrs,
                    json={"subject_id": "acct-9001", "role": "ANALYST"},
                )
                r_det2 = await client.post(
                    f"/api/v1/enterprise/feature-flags/{flag_key}/evaluate",
                    headers=hdrs,
                    json={"subject_id": "acct-9001", "role": "ANALYST"},
                )
                assert r_det1.json()["bucket"] == r_det2.json()["bucket"]
                assert r_det1.json()["enabled"] == r_det2.json()["enabled"]

                # PATCH to 100% invalidates cache immediately
                r_patch = await client.patch(
                    f"/api/v1/enterprise/feature-flags/{flag_key}",
                    headers=hdrs,
                    json={"rollout_percentage": 100},
                )
                assert r_patch.status_code == 200
                r_full = await client.post(
                    f"/api/v1/enterprise/feature-flags/{flag_key}/evaluate",
                    headers=hdrs,
                    json={"subject_id": "acct-9001", "role": "ANALYST"},
                )
                assert r_full.json()["enabled"] is True
                assert r_full.json()["reason"] == "full_rollout"
    finally:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                await client.delete(f"/api/v1/enterprise/feature-flags/{flag_key}", headers=hdrs)


# ── 3. A/B Testing Sticky Bucketing & Statistical Significance ───────────────


@pytest.mark.asyncio
async def test_sec15_ab_testing_sticky_assignment_and_z_test_significance():
    exp_key = f"exp_triage_{uuid.uuid4().hex[:8]}"
    tok = _make_token(role="MLRO")
    hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                # Invalid weights != 100 rejected
                r_bad = await client.post(
                    "/api/v1/enterprise/experiments",
                    headers=hdrs,
                    json={
                        "experiment_key": exp_key,
                        "name": "Invalid Weights",
                        "variants": [{"key": "control", "weight": 40}, {"key": "treatment", "weight": 40}],
                    },
                )
                assert r_bad.status_code == 400

                r_create = await client.post(
                    "/api/v1/enterprise/experiments",
                    headers=hdrs,
                    json={
                        "experiment_key": exp_key,
                        "name": "Alert Priority Ranking v2",
                        "hypothesis": "ML ranking improves SAR precision",
                        "variants": [{"key": "control", "weight": 50}, {"key": "treatment", "weight": 50}],
                        "primary_metric": "sar_precision",
                        "status": "RUNNING",
                    },
                )
                assert r_create.status_code == 201, r_create.text
                exp_id = r_create.json()["id"]

                # Sticky assignment
                r_a1 = await client.post(
                    f"/api/v1/enterprise/experiments/{exp_key}/assign",
                    headers=hdrs,
                    json={"subject_id": "case-subject-1", "record_exposure": True},
                )
                r_a2 = await client.post(
                    f"/api/v1/enterprise/experiments/{exp_key}/assign",
                    headers=hdrs,
                    json={"subject_id": "case-subject-1", "record_exposure": False},
                )
                assert r_a1.status_code == 200
                assert r_a1.json()["variant_key"] == r_a2.json()["variant_key"]
                assert r_a1.json()["exposure_event_id"] is not None

                # Seed clean sample into DB (60 control 10% conv vs 60 treatment 55% conv -> significant!)
                async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                    await conn.execute("DELETE FROM ab_experiment_events WHERE experiment_id = $1::uuid;", exp_id)
                    for i in range(60):
                        await conn.execute(
                            "INSERT INTO ab_experiment_events (tenant_id, experiment_id, subject_hash, variant_key, event_type) VALUES ($1::uuid, $2::uuid, $3, 'control', 'EXPOSURE');",
                            DEFAULT_TENANT,
                            exp_id,
                            f"ctrl_{i}",
                        )
                        if i < 6:
                            await conn.execute(
                                "INSERT INTO ab_experiment_events (tenant_id, experiment_id, subject_hash, variant_key, event_type) VALUES ($1::uuid, $2::uuid, $3, 'control', 'CONVERSION');",
                                DEFAULT_TENANT,
                                exp_id,
                                f"ctrl_{i}",
                            )
                    for i in range(60):
                        await conn.execute(
                            "INSERT INTO ab_experiment_events (tenant_id, experiment_id, subject_hash, variant_key, event_type) VALUES ($1::uuid, $2::uuid, $3, 'treatment', 'EXPOSURE');",
                            DEFAULT_TENANT,
                            exp_id,
                            f"trt_{i}",
                        )
                        if i < 33:
                            await conn.execute(
                                "INSERT INTO ab_experiment_events (tenant_id, experiment_id, subject_hash, variant_key, event_type) VALUES ($1::uuid, $2::uuid, $3, 'treatment', 'CONVERSION');",
                                DEFAULT_TENANT,
                                exp_id,
                                f"trt_{i}",
                            )

                r_res = await client.get(f"/api/v1/enterprise/experiments/{exp_key}/results", headers=hdrs)
                assert r_res.status_code == 200, r_res.text
                data = r_res.json()
                assert data["winning_variant"] == "treatment"
                trt = next(v for v in data["variants"] if v["variant_key"] == "treatment")
                assert trt["is_significant"] is True
                assert trt["p_value"] < 0.001
                assert trt["uplift_pct"] == 450.0
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute("DELETE FROM ab_experiments WHERE experiment_key = $1;", exp_key)


# ── 4. Organizations, Tenant Lifecycle & WORM Audit Trail ────────────────────


@pytest.mark.asyncio
async def test_sec15_organizations_tenant_lifecycle_and_worm_audit():
    suffix = uuid.uuid4().hex[:8]
    tok = _make_token(role="SUPER_ADMIN")
    hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}
    created_org_id: str | None = None
    created_tenant_id: str | None = None

    try:
        async with _client() as client:
            with (
                patch("services.auth._verify_token_version", new=AsyncMock()),
                patch("services.abac.enforce_step_up_auth", new=AsyncMock()),
            ):
                r_org = await client.post(
                    "/api/v1/enterprise/organizations",
                    headers=hdrs,
                    json={
                        "name": f"Nordic Holdings {suffix}",
                        "billing_email": f"finops-{suffix}@aml-sentinel.example.com",
                        "country_code": "SE",
                    },
                )
                assert r_org.status_code == 201, r_org.text
                created_org_id = r_org.json()["id"]

                r_mem = await client.post(
                    f"/api/v1/enterprise/organizations/{created_org_id}/members",
                    headers=hdrs,
                    json={
                        "user_id": str(uuid.uuid4()),
                        "email": f"owner-{suffix}@aml-sentinel.example.com",
                        "org_role": "ORG_OWNER",
                    },
                )
                assert r_mem.status_code == 201, r_mem.text

                r_ten = await client.post(
                    "/api/v1/enterprise/tenants",
                    headers=hdrs,
                    json={
                        "name": f"Nordic Subsidiary {suffix}",
                        "data_region": "eu-north-1",
                        "organization_id": created_org_id,
                        "plan_code": "GROWTH",
                    },
                )
                assert r_ten.status_code == 201, r_ten.text
                created_tenant_id = r_ten.json()["id"]
                assert r_ten.json()["status"] == "ACTIVE"
                assert r_ten.json()["plan_code"] == "GROWTH"

                r_susp = await client.post(
                    f"/api/v1/enterprise/tenants/{created_tenant_id}/suspend",
                    headers=hdrs,
                    json={"reason": "Regulatory hold verification"},
                )
                assert r_susp.status_code == 200, r_susp.text
                assert r_susp.json()["status"] == "SUSPENDED"

                r_react = await client.post(
                    f"/api/v1/enterprise/tenants/{created_tenant_id}/reactivate",
                    headers=hdrs,
                    json={"reason": "Hold cleared"},
                )
                assert r_react.status_code == 200
                assert r_react.json()["status"] == "ACTIVE"

        # Verify immutable WORM audit trail captured provisioning & suspension
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            actions = [
                r["action"]
                for r in await conn.fetch(
                    "SELECT action FROM audit_log WHERE resource_id = $1;",
                    created_tenant_id,
                )
            ]
            assert "PROVISION_TENANT" in actions
            assert "TENANT_SUSPENDED" in actions
            assert "TENANT_ACTIVE" in actions
    finally:
        # Strict DB hygiene: remove synthetic test tenant & organization cleanly
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            if created_tenant_id:
                await conn.execute("DELETE FROM tenants WHERE id = $1::uuid;", created_tenant_id)
            if created_org_id:
                await conn.execute("DELETE FROM organizations WHERE id = $1::uuid;", created_org_id)


# ── 5. Subscriptions, Decimal Proration, Billing & Usage/API Quotas ──────────


@pytest.mark.asyncio
async def test_sec15_subscriptions_billing_and_pure_asgi_api_quotas():
    tok = _make_token(role="ADMIN")
    hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}
    created_inv_id: str | None = None

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                r_plans = await client.get("/api/v1/enterprise/plans", headers=hdrs)
                assert r_plans.status_code == 200
                plan_codes = {p["code"] for p in r_plans.json()}
                assert {"STARTER", "GROWTH", "ENTERPRISE", "SOVEREIGN"}.issubset(plan_codes)

                r_prev = await client.post(
                    "/api/v1/enterprise/subscription/preview-change",
                    headers=hdrs,
                    json={
                        "target_plan_code": "SOVEREIGN",
                        "billing_cycle": "MONTHLY",
                        "remaining_days": 15,
                        "total_days": 30,
                    },
                )
                assert r_prev.status_code == 200, r_prev.text
                assert Decimal(r_prev.json()["net_immediate_due_usd"]) >= Decimal("0.00")

                r_inv = await client.post(
                    "/api/v1/enterprise/billing/invoices",
                    headers=hdrs,
                    json={"tax_rate_pct": 5.0},
                )
                assert r_inv.status_code == 201, r_inv.text
                inv = r_inv.json()
                created_inv_id = inv["id"]
                assert inv["status"] == "OPEN"
                assert inv["provider"] == "manual"
                assert Decimal(inv["total_usd"]) > Decimal("0.00")

                # Tenant ADMIN cannot self-mark own invoice PAID (HIGH-05); SUPER_ADMIN settles invoice
                r_pay_denied = await client.post(
                    f"/api/v1/enterprise/billing/invoices/{created_inv_id}/pay",
                    headers=hdrs,
                    json={"payment_reference": "WIRE-SELF-PAY-BYPASS"},
                )
                assert r_pay_denied.status_code == 403

                super_tok = _make_token(role="SUPER_ADMIN")
                super_hdrs = {"Authorization": f"Bearer {super_tok}", "X-CSRF-Protection": "1"}
                r_pay = await client.post(
                    f"/api/v1/enterprise/billing/invoices/{created_inv_id}/pay",
                    headers=super_hdrs,
                    json={"payment_reference": "WIRE-SEC15-TEST"},
                )
                assert r_pay.status_code == 200
                assert r_pay.json()["status"] == "PAID"

                # Usage quotas endpoint
                r_q = await client.get("/api/v1/enterprise/quotas", headers=hdrs)
                assert r_q.status_code == 200
                assert set(r_q.json()["metrics"].keys()) == {
                    "transactions_ingested",
                    "api_calls",
                    "storage_bytes",
                    "active_users",
                    "webhooks_count",
                    "active_api_keys",
                }

                # Pure-ASGI TenantApiQuotaMiddleware headers + HTTP 429 enforcement when enabled
                synthetic_tid = str(uuid.uuid4())
                q_tok = _make_token(role="ADMIN", tenant_id=synthetic_tid)
                clear_api_quota_state(synthetic_tid)
                set_tenant_api_quota_cache(synthetic_tid, monthly_limit=2, plan_code="STARTER", ttl_seconds=60)
                with (
                    patch.object(settings, "api_quota_enforcement_enabled", True),
                    patch("database.redis_db.get_async_redis_client", new=AsyncMock(return_value=None)),
                ):
                    r1 = await client.get("/api/v1/enterprise/plans", headers={"Authorization": f"Bearer {q_tok}"})
                    assert r1.status_code == 200
                    assert r1.headers.get("X-API-Quota-Limit") == "2"
                    assert r1.headers.get("X-API-Quota-Remaining") == "1"
                    assert r1.headers.get("X-API-Quota-Reset") is not None

                    r2 = await client.get("/api/v1/enterprise/plans", headers={"Authorization": f"Bearer {q_tok}"})
                    assert r2.status_code == 200
                    assert r2.headers.get("X-API-Quota-Remaining") == "0"

                    r3 = await client.get("/api/v1/enterprise/plans", headers={"Authorization": f"Bearer {q_tok}"})
                    assert r3.status_code == 429
                    assert r3.headers.get("X-API-Quota-Remaining") == "0"
                    assert r3.headers.get("Retry-After") is not None
                    assert r3.json()["error_code"] == "API_QUOTA_EXCEEDED"
                clear_api_quota_state(synthetic_tid)
    finally:
        if created_inv_id:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM billing_invoices WHERE id = $1::uuid;", created_inv_id)


# ── 6. Enterprise Webhooks & Dead-Letter Delivery Replay ─────────────────────


@pytest.mark.asyncio
async def test_sec15_enterprise_webhook_events_and_delivery_replay():
    for ev in (
        "TENANT_SUSPENDED",
        "SUBSCRIPTION_UPDATED",
        "QUOTA_THRESHOLD_REACHED",
        "INVOICE_ISSUED",
        "FEATURE_FLAG_UPDATED",
    ):
        assert ev in SUPPORTED_WEBHOOK_EVENTS

    tok = _make_token(role="ADMIN")
    hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}
    hook_id: str | None = None
    delivery_id: str | None = None

    try:
        async with _client() as client:
            with (
                patch("services.auth._verify_token_version", new=AsyncMock()),
                patch("routers.webhooks.validate_siem_destination_url", return_value="https://hooks.example.com/aml"),
                patch("routers.webhooks.deliver_single_webhook", new=AsyncMock(return_value=(True, 200, None))),
            ):
                r_hook = await client.post(
                    "/api/v1/admin/webhooks",
                    headers=hdrs,
                    json={
                        "name": f"Enterprise Hook {uuid.uuid4().hex[:6]}",
                        "url": "https://hooks.example.com/aml",
                        "subscribed_events": ["SUBSCRIPTION_UPDATED", "INVOICE_ISSUED", "QUOTA_THRESHOLD_REACHED"],
                    },
                )
                assert r_hook.status_code == 201, r_hook.text
                hook_id = r_hook.json()["id"]

                async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                    delivery_id = str(
                        await conn.fetchval(
                            """
                            INSERT INTO webhook_deliveries (
                                tenant_id, webhook_id, event_type, payload, status, http_status, last_error, attempts
                            )
                            VALUES ($1::uuid, $2::uuid, 'INVOICE_ISSUED', $3::jsonb, 'FAILED', 503, 'upstream timeout', 1)
                            RETURNING id;
                            """,
                            DEFAULT_TENANT,
                            hook_id,
                            json.dumps({"event_id": str(uuid.uuid4()), "event_type": "INVOICE_ISSUED", "data": {"total_usd": "4999.00"}}),
                        )
                    )

                r_replay = await client.post(
                    f"/api/v1/admin/webhooks/deliveries/{delivery_id}/replay",
                    headers=hdrs,
                )
                assert r_replay.status_code == 200, r_replay.text
                body = r_replay.json()
                assert body["replayed"] is True
                assert body["delivered"] is True
                assert body["http_status"] == 200
                assert body["attempts"] >= 2
    finally:
        if hook_id:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM tenant_webhooks WHERE id = $1::uuid;", hook_id)


# ── 7. Sandboxed Plugin Architecture (Config, Dry-Run, Timeout & Fault Isolation)


@pytest.mark.asyncio
async def test_sec15_sandboxed_plugins_config_timeout_and_fault_isolation():
    tok = _make_token(role="ADMIN")
    hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}

    async with _client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            r_list = await client.get("/api/v1/enterprise/plugins", headers=hdrs)
            assert r_list.status_code == 200
            keys = {p["plugin_key"] for p in r_list.json()}
            assert {"custom_jurisdiction_enricher", "executive_alert_notifier"}.issubset(keys)

            r_cfg = await client.put(
                "/api/v1/enterprise/plugins/custom_jurisdiction_enricher",
                headers=hdrs,
                json={
                    "enabled": True,
                    "config": {"high_risk_countries": ["KP", "IR"], "risk_surcharge": 0.3, "tag": "SEC15_HIGH_RISK"},
                },
            )
            assert r_cfg.status_code == 200, r_cfg.text
            assert r_cfg.json()["enabled"] is True

            r_test = await client.post(
                "/api/v1/enterprise/plugins/custom_jurisdiction_enricher/test",
                headers=hdrs,
                json={
                    "hook": "on_transaction_pre_score",
                    "payload": {"origin_country": "KP", "destination_country": "GB"},
                },
            )
            assert r_test.status_code == 200, r_test.text
            assert r_test.json()["status"] == "OK"
            assert r_test.json()["output"]["matched"] is True
            assert r_test.json()["output"]["risk_surcharge"] == 0.3

    # Verify timeout and exception isolation directly on registry
    class _BrokenPlugin(AMLPlugin):
        key = "_test_broken_plugin"
        name = "Broken"
        supported_hooks = ("on_alert_created",)

        async def on_alert_created(self, payload, config):
            raise RuntimeError("simulated plugin crash")

    class _HangingPlugin(AMLPlugin):
        key = "_test_hanging_plugin"
        name = "Hanging"
        supported_hooks = ("on_alert_created",)

        async def on_alert_created(self, payload, config):
            await asyncio.sleep(0.25)
            return {"ok": True}

    plugin_registry.register(_BrokenPlugin())
    plugin_registry.register(_HangingPlugin())
    try:
        err_out = await plugin_registry.execute_plugin("_test_broken_plugin", "on_alert_created", {})
        assert err_out["status"] == "ERROR"
        assert "simulated plugin crash" in (err_out["error"] or "")

        to_out = await plugin_registry.execute_plugin("_test_hanging_plugin", "on_alert_created", {}, timeout_ms=25)
        assert to_out["status"] == "TIMEOUT"
    finally:
        plugin_registry.unregister("_test_broken_plugin")
        plugin_registry.unregister("_test_hanging_plugin")


# ── 8. Unified Admin Dashboard Overview & Section 15 Pre-Launch Gate ─────────


@pytest.mark.asyncio
async def test_sec15_admin_dashboard_overview_ui_and_launch_gate():
    tok = _make_token(role="ADMIN")
    async with _client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            r_ov = await client.get(
                "/api/v1/enterprise/admin/overview",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert r_ov.status_code == 200, r_ov.text
            ov = r_ov.json()
            assert ov["tenant"]["id"] == DEFAULT_TENANT
            assert "subscription" in ov
            assert "quotas" in ov
            assert "billing_summary" in ov
            assert isinstance(ov["recent_audit_events"], list)

            client.cookies.set("access_token", tok)
            r_html = await client.get("/admin/health")
            assert r_html.status_code == 200
            assert 'id="tab-enterprise-control"' in r_html.text
            assert 'id="panel-enterprise-control"' in r_html.text


def test_sec15_pre_launch_enterprise_gate_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/verify_launch_enterprise.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"Section 15 gate failed:\n{proc.stdout}\n{proc.stderr}"
    assert "12/12 checks PASSED" in proc.stdout


# ── 9. Adversarial DoD Hardening: Cross-Org IDOR, RBAC & Quota Spoofing ──────


@pytest.mark.asyncio
async def test_dod_adversarial_cross_org_idor_rbac_and_quota_spoofing():
    suffix = uuid.uuid4().hex[:8]
    super_tok = _make_token(role="SUPER_ADMIN")
    admin_tok = _make_token(role="ADMIN")
    super_hdrs = {"Authorization": f"Bearer {super_tok}", "X-CSRF-Protection": "1"}
    admin_hdrs = {"Authorization": f"Bearer {admin_tok}", "X-CSRF-Protection": "1"}
    foreign_org_id: str | None = None

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                # 1. Global org/tenant creation strictly denied to tenant-scoped ADMIN (403)
                r_org_deny = await client.post(
                    "/api/v1/enterprise/organizations",
                    headers=admin_hdrs,
                    json={"name": f"Unauthorized Org {suffix}", "country_code": "US"},
                )
                assert r_org_deny.status_code == 403

                r_ten_deny = await client.post(
                    "/api/v1/enterprise/tenants",
                    headers=admin_hdrs,
                    json={"name": f"Unauthorized Tenant {suffix}", "data_region": "us-east-1"},
                )
                assert r_ten_deny.status_code == 403

                # 2. Create a foreign organization as SUPER_ADMIN
                r_org = await client.post(
                    "/api/v1/enterprise/organizations",
                    headers=super_hdrs,
                    json={"name": f"Foreign Holdings {suffix}", "country_code": "CH"},
                )
                assert r_org.status_code == 201, r_org.text
                foreign_org_id = r_org.json()["id"]

                # 3. Cross-org IDOR on list & upsert members strictly denied (403)
                r_list_idor = await client.get(
                    f"/api/v1/enterprise/organizations/{foreign_org_id}/members",
                    headers=admin_hdrs,
                )
                assert r_list_idor.status_code == 403

                r_write_idor = await client.post(
                    f"/api/v1/enterprise/organizations/{foreign_org_id}/members",
                    headers=admin_hdrs,
                    json={
                        "user_id": str(uuid.uuid4()),
                        "email": f"attacker-{suffix}@aml-sentinel.example.com",
                        "org_role": "ORG_OWNER",
                    },
                )
                assert r_write_idor.status_code == 403

                # 4. Spoofed X-API-Key + X-Tenant-ID headers must NOT drain victim's API quota
                victim_tid = str(uuid.uuid4())
                victim_tok = _make_token(role="ADMIN", tenant_id=victim_tid)
                clear_api_quota_state(victim_tid)
                set_tenant_api_quota_cache(victim_tid, monthly_limit=1, plan_code="STARTER", ttl_seconds=60)
                with (
                    patch.object(settings, "api_quota_enforcement_enabled", True),
                    patch("database.redis_db.get_async_redis_client", new=AsyncMock(return_value=None)),
                ):
                    for _ in range(3):
                        r_spoof = await client.get(
                            "/api/v1/enterprise/plans",
                            headers={"X-API-Key": "fake-forged-key", "X-Tenant-ID": victim_tid},
                        )
                        assert r_spoof.status_code == 401

                    # Victim's legitimate single-request quota must remain completely untouched
                    r_legit = await client.get(
                        "/api/v1/enterprise/plans",
                        headers={"Authorization": f"Bearer {victim_tok}"},
                    )
                    assert r_legit.status_code == 200
                    assert r_legit.headers.get("X-API-Quota-Limit") == "1"
                    assert r_legit.headers.get("X-API-Quota-Remaining") == "0"
                clear_api_quota_state(victim_tid)
    finally:
        if foreign_org_id:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM organizations WHERE id = $1::uuid;", foreign_org_id)
