"""
Hostile QA Battery — Layer 3: End-to-End API & Contract Testing (Live ASGI)
===========================================================================
Adversarial E2E test suite exercising the real FastAPI ASGI stack (all middlewares,
RBAC/ABAC guards, CSRF, BodySizeLimit, RateLimiter, Idempotency, PostgreSQL RLS):
  1. HTTP contract violations (missing CSRF, bad Content-Type, gzip bomb, malformed
     JSON, deep nesting, >2 MiB body, mass-assignment extra fields, malformed UUIDs).
  2. Idempotency & replay (sequential replay, payload mismatch 422, concurrent burst).
  3. Auth & permission matrix (unauthenticated 401, cross-tenant 403/404, low-priv
     escalation 403, suspended-tenant JWT rejection 403).
  4. Rate limiting & quota exhaustion bursts (429 + Retry-After header verification).
"""

from __future__ import annotations

import asyncio
import gzip
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from config import settings
from database.postgres import get_async_db_conn
from main import app
from services.auth import create_access_token, invalidate_tenant_status_cache
from services.quotas import clear_api_quota_state, set_tenant_api_quota_cache

DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"


def _token(
    *,
    role: str = "ADMIN",
    tenant_id: str = DEFAULT_TENANT,
    username: str = "hostile_e2e_actor",
    user_id: str | None = None,
    mfa_verified: bool = True,
) -> str:
    now = datetime.now(UTC)
    return create_access_token(
        {
            "sub": username,
            "id": user_id or str(uuid.uuid4()),
            "role": role,
            "tenant_id": tenant_id,
            "mfa_verified": mfa_verified,
            "auth_time": int(now.timestamp()),
        },
        expires_delta=timedelta(hours=1),
    )


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


# ── 1. HTTP Contract Violations ───────────────────────────────────────────────


@pytest.mark.asyncio
async def test_e2e_http_contract_violations_content_type_gzip_json_depth_size_and_mass_assignment():
    tok = _token(role="ADMIN")
    base_hdrs = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}

    async with _client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            # 1a. Missing CSRF header on cookie-authenticated mutation -> 403
            r_csrf = await client.post(
                "/api/v1/enterprise/feature-flags",
                cookies={"access_token": tok},
                json={"flag_key": "csrf_probe", "name": "CSRF Probe"},
            )
            assert r_csrf.status_code == 403, f"Expected 403 on missing CSRF header, got {r_csrf.status_code}: {r_csrf.text}"

            # 1b. Unexpected Content-Type (text/plain) on JSON mutation -> 415
            r_ct = await client.post(
                "/api/v1/enterprise/feature-flags",
                headers={**base_hdrs, "Content-Type": "text/plain"},
                content=b'{"flag_key": "ct_probe", "name": "CT Probe"}',
            )
            assert r_ct.status_code == 415, f"Expected 415 on text/plain, got {r_ct.status_code}: {r_ct.text}"

            # 1c. Compressed inbound body (Content-Encoding: gzip decompression bomb defense) -> 415
            gz_body = gzip.compress(b'{"flag_key": "gz_probe", "name": "Gzip Probe"}')
            r_gz = await client.post(
                "/api/v1/enterprise/feature-flags",
                headers={**base_hdrs, "Content-Type": "application/json", "Content-Encoding": "gzip"},
                content=gz_body,
            )
            assert r_gz.status_code == 415, f"Expected 415 on gzip body, got {r_gz.status_code}: {r_gz.text}"

            # 1d. Unparseable / truncated JSON -> 400 or 422 (NEVER 500)
            r_bad_json = await client.post(
                "/api/v1/enterprise/feature-flags",
                headers={**base_hdrs, "Content-Type": "application/json"},
                content=b'{"flag_key": "broken_json", ',
            )
            assert r_bad_json.status_code in (400, 422), f"Expected 400/422, got {r_bad_json.status_code}"

            # 1e. Deeply nested JSON (depth 25 > limit 16) -> 400 before Pydantic
            deep: dict = {"leaf": 1}
            for _ in range(24):
                deep = {"nested": deep}
            r_deep = await client.post(
                "/api/v1/enterprise/feature-flags",
                headers=base_hdrs,
                json={"flag_key": "deep_probe", "name": "Deep", "targeting_rules": deep},
            )
            assert r_deep.status_code == 400, f"Expected 400 on deep JSON, got {r_deep.status_code}: {r_deep.text}"

            # 1f. Oversized payload (> 2 MiB default limit) -> 413 Payload Too Large
            huge_body = b'{"flag_key":"big","name":"' + (b"A" * (2 * 1024 * 1024 + 512)) + b'"}'
            r_big = await client.post(
                "/api/v1/enterprise/feature-flags",
                headers={**base_hdrs, "Content-Type": "application/json"},
                content=huge_body,
            )
            assert r_big.status_code == 413, f"Expected 413 on >2 MiB body, got {r_big.status_code}"

            # 1g. Mass-assignment / extra undeclared field injection -> 422 StrictBaseModel
            r_extra = await client.post(
                "/api/v1/enterprise/feature-flags",
                headers=base_hdrs,
                json={
                    "flag_key": "mass_assign_probe",
                    "name": "Mass Assign",
                    "is_super_admin": True,
                    "tenant_id": str(uuid.uuid4()),
                },
            )
            assert r_extra.status_code == 422, f"Expected 422 on extra fields, got {r_extra.status_code}: {r_extra.text}"

            # 1h. Malformed UUIDs, huge case_id, null-byte/RTL/XSS inputs -> strictly 4xx, NEVER 500
            for path in (
                "/api/v1/enterprise/tenants/not-a-uuid",
                "/api/v1/enterprise/organizations/../../etc/passwd/members",
                f"/api/v1/architecture/cases/{'X' * 200}/replay",
                "/api/v1/cases/not-a-uuid",
                "/api/v1/alerts/not-a-uuid",
            ):
                r_bad = await client.get(path, headers=base_hdrs)
                assert 400 <= r_bad.status_code < 500, f"GET {path} returned {r_bad.status_code}: {r_bad.text}"

            # 1i. Non-existent error responses must never leak Python tracebacks or SQL internals
            assert "Traceback" not in r_bad_json.text
            assert "asyncpg" not in r_bad_json.text.lower()


# ── 2. Idempotency & Replay (Sequential + Concurrent Burst) ───────────────────


@pytest.mark.asyncio
async def test_e2e_idempotency_sequential_replay_mismatch_422_and_concurrent_burst():
    tok = _token(role="ADMIN")
    flag_key = f"idem_hostile_{uuid.uuid4().hex[:8]}"
    seq_idem_key = f"hostile-seq-{uuid.uuid4().hex}"
    conc_idem_key = f"hostile-conc-{uuid.uuid4().hex}"
    conc_flag_key = f"idem_conc_{uuid.uuid4().hex[:8]}"

    payload_1 = {
        "flag_key": flag_key,
        "name": "Idempotent Flag",
        "description": "Created once",
        "enabled": True,
        "rollout_percentage": 40,
    }
    payload_diff = {**payload_1, "rollout_percentage": 90}

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                hdrs_seq = {
                    "Authorization": f"Bearer {tok}",
                    "X-CSRF-Protection": "1",
                    "Idempotency-Key": seq_idem_key,
                }
                # 2a. First call creates (201)
                r1 = await client.post("/api/v1/enterprise/feature-flags", headers=hdrs_seq, json=payload_1)
                assert r1.status_code == 201, r1.text

                # 2b. Sequential identical replay returns identical cached body + replay header
                r2 = await client.post("/api/v1/enterprise/feature-flags", headers=hdrs_seq, json=payload_1)
                assert r2.status_code == 201, r2.text
                assert r2.json()["id"] == r1.json()["id"]
                assert r2.headers.get("idempotency-replayed", "").lower() == "true"

                # 2c. Same Idempotency-Key with DIFFERENT payload -> 422 Unprocessable
                r3 = await client.post("/api/v1/enterprise/feature-flags", headers=hdrs_seq, json=payload_diff)
                assert r3.status_code == 422, f"Expected 422 on payload mismatch, got {r3.status_code}: {r3.text}"

                # 2d. Concurrent parallel burst of 6 identical POSTs with the same Idempotency-Key
                hdrs_conc = {
                    "Authorization": f"Bearer {tok}",
                    "X-CSRF-Protection": "1",
                    "Idempotency-Key": conc_idem_key,
                }
                conc_payload = {
                    "flag_key": conc_flag_key,
                    "name": "Concurrent Idem Flag",
                    "description": "Parallel burst",
                    "enabled": True,
                    "rollout_percentage": 25,
                }
                responses = await asyncio.gather(
                    *(
                        client.post("/api/v1/enterprise/feature-flags", headers=hdrs_conc, json=conc_payload)
                        for _ in range(6)
                    )
                )
                codes = [r.status_code for r in responses]
                assert all(c in (201, 409) for c in codes), f"Unexpected status codes under concurrent idem burst: {codes}"
                non_replayed_creates = [
                    r for r in responses
                    if r.status_code == 201 and r.headers.get("idempotency-replayed", "").lower() != "true"
                ]
                assert len(non_replayed_creates) == 1, f"Expected strictly 1 live creation, got {len(non_replayed_creates)} ({codes})"

        # Confirm DB holds strictly 1 row per flag_key
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            cnt1 = await conn.fetchval(
                "SELECT COUNT(*) FROM feature_flags WHERE tenant_id = $1::uuid AND flag_key = $2;",
                DEFAULT_TENANT,
                flag_key,
            )
            cnt2 = await conn.fetchval(
                "SELECT COUNT(*) FROM feature_flags WHERE tenant_id = $1::uuid AND flag_key = $2;",
                DEFAULT_TENANT,
                conc_flag_key,
            )
            assert cnt1 == 1
            assert cnt2 == 1
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute(
                "DELETE FROM feature_flags WHERE tenant_id = $1::uuid AND flag_key = ANY($2::text[]);",
                DEFAULT_TENANT,
                [flag_key, conc_flag_key],
            )


# ── 3. Auth, Cross-Tenant Isolation, Role Escalation & Suspended Tenants ──────


@pytest.mark.asyncio
async def test_e2e_auth_cross_tenant_isolation_privilege_escalation_and_suspended_tenant():
    suffix = uuid.uuid4().hex[:8]
    super_tok = _token(role="SUPER_ADMIN", username="super_matrix")
    super_hdrs = {"Authorization": f"Bearer {super_tok}", "X-CSRF-Protection": "1"}
    tenant_b_id: str | None = None
    org_a_id: str | None = None
    flag_a_key = f"iso_flag_{suffix}"

    try:
        async with _client() as client:
            # 3a. Unauthenticated requests across sensitive routes -> strictly 401
            unauth_endpoints = [
                ("GET", "/api/v1/enterprise/tenants"),
                ("GET", "/api/v1/enterprise/organizations"),
                ("GET", "/api/v1/enterprise/feature-flags"),
                ("GET", "/api/v1/enterprise/billing/invoices"),
                ("GET", "/api/v1/security/posture"),
                ("GET", "/api/v1/security/ip-blocklist"),
                ("GET", "/api/v1/architecture/blueprint"),
                ("GET", "/api/v1/audit/verify-chain"),
                ("GET", "/api/v1/cases"),
                ("GET", "/api/v1/alerts"),
            ]
            for method, path in unauth_endpoints:
                r = await client.request(method, path)
                assert r.status_code == 401, f"Unauthenticated {method} {path} returned {r.status_code}, expected 401"

            with patch("services.auth._verify_token_version", new=AsyncMock()):
                # Provision Tenant B and Org A as SUPER_ADMIN
                r_org = await client.post(
                    "/api/v1/enterprise/organizations",
                    headers=super_hdrs,
                    json={"name": f"Isolated Holdings {suffix}", "country_code": "CH"},
                )
                assert r_org.status_code == 201, r_org.text
                org_a_id = r_org.json()["id"]

                r_tb = await client.post(
                    "/api/v1/enterprise/tenants",
                    headers=super_hdrs,
                    json={"name": f"Tenant Bravo {suffix}", "data_region": "eu-west-1"},
                )
                assert r_tb.status_code == 201, r_tb.text
                tenant_b_id = r_tb.json()["id"]

                # Create a feature flag inside DEFAULT_TENANT (Tenant A)
                admin_a_hdrs = {"Authorization": f"Bearer {_token(role='ADMIN', tenant_id=DEFAULT_TENANT)}", "X-CSRF-Protection": "1"}
                r_fa = await client.post(
                    "/api/v1/enterprise/feature-flags",
                    headers=admin_a_hdrs,
                    json={"flag_key": flag_a_key, "name": "Tenant A Secret Flag", "enabled": True, "rollout_percentage": 100},
                )
                assert r_fa.status_code == 201, r_fa.text

                # 3b. Cross-tenant attacks by Tenant B ADMIN against Tenant A resources -> 403 or 404 (zero leak)
                admin_b_tok = _token(role="ADMIN", tenant_id=tenant_b_id, username="admin_bravo")
                admin_b_hdrs = {"Authorization": f"Bearer {admin_b_tok}", "X-CSRF-Protection": "1"}

                r_x_patch_ten = await client.patch(
                    f"/api/v1/enterprise/tenants/{DEFAULT_TENANT}",
                    headers=admin_b_hdrs,
                    json={"name": "Hijacked Tenant A"},
                )
                assert r_x_patch_ten.status_code == 403

                r_x_reparent = await client.patch(
                    f"/api/v1/enterprise/tenants/{tenant_b_id}",
                    headers=admin_b_hdrs,
                    json={"organization_id": org_a_id},
                )
                assert r_x_reparent.status_code == 403

                r_x_flags = await client.get("/api/v1/enterprise/feature-flags", headers=admin_b_hdrs)
                assert r_x_flags.status_code == 200
                assert all(f["flag_key"] != flag_a_key for f in r_x_flags.json()), "Cross-tenant feature flag leaked!"

                r_x_del_flag = await client.delete(f"/api/v1/enterprise/feature-flags/{flag_a_key}", headers=admin_b_hdrs)
                assert r_x_del_flag.status_code in (403, 404)

                # 3c. Low-privilege vertical escalation attacks -> strictly 403
                analyst_hdrs = {"Authorization": f"Bearer {_token(role='L1_ANALYST')}", "X-CSRF-Protection": "1"}
                auditor_hdrs = {"Authorization": f"Bearer {_token(role='AUDITOR')}", "X-CSRF-Protection": "1"}

                escalation_probes = [
                    ("POST", "/api/v1/enterprise/organizations", analyst_hdrs, {"name": "Evil Org", "country_code": "US"}),
                    ("POST", "/api/v1/enterprise/tenants", auditor_hdrs, {"name": "Evil Tenant", "data_region": "us-east-1"}),
                    ("POST", "/api/v1/security/ip-blocklist", admin_a_hdrs, {"ip": "203.0.113.10", "reason": "abuse", "ttl_seconds": 60}),
                    ("POST", "/api/v1/architecture/sagas/account-freeze", admin_a_hdrs, {"account_id": "ACC-1", "reason": "SoD test"}),
                    ("POST", "/api/v1/auth/provision", admin_a_hdrs, {"username": f"mlro_esc_{suffix}", "password": "VeryStrongPassword!2026#", "role": "MLRO"}),
                    ("POST", f"/api/v1/enterprise/billing/invoices/{uuid.uuid4()}/pay", admin_a_hdrs, {"payment_reference": "FAKE"}),
                    ("PUT", "/api/v1/enterprise/subscription", admin_a_hdrs, {"plan_code": "SOVEREIGN", "billing_cycle": "MONTHLY"}),
                    ("POST", "/api/v1/jobs", analyst_hdrs, {"job_type": "EMAIL_NOTIFICATION", "payload": {"recipient": "victim@external.example.com", "subject": "Phish"}}),
                ]
                for method, path, hdrs, body in escalation_probes:
                    r_esc = await client.request(method, path, headers=hdrs, json=body)
                    assert r_esc.status_code == 403, (
                        f"Privilege escalation NOT blocked on {method} {path}: got {r_esc.status_code} ({r_esc.text})"
                    )

                # 3d. Suspended tenant enforcement: SUPER_ADMIN suspends Tenant B -> Tenant B JWT immediately gets 403
                r_susp = await client.post(
                    f"/api/v1/enterprise/tenants/{tenant_b_id}/suspend",
                    headers=super_hdrs,
                    json={"reason": "Hostile QA suspension enforcement check"},
                )
                assert r_susp.status_code == 200
                assert r_susp.json()["status"] == "SUSPENDED"

                r_blocked = await client.get("/api/v1/enterprise/plans", headers=admin_b_hdrs)
                assert r_blocked.status_code == 403, (
                    f"Suspended tenant JWT was NOT blocked! Got {r_blocked.status_code}: {r_blocked.text}"
                )
    finally:
        if tenant_b_id:
            invalidate_tenant_status_cache(tenant_b_id)
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute(
                "DELETE FROM feature_flags WHERE tenant_id = $1::uuid AND flag_key = $2;",
                DEFAULT_TENANT,
                flag_a_key,
            )
            if tenant_b_id:
                await conn.execute("DELETE FROM tenants WHERE id = $1::uuid;", tenant_b_id)
            if org_a_id:
                await conn.execute("DELETE FROM organizations WHERE id = $1::uuid;", org_a_id)


# ── 4. Rate Limiting & API Quota Burst Exhaustion (429 + Retry-After) ─────────


@pytest.mark.asyncio
async def test_e2e_rate_limiting_and_api_quota_burst_return_429_with_retry_after():
    """Fires rapid bursts to confirm HTTP 429 Too Many Requests and numeric Retry-After header."""
    # 4a. Endpoint sliding-window RateLimiter burst (POST /api/v1/auth/password/reset/request limit=5/900s)
    async with _client() as client:
        with (
            patch("database.redis_db.get_async_redis_client", new=AsyncMock(return_value=None)),
            patch("services.rate_limiter.get_async_redis_client", new=AsyncMock(return_value=None)),
        ):
            statuses: list[int] = []
            retry_after_vals: list[str] = []
            for _ in range(8):
                r = await client.post(
                    "/api/v1/auth/password-reset/request",
                    headers={"X-CSRF-Protection": "1"},
                    json={"email": "burst-probe@example.com"},
                )
                statuses.append(r.status_code)
                if r.status_code == 429:
                    retry_after_vals.append(r.headers.get("retry-after", ""))

            assert 429 in statuses, f"RateLimiter burst never triggered 429! Statuses: {statuses}"
            assert all(v.isdigit() and int(v) > 0 for v in retry_after_vals), (
                f"Missing or non-numeric Retry-After on 429 response: {retry_after_vals}"
            )

    # 4b. Pure-ASGI TenantApiQuotaMiddleware burst exhaustion -> 429 + Retry-After
    burst_tid = str(uuid.uuid4())
    burst_tok = _token(role="ADMIN", tenant_id=burst_tid)
    clear_api_quota_state(burst_tid)
    set_tenant_api_quota_cache(burst_tid, monthly_limit=3, plan_code="STARTER", ttl_seconds=60)
    try:
        async with _client() as client:
            with (
                patch.object(settings, "api_quota_enforcement_enabled", True),
                patch("services.auth._verify_token_version", new=AsyncMock()),
                patch("database.redis_db.get_async_redis_client", new=AsyncMock(return_value=None)),
            ):
                q_statuses = []
                q_retry = []
                for _ in range(5):
                    r = await client.get(
                        "/api/v1/enterprise/plans",
                        headers={"Authorization": f"Bearer {burst_tok}"},
                    )
                    q_statuses.append(r.status_code)
                    if r.status_code == 429:
                        q_retry.append(r.headers.get("retry-after", ""))
                assert q_statuses[:3] == [200, 200, 200], f"Unexpected pre-quota statuses: {q_statuses}"
                assert q_statuses[3:] == [429, 429], f"Quota enforcement did not return 429: {q_statuses}"
                assert all(v.isdigit() and int(v) > 0 for v in q_retry), f"Invalid Retry-After: {q_retry}"
    finally:
        clear_api_quota_state(burst_tid)
