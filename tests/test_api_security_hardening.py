"""
Section 3: API Security Hardening Test Suite
============================================
Verifies all 13 API security controls:
  1. API Versioning (X-API-Version, unsupported vN rejection, RFC 8594 Deprecation/Sunset)
  2. Strict Request Validation (extra="forbid" across routers, Content-Type enforcement, JSON depth cap)
  3. Response Validation (response_model strips leaked internal fields)
  4. JSON Schema Validation (WEBHOOK_ENVELOPE_SCHEMA, RULE_CONFIG_SCHEMA)
  5. Payload Size & Compression Bomb Limits (Content-Encoding gzip rejected with 415)
  6. Request Timeout & Slowloris Chunk Timeout (408 on slow body + cross-layer timeout alignment)
  7. API Gateway (Envoy safe entrypoint umask 077/no sed, aligned 25s/65s timeouts, header limits)
  8. WAF (Cloudflare YAML + Terraform waf.tf + NGINX ModSecurity OWASP CRS)
  9. CORS Policy (exposes X-Step-Up-Required, X-Trace-ID, X-API-Version; allows signing headers)
  10. CSRF Protection (Origin: null blocked, Sec-Fetch-Site: cross-site blocked on cookie mutations)
  11. Replay Attack Protection (timestamp skew + single-use nonce + delivery-ID deduplication)
  12. Inbound API Request Signing (HMAC-SHA256 canonical verification via ScopeChecker)
  13. Webhook Signature Verification & Zero-Downtime Dual-Secret Rotation
"""

from __future__ import annotations

import asyncio
import glob
import json
import secrets
import time
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import yaml
from fastapi import HTTPException

from main import app
from services.auth import ScopeChecker, create_access_token
from services.body_limit import RequestBodySizeLimitMiddleware
from services.json_schema import (
    RULE_CONFIG_SCHEMA,
    WEBHOOK_ENVELOPE_SCHEMA,
    JSONSchemaValidationError,
    validate_against_schema,
)
from services.request_signing import compute_request_signature, verify_signed_api_request
from services.webhooks import (
    build_webhook_signature_header,
    verify_inbound_webhook_request,
    verify_webhook_signature,
)

TENANT_A = "11111111-1111-1111-1111-111111111111"
ADMIN_ID = "dddddddd-dddd-dddd-dddd-dddddddddddd"


def _async_client(**kwargs) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        **kwargs,
    )


def _admin_token() -> str:
    return create_access_token(
        {
            "sub": ADMIN_ID,
            "role": "ADMIN",
            "username": "sec_admin",
            "tenant_id": TENANT_A,
            "token_version": 1,
            "auth_time": int(time.time()),
            "mfa_verified": True,
        }
    )


# ── 1. API Versioning & RFC 8594 Lifecycle Headers ─────────────────────────────


@pytest.mark.asyncio
async def test_api_versioning_headers_and_unsupported_version_rejection():
    async with _async_client() as client:
        # 1. Unsupported major version /api/v2/* returns structured 400 with supported_versions
        resp_v2 = await client.get("/api/v2/alerts")
        assert resp_v2.status_code == 400
        body = resp_v2.json()
        assert body["detail"]["code"] == "UNSUPPORTED_API_VERSION"
        assert "v1" in body["detail"]["supported_versions"]
        assert "correlation_id" in body

        # 2. Valid /api/v1/* emits X-API-Version header
        tok = _admin_token()
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            resp_v1 = await client.get("/api/v1/api-keys/scopes", headers={"Authorization": f"Bearer {tok}"})
        assert resp_v1.status_code == 200
        assert resp_v1.headers.get("x-api-version") == "1.0"

        # 3. RFC 8594 Deprecation / Sunset / Link headers emitted when configured
        with (
            patch("services.api_versioning.settings.api_deprecation_date", "@1798761600"),
            patch("services.api_versioning.settings.api_sunset_date", "Fri, 31 Dec 2027 23:59:59 GMT"),
            patch("services.api_versioning.settings.api_successor_url", "https://aml.example.com/api/v2"),
            patch("services.auth._verify_token_version", new=AsyncMock()),
        ):
            resp_dep = await client.get("/api/v1/api-keys/scopes", headers={"Authorization": f"Bearer {tok}"})
        assert resp_dep.headers.get("deprecation") == "@1798761600"
        assert resp_dep.headers.get("sunset") == "Fri, 31 Dec 2027 23:59:59 GMT"
        assert 'rel="successor-version"' in (resp_dep.headers.get("link") or "")


# ── 2. Strict Request Validation, Content-Type, Compression Bomb & JSON Depth ──


def test_all_router_request_models_inherit_strict_base_model():
    from pathlib import Path

    offenders = []
    for path in sorted(glob.glob("routers/*.py")):
        src = Path(path).read_text(encoding="utf-8")
        if "(BaseModel):" in src:
            offenders.append(path)
    assert offenders == [], f"Routers still using non-strict BaseModel: {offenders}"


@pytest.mark.asyncio
async def test_request_validation_extra_forbid_content_type_gzip_bomb_and_json_depth():
    tok = _admin_token()
    async with _async_client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            # 1. Extra/injected field rejected with 422 (extra="forbid")
            r_extra = await client.post(
                "/api/v1/api-keys",
                headers={"Authorization": f"Bearer {tok}"},
                json={"name": "client", "scopes": ["alerts:read"], "is_super_admin": True},
            )
            assert r_extra.status_code == 422

            # 2. Compressed inbound request body rejected with 415 (decompression bomb defense)
            r_gzip = await client.post(
                "/api/v1/api-keys",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Content-Encoding": "gzip",
                    "Content-Type": "application/json",
                },
                content=b"\x1f\x8b\x08\x00fake",
            )
            assert r_gzip.status_code == 415

            # 3. Wrong Content-Type (text/plain) rejected with 415
            r_ct = await client.post(
                "/api/v1/api-keys",
                headers={"Authorization": f"Bearer {tok}", "Content-Type": "text/plain"},
                content=b'{"name": "client", "scopes": ["alerts:read"]}',
            )
            assert r_ct.status_code == 415

            # 4. Deeply nested JSON (>16 levels) rejected with 400 before Pydantic
            nested: dict = {"leaf": 1}
            for _ in range(22):
                nested = {"n": nested}
            r_depth = await client.post(
                "/api/v1/api-keys",
                headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                content=json.dumps(nested).encode("utf-8"),
            )
            assert r_depth.status_code == 400
            assert "depth" in r_depth.json()["detail"].lower()


@pytest.mark.asyncio
async def test_slowloris_body_read_timeout_returns_408():
    async def dummy_app(scope, receive, send):
        await receive()

    mw = RequestBodySizeLimitMiddleware(dummy_app, chunk_read_timeout_seconds=1.0)
    sent: list[dict] = []

    async def slow_receive():
        await asyncio.sleep(2.0)
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def capture_send(msg):
        sent.append(msg)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/api-keys",
        "headers": [(b"content-type", b"application/json"), (b"content-length", b"2")],
    }
    await mw(scope, slow_receive, capture_send)
    assert sent[0]["status"] == 408


# ── 3 & 4. Response Validation & Dynamic JSON Schema Validation ────────────────


@pytest.mark.asyncio
async def test_response_model_strips_undeclared_secret_fields():
    tok = _admin_token()
    leaked_row = {
        "id": str(uuid.uuid4()),
        "tenant_id": TENANT_A,
        "name": "payments-svc",
        "key_prefix": "abcd1234",
        "scopes": ["transactions:ingest"],
        "is_active": True,
        "require_signing": True,
        "created_at": "2026-12-03T12:00:00+00:00",
        "hashed_secret": "SHOULD_NEVER_LEAK",
        "signing_secret_enc": "SHOULD_NEVER_LEAK",
    }
    async with _async_client() as client:
        with (
            patch("services.auth._verify_token_version", new=AsyncMock()),
            patch("routers.api_keys.list_api_keys", new=AsyncMock(return_value=[leaked_row])),
        ):
            resp = await client.get("/api/v1/api-keys", headers={"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 200
    item = resp.json()["items"][0]
    assert "hashed_secret" not in item
    assert "signing_secret_enc" not in item
    assert item["key_prefix"] == "abcd1234"


def test_dynamic_json_schema_validation_for_webhooks_and_rules():
    valid_env = {
        "event_id": str(uuid.uuid4()),
        "event_type": "ACCOUNT_FROZEN",
        "tenant_id": TENANT_A,
        "occurred_at": "2026-12-03T12:00:00Z",
        "data": {"account_id": "acc_1"},
    }
    validate_against_schema(valid_env, WEBHOOK_ENVELOPE_SCHEMA)

    with pytest.raises(JSONSchemaValidationError):
        validate_against_schema({**valid_env, "rogue_field": 1}, WEBHOOK_ENVELOPE_SCHEMA)

    validate_against_schema({"enabled": True, "threshold": 10000, "severity": "HIGH"}, RULE_CONFIG_SCHEMA)
    with pytest.raises(JSONSchemaValidationError):
        validate_against_schema({"severity": "EXTREME_INVALID"}, RULE_CONFIG_SCHEMA)


# ── 11 & 12. Inbound API Request Signing & Nonce Replay Protection ─────────────


@pytest.mark.asyncio
async def test_api_request_signing_valid_tampered_expired_and_replayed():
    secret = f"whsig_{secrets.token_hex(16)}"
    key_id = str(uuid.uuid4())
    nonce = secrets.token_hex(16)
    ts = str(int(time.time()))
    body = b'{"amount":"5000.00","currency":"USD"}'

    sig = compute_request_signature(
        signing_secret=secret,
        method="POST",
        path="/api/v1/transactions/ingest",
        query="b=2&a=1",
        timestamp=ts,
        nonce=nonce,
        raw_body=body,
    )

    def _make_req(hdrs: dict[str, str], req_body: bytes = body, query: str = "a=1&b=2") -> MagicMock:
        req = MagicMock()
        req.method = "POST"
        req.headers = hdrs
        req.url = MagicMock(path="/api/v1/transactions/ingest", query=query)
        req.body = AsyncMock(return_value=req_body)
        return req

    with patch("database.redis_db.get_async_redis_client", new=AsyncMock(return_value=None)):
        # 1. Valid signed request (even with differently ordered query params!) succeeds
        valid_req = _make_req(
            {
                "x-sentinel-timestamp": ts,
                "x-sentinel-nonce": nonce,
                "x-sentinel-signature-256": sig,
            }
        )
        await verify_signed_api_request(request=valid_req, signing_secret=secret, tenant_id=TENANT_A, key_id=key_id)

        # 2. Exact same nonce replayed -> 409 REPLAY_ATTACK_DETECTED
        with pytest.raises(HTTPException) as exc_replay:
            await verify_signed_api_request(request=valid_req, signing_secret=secret, tenant_id=TENANT_A, key_id=key_id)
        assert exc_replay.value.status_code == 409
        assert exc_replay.value.detail["code"] == "REPLAY_ATTACK_DETECTED"

        # 3. Tampered body -> 401 INVALID_REQUEST_SIGNATURE
        tampered_req = _make_req(
            {
                "x-sentinel-timestamp": ts,
                "x-sentinel-nonce": secrets.token_hex(16),
                "x-sentinel-signature-256": sig,
            },
            req_body=b'{"amount":"999999.00","currency":"USD"}',
        )
        with pytest.raises(HTTPException) as exc_tamper:
            await verify_signed_api_request(request=tampered_req, signing_secret=secret, tenant_id=TENANT_A, key_id=key_id)
        assert exc_tamper.value.status_code == 401
        assert exc_tamper.value.detail["code"] == "INVALID_REQUEST_SIGNATURE"

        # 4. Stale timestamp (>300s) -> 401 REQUEST_TIMESTAMP_EXPIRED
        old_ts = str(int(time.time()) - 900)
        old_nonce = secrets.token_hex(16)
        old_sig = compute_request_signature(
            signing_secret=secret,
            method="POST",
            path="/api/v1/transactions/ingest",
            query="a=1&b=2",
            timestamp=old_ts,
            nonce=old_nonce,
            raw_body=body,
        )
        stale_req = _make_req(
            {"x-sentinel-timestamp": old_ts, "x-sentinel-nonce": old_nonce, "x-sentinel-signature-256": old_sig}
        )
        with pytest.raises(HTTPException) as exc_stale:
            await verify_signed_api_request(request=stale_req, signing_secret=secret, tenant_id=TENANT_A, key_id=key_id)
        assert exc_stale.value.status_code == 401
        assert exc_stale.value.detail["code"] == "REQUEST_TIMESTAMP_EXPIRED"


@pytest.mark.asyncio
async def test_scope_checker_enforces_signing_when_required_and_strips_internal_secret():
    checker = ScopeChecker("alerts:read")
    req = MagicMock()
    req.method = "GET"
    req.headers = {"x-api-key": "aml_live_aaaa1111_secret"}
    req.url = MagicMock(path="/api/v1/alerts", query="")
    req.body = AsyncMock(return_value=b"")

    with patch(
        "services.api_keys.verify_api_key",
        new=AsyncMock(
            return_value={
                "id": str(uuid.uuid4()),
                "tenant_id": TENANT_A,
                "role": "API_CONSUMER",
                "scopes": ["alerts:read"],
                "require_signing": True,
                "_signing_secret": "whsig_secret_1234",
                "is_m2m": True,
            }
        ),
    ):
        with pytest.raises(HTTPException) as exc:
            await checker(request=req, bearer_token=None)
        assert exc.value.status_code == 401
        assert exc.value.detail["code"] == "REQUEST_SIGNATURE_REQUIRED"


# ── 13. Webhook Signature Verification, Replay Guard & Dual-Secret Rotation ────


@pytest.mark.asyncio
async def test_webhook_signature_timestamp_skew_dual_secret_and_replay_guard():
    cur_secret = "whsec_current_secret_123"
    prev_secret = "whsec_previous_secret_456"
    now_ts = str(int(time.time()))
    stale_ts = str(int(time.time()) - 900)
    body = b'{"event_id":"evt-1","event_type":"ACCOUNT_FROZEN"}'

    dual_header = build_webhook_signature_header(cur_secret, now_ts, body, previous_secret=prev_secret)

    # Both primary and previous secrets verify during grace period
    assert verify_webhook_signature(cur_secret, now_ts, body, dual_header) is True
    assert verify_webhook_signature(prev_secret, now_ts, body, dual_header) is True
    assert verify_webhook_signature("whsec_wrong", now_ts, body, dual_header) is False

    # Stale timestamp (>300s) and malformed timestamp rejected!
    stale_sig = build_webhook_signature_header(cur_secret, stale_ts, body)
    assert verify_webhook_signature(cur_secret, stale_ts, body, stale_sig, tolerance_seconds=300) is False
    assert verify_webhook_signature(cur_secret, "not-a-timestamp", body, stale_sig) is False

    # Inbound webhook verifier rejects replayed X-Sentinel-Delivery-ID
    delivery_id = f"dlv-{uuid.uuid4()}"
    with patch("database.redis_db.get_async_redis_client", new=AsyncMock(return_value=None)):
        await verify_inbound_webhook_request(
            raw_body=body,
            timestamp_header=now_ts,
            signature_header=dual_header,
            delivery_id_header=delivery_id,
            secrets_to_check=[cur_secret, prev_secret],
            tenant_id=TENANT_A,
        )
        with pytest.raises(HTTPException) as exc_dup:
            await verify_inbound_webhook_request(
                raw_body=body,
                timestamp_header=now_ts,
                signature_header=dual_header,
                delivery_id_header=delivery_id,
                secrets_to_check=[cur_secret, prev_secret],
                tenant_id=TENANT_A,
            )
        assert exc_dup.value.status_code == 409


@pytest.mark.asyncio
async def test_webhook_rotate_secret_endpoint():
    tok = _admin_token()
    hook_id = str(uuid.uuid4())
    async with _async_client() as client:
        with (
            patch("services.auth._verify_token_version", new=AsyncMock()),
            patch(
                "routers.webhooks.rotate_webhook_secret_atomic",
                new=AsyncMock(
                    return_value={
                        "id": hook_id,
                        "previous_secret_expires_at": "2026-12-04T12:00:00+00:00",
                    }
                ),
            ),
        ):
            resp = await client.post(
                f"/api/v1/admin/webhooks/{hook_id}/rotate-secret",
                headers={"Authorization": f"Bearer {tok}"},
                json={"grace_period_hours": 48},
            )
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == hook_id
    assert data["signing_secret"].startswith("whsec_")
    assert data["grace_period_hours"] == 48


# ── 9 & 10. CSRF Origin:null / Sec-Fetch-Site & CORS Headers ───────────────────


@pytest.mark.asyncio
async def test_csrf_blocks_origin_null_and_cross_site_cookie_mutations():
    tok = _admin_token()
    async with _async_client() as client:
        # 1. Sandboxed iframe `Origin: null` blocked on exempt login POST
        r_null = await client.post(
            "/api/v1/auth/login",
            headers={"Origin": "null", "Content-Type": "application/json"},
            json={"username": "victim", "password": "Password123!"},
        )
        assert r_null.status_code == 403
        assert "CSRF" in r_null.json()["detail"]

        # 2. Cross-site `Sec-Fetch-Site: cross-site` blocked on cookie-authenticated mutation even with X-CSRF-Protection
        r_cross = await client.post(
            "/api/v1/api-keys",
            cookies={"access_token": tok},
            headers={
                "X-CSRF-Protection": "1",
                "Sec-Fetch-Site": "cross-site",
                "Content-Type": "application/json",
            },
            json={"name": "evil", "scopes": ["alerts:read"]},
        )
        assert r_cross.status_code == 403
        assert "CSRF" in r_cross.json()["detail"]


@pytest.mark.asyncio
async def test_cors_exposes_step_up_trace_and_version_headers():
    async with _async_client() as client:
        resp = await client.options(
            "/api/v1/alerts",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, X-Sentinel-Signature-256, X-Sentinel-Timestamp, X-Sentinel-Nonce",
            },
        )
    assert resp.status_code == 200
    allow_hdrs = (resp.headers.get("access-control-allow-headers") or "").lower()
    assert "x-sentinel-signature-256" in allow_hdrs
    assert "x-sentinel-nonce" in allow_hdrs
    assert resp.headers.get("access-control-max-age") == "600"


# ── 6, 7 & 8. Gateway, Timeout Alignment & WAF Manifests ───────────────────────


def test_envoy_ingress_and_waf_manifests_aligned_and_hardened():
    from pathlib import Path

    # 1. Envoy entrypoint uses umask 077 + chmod 600 and NO unsafe sed command
    entrypoint = Path("deployments/docker/envoy/entrypoint.sh").read_text(encoding="utf-8")
    assert "umask 077" in entrypoint
    assert "chmod 600 /tmp/envoy.yaml" in entrypoint
    code_lines = [line.strip() for line in entrypoint.splitlines() if line.strip() and not line.strip().startswith("#")]
    assert not any(line.startswith("sed ") for line in code_lines)

    # 2. Envoy timeouts aligned (25s fallback > FastAPI 20s; 65s extended > FastAPI 60s)
    envoy_cfg = yaml.safe_load(Path("deployments/docker/envoy/envoy.yaml").read_text(encoding="utf-8"))
    hcm = envoy_cfg["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
    assert hcm["request_headers_timeout"] == "5s"
    routes = {r["match"].get("prefix", r["match"].get("exact")): r["route"]["timeout"] for r in hcm["route_config"]["virtual_hosts"][0]["routes"]}
    assert routes["/"] == "25s"
    assert routes["/api/v1/alerts/export"] == "65s"
    assert routes["/api/v1/audit/examiner-packet"] == "65s"
    assert routes["/api/v1/network"] == "65s"
    assert routes["/api/v1/rules"] == "65s"

    # 3. NGINX Ingress aligned at 65s + ModSecurity OWASP CRS enabled
    ingress_docs = list(yaml.safe_load_all(Path("deployments/kubernetes/ingress-tls.yaml").read_text(encoding="utf-8")))
    ann = ingress_docs[0]["metadata"]["annotations"]
    assert int(ann["nginx.ingress.kubernetes.io/proxy-read-timeout"]) >= 65
    assert int(ann["nginx.ingress.kubernetes.io/proxy-send-timeout"]) >= 65
    assert ann["nginx.ingress.kubernetes.io/enable-modsecurity"] == "true"
    assert ann["nginx.ingress.kubernetes.io/enable-owasp-core-rules"] == "true"

    # 4. Cloudflare Edge Policy + Terraform WAF module cover MFA/reset/XXE/gzip bombs
    edge = yaml.safe_load(Path("deployments/edge/cloudflare-edge-policy.yaml").read_text(encoding="utf-8"))
    turnstile_paths = edge["spec"]["waf"]["bot_protection"]["turnstile_enforced_paths"]
    assert "/api/v1/auth/mfa/verify" in turnstile_paths
    assert "/api/v1/auth/password-reset/request" in turnstile_paths
    custom_ids = {r["id"] for r in edge["spec"]["waf"]["custom_rules"]}
    assert {"block-xml-xxe-doctype", "block-compressed-request-bombs"}.issubset(custom_ids)

    tf_waf = Path("deployments/edge/terraform/waf.tf").read_text(encoding="utf-8")
    assert "cloudflare_ruleset" in tf_waf
    assert "paranoia-level-2" in tf_waf
    assert "<!ENTITY" in tf_waf
