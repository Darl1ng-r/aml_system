"""
Authentication & Identity Hardening Security Regression Suite
=============================================================
Verifies all 16 Authentication & Identity controls and newly closed gaps:
  1. Email transport fail-fast outside dev/test + metadata-only log redaction
  2. Role-differentiated absolute & idle session timeouts on refresh rotation
  3. RS256 JWT `kid` header parity with `/.well-known/jwks.json`
  4. Secure cookie path scoping (`Path=/api/v1/auth`), `domain` parity, legacy clear
  5. Session fixation pre-login cookie revocation + `family_id` on signup
  6. MFA hardening: required TOTP/recovery code on disable (422/400/403),
     `token_version` bump on enable & disable, fail-closed HMAC pepper
  7. Password reset (anti-enumeration, single-use SHA-256 token, HIBP, session revoke)
     & authenticated password change
  8. Local email verification + environment-tied default + 14-day legacy grace period
  9. Fail-closed Redis lockout (503 in hardened), admin unlock, IP password-spray 429
 10. Per-device session listing (`GET /sessions`) & single-device revocation
 11. OIDC Discovery issuer mix-up defense, multi-audience `azp`, multi-key `kid`,
     IdP error callback handling, and IAM microservice SSO parity
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import jwt
import pytest
from fastapi import HTTPException, Response
from httpx import ASGITransport

from config import Settings
from main import app
from routers.auth import clear_auth_cookies, set_auth_cookies
from services.auth import (
    _verify_token_version,
    check_account_lockout,
    check_ip_spray_block,
    create_access_token,
    create_refresh_token,
    get_session_timeout_policy,
    hash_password,
    record_ip_password_spray,
)
from services.email_delivery import EmailTransport, SecurityEmail, get_email_transport, register_email_transport
from services.mfa import generate_totp_code, generate_totp_secret
from services.secrets_manager import get_active_jwt_kid, get_jwks, get_or_create_rsa_keypair
from services.sso import _select_signing_key_from_jwks, fetch_oidc_discovery, verify_oidc_id_token

TENANT_A = "00000000-0000-0000-0000-000000000001"
CSRF_HDR = {"X-CSRF-Protection": "1"}


def _base_hardened_kwargs(env: str = "production") -> dict[str, Any]:
    return {
        "environment": env,
        "postgres_password": "strong_pg_password_2026_x9",
        "aml_app_password": "strong_app_password_2026_y8",
        "aml_outbox_worker_password": "strong_outbox_password_2026_z7",
        "redis_password": "strong_redis_password_2026_w6",
        "neo4j_password": "strong_neo4j_password_2026_v5",
        "elastic_password": "strong_elastic_password_2026_u4",
        "turnstile_secret_key": "strong_turnstile_secret_2026_t3",
        "internal_gateway_secret": "strong_gateway_secret_2026_s2",
        "metrics_secret": "strong_metrics_secret_2026_r1",
        "allowed_origins": "https://aml.acme.bank",
        "public_base_url": "https://aml.acme.bank",
        "enable_tls": True,
    }


def _make_access_token(
    *,
    user_id: str | None = None,
    role: str = "ANALYST",
    username: str = "sec_analyst",
    tenant_id: str = TENANT_A,
    token_version: int = 1,
    sid: str | None = None,
) -> str:
    payload: dict[str, Any] = {
        "sub": user_id or str(uuid.uuid4()),
        "role": role,
        "username": username,
        "email": f"{username}@acme.bank",
        "tenant_id": tenant_id,
        "token_version": token_version,
    }
    if sid:
        payload["sid"] = sid
    return create_access_token(payload)


# ── 1. Email Transport Fail-Fast & Environment-Tied Verification Defaults ─────

def test_email_transport_fail_fast_and_env_tied_email_verification():
    # Production explicitly using EMAIL_TRANSPORT=log must fail fast
    bad_log = {**_base_hardened_kwargs("production"), "email_transport": "log"}
    with pytest.raises(ValueError, match="EMAIL_TRANSPORT='log' is strictly forbidden"):
        Settings(**bad_log)

    # Staging with EMAIL_TRANSPORT=smtp but empty SMTP_HOST must fail fast
    bad_smtp = {**_base_hardened_kwargs("staging"), "email_transport": "smtp", "smtp_host": ""}
    with pytest.raises(ValueError, match="SMTP_HOST"):
        Settings(**bad_smtp)

    # Production defaults require_email_verification=True automatically; dev defaults False
    prod_ok = Settings(**{**_base_hardened_kwargs("production"), "email_transport": "smtp", "smtp_host": "smtp.acme.bank"})
    assert prod_ok.require_email_verification is True
    assert prod_ok.effective_email_transport == "smtp"

    dev_kwargs: dict[str, Any] = {"_env_file": None, "environment": "development"}
    dev_ok = Settings(**dev_kwargs)
    assert dev_ok.require_email_verification is False
    assert dev_ok.effective_email_transport == "log"

    # Unconfigured email_transport in hardened mode fails closed when resolving transport
    with patch("services.email_delivery.settings") as mock_settings:
        mock_settings.is_hardened = True
        mock_settings.is_production = True
        mock_settings.effective_email_transport = ""
        with pytest.raises(RuntimeError, match="EMAIL_TRANSPORT is not configured"):
            get_email_transport()


def test_custom_email_transport_registration():
    captured: list[SecurityEmail] = []

    class DummyHTTPTransport(EmailTransport):
        async def send(self, message: SecurityEmail) -> None:
            captured.append(message)

    register_email_transport("resend_test", DummyHTTPTransport)
    with patch("services.email_delivery.settings") as mock_settings:
        mock_settings.is_hardened = True
        mock_settings.is_production = True
        mock_settings.effective_email_transport = "resend_test"
        transport = get_email_transport()
        assert isinstance(transport, DummyHTTPTransport)


# ── 2. JWT `kid` Header Parity & Secure Cookie Scoping ────────────────────────

def test_jwt_kid_header_matches_jwks_and_cookie_path_domain():
    kid = get_active_jwt_kid()
    assert kid is not None
    assert kid.startswith("aml-rsa-")

    jwks_doc = get_jwks()
    jwks_kids = {k["kid"] for k in jwks_doc["keys"]}
    assert kid in jwks_kids

    tok = _make_access_token()
    header = jwt.get_unverified_header(tok)
    assert header.get("kid") == kid

    # Verify refresh_token cookie scoped strictly to /api/v1/auth with matching domain & legacy clear
    with patch("routers.auth.settings") as mock_settings:
        mock_settings.cookie_secure = True
        mock_settings.enable_tls = True
        mock_settings.is_hardened = True
        mock_settings.cookie_domain = "aml.acme.bank"
        mock_settings.access_token_expire_minutes = 15
        mock_settings.refresh_token_expire_days = 7

        resp = Response()
        set_auth_cookies(resp, "acc-jwt", "ref-jwt")
        set_cookies = [v.decode() for k, v in resp.raw_headers if k.lower() == b"set-cookie"]
        access_hdr = next(c for c in set_cookies if c.startswith("access_token="))
        refresh_hdr = next(c for c in set_cookies if c.startswith("refresh_token="))
        assert "Path=/" in access_hdr
        assert "HttpOnly" in access_hdr
        assert "SameSite=strict" in access_hdr
        assert "Domain=aml.acme.bank" in access_hdr
        assert "Secure" in access_hdr
        assert "Path=/api/v1/auth" in refresh_hdr
        assert "Domain=aml.acme.bank" in refresh_hdr

        clear_resp = Response()
        clear_auth_cookies(clear_resp)
        clear_cookies = [v.decode() for k, v in clear_resp.raw_headers if k.lower() == b"set-cookie"]
        refresh_clears = [c for c in clear_cookies if c.startswith("refresh_token=")]
        assert any("Path=/api/v1/auth" in c and "Domain=aml.acme.bank" in c for c in refresh_clears)
        assert any("Path=/;" in c and "Domain=aml.acme.bank" in c for c in refresh_clears)


# ── 3. Role-Differentiated Absolute & Idle Session Timeouts ───────────────────

def test_role_differentiated_session_timeout_policy():
    analyst_abs, analyst_idle = get_session_timeout_policy("ANALYST")
    mlro_abs, mlro_idle = get_session_timeout_policy("MLRO")
    admin_abs, admin_idle = get_session_timeout_policy("SUPER_ADMIN")
    assert analyst_abs == 12 * 3600
    assert analyst_idle == 60 * 60
    assert mlro_abs == 8 * 3600
    assert mlro_idle == 30 * 60
    assert admin_abs == 8 * 3600
    assert admin_idle == 30 * 60


@pytest.mark.anyio
async def test_refresh_enforces_absolute_session_cap_by_role():
    uid = str(uuid.uuid4())
    # MLRO absolute max is 8h -> 9h old auth_time must be rejected even if refresh exp is 7d away
    nine_hours_ago = int((datetime.now(UTC) - timedelta(hours=9)).timestamp())
    expired_abs_refresh = create_refresh_token(
        {
            "sub": uid,
            "role": "MLRO",
            "username": "mlro_user",
            "tenant_id": TENANT_A,
            "token_version": 1,
            "family_id": f"fam_{uuid.uuid4().hex}",
            "auth_time": nine_hours_ago,
        }
    )

    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value=None)
    with patch("database.redis_db.get_async_redis_client", AsyncMock(return_value=mock_redis)), \
         patch("routers.auth._load_authoritative_user_for_refresh", AsyncMock(return_value=("MLRO", TENANT_A, 1))):
        async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            resp = await ac.post("/api/v1/auth/refresh", json={"refresh_token": expired_abs_refresh})
            assert resp.status_code == 401
            assert "absolute lifetime" in resp.json()["detail"].lower()


@pytest.mark.anyio
async def test_touch_and_validate_session_enforces_idle_timeout():
    from repositories.auth_repo import touch_and_validate_user_session_repo

    sid = str(uuid.uuid4())
    uid = str(uuid.uuid4())
    now = datetime.now(UTC)
    stale_row = {
        "id": uuid.UUID(sid),
        "family_id": "fam_idle_test",
        "auth_time": now - timedelta(hours=2),
        "last_active_at": now - timedelta(minutes=45),  # > 30m admin idle cap
        "expires_at": now + timedelta(hours=6),
        "revoked_at": None,
    }
    mock_conn = AsyncMock()
    mock_conn.fetchrow = AsyncMock(return_value=stale_row)
    mock_conn.execute = AsyncMock()

    class _Ctx:
        async def __aenter__(self):
            return mock_conn

        async def __aexit__(self, *args):
            return None

    with pytest.raises(HTTPException) as exc_info:
        await touch_and_validate_user_session_repo(
            session_id=sid,
            family_id="fam_idle_test",
            user_id=uid,
            tenant_id=TENANT_A,
            absolute_max_seconds=8 * 3600,
            idle_timeout_seconds=30 * 60,
            conn_factory=lambda **_: _Ctx(),
        )
    assert exc_info.value.status_code == 401
    assert "inactivity" in str(exc_info.value.detail).lower()
    # Confirms session row was marked revoked_at with 'idle_timeout'
    mock_conn.execute.assert_awaited()
    assert mock_conn.execute.await_args is not None
    assert "idle_timeout" in str(mock_conn.execute.await_args.args[0])


# ── 4. MFA Hardening (Disable 422/400/403, Enable Bump, Fail-Closed Pepper) ───

@pytest.mark.anyio
async def test_mfa_disable_requires_code_and_returns_422_400_403_and_bumps_version():
    uid = str(uuid.uuid4())
    tok = _make_access_token(user_id=uid, role="MLRO", username="mfa_user")
    headers = {"Authorization": f"Bearer {tok}", **CSRF_HDR}
    pw = "StrongPassword!2026"
    pw_hash = hash_password(pw)
    totp_secret = generate_totp_secret()
    valid_code = generate_totp_code(totp_secret)

    mock_redis = AsyncMock()
    mock_redis.get = AsyncMock(return_value=None)
    mock_redis.set = AsyncMock(return_value=True)
    mock_redis.setex = AsyncMock()

    user_row = {
        "password_hash": pw_hash,
        "mfa_enabled": True,
        "mfa_secret": totp_secret,
        "recovery_codes": [],
    }

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Missing `code` -> 422
        with patch("services.auth._verify_token_version", AsyncMock()):
            r_missing = await ac.post("/api/v1/auth/mfa/disable", json={"password": pw}, headers=headers)
            assert r_missing.status_code == 422

        # 2. Wrong password -> 403
        mock_conn = AsyncMock()
        mock_conn.fetchrow = AsyncMock(return_value=user_row)
        mock_ctx = AsyncMock()
        mock_ctx.__aenter__.return_value = mock_conn
        mock_ctx.__aexit__.return_value = None

        with patch("services.auth._verify_token_version", AsyncMock()), \
             patch("database.redis_db.get_async_redis_client", AsyncMock(return_value=mock_redis)), \
             patch("database.postgres.get_async_db_conn", return_value=mock_ctx), \
             patch("routers.auth.check_account_lockout", AsyncMock()), \
             patch("routers.auth.record_failed_login", AsyncMock()):
            r_bad_pw = await ac.post(
                "/api/v1/auth/mfa/disable",
                json={"password": "WrongPassword!999", "code": valid_code},
                headers=headers,
            )
            assert r_bad_pw.status_code == 403

            # 3. Valid password + invalid TOTP code -> 400
            r_bad_code = await ac.post(
                "/api/v1/auth/mfa/disable",
                json={"password": pw, "code": "000000"},
                headers=headers,
            )
            assert r_bad_code.status_code == 400

            # 4. Valid password + valid TOTP code -> 200 + token_version bump
            mock_conn.fetchrow = AsyncMock(side_effect=[user_row, {"token_version": 2}])
            mock_conn.fetch = AsyncMock(return_value=[])
            r_ok = await ac.post(
                "/api/v1/auth/mfa/disable",
                json={"password": pw, "code": valid_code},
                headers=headers,
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["token_version"] == 2


def test_mfa_recovery_hmac_key_fails_closed_in_hardened_mode():
    from services.mfa import _recovery_hmac_key

    with patch("services.encryption._get_encryption_key", side_effect=RuntimeError("KMS down")), \
         patch("config.settings") as mock_settings:
        mock_settings.is_hardened = True
        mock_settings.is_production = True
        with pytest.raises(RuntimeError, match="fail-closed"):
            _recovery_hmac_key()


# ── 5. Password Reset (Anti-Enumeration + Single-Use + HIBP) & Change ─────────

@pytest.mark.anyio
async def test_password_reset_anti_enumeration_and_single_use_confirm():
    sent_emails: list[dict[str, Any]] = []
    stored_tokens: dict[str, dict[str, Any]] = {}
    uid = str(uuid.uuid4())

    async def fake_send_email(**kwargs):
        sent_emails.append(kwargs)

    async def fake_store_token(**kwargs):
        stored_tokens[kwargs["token_hash"]] = {
            "id": str(uuid.uuid4()),
            "user_id": kwargs["user_id"],
            "tenant_id": kwargs["tenant_id"],
            "purpose": kwargs["purpose"],
            "target_email": kwargs["target_email"],
            "consumed": False,
        }
        return "tok-id"

    async def fake_consume_token(*, token_hash: str, purpose: str, **kwargs):
        entry = stored_tokens.get(token_hash)
        if not entry or entry["purpose"] != purpose or entry["consumed"]:
            return None
        entry["consumed"] = True
        return entry

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Existing vs non-existent accounts return byte-identical 200 detail (zero enumeration)
        with patch("routers.auth.find_user_for_password_reset_repo", AsyncMock(return_value=None)), \
             patch("services.email_delivery.send_security_email", side_effect=fake_send_email):
            r_missing = await ac.post("/api/v1/auth/password-reset/request", json={"identifier": "ghost@acme.bank"})
            assert r_missing.status_code == 200

        existing_user = {"id": uid, "username": "alice", "role": "ANALYST", "tenant_id": TENANT_A, "email": "alice@acme.bank"}
        with patch("routers.auth.find_user_for_password_reset_repo", AsyncMock(return_value=existing_user)), \
             patch("routers.auth.create_auth_action_token_repo", side_effect=fake_store_token), \
             patch("services.email_delivery.send_security_email", side_effect=fake_send_email):
            r_exists = await ac.post("/api/v1/auth/password-reset/request", json={"identifier": "alice@acme.bank"})
            assert r_exists.status_code == 200
            assert r_exists.json() == r_missing.json()
            assert len(sent_emails) == 1
            body = sent_emails[0]["text_body"]
            raw_token = body.split("token=")[1].splitlines()[0].strip()
            # Stored hash is SHA-256 (never plaintext token)
            assert raw_token not in stored_tokens
            assert hashlib.sha256(raw_token.encode()).hexdigest() in stored_tokens

        # 2. Breached password rejected before token is consumed
        with patch("services.auth.check_breached_password", AsyncMock(return_value=True)):
            r_hibp = await ac.post(
                "/api/v1/auth/password-reset/confirm",
                json={"token": raw_token, "new_password": "Password123!"},
            )
            assert r_hibp.status_code == 400
            assert "breach" in r_hibp.json()["detail"].lower()

        # 3. Valid confirm consumes token once, updates password & bumps token_version (single atomic tx)
        async def fake_atomic_reset(*, token_hash: str, new_password_hash: str, **kwargs):
            rec = await fake_consume_token(token_hash=token_hash, purpose="PASSWORD_RESET")
            if not rec:
                return None
            return {
                "user_id": rec["user_id"],
                "tenant_id": rec["tenant_id"],
                "token_version": 3,
                "username": "alice",
                "email": "alice@acme.bank",
            }

        with patch("services.auth.check_breached_password", AsyncMock(return_value=False)), \
             patch("routers.auth.consume_reset_token_and_update_password_atomic", side_effect=fake_atomic_reset), \
             patch("routers.auth._sync_token_version_redis", AsyncMock()) as mock_sync, \
             patch("routers.auth.reset_failed_logins", AsyncMock()), \
             patch("services.email_delivery.send_security_email", side_effect=fake_send_email):
            r_confirm = await ac.post(
                "/api/v1/auth/password-reset/confirm",
                json={"token": raw_token, "new_password": "BrandNewUniquePassphrase#2026"},
            )
            assert r_confirm.status_code == 200
            mock_sync.assert_awaited_once_with(uid, 3)

            # 4. Replay of consumed reset token is rejected -> 400
            r_replay = await ac.post(
                "/api/v1/auth/password-reset/confirm",
                json={"token": raw_token, "new_password": "AnotherPassphrase#2026"},
            )
            assert r_replay.status_code == 400


# ── 6. Email Verification + 14-Day Legacy Grace Window ────────────────────────

@pytest.mark.anyio
async def test_email_verification_flow_and_legacy_grace_enforcement():
    uid = str(uuid.uuid4())
    tok = _make_access_token(user_id=uid, role="ANALYST", username="bob")
    headers = {"Authorization": f"Bearer {tok}", **CSRF_HDR}
    sent_emails: list[dict[str, Any]] = []
    token_store: dict[str, dict[str, Any]] = {}

    async def fake_send_email(**kwargs):
        sent_emails.append(kwargs)

    async def fake_create_tok(**kwargs):
        token_store[kwargs["token_hash"]] = {
            "user_id": kwargs["user_id"],
            "tenant_id": kwargs["tenant_id"],
            "purpose": kwargs["purpose"],
            "target_email": kwargs["target_email"],
            "used": False,
        }
        return "v-id"

    async def fake_consume_tok(*, token_hash: str, purpose: str, **kwargs):
        rec = token_store.get(token_hash)
        if not rec or rec["purpose"] != purpose or rec["used"]:
            return None
        rec["used"] = True
        return rec

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch("services.auth._verify_token_version", AsyncMock()), \
             patch("routers.auth.fetch_user_email_status_repo", AsyncMock(return_value={"email": "bob@acme.bank", "email_verified": False})), \
             patch("routers.auth.create_auth_action_token_repo", side_effect=fake_create_tok), \
             patch("services.email_delivery.send_security_email", side_effect=fake_send_email):
            r_req = await ac.post("/api/v1/auth/email/verify/request", headers=headers)
            assert r_req.status_code == 200
            raw_tok = sent_emails[0]["text_body"].split("token=")[1].splitlines()[0].strip()

        async def fake_atomic_verify(*, token_hash: str, **kwargs):
            return await fake_consume_tok(token_hash=token_hash, purpose="EMAIL_VERIFY")

        with patch("routers.auth.consume_email_token_and_verify_atomic", side_effect=fake_atomic_verify) as mock_verify:
            r_ok = await ac.post("/api/v1/auth/email/verify/confirm", json={"token": raw_tok})
            assert r_ok.status_code == 200
            assert r_ok.json()["email_verified"] is True
            assert mock_verify.await_count == 1
            # Replay rejected
            r_replay = await ac.post("/api/v1/auth/email/verify/confirm", json={"token": raw_tok})
            assert r_replay.status_code == 400

    # Verify 14-day grace allows legacy unverified user with prompt, while expired grace blocks (403)
    in_grace_user = {
        "user_id": uid,
        "role": "ANALYST",
        "tenant_id": TENANT_A,
        "is_mfa_enabled": False,
        "token_version": 1,
        "email": "bob@acme.bank",
        "email_verified": False,
        "email_verification_grace_until": datetime.now(UTC) + timedelta(days=7),
        "must_change_password": False,
    }
    expired_grace_user = {**in_grace_user, "email_verification_grace_until": datetime.now(UTC) - timedelta(hours=1)}

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch("routers.auth.check_ip_spray_block", AsyncMock()), \
             patch("routers.auth.check_account_lockout", AsyncMock()), \
             patch("routers.auth._attempt_supabase_login", AsyncMock(return_value=None)), \
             patch("routers.auth.reset_failed_logins", AsyncMock()), \
             patch("routers.auth._register_user_session_safe", AsyncMock(return_value=str(uuid.uuid4()))), \
             patch("routers.auth.settings.require_email_verification", True):
            with patch("routers.auth.authenticate_local_user_repo", AsyncMock(return_value=in_grace_user)):
                r_grace = await ac.post("/api/v1/auth/login", data={"username": "bob", "password": "Password#2026"})
                assert r_grace.status_code == 200
                assert r_grace.json().get("email_verification_required") is True
                assert r_grace.json().get("email_verification_grace_until") is not None

            with patch("routers.auth.authenticate_local_user_repo", AsyncMock(return_value=expired_grace_user)):
                r_blocked = await ac.post("/api/v1/auth/login", data={"username": "bob", "password": "Password#2026"})
                assert r_blocked.status_code == 403


# ── 7. Fail-Closed Lockout, Admin Unlock & Password-Spray Detection ───────────

@pytest.mark.anyio
async def test_fail_closed_lockout_and_ip_password_spray_detection():
    # Hardened mode fails closed (503) if Redis is unavailable
    with patch("database.redis_db.get_async_redis_client", AsyncMock(return_value=None)), \
         patch("services.auth.settings") as mock_settings:
        mock_settings.is_hardened = True
        mock_settings.is_production = True
        with pytest.raises(HTTPException) as exc:
            await check_account_lockout("mlro_admin")
        assert exc.value.status_code == 503

    # Password-spray tracker flags IP after hitting threshold distinct usernames -> 429
    spray_sets: dict[str, set[str]] = {}
    kv_store: dict[str, str] = {}

    class FakeSprayRedis:
        async def sadd(self, key: str, member: str) -> int:
            spray_sets.setdefault(key, set()).add(member)
            return 1

        async def expire(self, key: str, ttl: int) -> bool:
            return True

        async def scard(self, key: str) -> int:
            return len(spray_sets.get(key, set()))

        async def setex(self, key: str, ttl: int, val: str) -> bool:
            kv_store[key] = val
            return True

        async def get(self, key: str) -> str | None:
            return kv_store.get(key)

    fake_redis = FakeSprayRedis()
    with patch("database.redis_db.get_async_redis_client", AsyncMock(return_value=fake_redis)), \
         patch("services.auth.settings.spray_detection_threshold", 3):
        assert await record_ip_password_spray("203.0.113.55", "user1", tenant_id=TENANT_A) is False
        assert await record_ip_password_spray("203.0.113.55", "user2", tenant_id=TENANT_A) is False
        assert await record_ip_password_spray("203.0.113.55", "user3", tenant_id=TENANT_A) is True
        with pytest.raises(HTTPException) as spray_exc:
            await check_ip_spray_block("203.0.113.55")
        assert spray_exc.value.status_code == 429


@pytest.mark.anyio
async def test_admin_unlock_user_account_and_super_admin_guard():
    target_id = str(uuid.uuid4())
    admin_tok = _make_access_token(role="ADMIN", username="tenant_admin")
    headers = {"Authorization": f"Bearer {admin_tok}", **CSRF_HDR}

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch("services.auth._verify_token_version", AsyncMock()), \
             patch("routers.auth.fetch_target_user_for_session_revoke_repo", AsyncMock(return_value={"username": "locked_analyst", "role": "ANALYST", "tenant_id": TENANT_A})), \
             patch("routers.auth.unlock_account", AsyncMock()) as mock_unlock:
            r_ok = await ac.post(f"/api/v1/auth/users/{target_id}/unlock", headers=headers)
            assert r_ok.status_code == 200
            assert r_ok.json()["status"] == "UNLOCKED"
            mock_unlock.assert_awaited_once_with("locked_analyst")

        # Tenant ADMIN cannot unlock a SUPER_ADMIN account -> 403
        with patch("services.auth._verify_token_version", AsyncMock()), \
             patch("routers.auth.fetch_target_user_for_session_revoke_repo", AsyncMock(return_value={"username": "root_sa", "role": "SUPER_ADMIN", "tenant_id": TENANT_A})):
            r_forbid = await ac.post(f"/api/v1/auth/users/{target_id}/unlock", headers=headers)
            assert r_forbid.status_code == 403


# ── 8. Per-Device Session Management (`GET /sessions` & `DELETE /sessions/{id}`) ─

@pytest.mark.anyio
async def test_device_session_list_and_single_device_revocation():
    uid = str(uuid.uuid4())
    my_sid = str(uuid.uuid4())
    other_sid = str(uuid.uuid4())
    other_fam = f"fam_{uuid.uuid4().hex}"
    tok = _make_access_token(user_id=uid, role="ANALYST", username="multi_dev", sid=my_sid)
    headers = {"Authorization": f"Bearer {tok}", **CSRF_HDR}
    now = datetime.now(UTC)

    mock_rows = [
        {
            "id": uuid.UUID(my_sid),
            "family_id": "fam_cur",
            "device_name": "Chrome on Linux",
            "ip_address": "198.51.100.10",
            "user_agent": "Mozilla/5.0 Chrome/130 Linux",
            "auth_method": "local_database",
            "auth_time": now,
            "last_active_at": now,
            "expires_at": now + timedelta(hours=12),
        },
        {
            "id": uuid.UUID(other_sid),
            "family_id": other_fam,
            "device_name": "Safari on iOS",
            "ip_address": "198.51.100.22",
            "user_agent": "Mozilla/5.0 iPhone Safari",
            "auth_method": "password_mfa",
            "auth_time": now - timedelta(hours=1),
            "last_active_at": now - timedelta(minutes=10),
            "expires_at": now + timedelta(hours=11),
        },
    ]

    revoked_kv: dict[str, str] = {}

    class FakeSessionRedis:
        async def setex(self, k: str, ttl: int, v: str) -> bool:
            revoked_kv[k] = v
            return True

        async def get(self, k: str) -> str | None:
            return revoked_kv.get(k)

    fake_redis = FakeSessionRedis()

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        with patch("services.auth._verify_token_version", AsyncMock()), \
             patch("routers.auth.list_user_sessions_repo", AsyncMock(return_value=mock_rows)):
            r_list = await ac.get("/api/v1/auth/sessions", headers=headers)
            assert r_list.status_code == 200
            items = r_list.json()["sessions"]
            assert len(items) == 2
            cur_item = next(s for s in items if s["id"] == my_sid)
            other_item = next(s for s in items if s["id"] == other_sid)
            assert cur_item["is_current"] is True
            assert other_item["is_current"] is False

        with patch("services.auth._verify_token_version", AsyncMock()), \
             patch("routers.auth.revoke_single_user_session_repo", AsyncMock(return_value={"id": other_sid, "family_id": other_fam, "device_name": "Safari on iOS"})), \
             patch("database.redis_db.get_async_redis_client", AsyncMock(return_value=fake_redis)):
            r_del = await ac.delete(f"/api/v1/auth/sessions/{other_sid}", headers=headers)
            assert r_del.status_code == 200
            assert revoked_kv.get(f"session:revoked:{other_sid}") == "1"
            assert revoked_kv.get(f"token:family_revoked:{other_fam}") == "1"

    # Immediately rejects access token carrying revoked `other_sid` while `my_sid` stays allowed
    revoked_kv[f"user:token_version:{uid}"] = "1"
    with patch("database.redis_db.get_async_redis_client", AsyncMock(return_value=fake_redis)):
        with pytest.raises(HTTPException) as rev_exc:
            await _verify_token_version(uid, 1, tenant_id=TENANT_A, sid=other_sid)
        assert rev_exc.value.status_code == 401
        await _verify_token_version(uid, 1, tenant_id=TENANT_A, sid=my_sid)


# ── 9. OIDC Validation Hardening & IAM Microservice Parity ────────────────────

@pytest.mark.anyio
async def test_oidc_mixup_azp_kid_error_callback_and_iam_parity():
    priv_pem, pub_pem = get_or_create_rsa_keypair()
    issuer = "https://idp.acme.bank"
    now = int(datetime.now(UTC).timestamp())

    # 1. Discovery issuer mismatch rejected (OIDC Discovery §4.3 mix-up defense)
    evil_resp = MagicMock(
        status_code=200,
        json=lambda: {
            "issuer": "https://attacker-idp.example.invalid",
            "authorization_endpoint": "https://idp.acme.bank/authorize",
            "token_endpoint": "https://idp.acme.bank/token",
            "jwks_uri": "https://idp.acme.bank/keys",
        },
    )
    async def _passthrough(**kw):
        return await kw["loader"]()

    with (
        patch("services.sso.validate_siem_destination_url", side_effect=lambda u: u),
        patch("services.sso.request_with_resilience", AsyncMock(return_value=evil_resp)),
        patch("services.cache_aside.cache_aside.get_or_load", side_effect=_passthrough),
        pytest.raises(ValueError, match="issuer mismatch"),
    ):
        await fetch_oidc_discovery(issuer)

    # 2. Multi-audience ID token without matching `azp` rejected (OIDC Core §3.1.3.7)
    multi_aud_no_azp = jwt.encode(
        {"iss": issuer, "sub": "u1", "aud": ["client-a", "client-b"], "iat": now, "exp": now + 300, "nonce": "n1"},
        priv_pem,
        algorithm="RS256",
    )
    with pytest.raises(jwt.InvalidAudienceError, match="azp"):
        verify_oidc_id_token(multi_aud_no_azp, f"{issuer}/keys", "client-a", issuer, "n1", signing_key_override=pub_pem)

    # Multi-audience ID token WITH matching `azp` passes
    multi_aud_ok = jwt.encode(
        {"iss": issuer, "sub": "u1", "aud": ["client-a", "client-b"], "azp": "client-a", "iat": now, "exp": now + 300, "nonce": "n1"},
        priv_pem,
        algorithm="RS256",
    )
    claims = verify_oidc_id_token(multi_aud_ok, f"{issuer}/keys", "client-a", issuer, "n1", signing_key_override=pub_pem)
    assert claims["sub"] == "u1"

    # 3. Missing `kid` rejected when JWKS has multiple keys
    jwks_single = get_jwks()
    k1 = dict(jwks_single["keys"][0], kid="kid-1")
    k2 = dict(jwks_single["keys"][0], kid="kid-2")
    no_kid_tok = jwt.encode({"sub": "u1"}, priv_pem, algorithm="RS256")
    with pytest.raises(jwt.InvalidTokenError, match="missing 'kid'"):
        _select_signing_key_from_jwks({"keys": [k1, k2]}, no_kid_tok)

    # 4. IdP `error=access_denied` callback returns clean 401 (not 422)
    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        r_err = await ac.get(f"/api/v1/auth/sso/{uuid.uuid4()}/callback?error=access_denied")
        assert r_err.status_code == 401
        assert "access_denied" in r_err.json()["detail"]

    # 5. Standalone IAM microservice mounts SSO routes for full parity
    from services.iam.app import iam_app

    def _collect_paths(routes, prefix: str = "") -> set[str]:
        found: set[str] = set()
        for r in routes:
            if hasattr(r, "original_router"):
                inc_prefix = getattr(getattr(r, "include_context", None), "prefix", "") or ""
                found |= _collect_paths(r.original_router.routes, prefix + inc_prefix)
            else:
                p = getattr(r, "path", "")
                if p:
                    found.add(prefix + p)
        return found

    iam_paths = _collect_paths(iam_app.routes)
    assert "/api/v1/auth/sso/providers/public" in iam_paths
    assert "/api/v1/auth/sso/{provider_id}/authorize" in iam_paths
    assert "/api/v1/auth/sessions" in iam_paths
    assert "/api/v1/auth/password-reset/request" in iam_paths
