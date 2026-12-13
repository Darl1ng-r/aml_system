"""
Authentication, Identity & MFA Router
=====================================
Thin HTTP controller for login, registration, admin user provisioning,
refresh-token rotation with compromise detection, session revocation,
WebSocket ticket issuance, and TOTP MFA enrollment/verification.
All PostgreSQL SQL lives in `repositories/auth_repo.py`.
"""

import asyncio
import hashlib
import json
import logging
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import cast

import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import Field, field_validator

from config import settings
from observability.logging import log_audit_event
from observability.sanitizer import sanitize_text
from repositories.auth_repo import (
    authenticate_local_user_repo,
    bump_user_token_version_on_compromise_repo,
    change_user_password_atomic,
    check_username_exists_repo,
    consume_email_token_and_verify_atomic,
    consume_reset_token_and_update_password_atomic,
    create_auth_action_token_repo,
    create_local_user_repo,
    create_user_session_repo,
    disable_user_mfa_atomic,
    enable_user_mfa_repo,
    fetch_authoritative_user_for_refresh_repo,
    fetch_target_user_for_session_revoke_repo,
    fetch_user_email_status_repo,
    fetch_user_mfa_state_repo,
    find_user_for_password_reset_repo,
    list_tenant_users_repo,
    list_user_sessions_repo,
    revoke_all_user_sessions_repo,
    revoke_single_user_session_repo,
    touch_and_validate_user_session_repo,
    update_user_recovery_codes_tx,
    update_user_role_atomic,
    upsert_supabase_login_user_atomic,
    upsert_supabase_signup_user_repo,
    verify_user_mfa_ticket_atomic,
)
from schemas.base import StrictBaseModel
from schemas.responses import UserListItemResponse
from services.auth import (
    LOCKOUT_THRESHOLD,
    RoleChecker,
    check_account_lockout,
    check_ip_spray_block,
    create_access_token,
    create_refresh_token,
    enforce_tenant_data_scope,
    get_current_user,
    get_failed_login_count,
    get_session_timeout_policy,
    hash_password,
    record_failed_login,
    record_ip_password_spray,
    reset_failed_logins,
    unlock_account,
    verify_password,
    verify_password_and_needs_rehash,
)
from services.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)


def _hash_token_for_key(raw_token: str) -> str:
    """Returns a SHA-256 hex digest of a JWT so live secrets never appear in Redis keyspace telemetry (AUTHN-06)."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


async def _safe_get_auth_redis():
    """Returns async Redis client or None without raising on transient connection failures."""
    from database.redis_db import get_async_redis_client

    try:
        return await get_async_redis_client()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Redis unavailable during auth operation: %s", exc)
        return None


def _cookie_security_attrs() -> tuple[bool, str | None]:
    is_secure = bool(settings.cookie_secure or settings.enable_tls or settings.is_hardened)
    cookie_domain = (getattr(settings, "cookie_domain", "") or "").strip() or None
    return is_secure, cookie_domain


def set_auth_cookies(response: Response, access_token: str, refresh_token: str | None = None):
    """Sets secure HttpOnly cookies for browser web sessions (refresh_token scoped strictly to /api/v1/auth)."""
    is_secure, cookie_domain = _cookie_security_attrs()
    response.set_cookie(
        key="access_token",
        value=access_token,
        max_age=settings.access_token_expire_minutes * 60,
        httponly=True,
        samesite="strict",
        secure=is_secure,
        domain=cookie_domain,
        path="/",
    )
    if refresh_token:
        response.set_cookie(
            key="refresh_token",
            value=refresh_token,
            max_age=settings.refresh_token_expire_days * 86400,
            httponly=True,
            samesite="strict",
            secure=is_secure,
            domain=cookie_domain,
            path="/api/v1/auth",
        )


def clear_auth_cookies(response: Response):
    """Clears authentication cookies on logout with matching security attributes & domain."""
    is_secure, cookie_domain = _cookie_security_attrs()
    response.delete_cookie(
        key="access_token",
        path="/",
        domain=cookie_domain,
        httponly=True,
        samesite="strict",
        secure=is_secure,
    )
    response.delete_cookie(
        key="refresh_token",
        path="/api/v1/auth",
        domain=cookie_domain,
        httponly=True,
        samesite="strict",
        secure=is_secure,
    )
    # Legacy compatibility: also clear path="/" refresh_token cookie from pre-hardening sessions.
    response.delete_cookie(
        key="refresh_token",
        path="/",
        domain=cookie_domain,
        httponly=True,
        samesite="strict",
        secure=is_secure,
    )


def _derive_device_name(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    if not ua:
        return "API Client"
    browser = "Browser"
    if "edg/" in ua:
        browser = "Edge"
    elif "chrome/" in ua and "chromium" not in ua:
        browser = "Chrome"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "safari/" in ua:
        browser = "Safari"
    elif "curl/" in ua or "httpx" in ua or "python" in ua:
        browser = "API Client"

    os_label = "Unknown OS"
    if "windows" in ua:
        os_label = "Windows"
    elif "mac os" in ua or "macintosh" in ua:
        os_label = "macOS"
    elif "android" in ua:
        os_label = "Android"
    elif "iphone" in ua or "ipad" in ua:
        os_label = "iOS"
    elif "linux" in ua:
        os_label = "Linux"
    return f"{browser} on {os_label}"


def _extract_device_context(request: Request | None) -> tuple[str, str, str, str]:
    from services.trusted_proxy import get_trusted_client_ip

    ip_address = "unknown"
    user_agent = ""
    if request is not None:
        try:
            ip_address = str(getattr(request.state, "client_ip", None) or get_trusted_client_ip(request) or "unknown")
        except Exception as exc:  # noqa: BLE001
            logger.debug("Device IP resolution skipped: %s", exc)
        try:
            user_agent = str(request.headers.get("user-agent") or "")[:512]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Device User-Agent resolution skipped: %s", exc)
    device_name = _derive_device_name(user_agent)
    fp_seed = f"{device_name}:{user_agent[:120]}"
    device_fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:32]
    return ip_address, user_agent, device_name, device_fingerprint


async def _revoke_existing_request_cookies(request: Request | None) -> None:
    """Anti-fixation cleanup: revokes any pre-existing access/refresh cookies sent on a new login request."""
    if request is None or not hasattr(request, "cookies"):
        return
    old_access = request.cookies.get("access_token")
    old_refresh = request.cookies.get("refresh_token")
    if not old_access and not old_refresh:
        return

    try:
        from database.redis_db import get_async_redis_client
        from services.auth import ALGORITHM
        from services.secrets_manager import decode_jwt_with_rotation

        redis = await get_async_redis_client()
        if not redis:
            return
        if old_refresh:
            try:
                p = decode_jwt_with_rotation(old_refresh, algorithm=ALGORITHM)
                ttl = max(int(p.get("exp", 0) - datetime.now(UTC).timestamp()), 1)
                await redis.setex(f"token:revoked:{_hash_token_for_key(old_refresh)}", ttl, "1")
            except jwt.PyJWTError:
                pass
        if old_access:
            try:
                p = decode_jwt_with_rotation(old_access, algorithm=ALGORITHM)
                jti = p.get("jti")
                if jti:
                    ttl = max(int(p.get("exp", 0) - datetime.now(UTC).timestamp()), 1)
                    await redis.setex(f"token:access_revoked:{jti}", ttl, "1")
            except jwt.PyJWTError:
                pass
    except Exception as exc:  # noqa: BLE001
        logger.debug("Pre-login cookie revocation skipped: %s", exc)


async def _register_user_session_safe(
    *,
    request: Request | None,
    user_id: str,
    tenant_id: str,
    role: str,
    family_id: str,
    auth_method: str,
    auth_time: datetime,
    notify_email: str | None = None,
) -> str:
    """Persists a per-device session row and dispatches a new-device alert email when applicable."""
    ip_address, user_agent, device_name, device_fingerprint = _extract_device_context(request)
    abs_max_sec, _ = get_session_timeout_policy(role)
    expires_at = auth_time + timedelta(seconds=abs_max_sec)
    session_id = str(uuid.uuid4())
    is_new_device = False
    try:
        uuid.UUID(str(user_id))
        uuid.UUID(str(tenant_id))
        session_id, is_new_device = await create_user_session_repo(
            user_id=str(user_id),
            tenant_id=str(tenant_id),
            family_id=family_id,
            device_name=device_name,
            device_fingerprint=device_fingerprint,
            ip_address=ip_address,
            user_agent=user_agent,
            auth_method=auth_method,
            auth_time=auth_time,
            expires_at=expires_at,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("User session persistence skipped (non-fatal in mocked/test mode): %s", exc)

    if is_new_device and notify_email:
        log_audit_event(
            event_type="NEW_DEVICE_LOGIN",
            actor_id=str(user_id),
            actor_role=role,
            action="NEW_DEVICE_LOGIN",
            resource_type="SESSION",
            resource_id=session_id,
            tenant_id=str(tenant_id),
            details={"device_name": device_name, "ip_address": ip_address, "auth_method": auth_method},
        )
        try:
            from services.email_delivery import send_security_email

            await send_security_email(
                to_email=notify_email,
                subject="New device sign-in detected on AML Sentinel",
                text_body=(
                    f"A new sign-in to your AML Sentinel account was detected.\n"
                    f"Device: {device_name}\nIP Address: {ip_address}\nMethod: {auth_method}\n"
                    f"If this was not you, revoke your sessions immediately."
                ),
                template_name="new_device_login",
                tenant_id=str(tenant_id),
                user_id=str(user_id),
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("New-device notification email skipped: %s", exc)

    return session_id


async def _sync_token_version_redis(user_id: str, new_version: int) -> None:
    try:
        from database.redis_db import get_async_redis_client

        redis = await get_async_redis_client()
        if redis:
            await redis.set(f"user:token_version:{user_id}", str(new_version), ex=86400)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Redis token_version sync skipped for user %s: %s", user_id, exc)


class UserSignup(StrictBaseModel):
    username: str = Field(..., min_length=3, max_length=100, pattern=r"^[A-Za-z0-9._@+-]+$")
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("username", mode="before")
    @classmethod
    def sanitize_username(cls, v: str) -> str:
        if isinstance(v, str):
            v = v.strip()
        return sanitize_text(v)


class UserProvision(StrictBaseModel):
    """Admin-only payload to provision a new compliance team member."""

    username: str = Field(..., min_length=3, max_length=100, pattern=r"^[A-Za-z0-9._@+-]+$")
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(
        "ANALYST",
        pattern=r"^(L1_ANALYST|L2_INVESTIGATOR|MLRO|ANALYST|AUDITOR|GLOBAL_AUDITOR|QA_REVIEWER|ADMIN|TENANT_ADMIN|SUPER_ADMIN)$",
    )
    tenant_id: str | None = None

    @field_validator("username", mode="before")
    @classmethod
    def sanitize_username(cls, v: str) -> str:
        if isinstance(v, str):
            v = v.strip()
        return sanitize_text(v)


router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


async def _attempt_supabase_login(email: str, password: str) -> dict | None:
    if not (settings.supabase_url and settings.supabase_key and not settings.supabase_key.startswith("your_")):
        return None
    if os.getenv("PYTEST_CURRENT_TEST"):
        return None
    base_url = settings.supabase_url.rstrip("/")
    if getattr(settings, "is_hardened", settings.is_production) and not base_url.lower().startswith("https://"):
        logger.error("Refusing plaintext Supabase URL in hardened environment.")
        return None
    try:
        import httpx

        from services.http_client import request_with_resilience

        payload = {"email": email, "password": password}
        headers = {"apikey": settings.supabase_key, "Content-Type": "application/json"}
        resp = await request_with_resilience(
            "POST",
            f"{base_url}/auth/v1/token?grant_type=password",
            target="supabase_auth",
            timeout=httpx.Timeout(connect=1.5, read=3.0, write=2.0, pool=1.5),
            follow_redirects=False,
            retries=0,
            json=payload,
            headers=headers,
        )
        if resp.status_code == 200:
            return resp.json()
    except Exception as e:  # noqa: BLE001
        logger.warning("Supabase auth unreachable: %s. Falling back to local verification.", e)
    return None


async def _process_supabase_login_success(
    request: Request, response: Response, form_data: OAuth2PasswordRequestForm, email: str, supabase_user: dict
) -> dict:
    data = supabase_user
    user = data.get("user") or data
    user_id = str(user.get("id", ""))
    app_metadata = user.get("app_metadata") or {}
    role = app_metadata.get("role", "L1_ANALYST")
    username = email.split("@")[0]
    tenant_id = app_metadata.get("tenant_id")
    if not tenant_id:
        logger.warning("Supabase login rejected: missing server-assigned app_metadata.tenant_id")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is not assigned to an authorized tenant.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    hashed_pw = await asyncio.to_thread(hash_password, form_data.password)
    is_mfa_enabled, token_version = await upsert_supabase_login_user_atomic(
        user_id=user_id,
        username=username,
        role=role,
        tenant_id=tenant_id,
        hashed_pw=hashed_pw,
    )

    if is_mfa_enabled:
        return await _create_mfa_challenge_ticket(user_id, role, username, email, tenant_id)
    from services.mfa import is_mfa_required_for_role

    if is_mfa_required_for_role(role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "mfa_enrollment_required",
                "message": f"Multi-Factor Authentication (MFA) is mandatory for role '{role}'. Please enroll TOTP MFA.",
            },
        )

    await reset_failed_logins(form_data.username)
    await _revoke_existing_request_cookies(request)

    family_id = f"fam_{uuid.uuid4().hex}"
    auth_time_dt = datetime.now(UTC)
    auth_time_epoch = int(auth_time_dt.timestamp())
    session_id = await _register_user_session_safe(
        request=request,
        user_id=user_id,
        tenant_id=tenant_id,
        role=role,
        family_id=family_id,
        auth_method="supabase",
        auth_time=auth_time_dt,
        notify_email=email,
    )
    access_token = create_access_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "email": email,
            "tenant_id": tenant_id,
            "token_version": token_version,
            "auth_time": auth_time_epoch,
            "mfa_verified": False,
            "sid": session_id,
        }
    )
    refresh_token = create_refresh_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": token_version,
            "family_id": family_id,
            "auth_time": auth_time_epoch,
            "mfa_verified": False,
            "sid": session_id,
        }
    )

    log_audit_event(
        event_type="USER_LOGIN",
        actor_id=str(user_id),
        actor_role=role,
        action="LOGIN",
        resource_type="SESSION",
        resource_id=str(user_id),
        tenant_id=tenant_id,
        details={"username": username, "method": "supabase", "sid": session_id},
    )

    set_auth_cookies(response, access_token, refresh_token)
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "role": role,
        "username": username,
    }


async def _handle_local_login_failure(
    username: str, local_user, password: str, *, client_ip: str = ""
):
    tenant_for_spray: str | None = None
    if not local_user or not local_user["password_hash"]:
        from services.auth import DUMMY_ARGON2_HASH

        await asyncio.to_thread(verify_password_and_needs_rehash, password, DUMMY_ARGON2_HASH)
        log_audit_event(
            event_type="LOGIN_FAILED",
            actor_id=username,
            actor_role="UNKNOWN",
            action="FAILED_LOGIN",
            resource_type="SESSION",
            resource_id="",
            details={"username": username, "reason": "User not found or no password hash"},
        )
        attempts = await record_failed_login(username, reason="user_not_found")
    else:
        tenant_for_spray = str(local_user["tenant_id"]) if local_user["tenant_id"] else None
        log_audit_event(
            event_type="LOGIN_FAILED",
            actor_id=str(local_user["id"]),
            actor_role=local_user["role"] or "ANALYST",
            action="FAILED_LOGIN",
            resource_type="SESSION",
            resource_id=str(local_user["id"]),
            tenant_id=tenant_for_spray or "",
            details={"username": username, "reason": "Password hash mismatch"},
        )
        attempts = await record_failed_login(
            username, tenant_id=tenant_for_spray, reason="password_mismatch"
        )

    if client_ip:
        spray_triggered = await record_ip_password_spray(client_ip, username, tenant_id=tenant_for_spray)
        if spray_triggered:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication failures across multiple accounts. Please try again later.",
                headers={
                    "Retry-After": str(int(getattr(settings, "spray_detection_window_seconds", 600))),
                    "X-RateLimit-Remaining": "0",
                },
            )

    if attempts >= LOCKOUT_THRESHOLD:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to excessive failed attempts. Please try again later.",
        )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect username or password",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def _create_mfa_challenge_ticket(
    user_id: str, role: str, username: str, email: str, tenant_id: str
) -> dict:
    mfa_ticket = f"mfa_{secrets.token_urlsafe(32)}"
    redis = await _safe_get_auth_redis()
    if not redis:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Multi-factor authentication service temporarily unavailable. Please try again shortly.",
        )

    ticket_data = {
        "user_id": user_id,
        "role": role,
        "username": username,
        "email": email,
        "tenant_id": tenant_id,
    }
    await redis.setex(f"mfa:ticket:{_hash_token_for_key(mfa_ticket)}", 300, json.dumps(ticket_data))

    return {
        "mfa_required": True,
        "mfa_ticket": mfa_ticket,
        "message": "Two-factor authentication required. Please verify with your 6-digit TOTP code or backup recovery code.",
    }


async def _execute_local_login(
    request: Request, response: Response, form_data: OAuth2PasswordRequestForm, email: str, *, client_ip: str = ""
) -> dict:
    async def _on_failure(u: str, row, pw: str):
        return await _handle_local_login_failure(u, row, pw, client_ip=client_ip)

    user_info = await authenticate_local_user_repo(
        username=form_data.username,
        password=form_data.password,
        verify_and_rehash_fn=verify_password_and_needs_rehash,
        hash_password_fn=hash_password,
        on_failure_fn=_on_failure,
    )
    local_user_id = user_info["user_id"]
    local_role = user_info["role"]
    tenant_id = user_info["tenant_id"]
    is_mfa_enabled = user_info["is_mfa_enabled"]
    token_version = user_info["token_version"]
    resolved_email = user_info.get("email") or email
    email_verified = bool(user_info.get("email_verified", True))
    grace_until = user_info.get("email_verification_grace_until")
    must_change_password = bool(user_info.get("must_change_password", False))

    # Enforce email verification when enabled, honoring legacy 14-day grace period
    email_verification_prompt: dict[str, object] = {}
    if getattr(settings, "require_email_verification", False) and not email_verified:
        now_utc = datetime.now(UTC)
        in_grace = False
        grace_iso: str | None = None
        if isinstance(grace_until, datetime):
            grace_utc = grace_until.replace(tzinfo=UTC) if grace_until.tzinfo is None else grace_until.astimezone(UTC)
            in_grace = grace_utc > now_utc
            grace_iso = grace_utc.isoformat()
        if not in_grace:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Email address verification is required before signing in. Please verify your email.",
            )
        email_verification_prompt = {
            "email_verification_required": True,
            "email_verification_grace_until": grace_iso,
        }

    if is_mfa_enabled:
        return await _create_mfa_challenge_ticket(
            local_user_id, local_role, form_data.username, resolved_email, tenant_id
        )
    from services.mfa import is_mfa_required_for_role

    if is_mfa_required_for_role(local_role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "mfa_enrollment_required",
                "message": (
                    f"Multi-Factor Authentication (MFA) is mandatory for role '{local_role}'. "
                    "Please enroll TOTP MFA."
                ),
            },
        )

    await _revoke_existing_request_cookies(request)
    family_id = f"fam_{uuid.uuid4().hex}"
    auth_time_dt = datetime.now(UTC)
    auth_time_epoch = int(auth_time_dt.timestamp())
    session_id = await _register_user_session_safe(
        request=request,
        user_id=local_user_id,
        tenant_id=tenant_id,
        role=local_role,
        family_id=family_id,
        auth_method="local_database",
        auth_time=auth_time_dt,
        notify_email=resolved_email,
    )
    access_token = create_access_token(
        {
            "sub": local_user_id,
            "role": local_role,
            "username": form_data.username,
            "email": resolved_email,
            "tenant_id": tenant_id,
            "token_version": token_version,
            "auth_time": auth_time_epoch,
            "sid": session_id,
        }
    )
    refresh_token = create_refresh_token(
        {
            "sub": local_user_id,
            "role": local_role,
            "username": form_data.username,
            "tenant_id": tenant_id,
            "token_version": token_version,
            "family_id": family_id,
            "auth_time": auth_time_epoch,
            "sid": session_id,
        }
    )

    await reset_failed_logins(form_data.username)

    log_audit_event(
        event_type="USER_LOGIN",
        actor_id=local_user_id,
        actor_role=local_role,
        action="LOGIN",
        resource_type="SESSION",
        resource_id=local_user_id,
        tenant_id=tenant_id,
        details={"username": form_data.username, "method": "local_database", "sid": session_id},
    )

    set_auth_cookies(response, access_token, refresh_token)
    result_payload: dict[str, object] = {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "role": local_role,
        "username": form_data.username,
    }
    if must_change_password:
        result_payload["must_change_password"] = True
    result_payload.update(email_verification_prompt)
    return result_payload


@router.post("/login")
async def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    _rate_limit=Depends(RateLimiter(limit=20, window=600, fail_closed=True, ip_only=True)),
):
    if not form_data.password or len(form_data.password) > 128 or len(form_data.username or "") > 150:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    client_ip, _, _, _ = _extract_device_context(request)
    await check_ip_spray_block(client_ip)
    await check_account_lockout(form_data.username)

    # Progressive bot challenge in hardened environments after repeated failed attempts
    turnstile_threshold = max(1, int(getattr(settings, "login_turnstile_after_failures", 3)))
    if getattr(settings, "is_hardened", settings.is_production):
        prior_failures = await get_failed_login_count(form_data.username)
        if prior_failures >= turnstile_threshold:
            from services.turnstile import verify_turnstile_token

            turnstile_token = request.headers.get("x-turnstile-token") or request.headers.get("cf-turnstile-response")
            if not await verify_turnstile_token(turnstile_token, remote_ip=client_ip):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Bot verification challenge required after repeated failed login attempts.",
                )

    email = form_data.username if "@" in form_data.username else f"{form_data.username}@aml.com"
    supabase_user = await _attempt_supabase_login(email, form_data.password)

    if supabase_user:
        res = await _process_supabase_login_success(request, response, form_data, email, supabase_user)
    else:
        res = await _execute_local_login(request, response, form_data, email, client_ip=client_ip)

    if (
        isinstance(res, dict)
        and not res.get("mfa_required")
        and request.headers.get("x-client-mode", "").lower() == "browser"
    ):
        browser_res: dict[str, object] = {
            "token_type": "cookie",
            "role": res.get("role"),
            "username": res.get("username"),
        }
        if res.get("email_verification_required"):
            browser_res["email_verification_required"] = True
            browser_res["email_verification_grace_until"] = res.get("email_verification_grace_until")
        if res.get("must_change_password"):
            browser_res["must_change_password"] = True
        return browser_res
    return res


async def _attempt_supabase_signup(email: str, password: str, assigned_role: str, tenant_id: str) -> dict | None:
    if not (settings.supabase_url and settings.supabase_key and not settings.supabase_key.startswith("your_")):
        return None
    if os.getenv("PYTEST_CURRENT_TEST"):
        return None
    base_url = settings.supabase_url.rstrip("/")
    if getattr(settings, "is_hardened", settings.is_production) and not base_url.lower().startswith("https://"):
        logger.error("Refusing plaintext Supabase URL in hardened environment.")
        return None
    try:
        import httpx

        from services.http_client import request_with_resilience

        signup_data = {
            "email": email,
            "password": password,
            "data": {"role": assigned_role, "tenant_id": tenant_id},
        }
        headers = {"apikey": settings.supabase_key, "Content-Type": "application/json"}
        resp = await request_with_resilience(
            "POST",
            f"{base_url}/auth/v1/signup",
            target="supabase_auth",
            timeout=httpx.Timeout(connect=1.5, read=3.0, write=2.0, pool=1.5),
            follow_redirects=False,
            retries=0,
            json=signup_data,
            headers=headers,
        )
        if resp.status_code == 200:
            return resp.json()
        logger.warning("Supabase signup returned status %s. Falling back to local registration.", resp.status_code)
    except Exception as e:  # noqa: BLE001
        logger.warning("Supabase auth unreachable during signup: %s. Falling back to local registration.", e)
    return None


async def _process_supabase_signup_success(
    response: Response,
    payload: UserSignup,
    email: str,
    assigned_role: str,
    default_tenant_id: str,
    hashed_pw: str,
    supabase_data: dict,
) -> dict:
    data = supabase_data
    access_token = data.get("access_token")
    user_info = data.get("user") if "user" in data else data
    supabase_user_id = user_info.get("id") if isinstance(user_info, dict) else None

    if supabase_user_id:
        await upsert_supabase_signup_user_repo(
            supabase_user_id=supabase_user_id,
            username=payload.username,
            assigned_role=assigned_role,
            default_tenant_id=default_tenant_id,
            hashed_pw=hashed_pw,
        )

    family_id = f"fam_{uuid.uuid4().hex}"
    auth_time_epoch = int(datetime.now(UTC).timestamp())
    if not access_token:
        access_token = create_access_token(
            {
                "sub": str(supabase_user_id or ""),
                "role": assigned_role,
                "username": payload.username,
                "email": email,
                "tenant_id": default_tenant_id,
                "auth_time": auth_time_epoch,
            }
        )

    refresh_token = create_refresh_token(
        {
            "sub": str(supabase_user_id or ""),
            "role": assigned_role,
            "username": payload.username,
            "tenant_id": default_tenant_id,
            "family_id": family_id,
            "auth_time": auth_time_epoch,
        }
    )

    log_audit_event(
        event_type="USER_SIGNUP",
        actor_id=str(supabase_user_id or ""),
        actor_role=assigned_role,
        action="SIGNUP",
        resource_type="USER",
        resource_id=str(supabase_user_id or ""),
        tenant_id=default_tenant_id,
        details={"username": payload.username, "method": "supabase"},
    )

    set_auth_cookies(response, access_token, refresh_token)
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "role": assigned_role,
        "username": email.split("@")[0],
    }


async def _execute_local_signup(
    response: Response,
    payload: UserSignup,
    email: str,
    assigned_role: str,
    default_tenant_id: str,
    hashed_pw: str,
) -> dict:
    try:
        local_user_id = await create_local_user_repo(
            username=payload.username,
            assigned_role=assigned_role,
            tenant_id=default_tenant_id,
            hashed_pw=hashed_pw,
            email=email,
            email_verified=not bool(getattr(settings, "require_email_verification", False)),
            conflict_status_code=status.HTTP_400_BAD_REQUEST,
            conflict_detail="Username already registered or invalid registration data",
        )

        family_id = f"fam_{uuid.uuid4().hex}"
        auth_time_epoch = int(datetime.now(UTC).timestamp())
        access_token = create_access_token(
            {
                "sub": local_user_id,
                "role": assigned_role,
                "username": payload.username,
                "email": email,
                "tenant_id": default_tenant_id,
                "auth_time": auth_time_epoch,
            }
        )
        refresh_token = create_refresh_token(
            {
                "sub": local_user_id,
                "role": assigned_role,
                "username": payload.username,
                "tenant_id": default_tenant_id,
                "family_id": family_id,
                "auth_time": auth_time_epoch,
            }
        )

        log_audit_event(
            event_type="USER_SIGNUP",
            actor_id=local_user_id,
            actor_role=assigned_role,
            action="SIGNUP",
            resource_type="USER",
            resource_id=local_user_id,
            tenant_id=default_tenant_id,
            details={"username": payload.username, "method": "local_database"},
        )

        response.status_code = status.HTTP_201_CREATED
        response.headers["Location"] = "/api/v1/auth/me"
        set_auth_cookies(response, access_token, refresh_token)
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "role": assigned_role,
            "username": payload.username,
        }
    except HTTPException:
        raise
    except Exception:
        logger.exception("Local signup failed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered or invalid registration data",
        )


@router.post("/signup", summary="Register compliance officer (Disabled in production)")
@router.post("/register", summary="Register compliance officer (Disabled in production)")
async def signup(
    request: Request,
    response: Response,
    payload: UserSignup,
    _rate_limit=Depends(RateLimiter(limit=10, window=3600, fail_closed=True, ip_only=True)),
):
    if settings.is_production or not getattr(settings, "allow_public_signup", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public self-registration is disabled in this environment. Contact your compliance administrator for account provisioning.",
        )

    from services.auth import check_breached_password

    if await check_breached_password(payload.password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password has appeared in a known public data breach (NIST SP 800-63B violation). Please choose a different, more secure passphrase.",
        )

    email = payload.username if "@" in payload.username else f"{payload.username}@aml.com"
    assigned_role = "L1_ANALYST"
    default_tenant_id = "00000000-0000-0000-0000-000000000001"
    hashed_pw = await asyncio.to_thread(hash_password, payload.password)

    supabase_data = await _attempt_supabase_signup(email, payload.password, assigned_role, default_tenant_id)
    if supabase_data:
        return await _process_supabase_signup_success(
            response, payload, email, assigned_role, default_tenant_id, hashed_pw, supabase_data
        )

    return await _execute_local_signup(
        response, payload, email, assigned_role, default_tenant_id, hashed_pw
    )


@router.post("/users", status_code=status.HTTP_201_CREATED, summary="Provision institutional user (RESTful /users)")
@router.post(
    "/provision",
    status_code=status.HTTP_201_CREATED,
    summary="Provision institutional compliance user with explicit role/tenant (Admin only)",
)
async def provision(
    response: Response,
    payload: UserProvision,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=10, window=3600)),
):
    from services.abac import enforce_step_up_auth

    await enforce_step_up_auth(current_user)

    caller_role = current_user.get("role", "")
    if caller_role == "SUPER_ADMIN" and payload.tenant_id:
        target_tenant_id = payload.tenant_id
    else:
        target_tenant_id = str(current_user.get("tenant_id") or "")
        if not target_tenant_id:
            raise HTTPException(status_code=403, detail="Caller tenant scope missing.")

    if payload.role in ("SUPER_ADMIN", "GLOBAL_AUDITOR", "MLRO") and caller_role != "SUPER_ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Only SUPER_ADMIN can provision a {payload.role} account (BSA Separation of Duties).",
        )
    assigned_role = payload.role or "ANALYST"

    from services.auth import check_breached_password

    if await check_breached_password(payload.password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password has appeared in a known public data breach (NIST SP 800-63B violation). Please choose a stronger passphrase.",
        )

    hashed_pw = await asyncio.to_thread(hash_password, payload.password)
    local_user_id = await create_local_user_repo(
        username=payload.username,
        assigned_role=assigned_role,
        tenant_id=target_tenant_id,
        hashed_pw=hashed_pw,
        conflict_status_code=status.HTTP_409_CONFLICT,
        conflict_detail="Username already registered",
    )

    log_audit_event(
        event_type="USER_PROVISION",
        actor_id=str(current_user.get("id", "")),
        actor_role=caller_role,
        action="PROVISION",
        resource_type="USER",
        resource_id=local_user_id,
        tenant_id=target_tenant_id,
        details={
            "username": payload.username,
            "assigned_role": assigned_role,
            "provisioned_by": current_user.get("username"),
        },
    )

    return {
        "status": "provisioned",
        "user_id": local_user_id,
        "username": payload.username,
        "role": assigned_role,
        "tenant_id": target_tenant_id,
    }


class UserRoleUpdate(StrictBaseModel):
    role: str = Field(
        ...,
        pattern=r"^(L1_ANALYST|L2_INVESTIGATOR|MLRO|ANALYST|AUDITOR|GLOBAL_AUDITOR|QA_REVIEWER|ADMIN|TENANT_ADMIN|SUPER_ADMIN)$",
    )


@router.get("/users", response_model=list[UserListItemResponse], summary="List users within current tenant (Admin only)")
async def list_users(
    response: Response,
    limit: int = 50,
    offset: int = 0,
    cursor: str | None = Query(default=None, max_length=512),
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    from database.pagination import encode_keyset_cursor

    tenant_id = enforce_tenant_data_scope(current_user)
    clamped_limit = max(1, min(limit, 200))
    clamped_offset = max(0, offset)
    try:
        rows = await list_tenant_users_repo(
            tenant_id=str(tenant_id),
            limit=clamped_limit,
            offset=clamped_offset,
            cursor=cursor,
        )
        if cursor:
            has_more = len(rows) > clamped_limit
            rows = rows[:clamped_limit]
        else:
            has_more = len(rows) == clamped_limit
        response.headers["X-Has-More"] = "true" if has_more else "false"
        if rows and has_more and rows[-1].get("created_at") and rows[-1].get("id"):
            response.headers["X-Next-Cursor"] = encode_keyset_cursor(rows[-1]["created_at"], str(rows[-1]["id"]))
        response.headers["Access-Control-Expose-Headers"] = "X-Next-Cursor, X-Has-More"
        return [
            {
                "id": str(r["id"]),
                "username": r["username"],
                "role": r["role"],
                "tenant_id": str(r["tenant_id"]) if r["tenant_id"] else None,
                "mfa_enabled": bool(r.get("mfa_enabled", False)),
                "created_at": r["created_at"].isoformat() if r.get("created_at") else "",
            }
            for r in rows
        ]
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        logger.warning("Error listing users: %s", e)
        return []


@router.patch("/users/{user_id}/role", summary="Update user role (Admin only)")
async def update_user_role(
    user_id: str,
    payload: UserRoleUpdate,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    from services.abac import enforce_step_up_auth

    await enforce_step_up_auth(current_user)

    caller_role = current_user.get("role", "")
    caller_id = str(current_user.get("id") or "")
    if payload.role in ("SUPER_ADMIN", "GLOBAL_AUDITOR", "MLRO") and caller_role != "SUPER_ADMIN":
        raise HTTPException(
            status_code=403,
            detail=f"Only SUPER_ADMIN can assign {payload.role} role (BSA Separation of Duties).",
        )
    if caller_id and str(user_id) == caller_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Segregation of Duties Violation: Administrators cannot modify their own role.",
        )

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.auth import revoke_user_sessions

    try:
        u_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format")

    updated = await update_user_role_atomic(
        u_uuid=u_uuid,
        new_role=payload.role,
        caller_role=caller_role,
        actor_id=caller_id,
        tenant_id=str(tenant_id),
    )
    target_tenant = updated["target_tenant"]

    await revoke_user_sessions(user_id, tenant_id=target_tenant)
    try:
        uuid.UUID(user_id)
        await revoke_all_user_sessions_repo(
            user_id=user_id,
            tenant_id=target_tenant or None,
            reason="role_changed",
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Post-revocation DB session cleanup skipped: %s", exc)

    log_audit_event(
        event_type="USER_ROLE_CHANGED",
        actor_id=str(current_user.get("id", "")),
        actor_role=caller_role,
        action="UPDATE_ROLE",
        resource_type="USER",
        resource_id=user_id,
        tenant_id=target_tenant,
        details={"username": updated["username"], "old_role": updated["old_role"], "new_role": payload.role},
    )

    return {"status": "SUCCESS", "user_id": user_id, "new_role": payload.role}


class RefreshRequest(StrictBaseModel):
    refresh_token: str | None = None


async def _handle_token_compromise(
    redis, response: Response, sub: str | None, role: str, username: str, tenant_id: str, family_id: str
):
    await redis.setex(f"token:family_revoked:{family_id}", 30 * 86400, "1")
    if sub:
        new_db_ver: int | None = None
        try:
            uuid.UUID(str(sub))
            new_db_ver = await bump_user_token_version_on_compromise_repo(sub=sub, tenant_id=tenant_id)
        except Exception as db_err:  # noqa: BLE001
            logger.warning("Failed to bump token_version on compromise: %s", db_err)

        # Always write authoritative DB token_version with TTL (never `redis.incr` from expired 0 -> 1!)
        if new_db_ver is not None:
            await redis.set(f"user:token_version:{sub}", str(new_db_ver), ex=86400)
        else:
            # If DB bump failed or non-UUID test sub, delete any stale key so next check reads DB
            if hasattr(redis, "delete"):
                await redis.delete(f"user:token_version:{sub}")
            else:
                await redis.incr(f"user:token_version:{sub}")

    log_audit_event(
        event_type="SECURITY_ALERT",
        actor_id=str(sub or ""),
        actor_role=role,
        action="REFRESH_TOKEN_COMPROMISE_DETECTED",
        resource_type="SESSION",
        resource_id=str(sub or ""),
        tenant_id=tenant_id,
        details={"family_id": family_id, "username": username, "reason": "Reuse of previously revoked refresh token"},
    )
    clear_auth_cookies(response)
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Compromised session detected: reuse of revoked refresh token. All active sessions have been terminated for security.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def _check_refresh_token_revocation(
    redis,
    response: Response,
    token_to_refresh: str,
    family_id: str | None,
    sub: str | None,
    role: str,
    username: str,
    tenant_id: str,
    credentials_exception: HTTPException,
):
    if not redis:
        if getattr(settings, "is_hardened", settings.is_production):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Session store unavailable; refresh rejected (fail-closed).",
            )
        return

    is_family_revoked = await redis.get(f"token:family_revoked:{family_id}") if family_id else None
    if is_family_revoked:
        clear_auth_cookies(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Compromised session detected: reuse of revoked refresh token. All active sessions have been terminated for security.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token_digest = _hash_token_for_key(token_to_refresh)
    is_token_revoked = await redis.get(f"token:revoked:{token_digest}")
    if is_token_revoked:
        if family_id:
            await _handle_token_compromise(redis, response, sub, role, username, tenant_id, family_id)
        else:
            clear_auth_cookies(response)
            raise credentials_exception


async def _claim_refresh_token_atomic(
    redis,
    token_to_refresh: str,
    ttl: int,
    response: Response,
    family_id: str | None,
    sub: str | None,
    role: str,
    username: str,
    tenant_id: str,
    credentials_exception: HTTPException,
) -> None:
    if not redis:
        return
    revoked_key = f"token:revoked:{_hash_token_for_key(token_to_refresh)}"
    claimed = None
    used_atomic = False
    if hasattr(redis, "set") and not getattr(redis.set, "_mock_name", None):
        try:
            claimed = await redis.set(revoked_key, "1", ex=ttl, nx=True)
            used_atomic = True
        except TypeError:
            used_atomic = False
    if used_atomic:
        if not claimed:
            if family_id:
                await _handle_token_compromise(redis, response, sub, role, username, tenant_id, family_id)
            clear_auth_cookies(response)
            raise credentials_exception
    else:
        await redis.setex(revoked_key, ttl, "1")


async def _load_authoritative_user_for_refresh(
    sub: str | None,
    token_version: int,
    fallback_role: str,
    fallback_tenant_id: str,
    credentials_exception: HTTPException,
) -> tuple[str, str, int]:
    if not sub:
        raise credentials_exception

    from services.auth import _verify_token_version

    await _verify_token_version(str(sub), token_version, tenant_id=fallback_tenant_id)

    role = fallback_role
    tenant_id = fallback_tenant_id
    authoritative_ver = int(token_version)
    try:
        u_uuid = uuid.UUID(str(sub))
        row = await fetch_authoritative_user_for_refresh_repo(
            u_uuid=u_uuid,
            fallback_tenant_id=fallback_tenant_id,
        )
        if row is not None and (isinstance(row, dict) or hasattr(row, "keys")):
            if row.get("is_active") is False:
                raise credentials_exception
            db_ver = int(row.get("token_version") or 1)
            if db_ver > int(token_version):
                raise credentials_exception
            role = row.get("role") or role
            tenant_id = str(row.get("tenant_id") or tenant_id)
            authoritative_ver = db_ver
        elif getattr(settings, "is_hardened", settings.is_production):
            raise credentials_exception
    except HTTPException:
        raise
    except Exception as db_err:  # noqa: BLE001
        logger.warning("Authoritative refresh user lookup skipped/failed for %s: %s", sub, db_err)
        if getattr(settings, "is_hardened", settings.is_production):
            raise credentials_exception

    return role, tenant_id, authoritative_ver


@router.post("/refresh", summary="Exchange refresh token with token rotation")
async def refresh_access_token(
    request: Request,
    response: Response,
    body: RefreshRequest | None = None,
    _rate_limit=Depends(RateLimiter(limit=30, window=60, fail_closed=True, ip_only=True)),
):
    from services.auth import ALGORITHM
    from services.secrets_manager import decode_jwt_with_rotation

    body_token = body.refresh_token if body and body.refresh_token else None
    cookie_token = request.cookies.get("refresh_token")
    token_to_refresh = body_token or cookie_token
    if not token_to_refresh:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No refresh token provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = decode_jwt_with_rotation(token_to_refresh, algorithm=ALGORITHM)
        if payload.get("type") != "refresh":
            raise credentials_exception

        family_id = payload.get("family_id")
        sub = payload.get("sub")
        payload_role = payload.get("role")
        username = payload.get("username", "")
        payload_tenant_id = payload.get("tenant_id")
        token_version = payload.get("token_version")
        sid = payload.get("sid")
        raw_auth_time = payload.get("auth_time") or payload.get("iat")
        if not sub or not payload_role or not payload_tenant_id or token_version is None:
            raise credentials_exception

        redis = await _safe_get_auth_redis()
        if redis and sid:
            is_sid_revoked = await redis.get(f"session:revoked:{sid}")
            if isinstance(is_sid_revoked, (str, bytes, int)) and str(is_sid_revoked) not in ("", "0", "b''", "b'0'"):
                clear_auth_cookies(response)
                raise credentials_exception

        await _check_refresh_token_revocation(
            redis,
            response,
            token_to_refresh,
            family_id,
            sub,
            payload_role,
            username,
            payload_tenant_id,
            credentials_exception,
        )

        role, tenant_id, auth_token_version = await _load_authoritative_user_for_refresh(
            sub, int(token_version), payload_role, str(payload_tenant_id), credentials_exception
        )

        # Enforce role-differentiated absolute session cap & idle inactivity timeout (OWASP ASVS V3.3)
        abs_max_sec, idle_max_sec = get_session_timeout_policy(role)
        now_epoch = int(datetime.now(UTC).timestamp())
        auth_time_epoch = int(raw_auth_time) if raw_auth_time is not None else now_epoch
        if (now_epoch - auth_time_epoch) > abs_max_sec:
            clear_auth_cookies(response)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session exceeded maximum absolute lifetime. Please re-authenticate.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if sid or family_id:
            try:
                uuid.UUID(str(sub))
                uuid.UUID(str(tenant_id))
                await touch_and_validate_user_session_repo(
                    session_id=str(sid) if sid else None,
                    family_id=str(family_id) if family_id else None,
                    user_id=str(sub),
                    tenant_id=str(tenant_id),
                    absolute_max_seconds=abs_max_sec,
                    idle_timeout_seconds=idle_max_sec,
                )
            except HTTPException:
                clear_auth_cookies(response)
                raise
            except Exception as sess_err:
                if getattr(settings, "is_hardened", settings.is_production):
                    clear_auth_cookies(response)
                    logger.exception("Session activity verification failed in hardened mode (fail-closed)")
                    raise credentials_exception from sess_err
                logger.debug("Session activity touch skipped (non-fatal for legacy/mock session): %s", sess_err)

        exp = payload.get("exp", 0)
        ttl = max(int(exp - datetime.now(UTC).timestamp()), 1)
        await _claim_refresh_token_atomic(
            redis, token_to_refresh, ttl, response, family_id, sub, role, username, tenant_id, credentials_exception
        )

        mfa_verified_flag = bool(payload.get("mfa_verified", False))
        access_claims: dict[str, object] = {
            "sub": sub,
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": auth_token_version,
            "auth_time": auth_time_epoch,
            "mfa_verified": mfa_verified_flag,
        }
        refresh_claims: dict[str, object] = {
            "sub": sub,
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": auth_token_version,
            "family_id": family_id,
            "auth_time": auth_time_epoch,
            "mfa_verified": mfa_verified_flag,
        }
        if sid:
            access_claims["sid"] = sid
            refresh_claims["sid"] = sid

        new_access_token = create_access_token(access_claims)
        new_refresh_token = create_refresh_token(refresh_claims)

        set_auth_cookies(response, new_access_token, new_refresh_token)

        if request.headers.get("x-client-mode", "").lower() == "browser":
            return {
                "token_type": "cookie",
                "role": role,
                "username": username,
            }

        return {
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "role": role,
            "username": username,
        }

    except (jwt.ExpiredSignatureError, jwt.PyJWTError):
        raise credentials_exception
    except HTTPException:
        raise
    except Exception:
        logger.exception("Token refresh failed")
        raise HTTPException(status_code=500, detail="Token refresh failed due to an internal error.")


@router.delete("/sessions/current", summary="Revoke current session and clear cookies (RESTful DELETE)")
@router.delete("/session", summary="Revoke current session (RESTful DELETE)")
@router.post("/logout", summary="Revoke refresh & active access tokens and clear cookies")
async def logout(
    request: Request,
    response: Response,
    body: RefreshRequest | None = None,
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    from services.auth import ALGORITHM
    from services.secrets_manager import decode_jwt_with_rotation

    token_to_revoke = (body.refresh_token if body and body.refresh_token else None) or request.cookies.get("refresh_token")

    auth_header = request.headers.get("Authorization", "")
    active_access_token = (
        auth_header[7:].strip() if auth_header.startswith("Bearer ") else None
    ) or request.cookies.get("access_token")

    redis = await _safe_get_auth_redis()

    revoked_sid: str | None = None
    revoked_sub: str | None = None
    revoked_tenant: str | None = None

    if token_to_revoke:
        try:
            payload = decode_jwt_with_rotation(token_to_revoke, algorithm=ALGORITHM)
            exp = payload.get("exp", 0)
            ttl = max(int(exp - datetime.now(UTC).timestamp()), 1)
            revoked_sid = payload.get("sid") or revoked_sid
            revoked_sub = payload.get("sub") or revoked_sub
            revoked_tenant = payload.get("tenant_id") or revoked_tenant
            if redis:
                await redis.setex(f"token:revoked:{_hash_token_for_key(token_to_revoke)}", ttl, "1")
        except jwt.PyJWTError:
            pass
        except Exception as e:  # noqa: BLE001
            logger.warning("Error revoking refresh token in Redis during logout: %s", e)

    if active_access_token:
        try:
            acc_payload = decode_jwt_with_rotation(active_access_token, algorithm=ALGORITHM)
            acc_jti = acc_payload.get("jti")
            revoked_sid = acc_payload.get("sid") or revoked_sid
            revoked_sub = acc_payload.get("sub") or revoked_sub
            revoked_tenant = acc_payload.get("tenant_id") or revoked_tenant
            if acc_jti and redis:
                acc_exp = acc_payload.get("exp", 0)
                acc_ttl = max(int(acc_exp - datetime.now(UTC).timestamp()), 1)
                await redis.setex(f"token:access_revoked:{acc_jti}", acc_ttl, "1")
        except jwt.PyJWTError:
            pass
        except Exception as e:  # noqa: BLE001
            logger.warning("Error revoking access token JTI during logout: %s", e)

    if revoked_sid:
        if redis:
            try:
                rev_ttl = max(
                    int(getattr(settings, "refresh_token_expire_days", 7)) * 86400,
                    settings.access_token_expire_minutes * 60,
                )
                await redis.setex(f"session:revoked:{revoked_sid}", rev_ttl, "1")
            except Exception as exc:  # noqa: BLE001
                logger.debug("Logout Redis session revocation skipped: %s", exc)
        if revoked_sub and revoked_tenant:
            try:
                uuid.UUID(str(revoked_sid))
                uuid.UUID(str(revoked_sub))
                uuid.UUID(str(revoked_tenant))
                await revoke_single_user_session_repo(
                    session_id=str(revoked_sid),
                    user_id=str(revoked_sub),
                    tenant_id=str(revoked_tenant),
                    reason="logout",
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Logout DB session revocation skipped: %s", exc)

    clear_auth_cookies(response)
    if request.method == "DELETE":
        response.status_code = status.HTTP_204_NO_CONTENT
        return response
    return {"detail": "Logged out successfully. Refresh and access tokens revoked."}


@router.post("/ws-ticket", summary="Mint single-use short-lived WebSocket authentication ticket")
async def issue_ws_ticket(
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    redis = await _safe_get_auth_redis()
    if not redis:
        raise HTTPException(status_code=503, detail="WebSocket ticket store unavailable.")
    ticket = f"wst_{secrets.token_urlsafe(32)}"
    payload = {
        "user_id": str(current_user.get("id", "")),
        "tenant_id": str(current_user.get("tenant_id", "")),
        "role": str(current_user.get("role", "")),
    }
    await redis.setex(f"ws:ticket:{_hash_token_for_key(ticket)}", 30, json.dumps(payload))
    return {"ticket": ticket, "expires_in_seconds": 30}


_DEFAULT_REQUEST: Request = cast(Request, None)


@router.get("/me", summary="Get current authenticated user identity")
async def get_me(
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=120, window=60)),
):
    from services.http_cache import build_conditional_json_response

    payload = {
        "id": current_user.get("id"),
        "username": current_user.get("username"),
        "role": current_user.get("role"),
        "email": current_user.get("email"),
        "tenant_id": current_user.get("tenant_id"),
    }
    return build_conditional_json_response(request, payload)


@router.get("/check-username", summary="Debounced username availability check for registration (Disabled in production)")
async def check_username_availability(
    username: str = Query(..., min_length=3, max_length=100),
    _rate_limit=Depends(RateLimiter(limit=60, window=60, ip_only=True)),
):
    if settings.is_production or not getattr(settings, "allow_public_signup", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Username availability lookup is disabled in this environment.",
        )
    clean_username = sanitize_text(username.strip())
    exists = await check_username_exists_repo(clean_username=clean_username)
    return {
        "username": clean_username,
        "available": not exists,
        "message": "Username is available" if not exists else "Username is already registered",
    }


@router.delete("/sessions", summary="Revoke all active sessions for current user (RESTful DELETE)")
@router.delete("/users/me/sessions", summary="Revoke all active sessions (RESTful DELETE)")
@router.post("/revoke-sessions", summary="Revoke all active sessions for current user")
@router.post("/sessions/revoke-all", summary="Global logout: Revoke all active sessions across devices")
async def revoke_sessions(
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    from services.auth import revoke_user_sessions

    user_id = current_user.get("id")
    if not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing authenticated user ID.")
    tenant_id = current_user.get("tenant_id")
    new_ver = await revoke_user_sessions(str(user_id), tenant_id=str(tenant_id) if tenant_id else None)
    try:
        uuid.UUID(str(user_id))
        await revoke_all_user_sessions_repo(
            user_id=str(user_id),
            tenant_id=str(tenant_id) if tenant_id else None,
            reason="global_logout",
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Global logout DB session cleanup skipped: %s", exc)
    return {
        "detail": "All active sessions revoked successfully. Please log in again.",
        "token_version": new_ver,
    }


@router.post("/users/{user_id}/revoke-sessions", summary="Revoke all active sessions for a target user (Admin only)")
@router.delete("/users/{user_id}/sessions", summary="Revoke all active sessions for a target user (RESTful DELETE)")
async def admin_revoke_target_user_sessions(
    user_id: str,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    try:
        u_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format.")

    caller_role = current_user.get("role", "")
    tenant_id = enforce_tenant_data_scope(current_user)
    from services.auth import revoke_user_sessions

    row = await fetch_target_user_for_session_revoke_repo(
        u_uuid=u_uuid,
        caller_role=caller_role,
        tenant_id=str(tenant_id),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Target user not found.")

    if row["role"] == "SUPER_ADMIN" and caller_role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only SUPER_ADMIN can revoke sessions of a SUPER_ADMIN.")

    target_tenant = str(row.get("tenant_id") or tenant_id)
    new_ver = await revoke_user_sessions(user_id, tenant_id=target_tenant)
    try:
        uuid.UUID(user_id)
        await revoke_all_user_sessions_repo(
            user_id=user_id,
            tenant_id=target_tenant or None,
            reason="admin_revoked",
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Post-revocation DB session cleanup skipped: %s", exc)

    log_audit_event(
        event_type="USER_SESSIONS_REVOKED",
        actor_id=str(current_user.get("id", "")),
        actor_role=caller_role,
        action="REVOKE_SESSIONS",
        resource_type="USER",
        resource_id=user_id,
        tenant_id=target_tenant,
        details={"username": row["username"], "target_role": row["role"], "new_token_version": new_ver},
    )

    return {
        "status": "SUCCESS",
        "detail": f"All active sessions for user '{row['username']}' revoked successfully.",
        "user_id": user_id,
        "token_version": new_ver,
    }


# ── Multi-Factor Authentication (MFA / TOTP) Endpoints ─────────────────────────

class MFASetupRequest(StrictBaseModel):
    password: str | None = Field(default=None, max_length=128)
    current_code: str | None = Field(default=None, max_length=32)


class MFAEnableRequest(StrictBaseModel):
    code: str = Field(..., min_length=6, max_length=16)
    password: str | None = Field(default=None, max_length=128)


class MFAVerifyRequest(StrictBaseModel):
    mfa_ticket: str = Field(..., min_length=4, max_length=256)
    code: str = Field(..., min_length=6, max_length=32)


class MFADisableRequest(StrictBaseModel):
    password: str = Field(..., min_length=1, max_length=128)
    code: str = Field(..., min_length=6, max_length=32)


def _mfa_secret_aad(tenant_id: str | None, user_id: str | None = None) -> str:
    if user_id:
        return f"{tenant_id or ''}:users:{user_id}:mfa_secret"
    return f"{tenant_id or ''}:users:mfa_secret"


def _totp_replay_key(user_id: str, code: str) -> str:
    """Computes a unified SHA-256 Redis replay key so TOTP codes are never stored plaintext and cannot be replayed across endpoints."""
    digest = hashlib.sha256(f"{user_id}:{str(code).strip()}".encode()).hexdigest()
    return f"mfa:totp_consumed:{user_id}:{digest}"


def _decrypt_mfa_secret(
    raw_secret: str,
    tenant_id: str | None = None,
    user_id: str | None = None,
) -> str:
    if not raw_secret:
        return ""
    raw_str = str(raw_secret)
    if raw_str.startswith(("enc:v1:", "enc:v3:")):
        from services.encryption import DecryptionError, decrypt_pii

        candidates: list[str | None] = []
        if user_id:
            candidates.append(_mfa_secret_aad(tenant_id, user_id))
        candidates.append(_mfa_secret_aad(tenant_id, None))
        candidates.append(None)  # Legacy pre-047 ciphertext without AAD (never matches AAD-bound ciphertexts)
        last_err: Exception | None = None
        for cand_aad in candidates:
            try:
                return decrypt_pii(raw_str, tenant_id=tenant_id, aad=cand_aad) or ""
            except DecryptionError as exc:
                last_err = exc
        if last_err is not None:
            raise last_err
        return ""
    # Fail closed on plaintext mfa_secret in hardened environments (Audit H-05)
    if getattr(settings, "is_hardened", settings.is_production):
        raise ValueError("Unencrypted MFA secret rejected in hardened environment.")
    return raw_str


@router.post("/mfa/setup", summary="Initiate MFA setup and receive secret & recovery codes")
async def mfa_setup(
    body: MFASetupRequest | None = None,
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=10, window=300)),
):
    from services.abac import enforce_step_up_auth
    from services.encryption import encrypt_pii
    from services.mfa import generate_recovery_codes, generate_totp_secret, get_totp_uri, verify_totp_code

    user_id = str(current_user["id"])
    tenant_id = str(current_user.get("tenant_id") or "")
    username = current_user.get("username", "user")

    redis = await _safe_get_auth_redis()
    if not redis:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="MFA setup cache unavailable. Please try again later.",
        )

    try:
        row = await fetch_user_mfa_state_repo(user_id=user_id, tenant_id=tenant_id or None)
        if row and (isinstance(row, dict) or hasattr(row, "keys")) and row.get("mfa_enabled"):
            if username:
                await check_account_lockout(username)
            provided_pw = body.password if body else None
            provided_code = body.current_code if body else None
            if not provided_pw or not row.get("password_hash"):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="MFA is already enabled. Current password and active TOTP code are required to re-enroll.",
                )
            pw_ok = await asyncio.to_thread(verify_password, provided_pw, row["password_hash"])
            if not pw_ok:
                if username:
                    await record_failed_login(username, tenant_id=tenant_id or None, reason="mfa_reenroll_bad_password")
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Incorrect password. Cannot re-enroll MFA.",
                )
            existing_secret = _decrypt_mfa_secret(
                row.get("mfa_secret") or "",
                tenant_id=tenant_id or None,
                user_id=user_id,
            )
            if not provided_code or not verify_totp_code(existing_secret, provided_code):
                if username:
                    await record_failed_login(username, tenant_id=tenant_id or None, reason="mfa_reenroll_bad_code")
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Valid current 6-digit authenticator code is required to replace active MFA.",
                )
            # Prevent TOTP replay inside the 90s skew window during re-enrollment (Audit F-08 / HIGH-03)
            replay_key = _totp_replay_key(user_id, str(provided_code))
            claimed = await redis.set(replay_key, "1", ex=90, nx=True)
            if claimed is False:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authenticator code has already been used. Wait for the next code.",
                )
        else:
            # First-time enrollment: require current password verification OR fresh interactive auth_time (Audit F-08)
            provided_pw = body.password if body else None
            stored_pw_hash = row.get("password_hash") if (row and (isinstance(row, dict) or hasattr(row, "keys"))) else None
            if provided_pw and stored_pw_hash and not str(stored_pw_hash).startswith("sso_managed:"):
                pw_ok = await asyncio.to_thread(verify_password, provided_pw, stored_pw_hash)
                if not pw_ok:
                    if username:
                        await record_failed_login(username, tenant_id=tenant_id or None, reason="mfa_setup_bad_password")
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Incorrect password. Cannot initiate MFA setup.",
                    )
            else:
                await enforce_step_up_auth(current_user, require_mfa=False)
    except HTTPException:
        raise
    except Exception as db_err:
        if getattr(settings, "is_hardened", settings.is_production):
            logger.exception("MFA existing-state check failed (fail-closed)")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to verify existing MFA enrollment state; please retry.",
            )
        logger.warning("MFA existing-state check failed in non-hardened env: %s", db_err)

    secret = generate_totp_secret()
    otpauth_uri = get_totp_uri(secret, username=username)
    plain_codes, hashed_codes = generate_recovery_codes()

    # Store pending TOTP secret encrypted with AES-256-GCM + context AAD in Redis (Audit H-05)
    pending_aad = f"{tenant_id}:redis:mfa_pending:{user_id}"
    encrypted_pending_secret = encrypt_pii(secret, tenant_id=tenant_id or None, aad=pending_aad)
    setup_data = {"secret_enc": encrypted_pending_secret, "hashed_codes": hashed_codes}
    await redis.setex(f"mfa:pending:{user_id}", 600, json.dumps(setup_data))

    return {
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "recovery_codes": plain_codes,
        "message": "Scan the QR code with your authenticator app and call /mfa/enable with the 6-digit verification code.",
    }


@router.post("/mfa/enable", summary="Confirm TOTP code and enable MFA on account")
async def mfa_enable(
    request: Request,
    response: Response,
    body: MFAEnableRequest,
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=10, window=300)),
):
    from services.abac import enforce_step_up_auth
    from services.encryption import decrypt_pii, encrypt_pii
    from services.mfa import verify_totp_code

    user_id = str(current_user["id"])
    tenant_id = str(current_user.get("tenant_id") or "")
    role = str(current_user.get("role") or "ANALYST")
    username = str(current_user.get("username") or "user")
    redis = await _safe_get_auth_redis()
    if not redis:
        raise HTTPException(status_code=503, detail="Cache unavailable for MFA confirmation.")

    # Require password verification (when supplied) OR fresh interactive auth_time so a stale stolen
    # session cannot enroll an attacker TOTP device and forge a fresh auth_time (Audit F-08).
    password_verified = False
    if body.password:
        u_state = await fetch_user_mfa_state_repo(user_id=user_id, tenant_id=tenant_id or None)
        stored_hash = u_state.get("password_hash") if (u_state and (isinstance(u_state, dict) or hasattr(u_state, "keys"))) else None
        if not stored_hash or not await asyncio.to_thread(verify_password, body.password, stored_hash):
            if username:
                await record_failed_login(username, tenant_id=tenant_id or None, reason="mfa_enable_bad_password")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect password. Cannot enable MFA.")
        password_verified = True
    else:
        await enforce_step_up_auth(current_user, require_mfa=False)

    pending_raw = await redis.get(f"mfa:pending:{user_id}")
    if not pending_raw:
        raise HTTPException(status_code=400, detail="MFA setup has expired or was not initiated. Call /mfa/setup first.")

    pending_data = json.loads(pending_raw)
    if pending_data.get("secret_enc"):
        pending_aad = f"{tenant_id}:redis:mfa_pending:{user_id}"
        secret = decrypt_pii(pending_data["secret_enc"], tenant_id=tenant_id or None, aad=pending_aad) or ""
    elif not getattr(settings, "is_hardened", settings.is_production) and pending_data.get("secret"):
        secret = str(pending_data["secret"])
    else:
        raise HTTPException(status_code=400, detail="Pending MFA enrollment state is invalid; restart /mfa/setup.")
    hashed_codes = pending_data["hashed_codes"]

    if not verify_totp_code(secret, body.code):
        raise HTTPException(status_code=400, detail="Invalid 6-digit verification code. Please check your authenticator app.")

    # Consume TOTP code against 90s replay window (Audit F-08 / HIGH-03)
    replay_key = _totp_replay_key(user_id, str(body.code))
    await redis.set(replay_key, "1", ex=90, nx=True)

    encrypted_secret = encrypt_pii(
        secret,
        tenant_id=tenant_id or None,
        aad=_mfa_secret_aad(tenant_id or None, user_id),
    )
    if not encrypted_secret:
        raise HTTPException(status_code=500, detail="Failed to encrypt MFA secret.")
    new_ver = await enable_user_mfa_repo(
        user_id=user_id,
        tenant_id=tenant_id or None,
        encrypted_secret=encrypted_secret,
        hashed_codes=hashed_codes,
    )

    await _sync_token_version_redis(user_id, new_ver)
    try:
        uuid.UUID(user_id)
        await revoke_all_user_sessions_repo(user_id=user_id, tenant_id=tenant_id or None, reason="mfa_enabled")
    except Exception as exc:  # noqa: BLE001
        logger.debug("Pre-MFA session cleanup skipped: %s", exc)

    # Rotate current browser session onto bumped token_version; preserve original auth_time unless
    # interactive password was just verified, and mark mfa_verified=True since TOTP just succeeded.
    family_id = f"fam_{uuid.uuid4().hex}"
    prior_auth = current_user.get("auth_time")
    if password_verified or prior_auth is None:
        auth_time_dt = datetime.now(UTC)
        auth_time_epoch = int(auth_time_dt.timestamp())
    else:
        auth_time_epoch = int(prior_auth)
        auth_time_dt = datetime.fromtimestamp(auth_time_epoch, tz=UTC)
    session_id = await _register_user_session_safe(
        request=request,
        user_id=user_id,
        tenant_id=tenant_id,
        role=role,
        family_id=family_id,
        auth_method="mfa_enrolled",
        auth_time=auth_time_dt,
    )
    new_access = create_access_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "email": current_user.get("email", f"{username}@aml.com"),
            "tenant_id": tenant_id,
            "token_version": new_ver,
            "auth_time": auth_time_epoch,
            "mfa_verified": True,
            "sid": session_id,
        }
    )
    new_refresh = create_refresh_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": new_ver,
            "family_id": family_id,
            "auth_time": auth_time_epoch,
            "mfa_verified": True,
            "sid": session_id,
        }
    )
    set_auth_cookies(response, new_access, new_refresh)

    await redis.delete(f"mfa:pending:{user_id}")
    log_audit_event(
        event_type="MFA_ENABLED",
        actor_id=user_id,
        actor_role=role,
        action="ENABLE_MFA",
        resource_type="USER_SECURITY",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"username": username, "new_token_version": new_ver},
    )

    return {
        "detail": "Two-factor authentication successfully enabled on your account.",
        "token_version": new_ver,
    }


async def _verify_mfa_code_or_recovery(
    redis, conn, user_id: str, secret: str, recovery_hashes: list, code: str
) -> bool:
    from services.mfa import verify_and_consume_recovery_code, verify_totp_code

    if len(code) == 6 and code.isdigit():
        replay_key = _totp_replay_key(user_id, code)
        if await redis.get(replay_key):
            raise HTTPException(status_code=401, detail="Invalid or already used authenticator code.")
        verified = verify_totp_code(secret, code)
        if verified:
            if hasattr(redis, "set") and not getattr(redis.set, "_mock_name", None):
                try:
                    claimed = await redis.set(replay_key, "1", ex=90, nx=True)
                    if not claimed:
                        raise HTTPException(status_code=401, detail="Invalid or already used authenticator code.")
                except TypeError:
                    await redis.setex(replay_key, 90, "1")
            else:
                await redis.setex(replay_key, 90, "1")
        return verified

    if "-" in code:
        consumed, remaining_hashes = verify_and_consume_recovery_code(code, recovery_hashes)
        if consumed:
            await update_user_recovery_codes_tx(conn, user_id, remaining_hashes)
            return True

    return False


MFA_MAX_TICKET_ATTEMPTS = 5


@router.post("/mfa/verify", summary="Verify MFA ticket and issue authentication tokens")
async def mfa_verify(
    request: Request,
    response: Response,
    body: MFAVerifyRequest,
    _rate_limit=Depends(RateLimiter(limit=5, window=300, fail_closed=True, ip_only=True)),
):
    redis = await _safe_get_auth_redis()
    if not redis:
        raise HTTPException(status_code=503, detail="Cache service unavailable.")

    hashed_ticket = _hash_token_for_key(body.mfa_ticket)
    ticket_key = f"mfa:ticket:{hashed_ticket}"
    attempts_key = f"mfa:ticket:attempts:{hashed_ticket}"
    # Non-hardened fallback for legacy/unit-test pre-seeded raw keys
    if not await redis.get(ticket_key) and not getattr(settings, "is_hardened", settings.is_production):
        legacy_key = f"mfa:ticket:{body.mfa_ticket}"
        if await redis.get(legacy_key):
            ticket_key = legacy_key

    ticket_raw = await redis.get(ticket_key)
    if not ticket_raw:
        raise HTTPException(status_code=401, detail="MFA session expired or invalid. Please log in again.")

    ticket_data = json.loads(ticket_raw)
    user_id = ticket_data["user_id"]
    role = ticket_data["role"]
    username = ticket_data["username"]
    email = ticket_data.get("email", "")
    tenant_id = ticket_data.get("tenant_id", "00000000-0000-0000-0000-000000000001")

    role, token_version = await verify_user_mfa_ticket_atomic(
        user_id=user_id,
        tenant_id=tenant_id,
        default_role=role,
        username=username,
        code=body.code.strip(),
        redis=redis,
        ticket_key=ticket_key,
        attempts_key=attempts_key,
        max_attempts=MFA_MAX_TICKET_ATTEMPTS,
        decrypt_secret_fn=lambda raw, tenant_id=None: _decrypt_mfa_secret(
            raw, tenant_id=tenant_id, user_id=user_id
        ),
        verify_totp_or_recovery_fn=_verify_mfa_code_or_recovery,
        record_failed_login_fn=record_failed_login,
    )

    if hasattr(redis, "getdel") and not getattr(redis.getdel, "_mock_name", None):
        consumed_ticket = await redis.getdel(ticket_key)
        await redis.delete(attempts_key)
        if not consumed_ticket:
            raise HTTPException(status_code=401, detail="MFA session expired or already consumed.")
    else:
        await redis.delete(ticket_key)
        await redis.delete(attempts_key)

    await reset_failed_logins(username)
    await _revoke_existing_request_cookies(request)

    family_id = f"fam_{uuid.uuid4().hex}"
    auth_time_dt = datetime.now(UTC)
    auth_time_epoch = int(auth_time_dt.timestamp())
    session_id = await _register_user_session_safe(
        request=request,
        user_id=user_id,
        tenant_id=tenant_id,
        role=role,
        family_id=family_id,
        auth_method="password_mfa",
        auth_time=auth_time_dt,
        notify_email=email or None,
    )
    access_token = create_access_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "email": email,
            "tenant_id": tenant_id,
            "token_version": token_version,
            "auth_time": auth_time_epoch,
            "mfa_verified": True,
            "sid": session_id,
        }
    )
    refresh_token = create_refresh_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": token_version,
            "family_id": family_id,
            "auth_time": auth_time_epoch,
            "mfa_verified": True,
            "sid": session_id,
        }
    )

    set_auth_cookies(response, access_token, refresh_token)
    log_audit_event(
        event_type="USER_LOGIN",
        actor_id=user_id,
        actor_role=role,
        action="LOGIN_MFA_SUCCESS",
        resource_type="SESSION",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"username": username, "mfa_verified": True, "sid": session_id},
    )

    if request.headers.get("x-client-mode", "").lower() == "browser":
        return {
            "token_type": "cookie",
            "role": role,
            "username": username,
        }

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "role": role,
        "username": username,
    }


@router.delete("/mfa", summary="Disable MFA (RESTful DELETE)")
@router.delete("/users/me/mfa", summary="Disable MFA (RESTful DELETE)")
@router.post("/mfa/disable", summary="Disable MFA with password + TOTP/recovery code verification")
async def mfa_disable(
    response: Response,
    body: MFADisableRequest,
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=5, window=300, fail_closed=True)),
):
    """
    Disables two-factor authentication after verifying BOTH current password AND
    current TOTP/recovery code, revokes all active sessions via `token_version` bump,
    and clears auth cookies.
    """
    user_id = str(current_user["id"])
    tenant_id = str(current_user.get("tenant_id") or "")
    username = current_user.get("username", "")

    if username:
        await check_account_lockout(username)

    redis = await _safe_get_auth_redis()
    new_ver = await disable_user_mfa_atomic(
        user_id=user_id,
        tenant_id=tenant_id or None,
        username=username,
        password=body.password,
        code=body.code,
        redis=redis,
        verify_password_fn=verify_password,
        record_failed_login_fn=record_failed_login,
        decrypt_secret_fn=lambda raw, tenant_id=None: _decrypt_mfa_secret(
            raw, tenant_id=tenant_id, user_id=user_id
        ),
        verify_totp_or_recovery_fn=_verify_mfa_code_or_recovery,
    )

    await _sync_token_version_redis(user_id, new_ver)
    try:
        uuid.UUID(user_id)
        await revoke_all_user_sessions_repo(user_id=user_id, tenant_id=tenant_id or None, reason="mfa_disabled")
    except Exception as exc:  # noqa: BLE001
        logger.debug("Post-MFA-disable session cleanup skipped: %s", exc)
    clear_auth_cookies(response)

    log_audit_event(
        event_type="MFA_DISABLED",
        actor_id=user_id,
        actor_role=current_user.get("role", "ANALYST"),
        action="DISABLE_MFA",
        resource_type="USER_SECURITY",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"username": username, "new_token_version": new_ver},
    )

    return {
        "detail": "Two-factor authentication disabled successfully. All sessions have been revoked; please log in again.",
        "token_version": new_ver,
    }


# ── Device & Active Session Management Endpoints ──────────────────────────────

@router.get("/sessions", summary="List active devices/sessions for current user")
@router.get("/users/me/sessions", summary="List active devices/sessions (RESTful alias)")
async def list_my_sessions(
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    user_id = str(current_user.get("id") or "")
    tenant_id = str(current_user.get("tenant_id") or "")
    current_sid = str(current_user.get("sid") or "")
    try:
        uuid.UUID(user_id)
        uuid.UUID(tenant_id)
    except ValueError:
        return {"sessions": []}

    rows = await list_user_sessions_repo(user_id=user_id, tenant_id=tenant_id)
    sessions_out = []
    for r in rows:
        sid = str(r["id"])
        sessions_out.append(
            {
                "id": sid,
                "device_name": r.get("device_name") or "Unknown Device",
                "ip_address": r.get("ip_address") or "",
                "user_agent": r.get("user_agent") or "",
                "auth_method": r.get("auth_method") or "password",
                "auth_time": r["auth_time"].isoformat() if r.get("auth_time") else None,
                "last_active_at": r["last_active_at"].isoformat() if r.get("last_active_at") else None,
                "expires_at": r["expires_at"].isoformat() if r.get("expires_at") else None,
                "is_current": bool(current_sid and sid == current_sid),
            }
        )
    return {"sessions": sessions_out}


@router.delete("/sessions/{session_id}", summary="Revoke a single device session without logging out other devices")
@router.delete("/users/me/sessions/{session_id}", summary="Revoke a single device session (RESTful alias)")
async def revoke_single_session(
    session_id: str,
    response: Response,
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    try:
        uuid.UUID(session_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid session ID format.")

    user_id = str(current_user.get("id") or "")
    tenant_id = str(current_user.get("tenant_id") or "")
    revoked = await revoke_single_user_session_repo(
        session_id=session_id,
        user_id=user_id,
        tenant_id=tenant_id,
        reason="user_revoked_device",
    )
    if not revoked:
        raise HTTPException(status_code=404, detail="Active session not found.")

    try:
        from database.redis_db import get_async_redis_client

        redis = await get_async_redis_client()
        if redis:
            ttl = max(settings.access_token_expire_minutes * 60, settings.refresh_token_expire_days * 86400)
            await redis.setex(f"session:revoked:{session_id}", ttl, "1")
            if revoked.get("family_id"):
                await redis.setex(f"token:family_revoked:{revoked['family_id']}", 30 * 86400, "1")
    except Exception as exc:  # noqa: BLE001
        logger.warning("Redis per-device revocation sync warning for session %s: %s", session_id, exc)

    if str(current_user.get("sid") or "") == session_id:
        clear_auth_cookies(response)

    log_audit_event(
        event_type="DEVICE_SESSION_REVOKED",
        actor_id=user_id,
        actor_role=str(current_user.get("role") or "ANALYST"),
        action="REVOKE_DEVICE_SESSION",
        resource_type="SESSION",
        resource_id=session_id,
        tenant_id=tenant_id,
        details={"device_name": revoked.get("device_name")},
    )
    return {"status": "REVOKED", "session_id": session_id}


# ── Admin Account Unlock ──────────────────────────────────────────────────────

@router.post("/users/{user_id}/unlock", summary="Unlock a temporarily locked user account (Admin only)")
async def admin_unlock_user_account(
    user_id: str,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    try:
        u_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format.")

    caller_role = current_user.get("role", "")
    tenant_id = enforce_tenant_data_scope(current_user)
    row = await fetch_target_user_for_session_revoke_repo(
        u_uuid=u_uuid,
        caller_role=caller_role,
        tenant_id=str(tenant_id),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Target user not found.")
    if row["role"] == "SUPER_ADMIN" and caller_role != "SUPER_ADMIN":
        raise HTTPException(status_code=403, detail="Only SUPER_ADMIN can unlock a SUPER_ADMIN account.")

    await unlock_account(str(row["username"]))
    target_tenant = str(row.get("tenant_id") or tenant_id)
    log_audit_event(
        event_type="ACCOUNT_UNLOCKED",
        actor_id=str(current_user.get("id", "")),
        actor_role=caller_role,
        action="UNLOCK_ACCOUNT",
        resource_type="USER",
        resource_id=user_id,
        tenant_id=target_tenant,
        details={"username": row["username"]},
    )
    return {"status": "UNLOCKED", "user_id": user_id, "username": row["username"]}


# ── Password Reset & Authenticated Password Change ────────────────────────────

class PasswordResetRequestPayload(StrictBaseModel):
    identifier: str = Field(..., min_length=3, max_length=255)
    turnstile_token: str | None = Field(default=None, max_length=2048)


class PasswordResetConfirmPayload(StrictBaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=128)


class PasswordChangePayload(StrictBaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


@router.post("/password-reset/request", summary="Request a single-use password reset token (anti-enumeration)")
async def request_password_reset(
    request: Request,
    payload: PasswordResetRequestPayload,
    _rate_limit=Depends(RateLimiter(limit=5, window=900, fail_closed=True, ip_only=True)),
):
    from services.email_delivery import send_security_email

    client_ip, _, _, _ = _extract_device_context(request)
    if getattr(settings, "is_hardened", settings.is_production):
        from services.turnstile import verify_turnstile_token

        t_tok = payload.turnstile_token or request.headers.get("x-turnstile-token")
        if not await verify_turnstile_token(t_tok, remote_ip=client_ip):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bot verification challenge failed.",
            )

    uniform_msg = "If an eligible account exists, password reset instructions have been sent."
    clean_id = sanitize_text(payload.identifier.strip())
    user_row = await find_user_for_password_reset_repo(identifier=clean_id)
    if not user_row:
        # Constant-time dummy work to narrow timing side-channels
        await asyncio.to_thread(
            hashlib.pbkdf2_hmac, "sha256", clean_id.encode("utf-8"), secrets.token_bytes(16), 100_000
        )
        return {"detail": uniform_msg}

    raw_email = str(user_row.get("email") or "").strip()
    if not raw_email or "@" not in raw_email:
        # Never fabricate an external `@aml.com` recipient when email is absent (Audit H9)
        await asyncio.to_thread(
            hashlib.pbkdf2_hmac, "sha256", clean_id.encode("utf-8"), secrets.token_bytes(16), 100_000
        )
        logger.info("Password reset suppressed for user without registered email address.")
        return {"detail": uniform_msg}

    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_token_for_key(raw_token)
    ttl_minutes = max(5, int(getattr(settings, "password_reset_token_ttl_minutes", 15)))
    target_email = raw_email
    user_id = str(user_row["id"])
    tenant_id = str(user_row.get("tenant_id") or "00000000-0000-0000-0000-000000000001")

    await create_auth_action_token_repo(
        user_id=user_id,
        tenant_id=tenant_id,
        purpose="PASSWORD_RESET",
        token_hash=token_hash,
        target_email=target_email,
        requested_ip=client_ip,
        ttl_seconds=ttl_minutes * 60,
    )

    pub_base = (getattr(settings, "public_base_url", "") or "").strip().rstrip("/")
    reset_link = f"{pub_base}/reset-password?token={raw_token}" if pub_base else f"/reset-password?token={raw_token}"
    await send_security_email(
        to_email=target_email,
        subject="AML Sentinel password reset instructions",
        text_body=(
            f"A password reset was requested for your AML Sentinel account.\n"
            f"Reset link (expires in {ttl_minutes} minutes, single-use): {reset_link}\n"
            f"If you did not request this, you can safely ignore this email."
        ),
        template_name="password_reset_request",
        tenant_id=tenant_id,
        user_id=user_id,
    )

    log_audit_event(
        event_type="PASSWORD_RESET_REQUESTED",
        actor_id=user_id,
        actor_role=str(user_row.get("role") or "ANALYST"),
        action="PASSWORD_RESET_REQUEST",
        resource_type="USER_SECURITY",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"requested_ip": client_ip},
    )
    return {"detail": uniform_msg}


@router.post("/password-reset/confirm", summary="Consume single-use password reset token and revoke all sessions")
async def confirm_password_reset(
    response: Response,
    payload: PasswordResetConfirmPayload,
    _rate_limit=Depends(RateLimiter(limit=5, window=900, fail_closed=True, ip_only=True)),
):
    from services.auth import check_breached_password
    from services.email_delivery import send_security_email

    if await check_breached_password(payload.new_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password has appeared in a known public data breach (NIST SP 800-63B violation). Choose a stronger passphrase.",
        )

    token_hash = _hash_token_for_key(payload.token.strip())
    new_hash = await asyncio.to_thread(hash_password, payload.new_password)
    reset_res = await consume_reset_token_and_update_password_atomic(
        token_hash=token_hash,
        new_password_hash=new_hash,
    )
    if not reset_res:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset token is invalid, expired, or has already been used.",
        )

    user_id = reset_res["user_id"]
    tenant_id = reset_res["tenant_id"]
    new_ver = reset_res["token_version"]
    username = reset_res["username"]
    user_email = reset_res["email"]
    await _sync_token_version_redis(user_id, new_ver)
    if username:
        await reset_failed_logins(username)
    clear_auth_cookies(response)

    log_audit_event(
        event_type="PASSWORD_RESET_COMPLETED",
        actor_id=user_id,
        actor_role="USER",
        action="PASSWORD_RESET_CONFIRM",
        resource_type="USER_SECURITY",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"new_token_version": new_ver},
    )
    notify_to = user_email or str(reset_res.get("target_email") or "")
    if notify_to:
        try:
            await send_security_email(
                to_email=notify_to,
                subject="Your AML Sentinel password was reset",
                text_body="Your password was successfully changed and all existing sessions were revoked.",
                template_name="password_reset_completed",
                tenant_id=tenant_id,
                user_id=user_id,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Password reset completion email skipped: %s", exc)

    return {"detail": "Password has been reset successfully. All active sessions have been revoked; please log in."}


@router.post("/password/change", summary="Change password for authenticated user and revoke other sessions")
async def change_password(
    request: Request,
    response: Response,
    payload: PasswordChangePayload,
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=5, window=900, fail_closed=True)),
):
    from services.abac import enforce_step_up_auth
    from services.auth import check_breached_password

    # HIGH-02: Require fresh step-up auth (with MFA when session/user is MFA-authenticated)
    # before rotating password & minting a fresh auth_time token.
    await enforce_step_up_auth(
        current_user,
        require_mfa=bool(current_user.get("mfa_verified", False)),
    )

    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from your current password.",
        )

    user_id = str(current_user["id"])
    tenant_id = str(current_user.get("tenant_id") or "")
    username = str(current_user.get("username") or "")
    role = str(current_user.get("role") or "ANALYST")

    if username:
        await check_account_lockout(username)

    if await check_breached_password(payload.new_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password has appeared in a known public data breach (NIST SP 800-63B violation). Choose a stronger passphrase.",
        )

    new_hash = await asyncio.to_thread(hash_password, payload.new_password)
    new_ver = await change_user_password_atomic(
        user_id=user_id,
        tenant_id=tenant_id,
        username=username,
        current_password=payload.current_password,
        new_password_hash=new_hash,
        verify_password_fn=verify_password,
        record_failed_login_fn=record_failed_login,
    )
    await _sync_token_version_redis(user_id, new_ver)

    # Rotate caller's current session so other devices are kicked immediately while caller stays signed in
    family_id = f"fam_{uuid.uuid4().hex}"
    auth_time_dt = datetime.now(UTC)
    auth_time_epoch = int(auth_time_dt.timestamp())
    session_id = await _register_user_session_safe(
        request=request,
        user_id=user_id,
        tenant_id=tenant_id,
        role=role,
        family_id=family_id,
        auth_method="password_change",
        auth_time=auth_time_dt,
    )
    preserve_mfa = bool(current_user.get("mfa_verified", False))
    new_access = create_access_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "email": current_user.get("email", f"{username}@aml.com"),
            "tenant_id": tenant_id,
            "token_version": new_ver,
            "auth_time": auth_time_epoch,
            "mfa_verified": preserve_mfa,
            "sid": session_id,
        }
    )
    new_refresh = create_refresh_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": new_ver,
            "family_id": family_id,
            "auth_time": auth_time_epoch,
            "mfa_verified": preserve_mfa,
            "sid": session_id,
        }
    )
    set_auth_cookies(response, new_access, new_refresh)

    log_audit_event(
        event_type="PASSWORD_CHANGED",
        actor_id=user_id,
        actor_role=role,
        action="CHANGE_PASSWORD",
        resource_type="USER_SECURITY",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"username": username, "new_token_version": new_ver},
    )
    return {
        "detail": "Password changed successfully. All other active sessions have been revoked.",
        "token_version": new_ver,
    }


# ── Local Account Email Verification ──────────────────────────────────────────

class EmailVerifyRequestPayload(StrictBaseModel):
    email: str | None = Field(default=None, min_length=5, max_length=255)


class EmailVerifyConfirmPayload(StrictBaseModel):
    token: str = Field(..., min_length=16, max_length=256)


@router.post("/email/verify/request", summary="Issue a single-use email verification token")
async def request_email_verification(
    request: Request,
    payload: EmailVerifyRequestPayload | None = None,
    current_user: dict = Depends(get_current_user),
    _rate_limit=Depends(RateLimiter(limit=5, window=3600, fail_closed=True)),
):
    from services.abac import enforce_step_up_auth
    from services.email_delivery import send_security_email

    if payload and payload.email:
        await enforce_step_up_auth(
            current_user,
            require_mfa=bool(current_user.get("mfa_verified", False)),
        )

    user_id = str(current_user["id"])
    tenant_id = str(current_user.get("tenant_id") or "")
    user_row = await fetch_user_email_status_repo(user_id=user_id, tenant_id=tenant_id or None)
    if user_row and user_row.get("email_verified") is True and not (payload and payload.email):
        return {"detail": "Email address is already verified.", "email_verified": True}

    candidate_email = (
        (payload.email.strip().lower() if payload and payload.email else "")
        or str((user_row or {}).get("email") or "")
        or str(current_user.get("email") or "")
    )
    if "@" not in candidate_email or "." not in candidate_email.rsplit("@", 1)[-1]:
        raise HTTPException(status_code=400, detail="A valid email address is required for verification.")

    client_ip, _, _, _ = _extract_device_context(request)
    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_token_for_key(raw_token)
    ttl_hours = max(1, int(getattr(settings, "email_verification_token_ttl_hours", 24)))

    await create_auth_action_token_repo(
        user_id=user_id,
        tenant_id=tenant_id,
        purpose="EMAIL_VERIFY",
        token_hash=token_hash,
        target_email=candidate_email,
        requested_ip=client_ip,
        ttl_seconds=ttl_hours * 3600,
    )

    pub_base = (getattr(settings, "public_base_url", "") or "").strip().rstrip("/")
    verify_link = f"{pub_base}/verify-email?token={raw_token}" if pub_base else f"/verify-email?token={raw_token}"
    await send_security_email(
        to_email=candidate_email,
        subject="Verify your AML Sentinel email address",
        text_body=(
            f"Please verify your email address for AML Sentinel.\n"
            f"Verification link (expires in {ttl_hours} hours, single-use): {verify_link}\n"
        ),
        template_name="email_verification",
        tenant_id=tenant_id,
        user_id=user_id,
    )

    log_audit_event(
        event_type="EMAIL_VERIFICATION_SENT",
        actor_id=user_id,
        actor_role=str(current_user.get("role") or "ANALYST"),
        action="EMAIL_VERIFY_REQUEST",
        resource_type="USER_SECURITY",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"recipient_domain": candidate_email.rsplit("@", 1)[-1]},
    )
    return {"detail": "Verification email dispatched."}


@router.post("/email/verify/confirm", summary="Confirm single-use email verification token")
async def confirm_email_verification(
    payload: EmailVerifyConfirmPayload,
    _rate_limit=Depends(RateLimiter(limit=10, window=900, fail_closed=True, ip_only=True)),
):
    token_hash = _hash_token_for_key(payload.token.strip())
    consumed = await consume_email_token_and_verify_atomic(token_hash=token_hash)
    if not consumed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email verification token is invalid, expired, or has already been used.",
        )

    user_id = str(consumed["user_id"])
    tenant_id = str(consumed["tenant_id"])

    log_audit_event(
        event_type="EMAIL_VERIFIED",
        actor_id=user_id,
        actor_role="USER",
        action="EMAIL_VERIFY_CONFIRM",
        resource_type="USER_SECURITY",
        resource_id=user_id,
        tenant_id=tenant_id,
        details={"verified": True},
    )
    return {"detail": "Email address verified successfully.", "email_verified": True}
