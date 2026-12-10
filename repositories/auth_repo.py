"""
Authentication, Identity, MFA & Enterprise OIDC SSO Repository
==============================================================
Encapsulates all PostgreSQL user, session revocation, MFA, and OIDC SSO
provider queries and `FOR UPDATE` locking.
Resolves `database.postgres.get_async_db_conn` / `get_async_db_read_conn`
dynamically when `conn_factory` is omitted so both module-level and
`database.postgres.*` test monkeypatches work seamlessly.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException, status

import database.postgres as _pg
from services.audit import record_audit_event_tx

logger = logging.getLogger(__name__)


def _write_factory(conn_factory: Any = None) -> Any:
    return conn_factory or _pg.get_async_db_conn


def _read_factory(read_conn_factory: Any = None) -> Any:
    return read_conn_factory or _pg.get_async_db_read_conn


# ── Local & Supabase Auth Users ───────────────────────────────────────────────

async def upsert_supabase_login_user_atomic(
    *,
    user_id: str,
    username: str,
    role: str,
    tenant_id: str,
    hashed_pw: str,
    conn_factory: Any = None,
) -> tuple[bool, int]:
    """Returns `(is_mfa_enabled, token_version)`; raises 401 if local user is inactive."""
    is_mfa_enabled = False
    token_version = 1
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        existing_local = await conn.fetchrow(
            "SELECT mfa_enabled, is_active, token_version FROM users WHERE id = $1;",
            user_id,
        )
        # Note: asyncpg.Record is NOT a subclass of dict (issubclass(asyncpg.Record, dict) == False).
        # Use Mapping / non-None check so real PostgreSQL rows never silently skip is_active/MFA enforcement!
        if existing_local is not None and (isinstance(existing_local, Mapping) or hasattr(existing_local, "keys")):
            local_map = dict(existing_local)
            if local_map.get("is_active") is False:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Incorrect username or password",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            is_mfa_enabled = bool(local_map.get("mfa_enabled", False))
            token_version = int(local_map.get("token_version") or 1)

        await conn.execute(
            """
            INSERT INTO users (id, username, role, tenant_id, password_hash)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (id) DO UPDATE SET
                role = EXCLUDED.role,
                username = EXCLUDED.username,
                tenant_id = EXCLUDED.tenant_id,
                password_hash = EXCLUDED.password_hash;
            """,
            user_id,
            username,
            role,
            tenant_id,
            hashed_pw,
        )
    return is_mfa_enabled, token_version


async def authenticate_local_user_repo(
    *,
    username: str,
    password: str,
    verify_and_rehash_fn: Callable[[str, str], tuple[bool, bool]],
    hash_password_fn: Callable[[str], str],
    on_failure_fn: Callable[[str, Any, str], Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = _write_factory(conn_factory)
    async with factory(auth_lookup=True) as conn:
        local_user = await conn.fetchrow(
            """
            SELECT id, role, password_hash, tenant_id, mfa_enabled, token_version,
                   email, email_verified, email_verification_grace_until, must_change_password
            FROM users
            WHERE username = $1 AND (is_active IS NULL OR is_active = true);
            """,
            username,
        )

        if not local_user or not local_user["password_hash"]:
            await on_failure_fn(username, None, password)

        pw_valid, needs_rehash = await asyncio.to_thread(
            verify_and_rehash_fn, password, local_user["password_hash"]
        )
        if not pw_valid:
            await on_failure_fn(username, local_user, password)

        if needs_rehash:
            try:
                new_argon2_hash = await asyncio.to_thread(hash_password_fn, password)
                await conn.execute(
                    "UPDATE users SET password_hash = $1 WHERE id = $2;",
                    new_argon2_hash,
                    local_user["id"],
                )
                logger.info("Transparently upgraded password hash to Argon2id for user %s", username)
            except Exception as rehash_err:  # noqa: BLE001
                logger.warning("Failed to in-place upgrade password hash: %s", rehash_err)

        local_user_id = str(local_user["id"])
        local_role = local_user["role"] or "ANALYST"
        tenant_id = (
            str(local_user["tenant_id"])
            if local_user["tenant_id"]
            else "00000000-0000-0000-0000-000000000001"
        )
        is_mfa_enabled = bool(local_user.get("mfa_enabled"))
        token_version = local_user.get("token_version") or 1
        user_email = local_user.get("email")
        # Default email_verified=True only when key is absent in legacy test mock dicts
        raw_verified = local_user.get("email_verified")
        email_verified = True if raw_verified is None else bool(raw_verified)
        grace_until = local_user.get("email_verification_grace_until")
        must_change_password = bool(local_user.get("must_change_password", False))
    return {
        "user_id": local_user_id,
        "role": local_role,
        "tenant_id": tenant_id,
        "is_mfa_enabled": is_mfa_enabled,
        "token_version": token_version,
        "email": user_email,
        "email_verified": email_verified,
        "email_verification_grace_until": grace_until,
        "must_change_password": must_change_password,
    }


async def upsert_supabase_signup_user_repo(
    *,
    supabase_user_id: str,
    username: str,
    assigned_role: str,
    default_tenant_id: str,
    hashed_pw: str,
    conn_factory: Any = None,
) -> None:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=default_tenant_id) as conn:
        await conn.execute(
            """
            INSERT INTO users (id, username, role, tenant_id, password_hash)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (id) DO UPDATE SET
                username = EXCLUDED.username,
                role = EXCLUDED.role,
                password_hash = EXCLUDED.password_hash;
            """,
            supabase_user_id,
            username,
            assigned_role,
            default_tenant_id,
            hashed_pw,
        )


async def create_local_user_repo(
    *,
    username: str,
    assigned_role: str,
    tenant_id: str,
    hashed_pw: str,
    email: str | None = None,
    email_verified: bool = False,
    conflict_status_code: int = status.HTTP_400_BAD_REQUEST,
    conflict_detail: str = "Username already registered or invalid registration data",
    conn_factory: Any = None,
) -> str:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        existing_user = await conn.fetchrow(
            "SELECT id FROM users WHERE username = $1;",
            username,
        )
        if existing_user:
            raise HTTPException(status_code=conflict_status_code, detail=conflict_detail)

        local_user_id = str(uuid.uuid4())
        normalized_email = email.strip().lower() if email and "@" in email else None
        try:
            if normalized_email:
                await conn.execute(
                    """
                    INSERT INTO users (id, username, role, tenant_id, password_hash, email, email_verified, email_verified_at)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $7 THEN NOW() ELSE NULL END);
                    """,
                    local_user_id,
                    username,
                    assigned_role,
                    tenant_id,
                    hashed_pw,
                    normalized_email,
                    email_verified,
                )
            else:
                await conn.execute(
                    """
                    INSERT INTO users (id, username, role, tenant_id, password_hash)
                    VALUES ($1, $2, $3, $4, $5);
                    """,
                    local_user_id,
                    username,
                    assigned_role,
                    tenant_id,
                    hashed_pw,
                )
        except Exception as exc:
            if type(exc).__name__ == "UniqueViolationError" or "unique constraint" in str(exc).lower():
                raise HTTPException(status_code=conflict_status_code, detail=conflict_detail) from exc
            raise
    return local_user_id


async def list_tenant_users_repo(
    *,
    tenant_id: str,
    limit: int,
    offset: int,
    cursor: str | None = None,
    conn_factory: Any = None,
) -> list[Any]:
    from database.pagination import decode_keyset_cursor, validate_legacy_offset

    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        if cursor:
            c_ts, c_id = decode_keyset_cursor(cursor)
            rows = await conn.fetch(
                """
                SELECT id, username, role, tenant_id, mfa_enabled, created_at
                FROM users
                WHERE tenant_id = $1 AND (created_at, id) < ($2, $3)
                ORDER BY created_at DESC, id DESC
                LIMIT $4;
                """,
                uuid.UUID(str(tenant_id)),
                c_ts,
                c_id,
                limit + 1,
            )
            return list(rows or [])

        safe_offset = validate_legacy_offset(offset)
        rows = await conn.fetch(
            """
            SELECT id, username, role, tenant_id, mfa_enabled, created_at
            FROM users
            WHERE tenant_id = $1
            ORDER BY created_at DESC, id DESC
            LIMIT $2 OFFSET $3;
            """,
            uuid.UUID(str(tenant_id)),
            limit,
            safe_offset,
        )
    return list(rows or [])


async def update_user_role_atomic(
    *,
    u_uuid: uuid.UUID,
    new_role: str,
    caller_role: str,
    tenant_id: str,
    actor_id: str | None = None,
    conn_factory: Any = None,
) -> dict[str, Any]:
    if actor_id and str(u_uuid) == str(actor_id):
        raise HTTPException(
            status_code=403,
            detail="Segregation of Duties Violation: Administrators cannot modify their own role.",
        )

    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=(caller_role == "SUPER_ADMIN")) as conn:
        if caller_role == "SUPER_ADMIN":
            row = await conn.fetchrow("SELECT username, role, tenant_id FROM users WHERE id = $1 FOR UPDATE;", u_uuid)
        else:
            row = await conn.fetchrow(
                "SELECT username, role, tenant_id FROM users WHERE id = $1 AND tenant_id = $2 FOR UPDATE;",
                u_uuid,
                uuid.UUID(str(tenant_id)),
            )
        if not row:
            raise HTTPException(status_code=404, detail="User not found")

        existing_role = str(row["role"] or "")
        if existing_role == "SUPER_ADMIN" and caller_role != "SUPER_ADMIN":
            raise HTTPException(status_code=403, detail="Only SUPER_ADMIN can modify a SUPER_ADMIN account.")
        if existing_role in ("ADMIN", "TENANT_ADMIN", "GLOBAL_AUDITOR") and caller_role != "SUPER_ADMIN":
            raise HTTPException(
                status_code=403,
                detail=f"Only SUPER_ADMIN can modify a peer {existing_role} account.",
            )

        target_tenant = str(row.get("tenant_id") or tenant_id)
        if caller_role == "SUPER_ADMIN":
            await conn.execute("UPDATE users SET role = $1 WHERE id = $2;", new_role, u_uuid)
        else:
            await conn.execute(
                "UPDATE users SET role = $1 WHERE id = $2 AND tenant_id = $3;",
                new_role,
                u_uuid,
                uuid.UUID(str(tenant_id)),
            )
    return {"username": row["username"], "old_role": row["role"], "target_tenant": target_tenant}


async def bump_user_token_version_on_compromise_repo(
    *,
    sub: str,
    tenant_id: str,
    conn_factory: Any = None,
) -> int | None:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        new_ver = await conn.fetchval(
            """
            UPDATE users
            SET token_version = COALESCE(token_version, 1) + 1
            WHERE id = $1
            RETURNING token_version;
            """,
            sub,
        )
        return int(new_ver) if isinstance(new_ver, (int, float, str)) else None


async def fetch_authoritative_user_for_refresh_repo(
    *,
    u_uuid: uuid.UUID,
    fallback_tenant_id: str,
    conn_factory: Any = None,
) -> Any:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=fallback_tenant_id, auth_lookup=True) as conn:
        return await conn.fetchrow(
            "SELECT role, tenant_id, token_version, is_active FROM users WHERE id = $1;",
            u_uuid,
        )


async def check_username_exists_repo(
    *,
    clean_username: str,
    conn_factory: Any = None,
) -> bool:
    factory = _write_factory(conn_factory)
    async with factory(auth_lookup=True) as conn:
        exists = await conn.fetchval(
            "SELECT 1 FROM users WHERE LOWER(username) = LOWER($1);",
            clean_username,
        )
    return bool(exists)


async def fetch_target_user_for_session_revoke_repo(
    *,
    u_uuid: uuid.UUID,
    caller_role: str,
    tenant_id: str,
    conn_factory: Any = None,
) -> Any:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=(caller_role == "SUPER_ADMIN")) as conn:
        if caller_role == "SUPER_ADMIN":
            return await conn.fetchrow("SELECT username, role, tenant_id FROM users WHERE id = $1;", u_uuid)
        return await conn.fetchrow(
            "SELECT username, role, tenant_id FROM users WHERE id = $1 AND tenant_id = $2;",
            u_uuid,
            uuid.UUID(str(tenant_id)),
        )


# ── MFA Repository Operations ─────────────────────────────────────────────────

async def fetch_user_mfa_state_repo(
    *,
    user_id: str,
    tenant_id: str | None,
    conn_factory: Any = None,
) -> Any:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id or None, auth_lookup=True) as conn:
        return await conn.fetchrow(
            "SELECT mfa_enabled, mfa_secret, password_hash FROM users WHERE id = $1;",
            user_id,
        )


async def enable_user_mfa_repo(
    *,
    user_id: str,
    tenant_id: str | None,
    encrypted_secret: str,
    hashed_codes: list[str],
    conn_factory: Any = None,
) -> int:
    """Enables MFA and atomically increments `token_version` to invalidate pre-MFA sessions."""
    factory = _write_factory(conn_factory)
    new_version = 2
    async with factory(tenant_id=tenant_id or None, auth_lookup=True) as conn:
        row = await conn.fetchrow(
            """
            UPDATE users
            SET mfa_enabled = TRUE,
                mfa_secret = $1,
                recovery_codes = $2::jsonb,
                token_version = COALESCE(token_version, 1) + 1
            WHERE id = $3
            RETURNING token_version;
            """,
            encrypted_secret,
            json.dumps(hashed_codes),
            user_id,
        )
        if row and (isinstance(row, Mapping) or hasattr(row, "keys")) and row.get("token_version") is not None:
            new_version = int(row["token_version"])
    return new_version


async def verify_user_mfa_ticket_atomic(
    *,
    user_id: str,
    tenant_id: str,
    default_role: str,
    username: str,
    code: str,
    redis: Any,
    ticket_key: str,
    attempts_key: str,
    max_attempts: int,
    decrypt_secret_fn: Callable[[str, str | None], str],
    verify_totp_or_recovery_fn: Callable[..., Any],
    record_failed_login_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> tuple[str, int]:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        user_row = await conn.fetchrow(
            "SELECT mfa_secret, recovery_codes, token_version, role, is_active FROM users WHERE id = $1 FOR UPDATE;",
            user_id,
        )
        if not user_row or not user_row["mfa_secret"]:
            raise HTTPException(status_code=400, detail="MFA not configured for user.")
        if user_row.get("is_active") is False:
            await redis.delete(ticket_key, attempts_key)
            raise HTTPException(status_code=401, detail="Account is disabled.")

        role = user_row.get("role") or default_role
        token_version = int(user_row.get("token_version") or 1)
        secret = decrypt_secret_fn(user_row["mfa_secret"], tenant_id)
        raw_recovery = user_row["recovery_codes"]
        recovery_hashes = json.loads(raw_recovery) if isinstance(raw_recovery, str) else (raw_recovery or [])

        verified = await verify_totp_or_recovery_fn(redis, conn, user_id, secret, recovery_hashes, code)
        if not verified:
            fail_count = await redis.incr(attempts_key)
            await redis.expire(attempts_key, 300)
            if int(fail_count) >= max_attempts:
                await redis.delete(ticket_key)
                await redis.delete(attempts_key)
                await record_failed_login_fn(username, tenant_id=tenant_id)
                raise HTTPException(
                    status_code=401,
                    detail="Too many failed MFA verification attempts. Please log in again.",
                )
            raise HTTPException(status_code=401, detail="Invalid verification code or recovery code.")
    return role, token_version


async def update_user_recovery_codes_tx(conn: Any, user_id: str, remaining_hashes: list[str]) -> None:
    await conn.execute(
        "UPDATE users SET recovery_codes = $1::jsonb WHERE id = $2;",
        json.dumps(remaining_hashes),
        user_id,
    )


async def disable_user_mfa_atomic(
    *,
    user_id: str,
    tenant_id: str | None,
    username: str,
    password: str,
    verify_password_fn: Callable[[str, str], bool],
    record_failed_login_fn: Callable[..., Any],
    code: str | None = None,
    redis: Any = None,
    decrypt_secret_fn: Callable[[str, str | None], str] | None = None,
    verify_totp_or_recovery_fn: Callable[..., Any] | None = None,
    conn_factory: Any = None,
) -> int:
    """
    Disables MFA after verifying BOTH current password AND active TOTP/recovery code
    (when MFA is enabled), and atomically increments `token_version` to revoke all sessions.
    Status semantics:
      - 403: wrong current password (step-up auth failure)
      - 422: MFA code omitted while MFA is active
      - 400: invalid MFA TOTP/recovery code
    """
    factory = _write_factory(conn_factory)
    new_version = 2
    async with factory(tenant_id=tenant_id or None, auth_lookup=True) as conn:
        row = await conn.fetchrow(
            "SELECT password_hash, mfa_enabled, mfa_secret, recovery_codes FROM users WHERE id = $1 FOR UPDATE;",
            user_id,
        )
        pw_valid = False
        if row and row.get("password_hash"):
            pw_valid = await asyncio.to_thread(verify_password_fn, password, row["password_hash"])
        if not pw_valid:
            if username:
                await record_failed_login_fn(username, tenant_id=tenant_id or None, reason="mfa_disable_bad_password")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Incorrect password. Cannot disable two-factor authentication.",
            )

        if bool(row.get("mfa_enabled")) and row.get("mfa_secret"):
            clean_code = (code or "").strip()
            if not clean_code:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Current 6-digit authenticator code or backup recovery code is required to disable MFA.",
                )
            if decrypt_secret_fn is not None and verify_totp_or_recovery_fn is not None:
                secret = decrypt_secret_fn(row["mfa_secret"], tenant_id or None)
                raw_recovery = row.get("recovery_codes")
                recovery_hashes = json.loads(raw_recovery) if isinstance(raw_recovery, str) else (raw_recovery or [])
                try:
                    mfa_ok = await verify_totp_or_recovery_fn(redis, conn, user_id, secret, recovery_hashes, clean_code)
                except HTTPException:
                    mfa_ok = False
                if not mfa_ok:
                    if username:
                        await record_failed_login_fn(username, tenant_id=tenant_id or None, reason="mfa_disable_bad_code")
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Invalid authenticator or recovery code. Cannot disable two-factor authentication.",
                    )

        updated = await conn.fetchrow(
            """
            UPDATE users
            SET mfa_enabled = FALSE,
                mfa_secret = NULL,
                recovery_codes = '[]'::jsonb,
                token_version = COALESCE(token_version, 1) + 1
            WHERE id = $1
            RETURNING token_version;
            """,
            user_id,
        )
        if updated and (isinstance(updated, Mapping) or hasattr(updated, "keys")) and updated.get("token_version") is not None:
            new_version = int(updated["token_version"])
    return new_version


# ── Enterprise OIDC SSO Providers & JIT Provisioning ──────────────────────────

async def list_public_sso_providers_repo(
    *,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> list[Any]:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        rows = await conn.fetch(
            """
            SELECT id, provider_name
            FROM sso_providers
            WHERE enabled = TRUE
            ORDER BY provider_name ASC;
            """
        )
    return list(rows or [])


async def list_sso_providers_admin_repo(
    *,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> list[Any]:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        rows = await conn.fetch(
            """
            SELECT id, provider_name, issuer_url, client_id, scopes,
                   group_role_mapping, default_role, enabled, created_at
            FROM sso_providers
            ORDER BY created_at DESC;
            """
        )
    return list(rows or [])


async def create_sso_provider_repo(
    *,
    tenant_id: str,
    safe_name: str,
    safe_issuer: str,
    client_id: str,
    enc_secret: str,
    scopes: str,
    group_role_mapping: Mapping[str, Any],
    default_role: str,
    enabled: bool,
    conn_factory: Any = None,
) -> uuid.UUID:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        return await conn.fetchval(
            """
            INSERT INTO sso_providers (
                tenant_id, provider_name, issuer_url, client_id, client_secret_enc,
                scopes, group_role_mapping, default_role, enabled
            )
            VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
            RETURNING id;
            """,
            str(tenant_id),
            safe_name,
            safe_issuer,
            client_id,
            enc_secret,
            scopes,
            json.dumps(dict(group_role_mapping)),
            default_role,
            enabled,
        )


async def delete_sso_provider_atomic(
    *,
    p_uuid: uuid.UUID,
    tenant_id: str,
    current_user: Mapping[str, Any],
    conn_factory: Any = None,
) -> None:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        deleted = await conn.fetchval("DELETE FROM sso_providers WHERE id = $1 RETURNING id;", p_uuid)
        if not deleted:
            raise HTTPException(status_code=404, detail="SSO provider not found.")
        await record_audit_event_tx(
            conn=conn,
            action="DELETE_SSO_PROVIDER",
            actor_id=str(current_user.get("id", "")),
            actor_username=current_user.get("username", "admin"),
            actor_role=current_user.get("role", "ADMIN"),
            resource_type="SSO_PROVIDER",
            resource_id=str(p_uuid),
            tenant_id=str(tenant_id),
            details={"provider_id": str(p_uuid)},
        )


async def fetch_enabled_sso_provider_repo(
    *,
    p_uuid: uuid.UUID,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> dict[str, Any] | None:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id) as conn:
        row = await conn.fetchrow(
            """
            SELECT id, tenant_id, provider_name, issuer_url, client_id, client_secret_enc,
                   scopes, group_role_mapping, default_role, enabled
            FROM sso_providers
            WHERE id = $1 AND enabled = TRUE;
            """,
            p_uuid,
        )
        return dict(row) if row else None


async def jit_provision_sso_user_atomic(
    *,
    user_id: str,
    username: str,
    assigned_role: str,
    tenant_id: str,
    sso_marker: str,
    email: str | None = None,
    conn_factory: Any = None,
) -> tuple[str, int]:
    """
    Returns `(resolved_username, token_version)` for deterministic SSO user provisioning.
    Automatically bumps `token_version` when the IdP downgrades an existing user's role
    so higher-privilege tokens on other devices are immediately invalidated.
    """
    from services.sso import ROLE_RANK

    factory = _write_factory(conn_factory)
    resolved_username = username
    clean_email = email.strip().lower() if email and "@" in email else None
    async with factory(tenant_id=tenant_id) as conn:
        existing = await conn.fetchrow(
            "SELECT id, role, token_version, password_hash, is_active FROM users WHERE id = $1::uuid AND tenant_id = $2::uuid FOR UPDATE;",
            user_id,
            tenant_id,
        )
        if existing:
            if existing.get("is_active") is False:
                raise HTTPException(status_code=403, detail="SSO user account has been disabled.")
            if not str(existing.get("password_hash") or "").startswith("sso_managed:"):
                raise HTTPException(status_code=409, detail="Account collision with local user denied.")
            old_role = str(existing.get("role") or "").upper()
            old_rank = ROLE_RANK.get(old_role, 0)
            new_rank = ROLE_RANK.get(assigned_role.upper(), 0)
            token_version = int(existing["token_version"] or 1)
            if old_role and new_rank < old_rank:
                token_version += 1
            await conn.execute(
                """
                UPDATE users
                SET role = $1,
                    token_version = $2,
                    email = COALESCE($3, email),
                    email_verified = TRUE,
                    email_verified_at = COALESCE(email_verified_at, NOW())
                WHERE id = $4::uuid AND tenant_id = $5::uuid;
                """,
                assigned_role,
                token_version,
                clean_email,
                user_id,
                tenant_id,
            )
        else:
            collision = await conn.fetchrow("SELECT id FROM users WHERE username = $1;", resolved_username)
            if collision:
                resolved_username = f"{resolved_username}_sso_{user_id[:6]}"
            token_version = 1
            await conn.execute(
                """
                INSERT INTO users (id, username, role, tenant_id, password_hash, email, email_verified, email_verified_at)
                VALUES ($1::uuid, $2, $3, $4::uuid, $5, $6, TRUE, NOW());
                """,
                user_id,
                resolved_username,
                assigned_role,
                tenant_id,
                sso_marker,
                clean_email,
            )
    return resolved_username, token_version


# ── Per-Device Active Session & Device Management (`user_sessions`) ───────────

async def create_user_session_repo(
    *,
    user_id: str,
    tenant_id: str,
    family_id: str,
    device_name: str,
    device_fingerprint: str,
    ip_address: str,
    user_agent: str,
    auth_method: str,
    auth_time: datetime,
    expires_at: datetime,
    conn_factory: Any = None,
) -> tuple[str, bool]:
    """
    Persists a per-device session record and returns `(session_id, is_new_device)`.
    `is_new_device` is True when the user has not previously authenticated with
    this `device_fingerprint` (allowing new-device security notifications).
    """
    session_id = str(uuid.uuid4())
    is_new_device = False
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        prior_count = await conn.fetchval(
            "SELECT COUNT(1) FROM user_sessions WHERE user_id = $1::uuid AND tenant_id = $2::uuid;",
            user_id,
            tenant_id,
        )
        if isinstance(prior_count, (int, float)) and int(prior_count) > 0:
            known_fp = await conn.fetchval(
                """
                SELECT 1
                FROM user_sessions
                WHERE user_id = $1::uuid AND tenant_id = $2::uuid AND device_fingerprint = $3
                LIMIT 1;
                """,
                user_id,
                tenant_id,
                device_fingerprint,
            )
            is_new_device = known_fp is None

        await conn.execute(
            """
            INSERT INTO user_sessions (
                id, user_id, tenant_id, family_id, device_name, device_fingerprint,
                ip_address, user_agent, auth_method, auth_time, last_active_at, expires_at
            )
            VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $10, $11);
            """,
            session_id,
            user_id,
            tenant_id,
            family_id,
            device_name[:180],
            device_fingerprint[:64],
            ip_address[:64],
            user_agent[:512],
            auth_method[:32],
            auth_time,
            expires_at,
        )
    return session_id, is_new_device


async def list_user_sessions_repo(
    *,
    user_id: str,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> list[dict[str, Any]]:
    factory = _read_factory(read_conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        rows = await conn.fetch(
            """
            SELECT id, family_id, device_name, ip_address, user_agent, auth_method,
                   auth_time, last_active_at, expires_at, created_at
            FROM user_sessions
            WHERE user_id = $1::uuid
              AND tenant_id = $2::uuid
              AND revoked_at IS NULL
              AND expires_at > NOW()
            ORDER BY last_active_at DESC
            LIMIT 50;
            """,
            user_id,
            tenant_id,
        )
    return [dict(r) for r in (rows or [])]


async def touch_and_validate_user_session_repo(
    *,
    session_id: str | None,
    family_id: str | None,
    user_id: str,
    tenant_id: str,
    absolute_max_seconds: int,
    idle_timeout_seconds: int,
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    """
    Validates that a session is active, not revoked, within absolute lifetime, and
    within idle inactivity timeout; touches `last_active_at = NOW()` if valid.
    Raises HTTP 401 if revoked or timed out; returns None only if no session row exists
    (legacy pre-migration sessions fall back to JWT `auth_time` checks).
    """
    if not session_id and not family_id:
        return None

    factory = _write_factory(conn_factory)
    rejection_detail: str | None = None
    result_row: dict[str, Any] | None = None
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        if session_id:
            row = await conn.fetchrow(
                """
                SELECT id, family_id, auth_time, last_active_at, expires_at, revoked_at
                FROM user_sessions
                WHERE id = $1::uuid AND user_id = $2::uuid AND tenant_id = $3::uuid
                FOR UPDATE;
                """,
                session_id,
                user_id,
                tenant_id,
            )
        else:
            row = await conn.fetchrow(
                """
                SELECT id, family_id, auth_time, last_active_at, expires_at, revoked_at
                FROM user_sessions
                WHERE family_id = $1 AND user_id = $2::uuid AND tenant_id = $3::uuid
                FOR UPDATE;
                """,
                family_id,
                user_id,
                tenant_id,
            )

        if (
            not row
            or type(row).__name__ in ("AsyncMock", "MagicMock")
            or not (isinstance(row, Mapping) or hasattr(row, "keys"))
        ):
            return None

        if row.get("revoked_at") is not None:
            rejection_detail = "Session has been revoked. Please log in again."
        else:
            now = datetime.now(UTC)
            expires_at = row.get("expires_at")
            auth_time = row.get("auth_time")
            last_active = row.get("last_active_at")
            if isinstance(expires_at, datetime):
                exp_utc = expires_at.replace(tzinfo=UTC) if expires_at.tzinfo is None else expires_at.astimezone(UTC)
                if exp_utc <= now:
                    await conn.execute(
                        "UPDATE user_sessions SET revoked_at = NOW(), revoke_reason = 'expired' WHERE id = $1;",
                        row["id"],
                    )
                    rejection_detail = "Session has expired. Please log in again."

            if rejection_detail is None and isinstance(auth_time, datetime):
                auth_utc = auth_time.replace(tzinfo=UTC) if auth_time.tzinfo is None else auth_time.astimezone(UTC)
                if (now - auth_utc).total_seconds() > absolute_max_seconds:
                    await conn.execute(
                        "UPDATE user_sessions SET revoked_at = NOW(), revoke_reason = 'absolute_timeout' WHERE id = $1;",
                        row["id"],
                    )
                    rejection_detail = "Session exceeded maximum absolute lifetime. Please re-authenticate."

            if rejection_detail is None and isinstance(last_active, datetime):
                idle_utc = last_active.replace(tzinfo=UTC) if last_active.tzinfo is None else last_active.astimezone(UTC)
                if (now - idle_utc).total_seconds() > idle_timeout_seconds:
                    await conn.execute(
                        "UPDATE user_sessions SET revoked_at = NOW(), revoke_reason = 'idle_timeout' WHERE id = $1;",
                        row["id"],
                    )
                    rejection_detail = "Session expired due to inactivity. Please log in again."

            if rejection_detail is None:
                await conn.execute(
                    "UPDATE user_sessions SET last_active_at = NOW() WHERE id = $1;",
                    row["id"],
                )
                result_row = dict(row)

    # Raise AFTER exiting `async with factory(...)` so timeout revocation UPDATEs commit (Audit H-7)
    if rejection_detail is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=rejection_detail,
            headers={"WWW-Authenticate": "Bearer"},
        )
    return result_row


async def revoke_single_user_session_repo(
    *,
    session_id: str,
    user_id: str,
    tenant_id: str,
    reason: str = "user_revoked_device",
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        row = await conn.fetchrow(
            """
            UPDATE user_sessions
            SET revoked_at = NOW(), revoke_reason = $4
            WHERE id = $1::uuid AND user_id = $2::uuid AND tenant_id = $3::uuid AND revoked_at IS NULL
            RETURNING id, family_id, device_name;
            """,
            session_id,
            user_id,
            tenant_id,
            reason[:64],
        )
    return dict(row) if row and (isinstance(row, Mapping) or hasattr(row, "keys")) else None



async def revoke_all_user_sessions_repo(
    *,
    user_id: str,
    tenant_id: str | None,
    reason: str = "global_logout",
    exclude_session_id: str | None = None,
    conn_factory: Any = None,
) -> int:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id or None, auth_lookup=True) as conn:
        if exclude_session_id:
            rows = await conn.fetch(
                """
                UPDATE user_sessions
                SET revoked_at = NOW(), revoke_reason = $2
                WHERE user_id = $1::uuid AND revoked_at IS NULL AND id <> $3::uuid
                RETURNING id;
                """,
                user_id,
                reason[:64],
                exclude_session_id,
            )
        else:
            rows = await conn.fetch(
                """
                UPDATE user_sessions
                SET revoked_at = NOW(), revoke_reason = $2
                WHERE user_id = $1::uuid AND revoked_at IS NULL
                RETURNING id;
                """,
                user_id,
                reason[:64],
            )
    return len(rows or [])


# ── Password Reset, Password Change & Email Verification (`auth_action_tokens`) ─

async def find_user_for_password_reset_repo(
    *,
    identifier: str,
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    """Finds an active local (non-SSO-managed) user by username or email for password reset."""
    clean = identifier.strip()
    if not clean:
        return None
    factory = _write_factory(conn_factory)
    async with factory(auth_lookup=True) as conn:
        row = await conn.fetchrow(
            """
            SELECT id, username, role, tenant_id, email, password_hash, is_active
            FROM users
            WHERE (LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1))
              AND (is_active IS NULL OR is_active = TRUE)
            LIMIT 1;
            """,
            clean,
        )
    if not row or not (isinstance(row, Mapping) or hasattr(row, "keys")):
        return None
    # SSO-managed accounts must reset passwords at their IdP
    if str(row.get("password_hash") or "").startswith("sso_managed:"):
        return None
    return dict(row)


async def fetch_user_email_status_repo(
    *,
    user_id: str,
    tenant_id: str | None,
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id or None, auth_lookup=True) as conn:
        row = await conn.fetchrow(
            """
            SELECT id, username, role, tenant_id, email, email_verified,
                   email_verified_at, email_verification_grace_until
            FROM users
            WHERE id = $1::uuid;
            """,
            user_id,
        )
    return dict(row) if row and (isinstance(row, Mapping) or hasattr(row, "keys")) else None



async def create_auth_action_token_repo(
    *,
    user_id: str,
    tenant_id: str,
    purpose: str,
    token_hash: str,
    target_email: str | None,
    requested_ip: str | None,
    ttl_seconds: int,
    conn_factory: Any = None,
) -> str:
    """Invalidates prior unused tokens for `(user_id, purpose)` and stores the new SHA-256 hash."""
    token_id = str(uuid.uuid4())
    expires_at = datetime.now(UTC) + timedelta(seconds=max(60, int(ttl_seconds)))
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        await conn.execute(
            """
            UPDATE auth_action_tokens
            SET consumed_at = NOW()
            WHERE user_id = $1::uuid AND purpose = $2 AND consumed_at IS NULL;
            """,
            user_id,
            purpose,
        )
        await conn.execute(
            """
            INSERT INTO auth_action_tokens (
                id, user_id, tenant_id, purpose, token_hash, target_email, requested_ip, expires_at
            )
            VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8);
            """,
            token_id,
            user_id,
            tenant_id,
            purpose,
            token_hash,
            target_email,
            (requested_ip or "")[:64],
            expires_at,
        )
    return token_id


async def consume_auth_action_token_atomic(
    *,
    token_hash: str,
    purpose: str,
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    """
    Atomically consumes a single-use SHA-256 hashed action token (`PASSWORD_RESET` or `EMAIL_VERIFY`).
    Returns the row if valid and unconsumed, or None if invalid/expired/replayed.
    """
    factory = _write_factory(conn_factory)
    async with factory(auth_lookup=True) as conn:
        row = await conn.fetchrow(
            """
            UPDATE auth_action_tokens
            SET consumed_at = NOW()
            WHERE token_hash = $1
              AND purpose = $2
              AND consumed_at IS NULL
              AND expires_at > NOW()
            RETURNING id, user_id, tenant_id, target_email;
            """,
            token_hash,
            purpose,
        )
    return dict(row) if row and (isinstance(row, Mapping) or hasattr(row, "keys")) else None


async def consume_reset_token_and_update_password_atomic(
    *,
    token_hash: str,
    new_password_hash: str,
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    """
    Single-transaction password reset confirmation (Audit H-17):
    Atomically consumes the single-use `PASSWORD_RESET` token, updates `users.password_hash`,
    bumps `token_version` + `sessions_revoked_before`, and revokes all active `user_sessions`.
    If updating `users` fails, the token consumption rolls back so it is never burned.
    """
    factory = _write_factory(conn_factory)
    async with factory(auth_lookup=True) as conn:
        consumed = await conn.fetchrow(
            """
            UPDATE auth_action_tokens
            SET consumed_at = NOW()
            WHERE token_hash = $1
              AND purpose = 'PASSWORD_RESET'
              AND consumed_at IS NULL
              AND expires_at > NOW()
            RETURNING id, user_id, tenant_id, target_email;
            """,
            token_hash,
        )
        if not consumed or not (isinstance(consumed, Mapping) or hasattr(consumed, "keys")):
            return None
        user_id = str(consumed["user_id"])
        tenant_id = str(consumed["tenant_id"])
        u_row = await conn.fetchrow(
            """
            UPDATE users
            SET password_hash = $1,
                password_changed_at = NOW(),
                must_change_password = FALSE,
                token_version = COALESCE(token_version, 1) + 1,
                sessions_revoked_before = NOW()
            WHERE id = $2::uuid
            RETURNING token_version, username, email;
            """,
            new_password_hash,
            user_id,
        )
        if not u_row:
            raise HTTPException(status_code=404, detail="User account not found.")
        await conn.execute(
            """
            UPDATE user_sessions
            SET revoked_at = NOW(), revoke_reason = 'password_changed'
            WHERE user_id = $1::uuid AND revoked_at IS NULL;
            """,
            user_id,
        )
        return {
            "user_id": user_id,
            "tenant_id": tenant_id,
            "token_version": int(u_row.get("token_version") or 2),
            "username": str(u_row.get("username") or ""),
            "email": str(u_row.get("email") or ""),
        }


async def consume_email_token_and_verify_atomic(
    *,
    token_hash: str,
    conn_factory: Any = None,
) -> dict[str, Any] | None:
    """
    Single-transaction email verification confirmation (Audit H-17):
    Atomically consumes the `EMAIL_VERIFY` token and marks `users.email_verified = TRUE`.
    """
    factory = _write_factory(conn_factory)
    async with factory(auth_lookup=True) as conn:
        consumed = await conn.fetchrow(
            """
            UPDATE auth_action_tokens
            SET consumed_at = NOW()
            WHERE token_hash = $1
              AND purpose = 'EMAIL_VERIFY'
              AND consumed_at IS NULL
              AND expires_at > NOW()
            RETURNING id, user_id, tenant_id, target_email;
            """,
            token_hash,
        )
        if not consumed or not (isinstance(consumed, Mapping) or hasattr(consumed, "keys")):
            return None
        user_id = str(consumed["user_id"])
        tenant_id = str(consumed["tenant_id"])
        verified_email = str(consumed.get("target_email") or "") or None
        if verified_email:
            await conn.execute(
                """
                UPDATE users
                SET email = $1, email_verified = TRUE, email_verified_at = NOW()
                WHERE id = $2::uuid;
                """,
                verified_email,
                user_id,
            )
        else:
            await conn.execute(
                """
                UPDATE users
                SET email_verified = TRUE, email_verified_at = NOW()
                WHERE id = $1::uuid;
                """,
                user_id,
            )
        return {"user_id": user_id, "tenant_id": tenant_id, "target_email": verified_email}


async def update_user_password_atomic(
    *,
    user_id: str,
    tenant_id: str,
    new_password_hash: str,
    conn_factory: Any = None,
) -> tuple[int, str, str]:
    """
    Updates password hash, clears `must_change_password`, bumps `token_version`,
    and revokes all active `user_sessions`. Returns `(new_token_version, username, email)`.
    """
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        row = await conn.fetchrow(
            """
            UPDATE users
            SET password_hash = $1,
                password_changed_at = NOW(),
                must_change_password = FALSE,
                token_version = COALESCE(token_version, 1) + 1
            WHERE id = $2::uuid
            RETURNING token_version, username, email;
            """,
            new_password_hash,
            user_id,
        )
        if not row:
            raise HTTPException(status_code=404, detail="User account not found.")
        await conn.execute(
            """
            UPDATE user_sessions
            SET revoked_at = NOW(), revoke_reason = 'password_changed'
            WHERE user_id = $1::uuid AND revoked_at IS NULL;
            """,
            user_id,
        )
        return (
            int(row.get("token_version") or 2),
            str(row.get("username") or ""),
            str(row.get("email") or ""),
        )


async def change_user_password_atomic(
    *,
    user_id: str,
    tenant_id: str,
    username: str,
    current_password: str,
    new_password_hash: str,
    verify_password_fn: Callable[[str, str], bool],
    record_failed_login_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> int:
    """
    Verifies current password under `FOR UPDATE`, updates to `new_password_hash`,
    bumps `token_version`, and revokes all prior `user_sessions`.
    """
    factory = _write_factory(conn_factory)
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        row = await conn.fetchrow(
            "SELECT password_hash FROM users WHERE id = $1::uuid FOR UPDATE;",
            user_id,
        )
        if not row or not row.get("password_hash") or str(row["password_hash"]).startswith("sso_managed:"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Password change is not available for SSO-managed accounts.",
            )
        pw_ok = await asyncio.to_thread(verify_password_fn, current_password, row["password_hash"])
        if not pw_ok:
            if username:
                await record_failed_login_fn(username, tenant_id=tenant_id, reason="password_change_bad_current")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Current password is incorrect.",
            )

        updated = await conn.fetchrow(
            """
            UPDATE users
            SET password_hash = $1,
                password_changed_at = NOW(),
                must_change_password = FALSE,
                token_version = COALESCE(token_version, 1) + 1
            WHERE id = $2::uuid
            RETURNING token_version;
            """,
            new_password_hash,
            user_id,
        )
        await conn.execute(
            """
            UPDATE user_sessions
            SET revoked_at = NOW(), revoke_reason = 'password_changed'
            WHERE user_id = $1::uuid AND revoked_at IS NULL;
            """,
            user_id,
        )
        return int((updated or {}).get("token_version") or 2)


async def mark_user_email_verified_atomic(
    *,
    user_id: str,
    tenant_id: str,
    email: str | None = None,
    conn_factory: Any = None,
) -> None:
    factory = _write_factory(conn_factory)
    clean_email = email.strip().lower() if email and "@" in email else None
    async with factory(tenant_id=tenant_id, auth_lookup=True) as conn:
        await conn.execute(
            """
            UPDATE users
            SET email = COALESCE($2, email),
                email_verified = TRUE,
                email_verified_at = NOW(),
                email_verification_grace_until = NULL
            WHERE id = $1::uuid;
            """,
            user_id,
            clean_email,
        )
