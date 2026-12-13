"""
Machine-to-Machine (M2M) API Key Management Service
===================================================
Provides cryptographically secure API key generation, strict scope allowlist validation,
dedicated per-key HMAC request signing secrets (AES-256-GCM encrypted at rest),
constant-time verification, listing, revocation, and atomic rotation for automated
transaction ingestion and batch screening consumers (GAP-21 / Sections 2 & 3).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from config import settings
from database.postgres import get_async_db_conn, get_async_db_read_conn
from services.auth import ALLOWED_M2M_SCOPES
from services.encryption import decrypt_secret_with_aad, encrypt_pii
from services.request_signing import generate_request_signing_secret

logger = logging.getLogger("aml.api_keys")

KEY_PREFIX_LENGTH = 8
SECRET_LENGTH = 32


def hash_api_secret(secret: str) -> str:
    """Computes SHA-256 hash of API secret for safe DB persistence."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def validate_api_key_scopes(scopes: Sequence[str]) -> list[str]:
    """
    Strictly validates requested M2M API key scopes against ALLOWED_M2M_SCOPES.
    Forbids empty lists, wildcards ('*'), and admin/governance/SAR-filing scopes.
    """
    if not scopes:
        raise ValueError("At least one valid M2M scope must be specified.")
    normalized: list[str] = []
    seen: set[str] = set()
    invalid: list[str] = []
    for raw in scopes:
        s = str(raw or "").strip()
        if not s or "*" in s or s not in ALLOWED_M2M_SCOPES:
            invalid.append(s or "<empty>")
            continue
        if s not in seen:
            seen.add(s)
            normalized.append(s)
    if invalid:
        raise ValueError(
            f"Unsupported or privileged API key scope(s): {', '.join(invalid)}. "
            f"Allowed scopes: {', '.join(sorted(ALLOWED_M2M_SCOPES))}."
        )
    return normalized


def _parse_scopes(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(s) for s in raw if str(s) in ALLOWED_M2M_SCOPES]
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(s) for s in parsed if str(s) in ALLOWED_M2M_SCOPES]
        except (TypeError, ValueError):
            pass
        return [raw] if raw in ALLOWED_M2M_SCOPES else []
    return []


async def generate_api_key(
    tenant_id: str,
    name: str,
    scopes: list[str],
    created_by: str | None = None,
    expires_in_days: int | None = None,
    require_signing: bool | None = None,
) -> tuple[dict[str, Any], str]:
    """
    Generates a secure API key in format: aml_live_<prefix>_<secret>, plus a dedicated
    per-key HMAC-SHA256 signing secret (returned once in metadata['signing_secret']).
    `require_signing` defaults to True in hardened environments (staging/production) and False in dev/test.
    """
    validated_scopes = validate_api_key_scopes(scopes)
    effective_require_signing = (
        bool(require_signing)
        if require_signing is not None
        else bool(getattr(settings, "is_hardened", settings.is_production))
    )
    prefix = secrets.token_hex(KEY_PREFIX_LENGTH // 2)
    secret = secrets.token_hex(SECRET_LENGTH)
    full_key = f"aml_live_{prefix}_{secret}"
    hashed_secret = hash_api_secret(secret)

    signing_secret = generate_request_signing_secret()
    signing_secret_enc = encrypt_pii(
        signing_secret,
        tenant_id=str(tenant_id),
        aad=f"{tenant_id}:api_keys:signing_secret_enc",
    )

    tenant_uuid = uuid.UUID(str(tenant_id))
    creator_uuid = uuid.UUID(str(created_by)) if created_by else None
    expires_at = datetime.now(UTC) + timedelta(days=expires_in_days) if expires_in_days else None
    scopes_json = json.dumps(validated_scopes)

    async with get_async_db_conn(tenant_id=tenant_id) as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO api_keys (
                tenant_id, name, key_prefix, hashed_secret, scopes, is_active,
                created_by, expires_at, signing_secret_enc, require_signing
            ) VALUES ($1, $2, $3, $4, $5::jsonb, true, $6, $7, $8, $9)
            RETURNING id, tenant_id, name, key_prefix, scopes, is_active,
                      require_signing, created_at, expires_at;
            """,
            tenant_uuid,
            name,
            prefix,
            hashed_secret,
            scopes_json,
            creator_uuid,
            expires_at,
            signing_secret_enc,
            effective_require_signing,
        )

    scopes_val = _parse_scopes(row["scopes"])
    return {
        "id": str(row["id"]),
        "tenant_id": str(row["tenant_id"]),
        "name": row["name"],
        "key_prefix": row["key_prefix"],
        "scopes": scopes_val,
        "is_active": bool(row.get("is_active", True)),
        "require_signing": bool(row.get("require_signing", effective_require_signing)),
        "signing_secret": signing_secret,
        "created_at": row["created_at"].isoformat() if row.get("created_at") else "",
        "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
    }, full_key


async def list_api_keys(tenant_id: str) -> list[dict[str, Any]]:
    """Lists API key metadata (never hashed_secret or signing_secret_enc) for the caller's tenant."""
    tenant_uuid = uuid.UUID(str(tenant_id))
    async with get_async_db_read_conn(tenant_id=tenant_id) as conn:
        rows = await conn.fetch(
            """
            SELECT id, tenant_id, name, key_prefix, scopes, is_active,
                   require_signing, created_by, created_at, expires_at, last_used_at, revoked_at
            FROM api_keys
            WHERE tenant_id = $1
            ORDER BY created_at DESC
            LIMIT 200;
            """,
            tenant_uuid,
        )
    return [
        {
            "id": str(r["id"]),
            "tenant_id": str(r["tenant_id"]),
            "name": r["name"],
            "key_prefix": r["key_prefix"],
            "scopes": _parse_scopes(r["scopes"]),
            "is_active": bool(r["is_active"]),
            "require_signing": bool(r.get("require_signing", False)),
            "created_by": str(r["created_by"]) if r.get("created_by") else None,
            "created_at": r["created_at"].isoformat() if r.get("created_at") else "",
            "expires_at": r["expires_at"].isoformat() if r.get("expires_at") else None,
            "last_used_at": r["last_used_at"].isoformat() if r.get("last_used_at") else None,
            "revoked_at": r["revoked_at"].isoformat() if r.get("revoked_at") else None,
        }
        for r in (rows or [])
    ]


async def revoke_api_key(tenant_id: str, key_id: str, revoked_by: str | None = None) -> dict[str, Any] | None:
    """Revokes an API key within the caller's tenant."""
    tenant_uuid = uuid.UUID(str(tenant_id))
    key_uuid = uuid.UUID(str(key_id))
    actor_uuid = uuid.UUID(str(revoked_by)) if revoked_by else None
    async with get_async_db_conn(tenant_id=tenant_id) as conn:
        row = await conn.fetchrow(
            """
            UPDATE api_keys
            SET is_active = FALSE,
                revoked_at = COALESCE(revoked_at, NOW()),
                revoked_by = COALESCE(revoked_by, $3)
            WHERE id = $1 AND tenant_id = $2
            RETURNING id, name, key_prefix, scopes, revoked_at;
            """,
            key_uuid,
            tenant_uuid,
            actor_uuid,
        )
    if not row:
        return None
    return {
        "id": str(row["id"]),
        "name": row["name"],
        "key_prefix": row["key_prefix"],
        "scopes": _parse_scopes(row["scopes"]),
        "revoked_at": row["revoked_at"].isoformat() if row.get("revoked_at") else None,
    }


async def rotate_api_key(
    tenant_id: str,
    key_id: str,
    actor_id: str | None = None,
    expires_in_days: int | None = None,
    require_signing: bool | None = None,
) -> tuple[dict[str, Any], str] | None:
    """Atomically revokes an existing active API key and issues a replacement with fresh key + signing secret."""
    tenant_uuid = uuid.UUID(str(tenant_id))
    key_uuid = uuid.UUID(str(key_id))
    actor_uuid = uuid.UUID(str(actor_id)) if actor_id else None

    prefix = secrets.token_hex(KEY_PREFIX_LENGTH // 2)
    secret = secrets.token_hex(SECRET_LENGTH)
    full_key = f"aml_live_{prefix}_{secret}"
    hashed_secret = hash_api_secret(secret)

    signing_secret = generate_request_signing_secret()
    signing_secret_enc = encrypt_pii(
        signing_secret,
        tenant_id=str(tenant_id),
        aad=f"{tenant_id}:api_keys:signing_secret_enc",
    )

    async with get_async_db_conn(tenant_id=tenant_id) as conn:
        old = await conn.fetchrow(
            """
            UPDATE api_keys
            SET is_active = FALSE,
                revoked_at = NOW(),
                revoked_by = $3
            WHERE id = $1 AND tenant_id = $2 AND is_active = TRUE
            RETURNING name, scopes, expires_at, require_signing;
            """,
            key_uuid,
            tenant_uuid,
            actor_uuid,
        )
        if not old:
            return None

        validated_scopes = validate_api_key_scopes(_parse_scopes(old["scopes"]))
        effective_require_signing = (
            bool(require_signing) if require_signing is not None else bool(old.get("require_signing", False))
        )
        new_expires = (
            datetime.now(UTC) + timedelta(days=expires_in_days)
            if expires_in_days is not None
            else old.get("expires_at")
        )
        new_row = await conn.fetchrow(
            """
            INSERT INTO api_keys (
                tenant_id, name, key_prefix, hashed_secret, scopes, is_active,
                created_by, expires_at, signing_secret_enc, require_signing
            ) VALUES ($1, $2, $3, $4, $5::jsonb, true, $6, $7, $8, $9)
            RETURNING id, tenant_id, name, key_prefix, scopes, is_active,
                      require_signing, created_at, expires_at;
            """,
            tenant_uuid,
            old["name"],
            prefix,
            hashed_secret,
            json.dumps(validated_scopes),
            actor_uuid,
            new_expires,
            signing_secret_enc,
            effective_require_signing,
        )

    return {
        "id": str(new_row["id"]),
        "tenant_id": str(new_row["tenant_id"]),
        "name": new_row["name"],
        "key_prefix": new_row["key_prefix"],
        "scopes": _parse_scopes(new_row["scopes"]),
        "is_active": bool(new_row.get("is_active", True)),
        "require_signing": bool(new_row.get("require_signing", effective_require_signing)),
        "signing_secret": signing_secret,
        "created_at": new_row["created_at"].isoformat() if new_row.get("created_at") else "",
        "expires_at": new_row["expires_at"].isoformat() if new_row.get("expires_at") else None,
        "rotated_from_id": str(key_uuid),
    }, full_key


async def verify_api_key(raw_key: str) -> dict[str, Any] | None:
    """
    Verifies an incoming raw API key string.
    Returns caller identity dict (with allowlist-filtered scopes and optional decrypted
    signing secret for ScopeChecker HMAC validation) if valid, active, non-revoked, and unexpired.
    """
    if not raw_key:
        return None

    # Section 9 Canary Token Honeypot: detect decoy `aml_canary_` credentials immediately
    if raw_key.startswith("aml_canary_"):
        token_tag = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        logger.critical("SECURITY ALERT: Canary API key honeypot triggered (fp=%s).", token_tag)
        try:
            from observability.logging import log_audit_event
            from observability.prometheus import record_honeypot_hit

            record_honeypot_hit("canary_api_key")
            log_audit_event(
                event_type="SECURITY_ALERT",
                actor_id=f"canary:{token_tag}",
                actor_role="UNAUTHENTICATED",
                action="CANARY_TOKEN_TRIGGERED",
                resource_type="API_KEY",
                resource_id=f"canary:{token_tag}",
                details={"fingerprint": token_tag},
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Canary telemetry skipped: %s", exc)
        return None

    if not raw_key.startswith("aml_live_"):
        return None

    parts = raw_key.split("_", 3)
    if len(parts) != 4:
        return None

    _, _, prefix, secret = parts
    hashed_input = hash_api_secret(secret)

    try:
        async with get_async_db_read_conn(auth_lookup=True) as conn:
            row = await conn.fetchrow(
                """
                SELECT id, tenant_id, name, hashed_secret, scopes, is_active,
                       expires_at, revoked_at, signing_secret_enc, require_signing
                FROM api_keys
                WHERE key_prefix = $1 AND is_active = true AND revoked_at IS NULL;
                """,
                prefix,
            )
            if not row:
                return None

            if not hmac.compare_digest(row["hashed_secret"], hashed_input):
                return None

            if row["expires_at"] and row["expires_at"] < datetime.now(UTC):
                return None

            resolved_tenant_id = str(row["tenant_id"])

            # Enforce tenant lifecycle status (suspended/offboarded tenants cannot authenticate M2M keys)
            t_status = await conn.fetchval(
                "SELECT status FROM tenants WHERE id = $1::uuid;",
                resolved_tenant_id,
            )
            if isinstance(t_status, str) and t_status.strip().upper() in ("SUSPENDED", "OFFBOARDED"):
                logger.warning("API key rejected: tenant %s is %s.", resolved_tenant_id, t_status)
                return None

            # Throttled last_used_at update (at most once per 60s per key to avoid primary row-lock contention)
            should_touch = True
            try:
                from database.redis_db import get_async_redis_client

                redis_touch = await get_async_redis_client()
                if redis_touch:
                    touched = await redis_touch.set(f"api_key:touch:{row['id']}", "1", ex=60, nx=True)
                    should_touch = bool(touched)
            except Exception:  # noqa: BLE001
                should_touch = True

            if should_touch:
                try:
                    async with get_async_db_conn(tenant_id=resolved_tenant_id) as wconn:
                        await wconn.execute(
                            """
                            UPDATE api_keys
                            SET last_used_at = NOW()
                            WHERE id = $1
                              AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '60 seconds');
                            """,
                            row["id"],
                        )
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Failed to update api_key last_used_at: %s", exc)

            scopes_val = _parse_scopes(row["scopes"])
            if not scopes_val:
                return None

            signing_secret_plain: str | None = None
            enc_sig = row.get("signing_secret_enc") if hasattr(row, "get") else None
            if enc_sig:
                try:
                    signing_secret_plain = decrypt_secret_with_aad(
                        str(enc_sig),
                        tenant_id=resolved_tenant_id,
                        aad=f"{resolved_tenant_id}:api_keys:signing_secret_enc",
                    )
                except Exception as dec_err:  # noqa: BLE001
                    logger.warning("Failed to decrypt API key signing_secret for prefix %s: %s", prefix, dec_err)

            return {
                "id": str(row["id"]),
                "tenant_id": resolved_tenant_id,
                "username": f"m2m:{row['name']}",
                "role": "API_CONSUMER",
                "scopes": scopes_val,
                "key_prefix": prefix,
                "require_signing": bool(row.get("require_signing", False)) if hasattr(row, "get") else False,
                "_signing_secret": signing_secret_plain,
                "is_m2m": True,
            }
    except Exception:
        logger.exception("Error in verify_api_key")
        return None
