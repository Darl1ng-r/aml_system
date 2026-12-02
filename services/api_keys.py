"""
Machine-to-Machine (M2M) API Key Management Service
===================================================
Provides cryptographically secure API key generation, strict scope allowlist validation,
constant-time verification, listing, revocation, and atomic rotation for automated
transaction ingestion and batch screening consumers (GAP-21 / Section 2 AuthZ).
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

from database.postgres import get_async_db_conn, get_async_db_read_conn
from services.auth import ALLOWED_M2M_SCOPES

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
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
        return [raw] if raw in ALLOWED_M2M_SCOPES else []
    return []


async def generate_api_key(
    tenant_id: str,
    name: str,
    scopes: list[str],
    created_by: str | None = None,
    expires_in_days: int | None = None,
) -> tuple[dict[str, Any], str]:
    """
    Generates a secure API key in format: aml_live_<prefix>_<secret>.
    Strictly validates scopes against ALLOWED_M2M_SCOPES before persistence.
    Returns:
        (key_metadata_dict, full_raw_key_string)
    """
    validated_scopes = validate_api_key_scopes(scopes)
    prefix = secrets.token_hex(KEY_PREFIX_LENGTH // 2)
    secret = secrets.token_hex(SECRET_LENGTH)
    full_key = f"aml_live_{prefix}_{secret}"
    hashed_secret = hash_api_secret(secret)

    tenant_uuid = uuid.UUID(str(tenant_id))
    creator_uuid = uuid.UUID(str(created_by)) if created_by else None
    expires_at = datetime.now(UTC) + timedelta(days=expires_in_days) if expires_in_days else None
    scopes_json = json.dumps(validated_scopes)

    async with get_async_db_conn(tenant_id=tenant_id) as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO api_keys (
                tenant_id, name, key_prefix, hashed_secret, scopes, is_active, created_by, expires_at
            ) VALUES ($1, $2, $3, $4, $5::jsonb, true, $6, $7)
            RETURNING id, tenant_id, name, key_prefix, scopes, is_active, created_at, expires_at;
            """,
            tenant_uuid,
            name,
            prefix,
            hashed_secret,
            scopes_json,
            creator_uuid,
            expires_at,
        )

    scopes_val = _parse_scopes(row["scopes"])
    return {
        "id": str(row["id"]),
        "tenant_id": str(row["tenant_id"]),
        "name": row["name"],
        "key_prefix": row["key_prefix"],
        "scopes": scopes_val,
        "is_active": bool(row.get("is_active", True)),
        "created_at": row["created_at"].isoformat() if row.get("created_at") else "",
        "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
    }, full_key


async def list_api_keys(tenant_id: str) -> list[dict[str, Any]]:
    """Lists API key metadata (never hashed_secret) for the caller's tenant."""
    tenant_uuid = uuid.UUID(str(tenant_id))
    async with get_async_db_read_conn(tenant_id=tenant_id) as conn:
        rows = await conn.fetch(
            """
            SELECT id, tenant_id, name, key_prefix, scopes, is_active,
                   created_by, created_at, expires_at, last_used_at, revoked_at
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
) -> tuple[dict[str, Any], str] | None:
    """Atomically revokes an existing active API key and issues a replacement with the same name & scopes."""
    tenant_uuid = uuid.UUID(str(tenant_id))
    key_uuid = uuid.UUID(str(key_id))
    actor_uuid = uuid.UUID(str(actor_id)) if actor_id else None

    prefix = secrets.token_hex(KEY_PREFIX_LENGTH // 2)
    secret = secrets.token_hex(SECRET_LENGTH)
    full_key = f"aml_live_{prefix}_{secret}"
    hashed_secret = hash_api_secret(secret)

    async with get_async_db_conn(tenant_id=tenant_id) as conn:
        old = await conn.fetchrow(
            """
            UPDATE api_keys
            SET is_active = FALSE,
                revoked_at = NOW(),
                revoked_by = $3
            WHERE id = $1 AND tenant_id = $2 AND is_active = TRUE
            RETURNING name, scopes, expires_at;
            """,
            key_uuid,
            tenant_uuid,
            actor_uuid,
        )
        if not old:
            return None

        validated_scopes = validate_api_key_scopes(_parse_scopes(old["scopes"]))
        new_expires = (
            datetime.now(UTC) + timedelta(days=expires_in_days)
            if expires_in_days is not None
            else old.get("expires_at")
        )
        new_row = await conn.fetchrow(
            """
            INSERT INTO api_keys (
                tenant_id, name, key_prefix, hashed_secret, scopes, is_active, created_by, expires_at
            ) VALUES ($1, $2, $3, $4, $5::jsonb, true, $6, $7)
            RETURNING id, tenant_id, name, key_prefix, scopes, is_active, created_at, expires_at;
            """,
            tenant_uuid,
            old["name"],
            prefix,
            hashed_secret,
            json.dumps(validated_scopes),
            actor_uuid,
            new_expires,
        )

    return {
        "id": str(new_row["id"]),
        "tenant_id": str(new_row["tenant_id"]),
        "name": new_row["name"],
        "key_prefix": new_row["key_prefix"],
        "scopes": _parse_scopes(new_row["scopes"]),
        "is_active": bool(new_row.get("is_active", True)),
        "created_at": new_row["created_at"].isoformat() if new_row.get("created_at") else "",
        "expires_at": new_row["expires_at"].isoformat() if new_row.get("expires_at") else None,
        "rotated_from_id": str(key_uuid),
    }, full_key


async def verify_api_key(raw_key: str) -> dict[str, Any] | None:
    """
    Verifies an incoming raw API key string.
    Returns caller identity dict (with allowlist-filtered scopes) if valid, active,
    non-revoked, and unexpired; otherwise None.
    """
    if not raw_key or not raw_key.startswith("aml_live_"):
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
                SELECT id, tenant_id, name, hashed_secret, scopes, is_active, expires_at, revoked_at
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

            # Update last_used_at inside a tenant-scoped connection
            try:
                async with get_async_db_conn(tenant_id=resolved_tenant_id) as wconn:
                    await wconn.execute("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1;", row["id"])
            except Exception as exc:  # noqa: BLE001
                logger.debug("Failed to update api_key last_used_at: %s", exc)

            scopes_val = _parse_scopes(row["scopes"])
            if not scopes_val:
                return None

            return {
                "id": str(row["id"]),
                "tenant_id": resolved_tenant_id,
                "username": f"m2m:{row['name']}",
                "role": "API_CONSUMER",
                "scopes": scopes_val,
                "key_prefix": prefix,
                "is_m2m": True,
            }
    except Exception:
        logger.exception("Error in verify_api_key")
        return None
