#!/usr/bin/env python3
"""
Production-Safe Institutional Admin & MLRO Bootstrap CLI
========================================================
Safely creates the initial `SUPER_ADMIN` (and optionally `MLRO`) account(s) on a
freshly migrated AML Sentinel database (`alembic upgrade head`) in BOTH local
development and production/staging environments where public `/register` is disabled.

Security Guarantees:
  - Never accepts plaintext passwords on CLI argv (reads from env var or `getpass`).
  - Hashes passwords using Argon2id (`services.auth.hash_password`).
  - Enforces minimum 12-character password length in hardened environments.
  - Idempotent (`ON CONFLICT (username) DO NOTHING`) and records WORM audit events.

Usage:
  # Local dev quickstart (creates both `admin` SUPER_ADMIN and `mlro` MLRO):
  ADMIN_BOOTSTRAP_PASSWORD="ChangeMe_LocalAdmin2026!" python scripts/bootstrap_admin.py --create-default-pair

  # Production single SUPER_ADMIN bootstrap:
  ADMIN_BOOTSTRAP_PASSWORD="..." python scripts/bootstrap_admin.py --username secadmin --role SUPER_ADMIN --email secadmin@bank.com
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings
from database.postgres import close_db_pool, get_async_db_conn, init_db_pool
from services.audit import record_audit_event_tx
from services.auth import hash_password

DEFAULT_TENANT_ID = "00000000-0000-0000-0000-000000000001"
ALLOWED_BOOTSTRAP_ROLES = ("SUPER_ADMIN", "ADMIN", "MLRO", "L2_INVESTIGATOR", "L1_ANALYST", "AUDITOR")


async def bootstrap_user(
    *,
    username: str,
    password: str,
    role: str = "SUPER_ADMIN",
    email: str | None = None,
    tenant_id: str = DEFAULT_TENANT_ID,
    tenant_name: str = "Default Tenant",
) -> dict[str, str | bool]:
    clean_user = username.strip()
    clean_role = role.strip().upper()
    if clean_role not in ALLOWED_BOOTSTRAP_ROLES:
        raise ValueError(f"Unsupported role '{clean_role}'. Allowed: {', '.join(ALLOWED_BOOTSTRAP_ROLES)}")
    if not clean_user or len(clean_user) < 3:
        raise ValueError("Username must be at least 3 characters.")

    min_pw_len = 12 if getattr(settings, "is_hardened", settings.is_production) else 8
    if not password or len(password) < min_pw_len:
        raise ValueError(f"Bootstrap password must be at least {min_pw_len} characters.")

    resolved_email = (email or (clean_user if "@" in clean_user else f"{clean_user}@aml.local")).strip().lower()
    t_uuid = uuid.UUID(str(tenant_id))
    hashed_pw = await asyncio.to_thread(hash_password, password)

    await init_db_pool()
    try:
        # Ensure tenant exists first
        async with get_async_db_conn(tenant_id=None) as conn:
            await conn.execute(
                """
                INSERT INTO tenants (id, name)
                VALUES ($1, $2)
                ON CONFLICT (id) DO NOTHING;
                """,
                t_uuid,
                tenant_name.strip() or "Default Tenant",
            )

        async with get_async_db_conn(tenant_id=str(t_uuid)) as conn, conn.transaction():
            await conn.execute("SELECT set_config('app.auth_lookup', 'true', true);")
            existing = await conn.fetchrow(
                "SELECT id, username, role FROM users WHERE username = $1;",
                clean_user,
            )
            if existing:
                return {
                    "created": False,
                    "user_id": str(existing["id"]),
                    "username": str(existing["username"]),
                    "role": str(existing["role"]),
                    "tenant_id": str(t_uuid),
                }

            user_id = uuid.uuid4()
            await conn.execute(
                """
                INSERT INTO users (
                    id, tenant_id, username, email, role, password_hash,
                    email_verified, mfa_enabled, token_version
                ) VALUES ($1, $2, $3, $4, $5, $6, TRUE, FALSE, 1);
                """,
                user_id,
                t_uuid,
                clean_user,
                resolved_email,
                clean_role,
                hashed_pw,
            )
            await record_audit_event_tx(
                conn=conn,
                action="ADMIN_BOOTSTRAPPED",
                actor_id="bootstrap-cli",
                actor_username="bootstrap-cli",
                actor_role="SYSTEM",
                resource_type="USER",
                resource_id=str(user_id),
                tenant_id=str(t_uuid),
                details={"username": clean_user, "role": clean_role, "email": resolved_email},
            )
            return {
                "created": True,
                "user_id": str(user_id),
                "username": clean_user,
                "role": clean_role,
                "tenant_id": str(t_uuid),
            }
    finally:
        await close_db_pool()


def _resolve_password(password_env: str, label: str) -> str:
    env_pw = (os.getenv(password_env) or "").strip()
    if env_pw:
        return env_pw
    if not sys.stdin.isatty():
        raise RuntimeError(
            f"Missing password for '{label}': set environment variable {password_env} "
            "or run interactively in a TTY."
        )
    pw1 = getpass.getpass(f"Enter password for {label}: ")
    pw2 = getpass.getpass(f"Confirm password for {label}: ")
    if pw1 != pw2:
        raise ValueError("Passwords do not match.")
    return pw1


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap initial SUPER_ADMIN / MLRO users for AML Sentinel")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--role", default="SUPER_ADMIN", choices=ALLOWED_BOOTSTRAP_ROLES)
    parser.add_argument("--email", default=None)
    parser.add_argument("--tenant-id", default=DEFAULT_TENANT_ID)
    parser.add_argument("--tenant-name", default="Default Tenant")
    parser.add_argument("--password-env", default="ADMIN_BOOTSTRAP_PASSWORD")
    parser.add_argument(
        "--create-default-pair",
        action="store_true",
        help="Creates both `admin` (SUPER_ADMIN) and `mlro` (MLRO) for Four-Eyes maker-checker testing.",
    )
    args = parser.parse_args()

    if args.create_default_pair:
        pw = _resolve_password(args.password_env, "admin & mlro")
        r1 = asyncio.run(
            bootstrap_user(
                username="admin",
                password=pw,
                role="SUPER_ADMIN",
                email="admin@aml.local",
                tenant_id=args.tenant_id,
                tenant_name=args.tenant_name,
            )
        )
        r2 = asyncio.run(
            bootstrap_user(
                username="mlro",
                password=pw,
                role="MLRO",
                email="mlro@aml.local",
                tenant_id=args.tenant_id,
                tenant_name=args.tenant_name,
            )
        )
        print(json.dumps({"users": [r1, r2]}, indent=2))
    else:
        pw = _resolve_password(args.password_env, f"{args.username} ({args.role})")
        res = asyncio.run(
            bootstrap_user(
                username=args.username,
                password=pw,
                role=args.role,
                email=args.email,
                tenant_id=args.tenant_id,
                tenant_name=args.tenant_name,
            )
        )
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
