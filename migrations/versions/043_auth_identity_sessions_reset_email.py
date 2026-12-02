"""Authentication & Identity Hardening: user_sessions, auth_action_tokens, and email verification columns.

Revision ID: 043
Revises: 042
Create Date: 2026-12-02 16:50:00.000000

Adds:
  1. Email verification & password lifecycle columns on `users`:
     - `email`, `email_verified`, `email_verified_at`, `email_verification_grace_until`,
       `must_change_password`, `password_changed_at`
     - Grants legacy unverified rows a 14-day grace window (`email_verification_grace_until`)
       instead of permanently marking historical rows verified.
  2. `user_sessions` table for per-device session tracking, idle/absolute timeouts,
     and single-device revocation (with ENABLE + FORCE ROW LEVEL SECURITY).
  3. `auth_action_tokens` table for single-use SHA-256 hashed password-reset and
     email-verification tokens (with ENABLE + FORCE ROW LEVEL SECURITY).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "043"
down_revision: str | None = "042"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONCURRENT_INDEX_SQL: list[str] = [
    """
    CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_users_tenant_email_unique
        ON users (tenant_id, LOWER(email))
        WHERE email IS NOT NULL;
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_user_sessions_user_active
        ON user_sessions (user_id, tenant_id, last_active_at DESC)
        WHERE revoked_at IS NULL;
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_user_sessions_expires
        ON user_sessions (expires_at);
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_auth_action_tokens_user_purpose
        ON auth_action_tokens (user_id, purpose, created_at DESC)
        WHERE consumed_at IS NULL;
    """,
]


def _run_autocommit_ddl(statements: list[str]) -> None:
    """Executes DDL & CONCURRENTLY indexes on a dedicated AUTOCOMMIT connection (pg8000-safe)."""
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def upgrade() -> None:
    _run_autocommit_ddl(
        [
            """
            -- 1. Extend `users` with email verification & password lifecycle metadata
            ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(255);
            ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verification_grace_until TIMESTAMPTZ;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
            ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;
            """,
            """
            -- Grant existing unverified legacy accounts a 14-day verification grace window
            -- rather than permanently bypassing email verification.
            UPDATE users
            SET email_verification_grace_until = NOW() + INTERVAL '14 days'
            WHERE email_verified = FALSE
              AND email_verification_grace_until IS NULL;
            """,
            """
            -- 2. Per-device active session & device-management ledger
            CREATE TABLE IF NOT EXISTS user_sessions (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                tenant_id UUID NOT NULL,
                family_id VARCHAR(128) NOT NULL UNIQUE,
                device_name VARCHAR(180) NOT NULL DEFAULT 'Unknown Device',
                device_fingerprint VARCHAR(64),
                ip_address VARCHAR(64),
                user_agent VARCHAR(512),
                auth_method VARCHAR(32) NOT NULL DEFAULT 'password',
                auth_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                expires_at TIMESTAMPTZ NOT NULL,
                revoked_at TIMESTAMPTZ,
                revoke_reason VARCHAR(64),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """,
            """
            -- 3. Single-use SHA-256 hashed tokens for Password Reset & Email Verification
            CREATE TABLE IF NOT EXISTS auth_action_tokens (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                tenant_id UUID NOT NULL,
                purpose VARCHAR(32) NOT NULL CHECK (purpose IN ('PASSWORD_RESET', 'EMAIL_VERIFY')),
                token_hash CHAR(64) NOT NULL UNIQUE,
                target_email VARCHAR(255),
                requested_ip VARCHAR(64),
                expires_at TIMESTAMPTZ NOT NULL,
                consumed_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """,
            """
            -- 4. Enforce ENABLE + FORCE ROW LEVEL SECURITY and least-privilege grants
            ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
            ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;
            DROP POLICY IF EXISTS user_sessions_tenant_isolation ON user_sessions;
            CREATE POLICY user_sessions_tenant_isolation ON user_sessions
                FOR ALL
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                );

            ALTER TABLE auth_action_tokens ENABLE ROW LEVEL SECURITY;
            ALTER TABLE auth_action_tokens FORCE ROW LEVEL SECURITY;
            DROP POLICY IF EXISTS auth_action_tokens_tenant_isolation ON auth_action_tokens;
            CREATE POLICY auth_action_tokens_tenant_isolation ON auth_action_tokens
                FOR ALL
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                );

            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE user_sessions TO aml_app;
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE auth_action_tokens TO aml_app;
                END IF;
            END
            $$;
            """,
            *_CONCURRENT_INDEX_SQL,
        ]
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS auth_action_tokens;
        DROP TABLE IF EXISTS user_sessions;
        DROP INDEX IF EXISTS idx_users_tenant_email_unique;
        ALTER TABLE users DROP COLUMN IF EXISTS password_changed_at;
        ALTER TABLE users DROP COLUMN IF EXISTS must_change_password;
        ALTER TABLE users DROP COLUMN IF EXISTS email_verification_grace_until;
        ALTER TABLE users DROP COLUMN IF EXISTS email_verified_at;
        ALTER TABLE users DROP COLUMN IF EXISTS email_verified;
        ALTER TABLE users DROP COLUMN IF EXISTS email;
        """
    )
