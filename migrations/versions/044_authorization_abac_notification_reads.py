"""Authorization Hardening: api_keys FORCE RLS + revocation, notification_reads per-user tracking, and ABAC ethical-wall columns.

Revision ID: 044
Revises: 043
Create Date: 2026-12-02 18:00:00.000000

Adds:
  1. `api_keys` hardening:
     - `revoked_at`, `revoked_by` columns
     - `FORCE ROW LEVEL SECURITY` with `app.auth_lookup` SELECT policy for X-API-Key verification
     - `GRANT` to `aml_app` and unique prefix index
  2. `notification_reads` table for per-user read-receipt tracking on broadcast notifications
     (`recipient_user_id IS NULL`) with `ENABLE` + `FORCE ROW LEVEL SECURITY`
  3. ABAC ethical-wall attributes:
     - `accounts.sensitivity_tier` (`STANDARD`, `RESTRICTED_VIP`, `EMPLOYEE_INSIDER`)
     - `users.linked_account_id` (prevents self-dealing on employee's own account)
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "044"
down_revision: str | None = "043"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONCURRENT_INDEX_SQL: list[str] = [
    """
    CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_api_keys_prefix_unique
        ON api_keys (key_prefix);
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_notification_reads_tenant_user
        ON notification_reads (tenant_id, user_id, read_at DESC);
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_accounts_sensitivity_tier
        ON accounts (tenant_id, sensitivity_tier)
        WHERE sensitivity_tier <> 'STANDARD';
    """,
]


def _run_autocommit_statements(statements: Sequence[str]) -> None:
    """Executes DDL & CONCURRENTLY indexes on a dedicated AUTOCOMMIT connection (pg8000-safe)."""
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def upgrade() -> None:
    _run_autocommit_statements(
        [
            """
            -- 1. Harden api_keys table (revocation metadata + FORCE RLS + auth_lookup policy)
            ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
            ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS revoked_by UUID;

            ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
            ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
            DROP POLICY IF EXISTS api_keys_tenant_isolation ON api_keys;
            CREATE POLICY api_keys_tenant_isolation ON api_keys
                FOR ALL
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    OR current_setting('app.auth_lookup', true) = 'true'
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                );
            """,
            """
            -- 2. Per-user read-receipt tracking for broadcast notifications
            CREATE TABLE IF NOT EXISTS notification_reads (
                notification_id UUID NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
                user_id UUID NOT NULL,
                tenant_id UUID NOT NULL,
                read_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (notification_id, user_id)
            );

            ALTER TABLE notification_reads ENABLE ROW LEVEL SECURITY;
            ALTER TABLE notification_reads FORCE ROW LEVEL SECURITY;
            DROP POLICY IF EXISTS notification_reads_tenant_isolation ON notification_reads;
            CREATE POLICY notification_reads_tenant_isolation ON notification_reads
                FOR ALL
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                );
            """,
            """
            -- 3. ABAC Ethical-Wall attributes on accounts & users
            ALTER TABLE accounts
                ADD COLUMN IF NOT EXISTS sensitivity_tier VARCHAR(32) NOT NULL DEFAULT 'STANDARD';
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1
                    FROM pg_constraint
                    WHERE conname = 'accounts_sensitivity_tier_check'
                ) THEN
                    ALTER TABLE accounts
                        ADD CONSTRAINT accounts_sensitivity_tier_check
                        CHECK (sensitivity_tier IN ('STANDARD', 'RESTRICTED_VIP', 'EMPLOYEE_INSIDER')) NOT VALID;
                    ALTER TABLE accounts
                        VALIDATE CONSTRAINT accounts_sensitivity_tier_check;
                END IF;
            END
            $$;

            ALTER TABLE users
                ADD COLUMN IF NOT EXISTS linked_account_id UUID;
            """,
            """
            -- 4. Least-privilege grants for runtime DB role
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE api_keys TO aml_app;
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE notification_reads TO aml_app;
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
        DROP INDEX IF EXISTS idx_accounts_sensitivity_tier;
        DROP INDEX IF EXISTS idx_notification_reads_tenant_user;
        DROP INDEX IF EXISTS idx_api_keys_prefix_unique;
        ALTER TABLE users DROP COLUMN IF EXISTS linked_account_id;
        ALTER TABLE accounts DROP CONSTRAINT IF EXISTS accounts_sensitivity_tier_check;
        ALTER TABLE accounts DROP COLUMN IF EXISTS sensitivity_tier;
        DROP TABLE IF EXISTS notification_reads;
        ALTER TABLE api_keys DROP COLUMN IF EXISTS revoked_by;
        ALTER TABLE api_keys DROP COLUMN IF EXISTS revoked_at;
        """
    )
