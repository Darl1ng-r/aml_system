"""Compliance Governance, Four-Eyes Whitelists, Rule Snoozes, Triage Inboxes & Custom AST Rules

Revision ID: 053
Revises: 052
Create Date: 2026-12-13 13:05:00.000000

Adds tenant-isolated (`ENABLE` + `FORCE ROW LEVEL SECURITY`) tables supporting:
  1. Four-Eyes approval columns on `whitelisted_entities` (`status`, `requested_by`, `approved_by`, `approved_at`, `revoked_by`, `revoked_at`).
  2. `account_state_snapshots` for historical account age/dormancy backtesting parity.
  3. `tenant_ml_models` for JSON-serialized, cross-pod persistent per-tenant Isolation Forest models.
  4. `rule_snoozes` for Four-Eyes time-bounded per-entity, per-rule suppression.
  5. `triage_inboxes`, `triage_routing_rules`, `analyst_availability`, and `alerts.inbox_id` for
     configurable alert routing and least-loaded round-robin auto-assignment.
  6. `custom_ast_rules` for safe, depth-bounded declarative JSON-AST composable AML rules.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "053"
down_revision: str | None = "052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_TABLES = (
    "account_state_snapshots",
    "tenant_ml_models",
    "rule_snoozes",
    "triage_inboxes",
    "triage_routing_rules",
    "analyst_availability",
    "custom_ast_rules",
)


def upgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(
            text(
                """
                -- 1. Four-Eyes workflow columns on whitelisted_entities
                DO $$
                BEGIN
                    IF to_regclass('public.whitelisted_entities') IS NOT NULL THEN
                        ALTER TABLE whitelisted_entities ADD COLUMN IF NOT EXISTS status VARCHAR(32) NOT NULL DEFAULT 'APPROVED';
                        ALTER TABLE whitelisted_entities ADD COLUMN IF NOT EXISTS requested_by VARCHAR(128);
                        ALTER TABLE whitelisted_entities ADD COLUMN IF NOT EXISTS approved_by VARCHAR(128);
                        ALTER TABLE whitelisted_entities ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
                        ALTER TABLE whitelisted_entities ADD COLUMN IF NOT EXISTS revoked_by VARCHAR(128);
                        ALTER TABLE whitelisted_entities ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;
                    END IF;
                END $$;

                -- 2. Lightweight account lifecycle snapshots for historical backtesting parity
                CREATE TABLE IF NOT EXISTS account_state_snapshots (
                    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                    tenant_id UUID NOT NULL,
                    account_id UUID NOT NULL,
                    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    status VARCHAR(64) NOT NULL DEFAULT 'ACTIVE',
                    risk_category VARCHAR(32) NOT NULL DEFAULT 'STANDARD',
                    last_outgoing_at TIMESTAMPTZ NULL,
                    account_created_at TIMESTAMPTZ NULL
                );

                -- 3. Persistent per-tenant Isolation Forest JSON artifacts (cross-pod, zero pickle)
                CREATE TABLE IF NOT EXISTS tenant_ml_models (
                    tenant_id UUID PRIMARY KEY,
                    model_version VARCHAR(64) NOT NULL,
                    tree_payload_json TEXT NOT NULL,
                    sample_count INT NOT NULL DEFAULT 0,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );

                -- 4. Per-entity, per-rule time-bounded Rule Snoozes (Four-Eyes audited)
                CREATE TABLE IF NOT EXISTS rule_snoozes (
                    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                    tenant_id UUID NOT NULL,
                    account_id UUID NULL,
                    entity_identifier VARCHAR(255) NOT NULL,
                    rule_name VARCHAR(128) NOT NULL,
                    reason TEXT NOT NULL,
                    status VARCHAR(32) NOT NULL DEFAULT 'PENDING_APPROVAL',
                    requested_by VARCHAR(128) NOT NULL,
                    approved_by VARCHAR(128) NULL,
                    approved_at TIMESTAMPTZ NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    revoked_by VARCHAR(128) NULL,
                    revoked_at TIMESTAMPTZ NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );

                -- 5. Configurable Triage Inboxes, Routing Rules & Analyst Availability
                CREATE TABLE IF NOT EXISTS triage_inboxes (
                    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                    tenant_id UUID NOT NULL,
                    name VARCHAR(120) NOT NULL,
                    description TEXT DEFAULT '',
                    sla_hours INT NOT NULL DEFAULT 72,
                    auto_assign_enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    member_user_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
                    is_default BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_triage_inboxes_tenant_name UNIQUE (tenant_id, name)
                );

                CREATE TABLE IF NOT EXISTS triage_routing_rules (
                    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                    tenant_id UUID NOT NULL,
                    inbox_id UUID NOT NULL REFERENCES triage_inboxes(id) ON DELETE CASCADE,
                    priority INT NOT NULL DEFAULT 100,
                    name VARCHAR(120) NOT NULL,
                    conditions JSONB NOT NULL DEFAULT '{}'::jsonb,
                    is_active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );

                CREATE TABLE IF NOT EXISTS analyst_availability (
                    tenant_id UUID NOT NULL,
                    user_id UUID NOT NULL,
                    is_available BOOLEAN NOT NULL DEFAULT TRUE,
                    unavailable_until TIMESTAMPTZ NULL,
                    max_open_alerts INT NOT NULL DEFAULT 25,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (tenant_id, user_id)
                );

                DO $$
                BEGIN
                    IF to_regclass('public.alerts') IS NOT NULL THEN
                        ALTER TABLE alerts ADD COLUMN IF NOT EXISTS inbox_id UUID NULL;
                    END IF;
                END $$;

                -- 6. Safe, depth-bounded declarative JSON-AST composable AML rules
                CREATE TABLE IF NOT EXISTS custom_ast_rules (
                    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                    tenant_id UUID NOT NULL,
                    rule_key VARCHAR(128) NOT NULL,
                    name VARCHAR(200) NOT NULL,
                    description TEXT DEFAULT '',
                    mode VARCHAR(16) NOT NULL DEFAULT 'SHADOW',
                    ast_expression JSONB NOT NULL,
                    risk_score_floor NUMERIC(5,4) NOT NULL DEFAULT 0.8000,
                    version INT NOT NULL DEFAULT 1,
                    created_by VARCHAR(128) NULL,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_custom_ast_rules_tenant_key UNIQUE (tenant_id, rule_key)
                );
                """
            )
        )

        # Zero-downtime CONCURRENTLY indexes (each executed as an independent AUTOCOMMIT statement)
        for idx_ddl in (
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_account_state_snapshots_lookup ON account_state_snapshots (tenant_id, account_id, captured_at DESC);",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_rule_snoozes_active ON rule_snoozes (tenant_id, rule_name, entity_identifier, status, expires_at);",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_triage_routing_rules_order ON triage_routing_rules (tenant_id, is_active, priority ASC);",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_custom_ast_rules_mode ON custom_ast_rules (tenant_id, mode);",
        ):
            conn.execute(text(idx_ddl))

        # Enforce ENABLE + FORCE ROW LEVEL SECURITY and least-privilege grants across all 7 tables
        for tbl in _TENANT_TABLES:
            conn.execute(
                text(
                    f"""
                    ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;
                    ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;
                    DROP POLICY IF EXISTS rls_tenant_isolation ON {tbl};
                    CREATE POLICY rls_tenant_isolation ON {tbl}
                        FOR ALL
                        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
                    DO $$
                    BEGIN
                        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_app') THEN
                            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO aml_app;
                        END IF;
                    END $$;
                    """
                )
            )


def downgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        for tbl in reversed(_TENANT_TABLES):
            conn.execute(text(f"DROP TABLE IF EXISTS {tbl} CASCADE;"))
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF to_regclass('public.alerts') IS NOT NULL THEN
                        ALTER TABLE alerts DROP COLUMN IF EXISTS inbox_id;
                    END IF;
                END $$;
                """
            )
        )
