"""Section 15: Enterprise Platform Features (Orgs, Tenants, Billing, Subscriptions, Quotas, Flags, A/B, Plugins)

Revision ID: 048
Revises: 047
Create Date: 2026-12-08 11:50:00.000000

Adds production multi-tenant enterprise control-plane tables with strict fail-closed
Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`) on every tenant-scoped
table, fixed-point `NUMERIC(18,2)` billing precision, zero-downtime `CONCURRENTLY`
indexes, `NOT VALID` + `VALIDATE CONSTRAINT` checks on existing tables, seeded
subscription tiers, and `aml_app` least-privilege grants.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "048"
down_revision: str | None = "047"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_SCOPED_TABLES = (
    "tenant_subscriptions",
    "tenant_quota_usage",
    "billing_invoices",
    "feature_flags",
    "ab_experiments",
    "ab_experiment_events",
    "tenant_plugins",
)

_ALL_NEW_TABLES = (
    "organizations",
    "organization_members",
    "subscription_plans",
    *_TENANT_SCOPED_TABLES,
)

_CONCURRENT_INDEX_CREATE_SQL: tuple[str, ...] = (
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_org_members_org ON organization_members(organization_id);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_org_members_user ON organization_members(user_id);",
    "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_tenants_slug ON tenants(slug) WHERE slug IS NOT NULL;",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tenants_organization_id ON tenants(organization_id);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tenant_subscriptions_tenant ON tenant_subscriptions(tenant_id);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tenant_quota_usage_tenant ON tenant_quota_usage(tenant_id, period_month);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_billing_invoices_tenant ON billing_invoices(tenant_id, created_at DESC);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_feature_flags_tenant ON feature_flags(tenant_id);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ab_experiments_tenant ON ab_experiments(tenant_id);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ab_events_tenant ON ab_experiment_events(tenant_id);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ab_events_exp_variant ON ab_experiment_events(experiment_id, variant_key, event_type);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_tenant_plugins_tenant ON tenant_plugins(tenant_id);",
)


def upgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        # ── 1. Organizations & Organization Memberships ───────────────────────
        conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS organizations (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                name VARCHAR(150) NOT NULL UNIQUE,
                slug VARCHAR(100) NOT NULL UNIQUE,
                billing_email VARCHAR(255) NOT NULL DEFAULT 'billing@aml-sentinel.example.com',
                country_code CHAR(2) NOT NULL DEFAULT 'US',
                status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
                metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT chk_organizations_status CHECK (status IN ('ACTIVE', 'SUSPENDED', 'ARCHIVED'))
            );

            CREATE TABLE IF NOT EXISTS organization_members (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
                user_id UUID NOT NULL,
                email VARCHAR(255) NOT NULL,
                org_role VARCHAR(30) NOT NULL DEFAULT 'ORG_AUDITOR',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_org_members_org_user UNIQUE (organization_id, user_id),
                CONSTRAINT chk_org_members_role CHECK (
                    org_role IN ('ORG_OWNER', 'ORG_ADMIN', 'ORG_BILLING', 'ORG_AUDITOR')
                )
            );
            """
        )
        )

        # ── 2. Enrich `tenants` with enterprise lifecycle & zero-downtime NOT VALID check
        conn.execute(
        text(
            """
            ALTER TABLE tenants
                ADD COLUMN IF NOT EXISTS slug VARCHAR(100),
                ADD COLUMN IF NOT EXISTS status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
                ADD COLUMN IF NOT EXISTS data_region VARCHAR(50) NOT NULL DEFAULT 'us-east-1',
                ADD COLUMN IF NOT EXISTS organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
                ADD COLUMN IF NOT EXISTS settings_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_constraint WHERE conname = 'chk_tenants_status'
                ) THEN
                    ALTER TABLE tenants
                        ADD CONSTRAINT chk_tenants_status
                        CHECK (status IN ('ACTIVE', 'TRIAL', 'SUSPENDED', 'OFFBOARDED')) NOT VALID;
                END IF;
            END $$;

            ALTER TABLE tenants VALIDATE CONSTRAINT chk_tenants_status;
            """
        )
        )

        # ── 3. Subscription Plan Catalog & Tenant Subscriptions ───────────────────
        conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS subscription_plans (
                code VARCHAR(50) PRIMARY KEY,
                name VARCHAR(120) NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                monthly_price_usd NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
                annual_price_usd NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
                monthly_tx_quota BIGINT NOT NULL DEFAULT 50000,
                monthly_api_quota BIGINT NOT NULL DEFAULT 100000,
                max_seats INTEGER NOT NULL DEFAULT 10,
                max_storage_bytes BIGINT NOT NULL DEFAULT 5368709120,
                max_webhooks INTEGER NOT NULL DEFAULT 5,
                max_api_keys INTEGER NOT NULL DEFAULT 10,
                overage_per_1k_tx_usd NUMERIC(18, 2) NOT NULL DEFAULT 2.50,
                features_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT chk_plans_nonneg CHECK (
                    monthly_price_usd >= 0
                    AND annual_price_usd >= 0
                    AND monthly_tx_quota > 0
                    AND monthly_api_quota > 0
                    AND max_seats > 0
                    AND max_storage_bytes > 0
                    AND max_webhooks > 0
                    AND max_api_keys > 0
                    AND overage_per_1k_tx_usd >= 0
                )
            );

            CREATE TABLE IF NOT EXISTS tenant_subscriptions (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                tenant_id UUID NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
                plan_code VARCHAR(50) NOT NULL REFERENCES subscription_plans(code),
                status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE',
                billing_cycle VARCHAR(20) NOT NULL DEFAULT 'MONTHLY',
                provider VARCHAR(30) NOT NULL DEFAULT 'manual',
                external_subscription_id VARCHAR(150),
                seat_limit INTEGER NOT NULL DEFAULT 25,
                current_period_start TIMESTAMPTZ NOT NULL DEFAULT date_trunc('month', NOW()),
                current_period_end TIMESTAMPTZ NOT NULL DEFAULT (date_trunc('month', NOW()) + INTERVAL '1 month'),
                trial_ends_at TIMESTAMPTZ,
                cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT chk_tenant_sub_status CHECK (status IN ('TRIAL', 'ACTIVE', 'PAST_DUE', 'CANCELED')),
                CONSTRAINT chk_tenant_sub_cycle CHECK (billing_cycle IN ('MONTHLY', 'ANNUAL')),
                CONSTRAINT chk_tenant_sub_seats CHECK (seat_limit > 0)
            );
            """
        )
        )

        # ── 4. Tenant Quota Usage & Billing Invoices ──────────────────────────────
        conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS tenant_quota_usage (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                period_month VARCHAR(7) NOT NULL,
                transactions_ingested BIGINT NOT NULL DEFAULT 0,
                api_calls BIGINT NOT NULL DEFAULT 0,
                storage_bytes BIGINT NOT NULL DEFAULT 0,
                active_users INTEGER NOT NULL DEFAULT 0,
                webhooks_count INTEGER NOT NULL DEFAULT 0,
                active_api_keys INTEGER NOT NULL DEFAULT 0,
                warning_80_emitted BOOLEAN NOT NULL DEFAULT FALSE,
                limit_100_emitted BOOLEAN NOT NULL DEFAULT FALSE,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_tenant_quota_month UNIQUE (tenant_id, period_month),
                CONSTRAINT chk_tenant_quota_nonneg CHECK (
                    transactions_ingested >= 0
                    AND api_calls >= 0
                    AND storage_bytes >= 0
                    AND active_users >= 0
                    AND webhooks_count >= 0
                    AND active_api_keys >= 0
                )
            );

            CREATE TABLE IF NOT EXISTS billing_invoices (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                invoice_number VARCHAR(64) NOT NULL UNIQUE,
                subscription_id UUID REFERENCES tenant_subscriptions(id) ON DELETE SET NULL,
                plan_code VARCHAR(50) NOT NULL REFERENCES subscription_plans(code),
                period_start TIMESTAMPTZ NOT NULL,
                period_end TIMESTAMPTZ NOT NULL,
                currency CHAR(3) NOT NULL DEFAULT 'USD',
                subtotal_usd NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
                overage_usd NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
                tax_usd NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
                total_usd NUMERIC(18, 2) NOT NULL DEFAULT 0.00,
                status VARCHAR(20) NOT NULL DEFAULT 'OPEN',
                line_items_json JSONB NOT NULL DEFAULT '[]'::jsonb,
                provider VARCHAR(30) NOT NULL DEFAULT 'manual',
                external_invoice_id VARCHAR(150),
                issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                due_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '30 days'),
                paid_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT chk_billing_invoice_status CHECK (status IN ('DRAFT', 'OPEN', 'PAID', 'VOID')),
                CONSTRAINT chk_billing_invoice_amounts CHECK (
                    subtotal_usd >= 0 AND overage_usd >= 0 AND tax_usd >= 0 AND total_usd >= 0
                )
            );
            """
        )
        )

        # ── 5. Feature Flags, A/B Experiments & Sandboxed Tenant Plugins ──────────
        conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS feature_flags (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                flag_key VARCHAR(100) NOT NULL,
                name VARCHAR(150) NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                enabled BOOLEAN NOT NULL DEFAULT FALSE,
                rollout_percentage INTEGER NOT NULL DEFAULT 0,
                targeting_rules JSONB NOT NULL DEFAULT '{}'::jsonb,
                updated_by VARCHAR(150) NOT NULL DEFAULT 'system',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_feature_flags_tenant_key UNIQUE (tenant_id, flag_key),
                CONSTRAINT chk_feature_flags_rollout CHECK (rollout_percentage BETWEEN 0 AND 100)
            );

            CREATE TABLE IF NOT EXISTS ab_experiments (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                experiment_key VARCHAR(100) NOT NULL,
                name VARCHAR(150) NOT NULL,
                hypothesis TEXT NOT NULL DEFAULT '',
                status VARCHAR(20) NOT NULL DEFAULT 'DRAFT',
                variants_json JSONB NOT NULL DEFAULT '[{"key": "control", "weight": 50}, {"key": "treatment", "weight": 50}]'::jsonb,
                primary_metric VARCHAR(100) NOT NULL DEFAULT 'alert_precision',
                started_at TIMESTAMPTZ,
                ended_at TIMESTAMPTZ,
                created_by VARCHAR(150) NOT NULL DEFAULT 'system',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_ab_experiments_tenant_key UNIQUE (tenant_id, experiment_key),
                CONSTRAINT chk_ab_experiments_status CHECK (status IN ('DRAFT', 'RUNNING', 'PAUSED', 'COMPLETED'))
            );

            CREATE TABLE IF NOT EXISTS ab_experiment_events (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                experiment_id UUID NOT NULL REFERENCES ab_experiments(id) ON DELETE CASCADE,
                subject_hash VARCHAR(64) NOT NULL,
                variant_key VARCHAR(50) NOT NULL,
                event_type VARCHAR(20) NOT NULL,
                metric_value NUMERIC(18, 4) NOT NULL DEFAULT 1.0000,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT chk_ab_events_type CHECK (event_type IN ('EXPOSURE', 'CONVERSION'))
            );

            CREATE TABLE IF NOT EXISTS tenant_plugins (
                id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                plugin_key VARCHAR(100) NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT FALSE,
                config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                last_executed_at TIMESTAMPTZ,
                execution_count BIGINT NOT NULL DEFAULT 0,
                error_count BIGINT NOT NULL DEFAULT 0,
                updated_by VARCHAR(150) NOT NULL DEFAULT 'system',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                CONSTRAINT uq_tenant_plugins_tenant_key UNIQUE (tenant_id, plugin_key),
                CONSTRAINT chk_tenant_plugins_counts CHECK (execution_count >= 0 AND error_count >= 0)
            );
            """
        )
        )

        # ── 6. Fail-Closed RLS (`ENABLE` + `FORCE`) on ALL tenant-scoped tables ───
        for tbl in _TENANT_SCOPED_TABLES:
            conn.execute(
                text(  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text
                    f"""
                    ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;
                    ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;
                    DROP POLICY IF EXISTS {tbl}_tenant_isolation ON {tbl};
                    CREATE POLICY {tbl}_tenant_isolation ON {tbl}
                        FOR ALL
                        USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                        WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
                    """
                )
            )

        # ── 7. Seed Subscription Plans, Default Org, Tenant Metadata & Subscription
        conn.execute(
        text(
            """
            INSERT INTO subscription_plans (
                code, name, description,
                monthly_price_usd, annual_price_usd,
                monthly_tx_quota, monthly_api_quota,
                max_seats, max_storage_bytes, max_webhooks, max_api_keys,
                overage_per_1k_tx_usd, features_json
            ) VALUES
                (
                    'STARTER', 'Starter Compliance',
                    'Core AML transaction monitoring and case workflow for emerging fintechs.',
                    499.00, 4990.00,
                    50000, 100000,
                    10, 5368709120, 5, 10,
                    3.50,
                    '{"sso": false, "plugins": false, "ab_testing": false, "dedicated_cell": false}'::jsonb
                ),
                (
                    'GROWTH', 'Growth Institution',
                    'Multi-analyst compliance operations with webhooks, feature flags, and A/B rule tuning.',
                    1499.00, 14990.00,
                    250000, 500000,
                    35, 26843545600, 20, 30,
                    2.25,
                    '{"sso": true, "plugins": true, "ab_testing": true, "dedicated_cell": false}'::jsonb
                ),
                (
                    'ENTERPRISE', 'Enterprise Global Bank',
                    'Full multi-subsidiary governance, plugins, A/B testing, auditor rooms, and FinCEN e-filing.',
                    4999.00, 49990.00,
                    2000000, 5000000,
                    250, 268435456000, 100, 100,
                    1.20,
                    '{"sso": true, "plugins": true, "ab_testing": true, "dedicated_cell": true}'::jsonb
                ),
                (
                    'SOVEREIGN', 'Sovereign / Tier-1 Bank',
                    'Dedicated regional cells, custom SLA, sovereign KMS/Vault residency, and unlimited plugins.',
                    12500.00, 125000.00,
                    10000000, 25000000,
                    1000, 1099511627776, 500, 500,
                    0.75,
                    '{"sso": true, "plugins": true, "ab_testing": true, "dedicated_cell": true, "byok_kms": true}'::jsonb
                )
            ON CONFLICT (code) DO NOTHING;

            INSERT INTO organizations (id, name, slug, billing_email, country_code, status)
            VALUES (
                '00000000-0000-0000-0000-000000000101'::uuid,
                'Default Financial Holdings',
                'default-financial-holdings',
                'billing@aml-sentinel.example.com',
                'US',
                'ACTIVE'
            )
            ON CONFLICT (id) DO NOTHING;

            UPDATE tenants
            SET slug = COALESCE(slug, 'default-institution'),
                organization_id = COALESCE(organization_id, '00000000-0000-0000-0000-000000000101'::uuid),
                status = COALESCE(NULLIF(status, ''), 'ACTIVE'),
                data_region = COALESCE(NULLIF(data_region, ''), 'us-east-1'),
                updated_at = NOW()
            WHERE id = '00000000-0000-0000-0000-000000000001'::uuid;

            DO $$
            BEGIN
                PERFORM set_config('app.current_tenant_id', '00000000-0000-0000-0000-000000000001', true);

                INSERT INTO tenant_subscriptions (
                    tenant_id, plan_code, status, billing_cycle, provider, seat_limit
                ) VALUES (
                    '00000000-0000-0000-0000-000000000001'::uuid, 'ENTERPRISE', 'ACTIVE', 'MONTHLY', 'manual', 250
                )
                ON CONFLICT (tenant_id) DO NOTHING;

                INSERT INTO tenant_quota_usage (tenant_id, period_month)
                VALUES ('00000000-0000-0000-0000-000000000001'::uuid, to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM'))
                ON CONFLICT (tenant_id, period_month) DO NOTHING;
            END $$;
            """
        )
        )

        # ── 8. Grant Least-Privilege DML Permissions to `aml_app` ─────────────────
        conn.execute(
        text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aml_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
                        organizations,
                        organization_members,
                        subscription_plans,
                        tenant_subscriptions,
                        tenant_quota_usage,
                        billing_invoices,
                        feature_flags,
                        ab_experiments,
                        ab_experiment_events,
                        tenant_plugins,
                        tenants
                    TO aml_app;
                END IF;
            END $$;
            """
        )
        )

        # ── 9. Zero-Downtime Non-Blocking Concurrent Indexes (Autocommit Block) ───
        for ddl in _CONCURRENT_INDEX_CREATE_SQL:
            conn.execute(text(ddl))


def downgrade() -> None:
    for tbl in reversed(_ALL_NEW_TABLES):
        op.execute(text(f"DROP TABLE IF EXISTS {tbl} CASCADE;"))  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text
    op.execute(
        text(
            """
            ALTER TABLE tenants
                DROP CONSTRAINT IF EXISTS chk_tenants_status,
                DROP COLUMN IF EXISTS slug,
                DROP COLUMN IF EXISTS status,
                DROP COLUMN IF EXISTS data_region,
                DROP COLUMN IF EXISTS organization_id,
                DROP COLUMN IF EXISTS settings_json,
                DROP COLUMN IF EXISTS updated_at;
            """
        )
    )
