"""Audit Integrity: Archive Default Partition, UTC Partition Helper, Billing Checks & Org-Members RLS

Revision ID: 051
Revises: 050
Create Date: 2026-12-10 15:00:00.000000

Remediates Phase 4 / HIGH-16 database findings with zero-downtime DDL:
  1. Creates `transactions_archive_default` DEFAULT partition with `ENABLE` + `FORCE ROW LEVEL SECURITY`
     so archival of historical transactions (>1 month old) never fails with "no partition found".
  2. Fixes `ensure_transactions_archive_monthly_partitions()` to anchor boundaries strictly at
     UTC midnight (`AT TIME ZONE 'UTC'`) regardless of session timezone.
  3. Ensures `audit_log_default` and `event_outbox_default` (when present) enforce `FORCE ROW LEVEL SECURITY`.
  4. Adds `CHECK (period_end > period_start) NOT VALID` + `VALIDATE CONSTRAINT` on `billing_invoices`.
  5. Enables `ENABLE` + `FORCE ROW LEVEL SECURITY` on `organization_members` scoped to the
     caller tenant's `organization_id` (with transaction-local `app.org_admin_override` for `SUPER_ADMIN`).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "051"
down_revision: str | None = "050"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        # ── 1. Default partition & UTC-anchored partition helper for transactions_archive ──
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF to_regclass('public.transactions_archive') IS NOT NULL
                       AND to_regclass('public.transactions_archive_default') IS NULL THEN
                        CREATE TABLE transactions_archive_default
                            PARTITION OF transactions_archive DEFAULT;
                    END IF;

                    IF to_regclass('public.transactions_archive_default') IS NOT NULL THEN
                        ALTER TABLE transactions_archive_default ENABLE ROW LEVEL SECURITY;
                        ALTER TABLE transactions_archive_default FORCE ROW LEVEL SECURITY;
                        DROP POLICY IF EXISTS transactions_archive_default_tenant_isolation
                            ON transactions_archive_default;
                        CREATE POLICY transactions_archive_default_tenant_isolation
                            ON transactions_archive_default
                            FOR ALL
                            USING (
                                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                            )
                            WITH CHECK (
                                tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                            );
                        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_app') THEN
                            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE transactions_archive_default TO aml_app;
                        END IF;
                        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_outbox_worker') THEN
                            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE transactions_archive_default TO aml_outbox_worker;
                        END IF;
                    END IF;
                END $$;

                CREATE OR REPLACE FUNCTION ensure_transactions_archive_monthly_partitions(
                    months_back INT DEFAULT 1,
                    months_ahead INT DEFAULT 12
                ) RETURNS INT AS $$
                DECLARE
                    m INT;
                    part_start TIMESTAMPTZ;
                    part_end TIMESTAMPTZ;
                    part_name TEXT;
                    created_count INT := 0;
                BEGIN
                    FOR m IN -months_back..months_ahead LOOP
                        part_start := (date_trunc('month', NOW() AT TIME ZONE 'UTC') + make_interval(months => m)) AT TIME ZONE 'UTC';
                        part_end := part_start + INTERVAL '1 month';
                        part_name := 'transactions_archive_' || to_char(part_start AT TIME ZONE 'UTC', 'YYYY_MM');
                        IF to_regclass(part_name) IS NULL THEN
                            EXECUTE format(
                                'CREATE TABLE IF NOT EXISTS %I PARTITION OF transactions_archive FOR VALUES FROM (%L) TO (%L);',
                                part_name,
                                part_start,
                                part_end
                            );
                            EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', part_name);
                            EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', part_name);
                            EXECUTE format('DROP POLICY IF EXISTS %I ON %I;', part_name || '_tenant_isolation', part_name);
                            EXECUTE format(
                                'CREATE POLICY %I ON %I FOR ALL USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid);',
                                part_name || '_tenant_isolation',
                                part_name
                            );
                            created_count := created_count + 1;
                        END IF;
                    END LOOP;
                    RETURN created_count;
                END;
                $$ LANGUAGE plpgsql;
                """
            )
        )

        # ── 2. Ensure default partitions on audit_log & event_outbox enforce FORCE RLS ──
        conn.execute(
            text(
                """
                DO $$
                DECLARE
                    tbl TEXT;
                BEGIN
                    FOREACH tbl IN ARRAY ARRAY['audit_log_default', 'event_outbox_default'] LOOP
                        IF to_regclass('public.' || tbl) IS NOT NULL THEN
                            EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
                            EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
                        END IF;
                    END LOOP;
                END $$;
                """
            )
        )

        # ── 3. Zero-downtime NOT VALID + VALIDATE billing period ordering constraint ──
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF to_regclass('public.billing_invoices') IS NOT NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM pg_constraint WHERE conname = 'chk_billing_invoices_period_order'
                       ) THEN
                        ALTER TABLE billing_invoices
                            ADD CONSTRAINT chk_billing_invoices_period_order
                            CHECK (period_end > period_start) NOT VALID;
                    END IF;
                END $$;

                ALTER TABLE billing_invoices VALIDATE CONSTRAINT chk_billing_invoices_period_order;
                """
            )
        )

        # ── 4. FORCE ROW LEVEL SECURITY on organization_members ──────────────────
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF to_regclass('public.organization_members') IS NOT NULL THEN
                        ALTER TABLE organization_members ENABLE ROW LEVEL SECURITY;
                        ALTER TABLE organization_members FORCE ROW LEVEL SECURITY;
                        DROP POLICY IF EXISTS organization_members_tenant_org_isolation ON organization_members;
                        CREATE POLICY organization_members_tenant_org_isolation
                            ON organization_members
                            FOR ALL
                            USING (
                                current_setting('app.org_admin_override', true) = 'true'
                                OR organization_id IN (
                                    SELECT t.organization_id
                                    FROM tenants t
                                    WHERE t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                                      AND t.organization_id IS NOT NULL
                                )
                            )
                            WITH CHECK (
                                current_setting('app.org_admin_override', true) = 'true'
                                OR organization_id IN (
                                    SELECT t.organization_id
                                    FROM tenants t
                                    WHERE t.id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                                      AND t.organization_id IS NOT NULL
                                )
                            );
                    END IF;
                END $$;
                """
            )
        )


def downgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(
            text(
                """
                DROP POLICY IF EXISTS organization_members_tenant_org_isolation ON organization_members;
                ALTER TABLE IF EXISTS organization_members NO FORCE ROW LEVEL SECURITY;
                ALTER TABLE IF EXISTS organization_members DISABLE ROW LEVEL SECURITY;
                ALTER TABLE IF EXISTS billing_invoices DROP CONSTRAINT IF EXISTS chk_billing_invoices_period_order;
                DROP TABLE IF EXISTS transactions_archive_default;
                """
            )
        )
