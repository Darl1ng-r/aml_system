"""Database Hardening: pg_stat_statements, encrypted PII + blind-index columns, and partitioned transactions_archive.

Revision ID: 046
Revises: 045
Create Date: 2026-12-03 18:00:00.000000

Adds:
  1. Best-effort `CREATE EXTENSION IF NOT EXISTS pg_stat_statements;` (active whenever
     `shared_preload_libraries = 'pg_stat_statements'` is configured).
  2. Column-level PII encryption + deterministic HMAC-SHA256 blind-index columns:
     - `accounts.tax_id_enc`, `accounts.tax_id_hash`, `accounts.date_of_birth_enc`
     - `corporate_ownership_edges.tax_id_enc`, `corporate_ownership_edges.tax_id_hash`
     - `rfi_requests.recipient_email_enc`, `rfi_requests.recipient_email_hash`
     with non-blocking `CONCURRENTLY` tenant-scoped lookup indexes.
  3. Monthly time-range partitioned `transactions_archive` table (`PARTITION BY RANGE (timestamp)`)
     with `ENABLE` + `FORCE ROW LEVEL SECURITY` and `ensure_transactions_archive_monthly_partitions()`.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "046"
down_revision: str | None = "045"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONCURRENT_INDEX_SQL: list[str] = [
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_accounts_tenant_tax_id_hash
        ON accounts (tenant_id, tax_id_hash)
        WHERE tax_id_hash IS NOT NULL;
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ubo_edges_tenant_tax_id_hash
        ON corporate_ownership_edges (tenant_id, tax_id_hash)
        WHERE tax_id_hash IS NOT NULL;
    """,
    """
    CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_rfi_tenant_email_hash
        ON rfi_requests (tenant_id, recipient_email_hash)
        WHERE recipient_email_hash IS NOT NULL;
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
            -- 1. Best-effort pg_stat_statements extension activation
            DO $$
            BEGIN
                CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
            EXCEPTION
                WHEN insufficient_privilege OR feature_not_supported OR undefined_file THEN
                    RAISE NOTICE 'pg_stat_statements extension skipped in current PostgreSQL environment';
            END
            $$;
            """,
            """
            -- 2. Encrypted PII & HMAC blind-index columns
            ALTER TABLE accounts ADD COLUMN IF NOT EXISTS tax_id_enc TEXT;
            ALTER TABLE accounts ADD COLUMN IF NOT EXISTS tax_id_hash CHAR(64);
            ALTER TABLE accounts ADD COLUMN IF NOT EXISTS date_of_birth_enc TEXT;

            ALTER TABLE corporate_ownership_edges ADD COLUMN IF NOT EXISTS tax_id_enc TEXT;
            ALTER TABLE corporate_ownership_edges ADD COLUMN IF NOT EXISTS tax_id_hash CHAR(64);

            ALTER TABLE rfi_requests ADD COLUMN IF NOT EXISTS recipient_email_enc TEXT;
            ALTER TABLE rfi_requests ADD COLUMN IF NOT EXISTS recipient_email_hash CHAR(64);
            """,
            """
            -- 3. Monthly time-range partitioned transactions_archive table with FORCE RLS
            CREATE TABLE IF NOT EXISTS transactions_archive (
                id UUID NOT NULL,
                tenant_id UUID NOT NULL,
                sender_account_id UUID,
                receiver_account_id UUID,
                amount NUMERIC(18, 4) NOT NULL,
                currency VARCHAR(3) NOT NULL DEFAULT 'USD',
                amount_base_usd NUMERIC(18, 4),
                timestamp TIMESTAMPTZ NOT NULL,
                country VARCHAR(3),
                merchant VARCHAR(100),
                device VARCHAR(100),
                channel VARCHAR(50),
                status VARCHAR(32) NOT NULL DEFAULT 'COMPLETED',
                archived_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (id, timestamp)
            ) PARTITION BY RANGE (timestamp);

            CREATE INDEX IF NOT EXISTS idx_tx_archive_tenant_ts -- partitioned-parent-zero-rows
                ON transactions_archive (tenant_id, timestamp DESC);

            ALTER TABLE transactions_archive ENABLE ROW LEVEL SECURITY;
            ALTER TABLE transactions_archive FORCE ROW LEVEL SECURITY;
            DROP POLICY IF EXISTS transactions_archive_tenant_isolation ON transactions_archive;
            CREATE POLICY transactions_archive_tenant_isolation ON transactions_archive
                FOR ALL
                USING (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                )
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                );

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
                    part_start := date_trunc('month', NOW() AT TIME ZONE 'UTC') + make_interval(months => m);
                    part_end := part_start + INTERVAL '1 month';
                    part_name := 'transactions_archive_' || to_char(part_start, 'YYYY_MM');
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

            SELECT ensure_transactions_archive_monthly_partitions(1, 12);

            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE transactions_archive TO aml_app;
                    GRANT EXECUTE ON FUNCTION ensure_transactions_archive_monthly_partitions(INT, INT) TO aml_app;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_outbox_worker') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE transactions_archive TO aml_outbox_worker;
                    GRANT EXECUTE ON FUNCTION ensure_transactions_archive_monthly_partitions(INT, INT) TO aml_outbox_worker;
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
        DROP INDEX IF EXISTS idx_rfi_tenant_email_hash;
        DROP INDEX IF EXISTS idx_ubo_edges_tenant_tax_id_hash;
        DROP INDEX IF EXISTS idx_accounts_tenant_tax_id_hash;
        DROP FUNCTION IF EXISTS ensure_transactions_archive_monthly_partitions(INT, INT);
        DROP TABLE IF EXISTS transactions_archive CASCADE;
        ALTER TABLE rfi_requests DROP COLUMN IF EXISTS recipient_email_hash;
        ALTER TABLE rfi_requests DROP COLUMN IF EXISTS recipient_email_enc;
        ALTER TABLE corporate_ownership_edges DROP COLUMN IF EXISTS tax_id_hash;
        ALTER TABLE corporate_ownership_edges DROP COLUMN IF EXISTS tax_id_enc;
        ALTER TABLE accounts DROP COLUMN IF EXISTS date_of_birth_enc;
        ALTER TABLE accounts DROP COLUMN IF EXISTS tax_id_hash;
        ALTER TABLE accounts DROP COLUMN IF EXISTS tax_id_enc;
        """
    )
