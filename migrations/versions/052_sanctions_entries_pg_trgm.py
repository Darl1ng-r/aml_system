"""Create PostgreSQL sanctions_entries table with pg_trgm GIN indexes and FORCE RLS

Revision ID: 052
Revises: 051
Create Date: 2026-12-13 12:55:00.000000

Enables first-class PostgreSQL-native sanctions screening (OFAC SDN, UN Consolidated,
EU Consolidated, and tenant custom watchlists) using `pg_trgm` GIN trigram indexes on
normalized primary names and aliases when Elasticsearch is disabled (the default).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "052"
down_revision: str | None = "051"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(
            text(
                """
                CREATE EXTENSION IF NOT EXISTS pg_trgm;

                CREATE TABLE IF NOT EXISTS sanctions_entries (
                    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                    tenant_id UUID NULL,
                    external_uid VARCHAR(128) NOT NULL,
                    name TEXT NOT NULL,
                    normalized_name TEXT NOT NULL,
                    aliases JSONB NOT NULL DEFAULT '[]'::jsonb,
                    aliases_text TEXT NOT NULL DEFAULT '',
                    source_list VARCHAR(128) NOT NULL,
                    entity_type VARCHAR(64) NOT NULL DEFAULT 'Individual',
                    program VARCHAR(255) NOT NULL DEFAULT '',
                    country VARCHAR(16),
                    is_active BOOLEAN NOT NULL DEFAULT TRUE,
                    indexed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_sanctions_entries_uid_source UNIQUE (external_uid, source_list)
                );

                ALTER TABLE sanctions_entries ENABLE ROW LEVEL SECURITY;
                ALTER TABLE sanctions_entries FORCE ROW LEVEL SECURITY;

                DROP POLICY IF EXISTS rls_tenant_isolation ON sanctions_entries;
                CREATE POLICY rls_tenant_isolation ON sanctions_entries
                    FOR ALL
                    USING (
                        tenant_id IS NULL
                        OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    )
                    WITH CHECK (
                        tenant_id IS NULL
                        OR tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    );

                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'aml_app') THEN
                        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE sanctions_entries TO aml_app;
                    END IF;
                END $$;
                """
            )
        )
        conn.execute(
            text(
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sanctions_entries_norm_name_trgm "
                "ON sanctions_entries USING gin (normalized_name gin_trgm_ops);"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sanctions_entries_aliases_trgm "
                "ON sanctions_entries USING gin (aliases_text gin_trgm_ops);"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sanctions_entries_tenant_active "
                "ON sanctions_entries (tenant_id, is_active);"
            )
        )


def downgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.execute(
            text(
                """
                DROP POLICY IF EXISTS rls_tenant_isolation ON sanctions_entries;
                DROP TABLE IF EXISTS sanctions_entries;
                """
            )
        )
