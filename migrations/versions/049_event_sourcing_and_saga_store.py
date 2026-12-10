"""Section 16: Architecture — WORM Event Store (`domain_events`), Snapshots & Durable Saga Journal

Revision ID: 049
Revises: 048
Create Date: 2026-12-08 13:06:00.000000

Adds production Event Sourcing and Saga Orchestration storage:
  1. `domain_events`: Append-only, WORM-protected (`BEFORE UPDATE OR DELETE` +
     `BEFORE TRUNCATE` raising `SQLSTATE 42501`), `FORCE ROW LEVEL SECURITY`,
     and `UNIQUE (tenant_id, aggregate_type, aggregate_id, version)` optimistic
     concurrency constraint.
  2. `domain_snapshots`: Tenant-isolated compacted aggregate state snapshots for
     O(1) + delta Event Sourcing rehydration.
  3. `saga_executions`: Tenant-isolated durable Saga Orchestrator step journal
     tracking forward progress and reverse-order compensating transactions.
  4. Zero-downtime `CREATE [UNIQUE] INDEX CONCURRENTLY` indexes via `AUTOCOMMIT`.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "049"
down_revision: str | None = "048"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONCURRENT_INDEX_CREATE_SQL: tuple[str, ...] = (
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_domain_events_stream ON domain_events(tenant_id, aggregate_type, aggregate_id, version ASC);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_domain_events_occurred ON domain_events(tenant_id, occurred_at DESC);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_domain_snapshots_stream ON domain_snapshots(tenant_id, aggregate_type, aggregate_id, version DESC);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_saga_executions_tenant_started ON saga_executions(tenant_id, started_at DESC);",
    "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_saga_executions_tenant_idem ON saga_executions(tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;",
)


def upgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        # ── 1. Append-Only WORM `domain_events` & `domain_snapshots` ──────────
        conn.execute(
            text(
                """
                CREATE TABLE IF NOT EXISTS domain_events (
                    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                    tenant_id UUID NOT NULL,
                    aggregate_type VARCHAR(80) NOT NULL,
                    aggregate_id VARCHAR(128) NOT NULL,
                    version INTEGER NOT NULL,
                    event_type VARCHAR(100) NOT NULL,
                    schema_version VARCHAR(20) NOT NULL DEFAULT '1.0',
                    actor_id VARCHAR(128) NOT NULL DEFAULT 'system',
                    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
                    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
                    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_domain_events_concurrency UNIQUE (tenant_id, aggregate_type, aggregate_id, version),
                    CONSTRAINT chk_domain_events_version_pos CHECK (version >= 1)
                );

                CREATE TABLE IF NOT EXISTS domain_snapshots (
                    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    aggregate_type VARCHAR(80) NOT NULL,
                    aggregate_id VARCHAR(128) NOT NULL,
                    version INTEGER NOT NULL,
                    state_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    CONSTRAINT uq_domain_snapshots_ver UNIQUE (tenant_id, aggregate_type, aggregate_id, version),
                    CONSTRAINT chk_domain_snapshots_version_pos CHECK (version >= 1)
                );

                CREATE TABLE IF NOT EXISTS saga_executions (
                    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
                    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    saga_name VARCHAR(100) NOT NULL,
                    correlation_id VARCHAR(128),
                    idempotency_key VARCHAR(255),
                    status VARCHAR(30) NOT NULL DEFAULT 'STARTED',
                    current_step VARCHAR(100),
                    completed_steps JSONB NOT NULL DEFAULT '[]'::jsonb,
                    compensated_steps JSONB NOT NULL DEFAULT '[]'::jsonb,
                    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
                    result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                    error_message TEXT,
                    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    completed_at TIMESTAMPTZ,
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    CONSTRAINT chk_saga_executions_status CHECK (
                        status IN ('STARTED', 'RUNNING', 'COMPLETED', 'COMPENSATING', 'COMPENSATED', 'FAILED')
                    )
                );
                """
            )
        )

        # ── 2. Strict WORM Immutability Triggers on `domain_events` ───────────
        conn.execute(
            text(
                r"""
                CREATE OR REPLACE FUNCTION prevent_domain_events_mutation()
                RETURNS trigger
                LANGUAGE plpgsql
                AS $$
                BEGIN
                    RAISE EXCEPTION
                        'WORM policy violation: domain_events is append-only (attempted % on %)',
                        TG_OP, TG_TABLE_NAME
                        USING ERRCODE = '42501';
                END;
                $$;

                DROP TRIGGER IF EXISTS trg_domain_events_worm_row ON domain_events;
                CREATE TRIGGER trg_domain_events_worm_row
                    BEFORE UPDATE OR DELETE ON domain_events
                    FOR EACH ROW
                    EXECUTE FUNCTION prevent_domain_events_mutation();

                DROP TRIGGER IF EXISTS trg_domain_events_worm_truncate ON domain_events;
                CREATE TRIGGER trg_domain_events_worm_truncate
                    BEFORE TRUNCATE ON domain_events
                    FOR EACH STATEMENT
                    EXECUTE FUNCTION prevent_domain_events_mutation();
                """
            )
        )

        # ── 3. Fail-Closed `ENABLE` + `FORCE ROW LEVEL SECURITY` ──────────────
        conn.execute(
            text(
                """
                ALTER TABLE domain_events ENABLE ROW LEVEL SECURITY;
                ALTER TABLE domain_events FORCE ROW LEVEL SECURITY;
                DROP POLICY IF EXISTS domain_events_tenant_isolation ON domain_events;
                CREATE POLICY domain_events_tenant_isolation ON domain_events
                    FOR ALL
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

                ALTER TABLE domain_snapshots ENABLE ROW LEVEL SECURITY;
                ALTER TABLE domain_snapshots FORCE ROW LEVEL SECURITY;
                DROP POLICY IF EXISTS domain_snapshots_tenant_isolation ON domain_snapshots;
                CREATE POLICY domain_snapshots_tenant_isolation ON domain_snapshots
                    FOR ALL
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

                ALTER TABLE saga_executions ENABLE ROW LEVEL SECURITY;
                ALTER TABLE saga_executions FORCE ROW LEVEL SECURITY;
                DROP POLICY IF EXISTS saga_executions_tenant_isolation ON saga_executions;
                CREATE POLICY saga_executions_tenant_isolation ON saga_executions
                    FOR ALL
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
                """
            )
        )

        # ── 4. Least-Privilege `aml_app` Grants (Append-Only on `domain_events`)
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aml_app') THEN
                        GRANT SELECT, INSERT ON TABLE domain_events TO aml_app;
                        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE domain_events FROM aml_app, PUBLIC;
                        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE domain_snapshots, saga_executions TO aml_app;
                    END IF;
                END $$;
                """
            )
        )

        # ── 5. Zero-Downtime Non-Blocking Concurrent Indexes ──────────────────
        for ddl in _CONCURRENT_INDEX_CREATE_SQL:
            conn.execute(text(ddl))


def downgrade() -> None:
    op.execute(text("DROP TRIGGER IF EXISTS trg_domain_events_worm_row ON domain_events;"))
    op.execute(text("DROP TRIGGER IF EXISTS trg_domain_events_worm_truncate ON domain_events;"))
    op.execute(text("DROP FUNCTION IF EXISTS prevent_domain_events_mutation();"))
    op.execute(text("DROP TABLE IF EXISTS saga_executions CASCADE;"))
    op.execute(text("DROP TABLE IF EXISTS domain_snapshots CASCADE;"))
    op.execute(text("DROP TABLE IF EXISTS domain_events CASCADE;"))
