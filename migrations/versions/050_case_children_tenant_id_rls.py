"""Security Hardening: Direct `tenant_id` & `FORCE ROW LEVEL SECURITY` on `case_notes` & `case_alerts`

Revision ID: 050
Revises: 049
Create Date: 2026-12-08 18:05:00.000000

Hardens child tables `case_notes` and `case_alerts` with:
  1. Direct `tenant_id UUID` column backfilled from parent `cases.tenant_id`.
  2. `BEFORE INSERT OR UPDATE` trigger `sync_case_child_tenant_id()` that auto-stamps
     `tenant_id` from parent `cases.tenant_id` (zero breaking change to existing callers)
     and fails closed (`SQLSTATE 42501`) on any cross-tenant parent/child mismatch.
  3. Zero-downtime `CHECK (tenant_id IS NOT NULL) NOT VALID` + `VALIDATE CONSTRAINT`.
  4. Direct index-backed `ENABLE` + `FORCE ROW LEVEL SECURITY` policies bound strictly to
     `tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid`.
  5. Zero-downtime `CREATE INDEX CONCURRENTLY` tenant-leading composite indexes.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "050"
down_revision: str | None = "049"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CONCURRENT_INDEX_CREATE_SQL: tuple[str, ...] = (
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_case_notes_tenant_case ON case_notes (tenant_id, case_id, created_at ASC);",
    "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_case_alerts_tenant_case ON case_alerts (tenant_id, case_id, alert_id);",
)


def upgrade() -> None:
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        # ── 1. Add nullable tenant_id column & backfill per-tenant under FORCE RLS ──
        conn.execute(
            text(
                """
                ALTER TABLE case_notes ADD COLUMN IF NOT EXISTS tenant_id UUID;
                ALTER TABLE case_alerts ADD COLUMN IF NOT EXISTS tenant_id UUID;

                DO $$
                DECLARE
                    t_rec RECORD;
                BEGIN
                    FOR t_rec IN SELECT id FROM tenants LOOP
                        PERFORM set_config('app.current_tenant_id', t_rec.id::text, true);

                        UPDATE case_notes cn
                        SET tenant_id = c.tenant_id
                        FROM cases c
                        WHERE cn.case_id = c.id AND cn.tenant_id IS NULL;

                        UPDATE case_alerts ca
                        SET tenant_id = c.tenant_id
                        FROM cases c
                        WHERE ca.case_id = c.id AND ca.tenant_id IS NULL;
                    END LOOP;
                    PERFORM set_config('app.current_tenant_id', '', true);
                END $$;
                """
            )
        )

        # ── 2. Trigger enforcing tenant_id inheritance & anti-spoofing ────────
        conn.execute(
            text(
                r"""
                CREATE OR REPLACE FUNCTION sync_case_child_tenant_id()
                RETURNS trigger
                LANGUAGE plpgsql
                AS $$
                DECLARE
                    parent_tid UUID;
                BEGIN
                    SELECT c.tenant_id INTO parent_tid
                    FROM cases c
                    WHERE c.id = NEW.case_id;

                    IF parent_tid IS NULL THEN
                        RAISE EXCEPTION
                            'RLS violation: parent case % not visible in current tenant scope',
                            NEW.case_id
                            USING ERRCODE = '42501';
                    END IF;

                    IF NEW.tenant_id IS NULL THEN
                        NEW.tenant_id := parent_tid;
                    ELSIF NEW.tenant_id <> parent_tid THEN
                        RAISE EXCEPTION
                            'RLS violation: cross-tenant case child write rejected (row tenant % != parent case tenant %)',
                            NEW.tenant_id, parent_tid
                            USING ERRCODE = '42501';
                    END IF;

                    RETURN NEW;
                END;
                $$;

                DROP TRIGGER IF EXISTS trg_case_notes_sync_tenant_id ON case_notes;
                CREATE TRIGGER trg_case_notes_sync_tenant_id
                    BEFORE INSERT OR UPDATE ON case_notes
                    FOR EACH ROW
                    EXECUTE FUNCTION sync_case_child_tenant_id();

                DROP TRIGGER IF EXISTS trg_case_alerts_sync_tenant_id ON case_alerts;
                CREATE TRIGGER trg_case_alerts_sync_tenant_id
                    BEFORE INSERT OR UPDATE ON case_alerts
                    FOR EACH ROW
                    EXECUTE FUNCTION sync_case_child_tenant_id();
                """
            )
        )

        # ── 3. Zero-downtime NOT VALID + VALIDATE NOT NULL CHECK constraints ──
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_case_notes_tenant_not_null') THEN
                        ALTER TABLE case_notes
                            ADD CONSTRAINT chk_case_notes_tenant_not_null CHECK (tenant_id IS NOT NULL) NOT VALID;
                    END IF;
                    ALTER TABLE case_notes VALIDATE CONSTRAINT chk_case_notes_tenant_not_null;

                    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_case_alerts_tenant_not_null') THEN
                        ALTER TABLE case_alerts
                            ADD CONSTRAINT chk_case_alerts_tenant_not_null CHECK (tenant_id IS NOT NULL) NOT VALID;
                    END IF;
                    ALTER TABLE case_alerts VALIDATE CONSTRAINT chk_case_alerts_tenant_not_null;
                END $$;
                """
            )
        )

        # ── 4. Direct tenant_id ENABLE + FORCE ROW LEVEL SECURITY policies ────
        conn.execute(
            text(
                """
                ALTER TABLE case_notes ENABLE ROW LEVEL SECURITY;
                ALTER TABLE case_notes FORCE ROW LEVEL SECURITY;
                DROP POLICY IF EXISTS case_notes_tenant_isolation ON case_notes;
                CREATE POLICY case_notes_tenant_isolation ON case_notes
                    FOR ALL
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

                ALTER TABLE case_alerts ENABLE ROW LEVEL SECURITY;
                ALTER TABLE case_alerts FORCE ROW LEVEL SECURITY;
                DROP POLICY IF EXISTS case_alerts_tenant_isolation ON case_alerts;
                CREATE POLICY case_alerts_tenant_isolation ON case_alerts
                    FOR ALL
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aml_app') THEN
                        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE case_notes, case_alerts TO aml_app;
                    END IF;
                END $$;
                """
            )
        )

        # ── 5. Zero-downtime concurrent tenant-leading indexes ────────────────
        for ddl in _CONCURRENT_INDEX_CREATE_SQL:
            conn.execute(text(ddl))


def downgrade() -> None:
    op.execute(text("DROP TRIGGER IF EXISTS trg_case_notes_sync_tenant_id ON case_notes;"))
    op.execute(text("DROP TRIGGER IF EXISTS trg_case_alerts_sync_tenant_id ON case_alerts;"))
    op.execute(text("DROP FUNCTION IF EXISTS sync_case_child_tenant_id();"))
    op.execute(text("DROP INDEX IF EXISTS idx_case_notes_tenant_case;"))
    op.execute(text("DROP INDEX IF EXISTS idx_case_alerts_tenant_case;"))
    op.execute(
        text(
            """
            DROP POLICY IF EXISTS case_notes_tenant_isolation ON case_notes;
            CREATE POLICY case_notes_tenant_isolation ON case_notes
                FOR ALL
                USING (
                    EXISTS (
                        SELECT 1 FROM cases c
                        WHERE c.id = case_notes.case_id
                          AND c.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    )
                )
                WITH CHECK (
                    EXISTS (
                        SELECT 1 FROM cases c
                        WHERE c.id = case_notes.case_id
                          AND c.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    )
                );

            DROP POLICY IF EXISTS case_alerts_tenant_isolation ON case_alerts;
            CREATE POLICY case_alerts_tenant_isolation ON case_alerts
                FOR ALL
                USING (
                    EXISTS (
                        SELECT 1 FROM cases c
                        WHERE c.id = case_alerts.case_id
                          AND c.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    )
                )
                WITH CHECK (
                    EXISTS (
                        SELECT 1 FROM cases c
                        WHERE c.id = case_alerts.case_id
                          AND c.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
                    )
                );
            """
        )
    )
    op.execute(text("ALTER TABLE case_notes DROP CONSTRAINT IF EXISTS chk_case_notes_tenant_not_null;"))
    op.execute(text("ALTER TABLE case_alerts DROP CONSTRAINT IF EXISTS chk_case_alerts_tenant_not_null;"))
    op.execute(text("ALTER TABLE case_notes DROP COLUMN IF EXISTS tenant_id;"))
    op.execute(text("ALTER TABLE case_alerts DROP COLUMN IF EXISTS tenant_id;"))
