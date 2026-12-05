"""Full-Stack Audit Remediation: WORM audit_log triggers, RLS tightening, mfa_secret TEXT & SoD columns.

Revision ID: 047
Revises: 046
Create Date: 2026-12-05 05:20:00.000000

Addresses verified CRITICAL & HIGH audit findings:
  1. CRIT-02: Replaces silent `DO INSTEAD NOTHING` rules on `audit_log` with strict
     PostgreSQL `BEFORE UPDATE OR DELETE` (row-level) and `BEFORE TRUNCATE`
     (statement-level) WORM triggers raising `ERRCODE '42501'` on BOTH parent
     `audit_log` AND every existing child partition (`audit_log_default`, `audit_log_p*`).
     Updates `ensure_audit_monthly_partitions()` so all future partitions automatically
     attach WORM triggers and `REVOKE UPDATE, DELETE, TRUNCATE FROM aml_app, PUBLIC`.
     Also revokes `UPDATE, DELETE, TRUNCATE` on `audit_log` from `aml_app` and `PUBLIC`
     (fixing migration 022's `aml_app_user` typo and migration 040's `GRANT ALL`).
  2. HIGH (Phase 4 RLS): Drops redundant permissive `api_keys_tenant_isolation` (`ALL`)
     policy on `api_keys` so `app.auth_lookup = 'true'` is strictly limited to `SELECT`
     (`api_keys_tenant_select`), while writes use `api_keys_tenant_write`.
  3. CRIT-03: Widens `users.mfa_secret` from `VARCHAR(64)` to `TEXT` (metadata-only in
     PostgreSQL) so 87-char AES-256-GCM `enc:v1:...` ciphertexts never truncate/crash.
  4. CRIT-06: Adds `sar_drafts.last_modified_by` (`UUID REFERENCES users(id)`) to close
     the Four-Eyes draft rewrite + self-approval bypass.
  5. CRIT-08: Adds `accounts.frozen_by` (`UUID REFERENCES users(id)`) and
     `accounts.pre_freeze_status` (`VARCHAR(30)`) for fail-closed Four-Eyes unfreeze
     and accurate pre-freeze status restoration.
  6. H6 (QA SoD): Adds `alerts.resolved_by` (`UUID REFERENCES users(id)`) so QA
     sampling checks the actual dismissing officer rather than mutable assignee.
  7. F-09 (Supabase revocation): Adds `users.sessions_revoked_before` (`TIMESTAMPTZ`)
     for JWT `iat`-based revocation enforcement.
  8. Refreshes `audit_log` planner statistics (`ANALYZE audit_log`) for keyset scans.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "047"
down_revision: str | None = "046"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ── 1. Widen `users.mfa_secret` from VARCHAR(64) -> TEXT (metadata-only) ──
    op.execute(
        text(
            """
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1
                    FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name = 'users'
                      AND column_name = 'mfa_secret'
                ) THEN
                    ALTER TABLE users ALTER COLUMN mfa_secret TYPE TEXT;
                END IF;
            END $$;
            """
        )
    )

    # ── 2. Add SoD / lifecycle / revocation columns (nullable, zero rewrite) ──
    op.execute(
        text(
            """
            ALTER TABLE users
                ADD COLUMN IF NOT EXISTS sessions_revoked_before TIMESTAMPTZ;

            ALTER TABLE accounts
                ADD COLUMN IF NOT EXISTS frozen_by UUID REFERENCES users(id),
                ADD COLUMN IF NOT EXISTS pre_freeze_status VARCHAR(30);

            ALTER TABLE alerts
                ADD COLUMN IF NOT EXISTS resolved_by UUID REFERENCES users(id);

            ALTER TABLE sar_drafts
                ADD COLUMN IF NOT EXISTS last_modified_by UUID REFERENCES users(id);
            """
        )
    )

    # ── 3. Tighten `api_keys` RLS: drop overlapping `ALL` policy with auth_lookup ──
    op.execute(
        text(
            """
            DO $$
            BEGIN
                IF to_regclass('public.api_keys') IS NOT NULL THEN
                    IF EXISTS (
                        SELECT 1 FROM pg_policies
                        WHERE schemaname = 'public'
                          AND tablename = 'api_keys'
                          AND policyname = 'api_keys_tenant_select'
                    ) AND EXISTS (
                        SELECT 1 FROM pg_policies
                        WHERE schemaname = 'public'
                          AND tablename = 'api_keys'
                          AND policyname = 'api_keys_tenant_write'
                    ) THEN
                        DROP POLICY IF EXISTS api_keys_tenant_isolation ON public.api_keys;
                    END IF;
                END IF;
            END $$;
            """
        )
    )

    # ── 4. Strict WORM triggers + REVOKE on `audit_log` & ALL child partitions ──
    op.execute(
        text(
            r"""
            CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                RAISE EXCEPTION 'WORM audit_log is strictly append-only (operation % forbidden on %)',
                    TG_OP, TG_TABLE_NAME
                    USING ERRCODE = '42501';
            END;
            $$;

            CREATE OR REPLACE FUNCTION ensure_audit_partition_worm(target_table REGCLASS)
            RETURNS void
            LANGUAGE plpgsql
            AS $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger
                    WHERE tgrelid = target_table
                      AND tgname = 'trg_audit_log_worm_row'
                      AND NOT tgisinternal
                ) THEN
                    EXECUTE format(
                        'CREATE TRIGGER trg_audit_log_worm_row '
                        'BEFORE UPDATE OR DELETE ON %s '
                        'FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();',
                        target_table
                    );
                END IF;

                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger
                    WHERE tgrelid = target_table
                      AND tgname = 'trg_audit_log_worm_truncate'
                      AND NOT tgisinternal
                ) THEN
                    EXECUTE format(
                        'CREATE TRIGGER trg_audit_log_worm_truncate '
                        'BEFORE TRUNCATE ON %s '
                        'FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_log_mutation();',
                        target_table
                    );
                END IF;

                EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE %s FROM PUBLIC;', target_table);
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aml_app') THEN
                    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE %s FROM aml_app;', target_table);
                END IF;
            END;
            $$;

            DO $$
            DECLARE
                child_rec RECORD;
            BEGIN
                IF to_regclass('public.audit_log') IS NOT NULL THEN
                    -- Drop silent DO INSTEAD NOTHING rules so tampering raises ERRCODE 42501 loudly
                    DROP RULE IF EXISTS audit_log_no_update ON public.audit_log;
                    DROP RULE IF EXISTS audit_log_no_delete ON public.audit_log;

                    -- Attach WORM triggers & revoke mutating privileges on parent
                    PERFORM ensure_audit_partition_worm('public.audit_log'::regclass);

                    -- Attach WORM triggers & revoke mutating privileges on every existing child partition
                    FOR child_rec IN
                        SELECT c.oid::regclass AS rel
                        FROM pg_inherits h
                        JOIN pg_class c ON c.oid = h.inhrelid
                        JOIN pg_class p ON p.oid = h.inhparent
                        JOIN pg_namespace n ON n.oid = p.relnamespace
                        WHERE n.nspname = 'public' AND p.relname = 'audit_log'
                    LOOP
                        PERFORM ensure_audit_partition_worm(child_rec.rel);
                    END LOOP;
                END IF;
            END $$;
            """
        )
    )

    # ── 5. Update `ensure_audit_monthly_partitions()` to auto-attach WORM triggers ──
    op.execute(
        text(
            r"""
            CREATE OR REPLACE FUNCTION ensure_audit_monthly_partitions(
                months_back INT DEFAULT 2,
                months_ahead INT DEFAULT 12
            )
            RETURNS INT
            LANGUAGE plpgsql
            AS $$
            DECLARE
                base_month TIMESTAMPTZ := date_trunc('month', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
                i INT;
                p_start TIMESTAMPTZ;
                p_end TIMESTAMPTZ;
                p_suffix TEXT;
                p_name TEXT;
                child_idx REGCLASS;
                created_count INT := 0;
            BEGIN
                FOR i IN (-months_back)..months_ahead LOOP
                    p_start := base_month + make_interval(months => i);
                    p_end := base_month + make_interval(months => i + 1);
                    p_suffix := to_char(p_start AT TIME ZONE 'UTC', '"p"YYYY_MM');
                    p_name := 'audit_log_' || p_suffix;

                    IF to_regclass(format('%I', p_name)) IS NULL THEN
                        EXECUTE format(
                            'CREATE TABLE %I PARTITION OF audit_log FOR VALUES FROM (%L) TO (%L);',
                            p_name, p_start, p_end
                        );
                        created_count := created_count + 1;

                        SELECT ih.inhrelid::regclass INTO child_idx
                        FROM pg_inherits ih
                        JOIN pg_index ix ON ix.indexrelid = ih.inhrelid
                        WHERE ih.inhparent = 'idx_audit_log_tenant_occurred_id'::regclass
                          AND ix.indrelid = format('%I', p_name)::regclass
                        LIMIT 1;
                        IF child_idx IS NOT NULL THEN
                            EXECUTE format(
                                'ALTER INDEX %s RENAME TO %I;',
                                child_idx,
                                'idx_audit_log_tenant_occurred_id_' || p_suffix
                            );
                        END IF;
                    END IF;

                    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', p_name);
                    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', p_name);
                    EXECUTE format('DROP POLICY IF EXISTS audit_log_tenant_isolation ON %I;', p_name);
                    EXECUTE format(
                        'CREATE POLICY audit_log_tenant_isolation ON %I FOR SELECT '
                        'USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid);',
                        p_name
                    );
                    EXECUTE format('DROP POLICY IF EXISTS audit_log_insert_policy ON %I;', p_name);
                    EXECUTE format(
                        'CREATE POLICY audit_log_insert_policy ON %I FOR INSERT '
                        'WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::uuid OR tenant_id IS NULL);',
                        p_name
                    );

                    PERFORM ensure_audit_partition_worm(format('%I', p_name)::regclass);
                END LOOP;

                IF to_regclass('audit_log_default') IS NOT NULL THEN
                    ALTER TABLE audit_log_default ENABLE ROW LEVEL SECURITY;
                    ALTER TABLE audit_log_default FORCE ROW LEVEL SECURITY;
                    DROP POLICY IF EXISTS audit_log_tenant_isolation ON audit_log_default;
                    CREATE POLICY audit_log_tenant_isolation ON audit_log_default
                    FOR SELECT
                    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
                    DROP POLICY IF EXISTS audit_log_insert_policy ON audit_log_default;
                    CREATE POLICY audit_log_insert_policy ON audit_log_default
                    FOR INSERT
                    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid OR tenant_id IS NULL);
                    PERFORM ensure_audit_partition_worm('audit_log_default'::regclass);
                END IF;
                RETURN created_count;
            END;
            $$;

            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aml_app') THEN
                    GRANT EXECUTE ON FUNCTION ensure_audit_partition_worm(REGCLASS) TO aml_app;
                    GRANT EXECUTE ON FUNCTION ensure_audit_monthly_partitions(INT, INT) TO aml_app;
                END IF;
            END $$;
            """
        )
    )

    # ── 6. Refresh planner stats on audit_log so composite keyset index wins ──
    op.execute(text("ANALYZE audit_log;"))


def downgrade() -> None:
    op.execute(
        text(
            r"""
            DO $$
            DECLARE
                child_rec RECORD;
            BEGIN
                IF to_regclass('public.audit_log') IS NOT NULL THEN
                    DROP TRIGGER IF EXISTS trg_audit_log_worm_row ON public.audit_log;
                    DROP TRIGGER IF EXISTS trg_audit_log_worm_truncate ON public.audit_log;
                    FOR child_rec IN
                        SELECT c.oid::regclass AS rel
                        FROM pg_inherits h
                        JOIN pg_class c ON c.oid = h.inhrelid
                        JOIN pg_class p ON p.oid = h.inhparent
                        JOIN pg_namespace n ON n.oid = p.relnamespace
                        WHERE n.nspname = 'public' AND p.relname = 'audit_log'
                    LOOP
                        EXECUTE format('DROP TRIGGER IF EXISTS trg_audit_log_worm_row ON %s;', child_rec.rel);
                        EXECUTE format('DROP TRIGGER IF EXISTS trg_audit_log_worm_truncate ON %s;', child_rec.rel);
                    END LOOP;
                    CREATE OR REPLACE RULE audit_log_no_update AS ON UPDATE TO public.audit_log DO INSTEAD NOTHING;
                    CREATE OR REPLACE RULE audit_log_no_delete AS ON DELETE TO public.audit_log DO INSTEAD NOTHING;
                END IF;
            END $$;
            DROP FUNCTION IF EXISTS ensure_audit_partition_worm(REGCLASS);
            DROP FUNCTION IF EXISTS prevent_audit_log_mutation();
            """
        )
    )
    op.execute(
        text(
            """
            ALTER TABLE sar_drafts DROP COLUMN IF EXISTS last_modified_by;
            ALTER TABLE alerts DROP COLUMN IF EXISTS resolved_by;
            ALTER TABLE accounts
                DROP COLUMN IF EXISTS pre_freeze_status,
                DROP COLUMN IF EXISTS frozen_by;
            ALTER TABLE users DROP COLUMN IF EXISTS sessions_revoked_before;
            """
        )
    )
