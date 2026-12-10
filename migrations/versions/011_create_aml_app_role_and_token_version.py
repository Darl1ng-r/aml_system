"""create_aml_app_role_and_token_version

Revision ID: 011
Revises: 010
Create Date: 2026-09-09 20:00:00.000000

"""
import os
import secrets
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '011'
down_revision: str | None = '010'
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def _resolve_aml_app_password() -> str:
    pw = os.getenv("AML_APP_PASSWORD", "").strip()
    if pw:
        return pw
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    if env in {"production", "prod", "staging"}:
        raise RuntimeError(
            "CRITICAL (P0-06): AML_APP_PASSWORD environment variable must be set when running migration 011 "
            "in hardened environments (hardcoded passwords are forbidden)."
        )
    return secrets.token_urlsafe(24)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    # 1. Add token_version to users table
    if inspector.has_table('users'):
        columns = [c['name'] for c in inspector.get_columns('users')]
        if 'token_version' not in columns:
            op.add_column('users', sa.Column('token_version', sa.Integer(), nullable=False, server_default='1'))

    # 2. Provision unprivileged aml_app role with NOSUPERUSER NOBYPASSRLS using env-supplied password
    role_pw = _resolve_aml_app_password().replace("'", "''")
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'aml_app') THEN
                CREATE ROLE aml_app WITH LOGIN PASSWORD '{role_pw}' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
            ELSIF current_user != 'aml_app' THEN
                ALTER ROLE aml_app WITH NOSUPERUSER NOBYPASSRLS;
            END IF;
        END
        $$;
        GRANT USAGE ON SCHEMA public TO aml_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO aml_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aml_app;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO aml_app;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO aml_app;
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if inspector.has_table('users'):
        columns = [c['name'] for c in inspector.get_columns('users')]
        if 'token_version' in columns:
            op.drop_column('users', 'token_version')
