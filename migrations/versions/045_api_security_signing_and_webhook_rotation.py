"""API Security Hardening: M2M request signing columns on api_keys & dual-secret rotation on tenant_webhooks.

Revision ID: 045
Revises: 044
Create Date: 2026-12-03 12:00:00.000000

Adds:
  1. `api_keys.signing_secret_enc` (AES-256-GCM encrypted HMAC-SHA256 signing secret)
     and `api_keys.require_signing` (enforces signed M2M requests with timestamp + nonce).
  2. `tenant_webhooks.previous_secret_enc` and `tenant_webhooks.previous_secret_expires_at`
     for zero-downtime dual-secret webhook rotation.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "045"
down_revision: str | None = "044"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _run_autocommit_statements(statements: Sequence[str]) -> None:
    """Executes DDL on a dedicated AUTOCOMMIT connection (pg8000-safe)."""
    engine = op.get_bind().engine
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def upgrade() -> None:
    _run_autocommit_statements(
        [
            """
            -- 1. M2M API request signing metadata on api_keys
            ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS signing_secret_enc TEXT;
            ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS require_signing BOOLEAN NOT NULL DEFAULT FALSE;
            """,
            """
            -- 2. Zero-downtime dual-secret rotation metadata on tenant_webhooks
            ALTER TABLE tenant_webhooks ADD COLUMN IF NOT EXISTS previous_secret_enc TEXT;
            ALTER TABLE tenant_webhooks ADD COLUMN IF NOT EXISTS previous_secret_expires_at TIMESTAMPTZ;
            """,
        ]
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE tenant_webhooks DROP COLUMN IF EXISTS previous_secret_expires_at;
        ALTER TABLE tenant_webhooks DROP COLUMN IF EXISTS previous_secret_enc;
        ALTER TABLE api_keys DROP COLUMN IF EXISTS require_signing;
        ALTER TABLE api_keys DROP COLUMN IF EXISTS signing_secret_enc;
        """
    )
