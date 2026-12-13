"""Grant aml_outbox_worker least-privilege SELECT/UPDATE on async_jobs for dead-letter transitions.

Revision ID: 054
Revises: 053
Create Date: 2026-12-13 20:50:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "054"
down_revision: str | None = "053"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aml_outbox_worker') THEN
                    GRANT SELECT, UPDATE ON TABLE async_jobs TO aml_outbox_worker;
                END IF;
            END
            $$;
            """
        )
    )


def downgrade() -> None:
    op.execute(
        text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aml_outbox_worker') THEN
                    REVOKE SELECT, UPDATE ON TABLE async_jobs FROM aml_outbox_worker;
                END IF;
            END
            $$;
            """
        )
    )
