#!/usr/bin/env python3
"""
Non-Destructive Idempotent Local Demo Seeder (Post-Alembic)
===========================================================
Run AFTER `alembic upgrade head` in local development to seed:
  1. Default tenant (`00000000-0000-0000-0000-000000000001`)
  2. Realistic demo accounts (clean retail, corporate, offshore, sanctions-like)
  3. Baseline PostgreSQL `sanctions_entries` (for pg_trgm screening without Elasticsearch)
  4. Default Triage Inbox (`General Compliance Triage`)

NEVER drops or recreates Alembic-managed tables. Forbidden in staging/production.
"""

from __future__ import annotations

import asyncio
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings
from database.postgres import close_db_pool, get_async_db_conn, init_db_pool
from repositories.ops_repo import upsert_sanctions_entries_pg_repo
from services.screening_engine import SANCTIONS_BASELINE, normalize_screening_name

DEFAULT_TENANT_ID = "00000000-0000-0000-0000-000000000001"


def _assert_dev_only() -> None:
    env = os.getenv("ENVIRONMENT", settings.environment).strip().lower()
    if getattr(settings, "is_hardened", settings.is_production) or env in {"production", "prod", "staging"}:
        raise RuntimeError(
            "CRITICAL (P1-14): scripts/init_db.py seeds local demo fixtures and is forbidden "
            "in production/staging environments."
        )


async def seed_local_demo_data() -> dict[str, int]:
    _assert_dev_only()
    await init_db_pool()
    tenant_uuid = uuid.UUID(DEFAULT_TENANT_ID)
    accounts_seeded = 0
    sanctions_seeded = 0
    inboxes_seeded = 0

    try:
        # 1. Ensure default tenant exists (idempotent, no DROP TABLE)
        async with get_async_db_conn(tenant_id=None) as conn:
            await conn.execute(
                """
                INSERT INTO tenants (id, name)
                VALUES ($1, 'Default Tenant')
                ON CONFLICT (id) DO NOTHING;
                """,
                tenant_uuid,
            )

        # 2. Seed realistic demo accounts under tenant FORCE RLS
        demo_accounts = [
            ("DE12003400567890111100", "DBANKDEFXXX", "Alice Schmidt", 0.10, "ACTIVE"),
            ("US99887766554433221100", "CHASEUS3XXX", "Bob Jones", 0.15, "ACTIVE"),
            ("GB44332211009988776655", "BARCGB22XXX", "Charlie Smith Trading Ltd", 0.45, "ACTIVE"),
            ("CH9300762011623852957", "UBSWCHZH80A", "Helvetia Precious Metals AG", 0.55, "ACTIVE"),
            ("AE070331234567890123456", "EBILAEADXXX", "Al-Noor Global Commodities FZE", 0.65, "ACTIVE"),
            ("RU11223344556677889900", "SBERRU88XXX", "Vladimir Smirnov", 0.90, "ACTIVE"),
        ]
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT_ID) as conn:
            for acc_num, bic, owner, risk, acc_status in demo_accounts:
                res = await conn.execute(
                    """
                    INSERT INTO accounts (tenant_id, account_number, swift_bic, owner_name, risk_score, status)
                    VALUES ($1, $2, $3, $4, $5, $6)
                    ON CONFLICT (account_number) DO NOTHING;
                    """,
                    tenant_uuid,
                    acc_num,
                    bic,
                    owner,
                    risk,
                    acc_status,
                )
                if str(res).endswith("1"):
                    accounts_seeded += 1

            # 3. Ensure default Triage Inbox exists
            res_inbox = await conn.execute(
                """
                INSERT INTO triage_inboxes (
                    tenant_id, name, description, sla_hours, auto_assign_enabled, member_user_ids, is_default
                ) VALUES (
                    $1, 'General Compliance Triage', 'Default catch-all alert triage inbox', 72, TRUE, '[]'::jsonb, TRUE
                )
                ON CONFLICT (tenant_id, name) DO NOTHING;
                """,
                tenant_uuid,
            )
            if str(res_inbox).endswith("1"):
                inboxes_seeded += 1

        # 4. Seed baseline PostgreSQL pg_trgm sanctions entries (offline-ready)
        records = []
        for idx, entry in enumerate(SANCTIONS_BASELINE, start=1):
            rec = dict(entry)
            rec["uid"] = f"BASELINE-{idx:03d}"
            rec["normalized_name"] = normalize_screening_name(entry["name"])
            records.append(rec)
        sanctions_seeded = await upsert_sanctions_entries_pg_repo(records=records, tenant_id=None)

        print(
            f"Local demo seed complete (non-destructive): "
            f"accounts_added={accounts_seeded}, sanctions_upserted={sanctions_seeded}, inboxes_added={inboxes_seeded}"
        )
        return {
            "accounts_added": accounts_seeded,
            "sanctions_upserted": sanctions_seeded,
            "inboxes_added": inboxes_seeded,
        }
    finally:
        await close_db_pool()


if __name__ == "__main__":
    asyncio.run(seed_local_demo_data())
