"""
Local Bootstrap, Non-Destructive Seeder & Phase 2 UI Integration Tests
======================================================================
Verifies:
  1. `scripts/bootstrap_admin.py` safely provisions a SUPER_ADMIN under live PostgreSQL RLS
     and the bootstrapped user can sign in via `POST /api/v1/auth/login` + `GET /api/v1/auth/me`.
  2. `scripts/init_db.py` runs idempotently without dropping Alembic-managed tables.
  3. `static/compliance-ops.html` exposes the Phase 2 Governance, Triage Inboxes, and
     Custom AST Rules UI panels wired to `/api/v1/governance/*`, `/api/v1/triage/*`,
     and `/api/v1/rules/custom-ast`.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import httpx
import pytest

from database.postgres import get_async_db_conn, init_db_pool
from main import app
from scripts.bootstrap_admin import DEFAULT_TENANT_ID, bootstrap_user
from scripts.init_db import seed_local_demo_data


@pytest.mark.anyio
async def test_bootstrap_admin_and_live_login():
    suffix = uuid.uuid4().hex[:8]
    username = f"boot_admin_{suffix}"
    password = f"BootStr@p_{suffix}_2026!"

    created_id = None
    try:
        res1 = await bootstrap_user(
            username=username,
            password=password,
            role="SUPER_ADMIN",
            email=f"{username}@aml.local",
        )
        assert res1["created"] is True
        assert res1["role"] == "SUPER_ADMIN"
        created_id = res1["user_id"]

        # Second call must be idempotent (created=False)
        res2 = await bootstrap_user(
            username=username,
            password=password,
            role="SUPER_ADMIN",
        )
        assert res2["created"] is False
        assert res2["user_id"] == created_id

        # Bootstrapped user signs in via local PostgreSQL auth and calls /me
        await init_db_pool()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as ac:
            login_res = await ac.post(
                "/api/v1/auth/login",
                data={"username": username, "password": password},
            )
            assert login_res.status_code == 200, login_res.text
            token = login_res.json()["access_token"]

            me_res = await ac.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert me_res.status_code == 200
            assert me_res.json()["username"] == username
            assert me_res.json()["role"] == "SUPER_ADMIN"
    finally:
        if created_id:
            await init_db_pool()
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT_ID) as conn:
                await conn.execute("SELECT set_config('app.auth_lookup', 'true', true);")
                await conn.execute("DELETE FROM users WHERE id = $1::uuid;", created_id)


@pytest.mark.anyio
async def test_non_destructive_init_db_preserves_alembic_schema():
    res = await seed_local_demo_data()
    assert res["sanctions_upserted"] >= 8

    # Verify Alembic-managed tables and columns are completely intact
    await init_db_pool()
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT_ID) as conn:
        sanc_count = await conn.fetchval("SELECT COUNT(*) FROM sanctions_entries;")
        inbox_count = await conn.fetchval(
            "SELECT COUNT(*) FROM triage_inboxes WHERE name = 'General Compliance Triage';"
        )
        has_inbox_col = await conn.fetchval(
            """
            SELECT EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'alerts' AND column_name = 'inbox_id'
            );
            """
        )
    assert sanc_count >= 8
    assert inbox_count >= 1
    assert has_inbox_col is True


def test_phase2_ui_panels_present_in_compliance_ops():
    html = Path("static/compliance-ops.html").read_text(encoding="utf-8")
    for expected in (
        'id="panel-governance"',
        'id="panel-inboxes"',
        'id="panel-ast-rules"',
        "/api/v1/governance/snoozes",
        "/api/v1/governance/whitelists",
        "/api/v1/triage/inboxes",
        "/api/v1/triage/routing-rules",
        "/api/v1/triage/availability",
        "/api/v1/rules/custom-ast",
        "/api/v1/rules/custom-ast/dry-run",
    ):
        assert expected in html, f"Missing expected UI wiring: {expected}"
