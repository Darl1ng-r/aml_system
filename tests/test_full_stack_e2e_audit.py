"""
Full-Stack E2E, Concurrency & Adversarial Negative Security Audit Suite
=======================================================================
Targeted verification for CRITICAL & HIGH findings remediated during the
7-phase full-stack security and reliability audit (Migration 047).

Live DB tests create ONLY isolated, clearly tagged tenants (`audit_e2e_tenant_*`)
and clean up all created rows/keys inside `finally` (or run WORM tamper probes
inside rolled-back transactions leaving zero stale rows).
"""

from __future__ import annotations

import json
import os
import socket
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import asyncpg
import httpx
import pytest
from dotenv import load_dotenv
from fastapi import HTTPException
from pydantic import ValidationError
from starlette.datastructures import Headers

load_dotenv(".env")

from config import settings
from main import VersionedStaticFiles, app
from services.auth import ROLE_ALIASES, create_access_token, enforce_tenant_data_scope
from services.encryption import DecryptionError, decrypt_secret_with_aad, encrypt_pii


def _make_token(
    *,
    role: str = "MLRO",
    tenant_id: str = "00000000-0000-0000-0000-000000000001",
    user_id: str | None = None,
    username: str = "audit_tester",
    auth_time: int | None = None,
    mfa_verified: bool = True,
) -> str:
    uid = user_id or str(uuid.uuid4())
    return create_access_token(
        {
            "sub": uid,
            "role": role,
            "username": username,
            "email": f"{username}@example.org",
            "tenant_id": tenant_id,
            "token_version": 1,
            "auth_time": auth_time if auth_time is not None else int(datetime.now(UTC).timestamp()),
            "mfa_verified": mfa_verified,
        }
    )


async def _connect_live_pg() -> asyncpg.Connection:
    return await asyncpg.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        user=settings.postgres_user,
        password=settings.postgres_password,
        database=settings.postgres_db,
    )


# ── 1. Live DB WORM Triggers, mfa_secret TEXT & RLS Policy Tightening ────────


@pytest.mark.anyio
async def test_audit_live_pg_worm_triggers_mfa_text_and_api_keys_rls():
    """CRIT-02, CRIT-03, Phase 4 RLS: Verify strict 42501 WORM triggers, TEXT mfa_secret, and api_keys RLS."""
    conn = await _connect_live_pg()
    try:
        # CRIT-03: users.mfa_secret is TEXT (fits 87-char enc:v1:... AES-256-GCM ciphertext)
        data_type = await conn.fetchval(
            """
            SELECT data_type FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'mfa_secret';
            """
        )
        assert data_type == "text", f"Expected users.mfa_secret to be text, got {data_type}"

        from services.mfa import generate_totp_secret

        enc_totp = encrypt_pii(
            generate_totp_secret(),
            tenant_id="00000000-0000-0000-0000-000000000001",
            aad="00000000-0000-0000-0000-000000000001:users:u1:mfa_secret",
        )
        assert enc_totp is not None
        assert len(enc_totp) > 64

        # Phase 4 RLS: overlapping api_keys_tenant_isolation ALL policy removed
        api_policies = {
            r["policyname"]
            for r in await conn.fetch(
                "SELECT policyname FROM pg_policies WHERE schemaname = 'public' AND tablename = 'api_keys';"
            )
        }
        assert "api_keys_tenant_isolation" not in api_policies
        assert {"api_keys_tenant_select", "api_keys_tenant_write"} <= api_policies

        # CRIT-02: SoD columns exist from migration 047
        cols = {
            (r["table_name"], r["column_name"])
            for r in await conn.fetch(
                """
                SELECT table_name, column_name FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND (
                    (table_name = 'sar_drafts' AND column_name = 'last_modified_by')
                    OR (table_name = 'accounts' AND column_name IN ('frozen_by', 'pre_freeze_status'))
                    OR (table_name = 'alerts' AND column_name = 'resolved_by')
                    OR (table_name = 'users' AND column_name = 'sessions_revoked_before')
                  );
                """
            )
        }
        assert len(cols) == 5, f"Missing expected migration 047 columns: {cols}"

        # CRIT-02: Silent DO INSTEAD NOTHING rules replaced by 42501 WORM triggers on parent + ALL children
        rules = await conn.fetch("SELECT rulename FROM pg_rules WHERE tablename = 'audit_log';")
        assert not rules, f"Expected legacy silent WORM rules dropped, found: {rules}"

        # Probe UPDATE / DELETE / TRUNCATE on BOTH parent audit_log AND active child partition inside rollback
        month_partition = f"audit_log_p{datetime.now(UTC).strftime('%Y_%m')}"
        has_month_part = await conn.fetchval("SELECT to_regclass($1) IS NOT NULL;", month_partition)
        assert has_month_part, f"Expected active monthly partition {month_partition} to exist"

        try:
            async with conn.transaction():
                await conn.execute(
                    "SELECT set_config('app.current_tenant_id', '00000000-0000-0000-0000-000000000001', true);"
                )
                probe_id = await conn.fetchval(
                    """
                    INSERT INTO audit_log (
                        tenant_id, action, actor_id, actor_role, resource_type, resource_id, occurred_at
                    ) VALUES (
                        '00000000-0000-0000-0000-000000000001'::uuid,
                        'AUDIT_E2E_WORM_PROBE', 'probe', 'SYSTEM', 'TEST', '0', NOW()
                    ) RETURNING id;
                    """
                )
                for label, stmt in [
                    ("parent_update", f"UPDATE audit_log SET action = 'TAMPERED' WHERE id = {probe_id};"),
                    ("parent_delete", f"DELETE FROM audit_log WHERE id = {probe_id};"),
                    ("parent_truncate", "TRUNCATE TABLE audit_log;"),
                    ("child_update", f"UPDATE {month_partition} SET action = 'TAMPERED' WHERE id = {probe_id};"),
                    ("child_delete", f"DELETE FROM {month_partition} WHERE id = {probe_id};"),
                    ("child_truncate", f"TRUNCATE TABLE {month_partition};"),
                ]:
                    with pytest.raises(asyncpg.InsufficientPrivilegeError) as exc_info:
                        async with conn.transaction():
                            await conn.execute(stmt)
                    assert exc_info.value.sqlstate == "42501", f"{label} raised unexpected sqlstate"
                raise RuntimeError("intentional_rollback")
        except RuntimeError as exc:
            if str(exc) != "intentional_rollback":
                raise
    finally:
        await conn.close()


# ── 2. Live Two-Tenant RLS Isolation & Full Cleanup ──────────────────────────


@pytest.mark.anyio
async def test_audit_live_two_tenant_rls_isolation_and_cleanup():
    """Phase 4/5: Isolated tagged test tenants cannot read/mutate each other's accounts under FORCE RLS."""
    conn = await _connect_live_pg()
    tag = uuid.uuid4().hex[:8]
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    acc_a = uuid.uuid4()
    acc_b = uuid.uuid4()
    try:
        async with conn.transaction():
            await conn.execute(
                "INSERT INTO tenants (id, name) VALUES ($1, $2), ($3, $4);",
                tenant_a,
                f"audit_e2e_tenant_a_{tag}",
                tenant_b,
                f"audit_e2e_tenant_b_{tag}",
            )
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.current_tenant_id', $1, true);", str(tenant_a))
            await conn.execute(
                """
                INSERT INTO accounts (id, tenant_id, account_number, owner_name, status, risk_score)
                VALUES ($1, $2, $3, 'Alice Isolated', 'ACTIVE', 0.15);
                """,
                acc_a,
                tenant_a,
                f"ACC_AUD_A_{tag}",
            )
        async with conn.transaction():
            await conn.execute("SELECT set_config('app.current_tenant_id', $1, true);", str(tenant_b))
            await conn.execute(
                """
                INSERT INTO accounts (id, tenant_id, account_number, owner_name, status, risk_score)
                VALUES ($1, $2, $3, 'Bob Isolated', 'ACTIVE', 0.20);
                """,
                acc_b,
                tenant_b,
                f"ACC_AUD_B_{tag}",
            )
            # Tenant B must NOT see Tenant A's account
            leaked = await conn.fetchrow("SELECT id FROM accounts WHERE id = $1;", acc_a)
            assert leaked is None, "Cross-tenant RLS isolation failed!"
            # Tenant B must NOT be able to UPDATE Tenant A's account
            res = await conn.execute("UPDATE accounts SET status = 'FROZEN' WHERE id = $1;", acc_a)
            assert res == "UPDATE 0"
    finally:
        # Clean up isolated tagged test tenants strictly
        for tid, aid in ((tenant_a, acc_a), (tenant_b, acc_b)):
            try:
                async with conn.transaction():
                    await conn.execute("SELECT set_config('app.current_tenant_id', $1, true);", str(tid))
                    await conn.execute("DELETE FROM accounts WHERE id = $1;", aid)
            except asyncpg.PostgresError:
                continue
        try:
            async with conn.transaction():
                await conn.execute("DELETE FROM tenants WHERE id IN ($1, $2);", tenant_a, tenant_b)
        finally:
            await conn.close()


# ── 3. CRIT-01: Static Precompressed Sidecar Path Traversal & Symlink Escape ─


@pytest.mark.anyio
async def test_audit_static_sidecar_blocks_traversal_and_symlinks(tmp_path: Path):
    """CRIT-01 (F-01): VersionedStaticFiles must reject parent traversal & symlinks escaping static/dist/."""
    static_dir = tmp_path / "static"
    dist_dir = static_dir / "dist"
    dist_dir.mkdir(parents=True)
    secret_gz = tmp_path / "secret.txt.gz"
    secret_gz.write_bytes(b"\x1f\x8bSECRET_OUTSIDE_DIST")
    (dist_dir / "legit.js").write_text("console.log('ok');", encoding="utf-8")
    (dist_dir / "legit.js.gz").write_bytes(b"\x1f\x8bLEGIT")
    symlink_gz = dist_dir / "escape.js.gz"
    os.symlink(secret_gz, symlink_gz)

    handler = VersionedStaticFiles(directory=str(static_dir))
    scope = {
        "type": "http",
        "method": "GET",
        "headers": [(b"accept-encoding", b"gzip, br")],
        "query_string": b"",
    }

    from starlette.exceptions import HTTPException as StarletteHTTPException

    # Traversal path must NOT return secret_gz
    try:
        resp_trav = await handler.get_response("dist/../../secret.txt", scope)
        assert resp_trav.status_code != 200
    except (StarletteHTTPException, ValueError):
        pass

    # Symlink escaping dist/ must NOT be served as a precompressed sidecar
    try:
        resp_sym = await handler.get_response("dist/escape.js", scope)
        assert resp_sym.status_code == 404
    except StarletteHTTPException as exc_sym:
        assert exc_sym.status_code == 404

    # Legitimate sidecar inside dist/ IS served
    resp_ok = await handler.get_response("dist/legit.js", scope)
    assert resp_ok.status_code == 200
    assert resp_ok.headers.get("content-encoding") == "gzip"


# ── 4. CRIT-04: Plaintext RFI Token Redacted from Idempotency Cache ──────────


@pytest.mark.anyio
async def test_audit_rfi_one_time_token_redacted_in_idempotency_replay():
    """CRIT-04 (C-01): Initial RFI creation returns rfi_token; cached payload & replay MUST redact it."""
    from services.idempotency import run_idempotent_operation

    saved_bodies: list[dict] = []

    async def _fake_save(scoped_key, status_code, body, **_kwargs):
        saved_bodies.append(body)

    mock_req = MagicMock()
    mock_req.headers = Headers({"Idempotency-Key": f"rfi-audit-{uuid.uuid4().hex[:16]}"})

    raw_secret = "rfi_deadbeef1234.SuperSecretOneTimeTokenValue"

    async def _handler():
        return {
            "rfi_id": str(uuid.uuid4()),
            "rfi_token": raw_secret,
            "portal_url": f"https://aml.example.org/rfi/{raw_secret}",
        }

    def _sanitizer(body):
        out = dict(body)
        out.pop("rfi_token", None)
        out["rfi_token_redacted"] = True
        out["portal_url"] = out["portal_url"].split("/rfi/", 1)[0] + "/rfi/[REDACTED]"
        return out

    with (
        patch("services.idempotency.check_idempotency", AsyncMock(return_value=(False, None))),
        patch("services.idempotency.save_idempotency_result", side_effect=_fake_save),
    ):
        resp = await run_idempotent_operation(
            request=mock_req,
            tenant_id="00000000-0000-0000-0000-000000000001",
            scope="rfi_create:case1",
            body={"prompt": "Upload invoice"},
            handler=_handler,
            success_status_code=201,
            required=True,
            cache_response_sanitizer=_sanitizer,
        )

    assert resp.status_code == 201
    initial_json = json.loads(resp.body.decode("utf-8"))
    assert initial_json["rfi_token"] == raw_secret
    assert len(saved_bodies) == 1
    assert "rfi_token" not in saved_bodies[0]
    assert raw_secret not in json.dumps(saved_bodies[0])
    assert saved_bodies[0]["rfi_token_redacted"] is True
    assert saved_bodies[0]["portal_url"].endswith("/rfi/[REDACTED]")


# ── 5. CRIT-05: CDD Rescreening & Transaction Status Blocks ──────────────────


@pytest.mark.anyio
async def test_audit_cdd_rescreen_never_unfreezes_frozen_or_erased_accounts():
    """CRIT-05 (C1): Ongoing CDD rescreening must skip FROZEN, CLOSED, and GDPR-erased accounts."""
    from services.watchlist_sync import _rescreen_single_account

    mock_conn = AsyncMock()
    for bad_acc in (
        {"id": uuid.uuid4(), "owner_name": "Vladimir Putin", "status": "FROZEN", "erased_at": None},
        {"id": uuid.uuid4(), "owner_name": "Vladimir Putin", "status": "CLOSED", "erased_at": None},
        {"id": uuid.uuid4(), "owner_name": "Vladimir Putin", "status": "ACTIVE", "erased_at": datetime.now(UTC)},
    ):
        res = await _rescreen_single_account(bad_acc, object(), mock_conn, "00000000-0000-0000-0000-000000000001")
        assert res is None
    mock_conn.fetchrow.assert_not_awaited()
    mock_conn.execute.assert_not_awaited()


@pytest.mark.anyio
async def test_audit_transaction_lock_blocks_edd_held_closed_and_erased():
    """CRIT-05 (C1): _verify_concurrency_lock blocks EDD_REQUIRED, HELD_FOR_REVIEW, CLOSED, and erased accounts."""
    from repositories.transaction_repo import ConcurrentAccountBlockError, _verify_concurrency_lock

    for st in ("FROZEN", "CIP_PENDING", "EDD_REQUIRED", "HELD_FOR_REVIEW", "CLOSED"):
        conn = AsyncMock()
        conn.fetch = AsyncMock(return_value=[{"id": uuid.uuid4(), "status": st, "erased_at": None}])
        with pytest.raises(ConcurrentAccountBlockError):
            await _verify_concurrency_lock(conn, uuid.uuid4(), uuid.uuid4())

    conn_erased = AsyncMock()
    conn_erased.fetch = AsyncMock(
        return_value=[{"id": uuid.uuid4(), "status": "ACTIVE", "erased_at": datetime.now(UTC)}]
    )
    with pytest.raises(ConcurrentAccountBlockError):
        await _verify_concurrency_lock(conn_erased, uuid.uuid4(), uuid.uuid4())


# ── 6. CRIT-06 & CRIT-08: SAR & Account Freeze / EDD Four-Eyes SoD ───────────


@pytest.mark.anyio
async def test_audit_sar_four_eyes_blocks_editor_self_approval_and_null_author():
    """CRIT-06 (C2): MLRO who substantively edited another analyst's SAR draft cannot self-approve it."""
    from repositories.fincen_repo import review_sar_draft_atomic

    analyst_id = str(uuid.uuid4())
    mlro_id = str(uuid.uuid4())
    draft_uuid = uuid.uuid4()
    tenant_id = "00000000-0000-0000-0000-000000000001"

    def _factory_returning(draft_row):
        mock_conn = AsyncMock()
        mock_conn.fetchrow = AsyncMock(return_value=draft_row)
        ctx = AsyncMock()
        ctx.__aenter__.return_value = mock_conn
        ctx.__aexit__.return_value = None
        return lambda **_kw: ctx

    # Case 1: MLRO edited draft (`last_modified_by == mlro_id`) -> 403
    with pytest.raises(HTTPException) as exc1:
        await review_sar_draft_atomic(
            draft_uuid=draft_uuid,
            tenant_id=tenant_id,
            action="APPROVE",
            rejection_reason=None,
            current_user={"id": mlro_id, "role": "MLRO", "username": "mlro1"},
            conn_factory=_factory_returning(
                {"id": draft_uuid, "status": "PENDING_MLRO_REVIEW", "drafted_by": analyst_id, "last_modified_by": mlro_id}
            ),
        )
    assert exc1.value.status_code == 403
    assert "substantively modified" in exc1.value.detail

    # Case 2: NULL drafted_by -> fail closed 403
    with pytest.raises(HTTPException) as exc2:
        await review_sar_draft_atomic(
            draft_uuid=draft_uuid,
            tenant_id=tenant_id,
            action="APPROVE",
            rejection_reason=None,
            current_user={"id": mlro_id, "role": "MLRO", "username": "mlro1"},
            conn_factory=_factory_returning(
                {"id": draft_uuid, "status": "PENDING_MLRO_REVIEW", "drafted_by": None, "last_modified_by": None}
            ),
        )
    assert exc2.value.status_code == 403


@pytest.mark.anyio
async def test_audit_account_unfreeze_and_edd_four_eyes_and_status_guards():
    """CRIT-08 (C6): Unfreeze enforces frozen_by & restores pre_freeze_status; EDD blocks FROZEN/CIP/self-approval."""
    from repositories.account_repo import decide_edd_request_atomic, unfreeze_account_atomic

    mlro_1 = uuid.uuid4()
    mlro_2 = uuid.uuid4()
    acc_id = uuid.uuid4()
    edd_id = uuid.uuid4()
    tenant_id = "00000000-0000-0000-0000-000000000001"

    # Same MLRO self-unfreeze blocked via accounts.frozen_by
    c1 = AsyncMock()
    c1.fetchrow = AsyncMock(
        return_value={"id": acc_id, "status": "FROZEN", "frozen_by": mlro_1, "pre_freeze_status": "EDD_REQUIRED"}
    )
    ctx1 = AsyncMock()
    ctx1.__aenter__.return_value = c1
    ctx1.__aexit__.return_value = None
    with pytest.raises(HTTPException) as exc_self:
        await unfreeze_account_atomic(
            acc_uuid=acc_id,
            tenant_id=tenant_id,
            current_user={"id": str(mlro_1), "role": "MLRO", "username": "mlro1"},
            conn_factory=lambda **_kw: ctx1,
        )
    assert exc_self.value.status_code == 403

    # Distinct MLRO unfreeze restores pre_freeze_status ('EDD_REQUIRED', not 'ACTIVE')
    c2 = AsyncMock()
    c2.fetchrow = AsyncMock(
        side_effect=[
            {"id": acc_id, "status": "FROZEN", "frozen_by": mlro_1, "pre_freeze_status": "EDD_REQUIRED"},
            {"actor_id": str(mlro_1), "actor_username": "mlro1", "actor_role": "MLRO"},
        ]
    )
    c2.transaction = MagicMock(return_value=AsyncMock(__aenter__=AsyncMock(), __aexit__=AsyncMock()))
    ctx2 = AsyncMock()
    ctx2.__aenter__.return_value = c2
    ctx2.__aexit__.return_value = None
    with patch("services.webhooks.enqueue_webhook_event_tx", AsyncMock()):
        await unfreeze_account_atomic(
            acc_uuid=acc_id,
            tenant_id=tenant_id,
            current_user={"id": str(mlro_2), "role": "MLRO", "username": "mlro2"},
            conn_factory=lambda **_kw: ctx2,
        )
    # Verify restored status parameter passed to UPDATE accounts was 'EDD_REQUIRED'
    update_call_args = [call.args for call in c2.execute.await_args_list if "UPDATE accounts" in str(call.args[0])]
    assert update_call_args
    assert "EDD_REQUIRED" in update_call_args[0]

    # EDD self-approval blocked -> 403
    c3 = AsyncMock()
    c3.fetchrow = AsyncMock(
        return_value={"id": edd_id, "account_id": acc_id, "status": "OPEN", "requested_by": mlro_1}
    )
    ctx3 = AsyncMock()
    ctx3.__aenter__.return_value = c3
    ctx3.__aexit__.return_value = None
    with pytest.raises(HTTPException) as exc_edd_self:
        await decide_edd_request_atomic(
            edd_uuid=edd_id,
            tenant_id=tenant_id,
            decision="APPROVED",
            notes="Self approve attempt",
            current_user={"id": str(mlro_1), "role": "MLRO", "username": "mlro1"},
            conn_factory=lambda **_kw: ctx3,
        )
    assert exc_edd_self.value.status_code == 403

    # EDD RESTRICTED cannot overwrite FROZEN account -> 409
    c4 = AsyncMock()
    c4.fetchrow = AsyncMock(
        side_effect=[
            {"id": edd_id, "account_id": acc_id, "status": "OPEN", "requested_by": mlro_1},
            {"id": acc_id, "status": "FROZEN"},
        ]
    )
    ctx4 = AsyncMock()
    ctx4.__aenter__.return_value = c4
    ctx4.__aexit__.return_value = None
    with pytest.raises(HTTPException) as exc_edd_frozen:
        await decide_edd_request_atomic(
            edd_uuid=edd_id,
            tenant_id=tenant_id,
            decision="RESTRICTED",
            notes="Downgrade attempt",
            current_user={"id": str(mlro_2), "role": "MLRO", "username": "mlro2"},
            conn_factory=lambda **_kw: ctx4,
        )
    assert exc_edd_frozen.value.status_code == 409


# ── 7. Auth, Query-Param Token Rejection, RBAC SoD, Cell Residency & SSRF ────


@pytest.mark.anyio
async def test_audit_query_param_token_rejected_and_role_aliases_sod():
    """F-13 & F-11: ?token= query param is rejected (401) and MLRO alias excludes IT ADMIN."""
    assert "ADMIN" not in ROLE_ALIASES["MLRO"]
    assert "TENANT_ADMIN" not in ROLE_ALIASES["MLRO"]

    tok = _make_token(role="MLRO")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as ac:
        resp = await ac.get(f"/api/v1/alerts?token={tok}")
        assert resp.status_code == 401


def test_audit_post_auth_cell_residency_enforces_421_without_header(monkeypatch):
    """F-05: enforce_tenant_data_scope raises HTTP 421 even when X-Tenant-ID header is omitted/stripped."""
    eu_tenant = "22222222-2222-2222-2222-222222222222"
    monkeypatch.setenv("DEPLOYMENT_CELL_ID", "cell-us-east-1")
    monkeypatch.setenv("DEPLOYMENT_REGION", "us-east-1")
    monkeypatch.setenv(
        "TENANT_CELL_ROUTING_JSON",
        json.dumps({eu_tenant: {"cell_id": "cell-eu-west-1", "region": "eu-west-1", "endpoint": "https://eu.aml.invalid"}}),
    )
    with pytest.raises(HTTPException) as exc_421:
        enforce_tenant_data_scope({"id": "u1", "role": "ANALYST", "tenant_id": eu_tenant})
    assert exc_421.value.status_code == 421
    assert exc_421.value.headers["X-Target-Cell"] == "cell-eu-west-1"


def test_audit_ssrf_blocks_cgnat_userinfo_ports_and_gaierror(monkeypatch):
    """F-07: SSRF guard blocks 100.64.0.0/10 CGNAT, userinfo, IPv4-mapped IPv6, privileged ports, and hardened DNS errors."""
    from services.siem_forwarder import validate_siem_destination_url

    for bad_url in (
        "https://100.64.0.1/hook",
        "https://100.100.100.200/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/hook",
        "https://user:pass@example.com/hook",
        "https://93.184.216.34:22/hook",
    ):
        with pytest.raises(ValueError):
            validate_siem_destination_url(bad_url)

    with (
        patch.object(settings, "environment", "production"),
        patch("services.siem_forwarder.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")),
        pytest.raises(ValueError, match="failed DNS resolution"),
    ):
        validate_siem_destination_url("https://nonexistent.invalid/hook")


def test_audit_idempotency_key_no_truncation_collision_and_aad_binding():
    """H-2 & H-04: UUID-scoped 128-char keys never collide; AAD prevents cross-table ciphertext transplant."""
    from services.idempotency import _split_scope_and_key

    shared_prefix = "k" * 100
    k1 = shared_prefix + "a" * 28
    k2 = shared_prefix + "b" * 28
    scope = f"fincen:sar_draft:review:{uuid.uuid4()}"
    s1, p1 = _split_scope_and_key(f"{scope}:{k1}")
    s2, p2 = _split_scope_and_key(f"{scope}:{k2}")
    assert s1 == s2
    assert len(s1) <= 64
    assert p1 != p2
    assert len(p1) == 128

    # AAD cross-table ciphertext transplant MUST fail even with allow_legacy_unbound=True
    tid = "00000000-0000-0000-0000-000000000001"
    sso_ct = encrypt_pii("oidc-super-secret", tenant_id=tid, aad=f"{tid}:sso_providers:client_secret_enc")
    assert (
        decrypt_secret_with_aad(sso_ct, tenant_id=tid, aad=f"{tid}:sso_providers:client_secret_enc")
        == "oidc-super-secret"
    )
    with pytest.raises(DecryptionError):
        decrypt_secret_with_aad(sso_ct, tenant_id=tid, aad=f"{tid}:siem_configs:auth_token_enc")

    # Pre-047 legacy unbound enc:v1: ciphertext still decrypts cleanly
    legacy_ct = encrypt_pii("legacy-secret", tenant_id=tid)
    assert (
        decrypt_secret_with_aad(legacy_ct, tenant_id=tid, aad=f"{tid}:siem_configs:auth_token_enc")
        == "legacy-secret"
    )


@pytest.mark.anyio
async def test_audit_pii_masking_fail_closed_over_4mb_and_sensitive_ids():
    """H-01 / F-04: PIIMaskingMiddleware fails closed (413) over 4 MiB and masks national_id/iban/tin."""
    from observability.middleware import user_role_var
    from services.masking import MAX_MASKABLE_JSON_BYTES, PIIMaskingMiddleware, mask_pii_data

    masked = mask_pii_data(
        {"national_id": "9876543210", "iban": "DE89370400440532013000", "tin": "12-3456789", "tax_id": "99-8877665"},
        role="AUDITOR",
    )
    assert masked["national_id"] != "9876543210"
    assert masked["iban"] != "DE89370400440532013000"
    assert masked["tin"] != "12-3456789"
    assert masked["tax_id"] != "99-8877665"

    huge_payload = b'{"data":"' + (b"A" * (MAX_MASKABLE_JSON_BYTES + 128)) + b'"}'

    async def _huge_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": huge_payload, "more_body": False})

    sent: list[dict] = []
    mw = PIIMaskingMiddleware(_huge_app)
    token_ctx = user_role_var.set("AUDITOR")
    try:
        await mw({"type": "http", "path": "/api/v1/customers"}, AsyncMock(), AsyncMock(side_effect=sent.append))
    finally:
        user_role_var.reset(token_ctx)

    assert sent[0]["status"] == 413
    assert b"AAAAA" not in sent[1]["body"]


def test_audit_log_scrubber_prometheus_path_and_strict_schemas():
    """H-14, H-8, H14, F-19, H-09: Verify token scrubbing, strict UBO schemas, multi-XFF & Neo4j bolt+s."""
    from database.neo4j_db import _normalize_neo4j_uri_and_kwargs
    from observability.logging import mask_dict_data, mask_sensitive_text
    from observability.middleware import _normalize_scope_path
    from routers.network import UBOEdgeCreateRequest
    from routers.onboarding import CorporateOnboard
    from services.trusted_proxy import get_trusted_client_ip

    # Log & path token scrubbing
    raw_msg = "GET https://u:pw@host/api?token=abc123 rfi_12345678.secretValue99 aud_87654321.roomSecret99 aml_live_abcdef1234567890"
    scrubbed = mask_sensitive_text(raw_msg)
    for leaked in ("pw@host", "abc123", "secretValue99", "roomSecret99", "abcdef1234567890"):
        assert leaked not in scrubbed
    assert mask_dict_data({"X-API-Key": "secret"})["X-API-Key"] == "[REDACTED]"
    norm = _normalize_scope_path({"path": "/api/v1/rfi/public/rfi_12345678.secretValue99/submit"})
    assert "secretValue99" not in norm
    assert "{token}" in norm

    # StrictBaseModel extra="forbid" on UBOEdgeCreateRequest & UBO sum <= 100%
    with pytest.raises(ValidationError):
        UBOEdgeCreateRequest(
            parent_entity_name="Alice",
            child_company_name="Acme Corp",
            ownership_pct=Decimal(50),
            unexpected_extra="injected",  # type: ignore[call-arg]
        )
    with pytest.raises(ValidationError):
        CorporateOnboard(
            tenant_id="00000000-0000-0000-0000-000000000001",
            company_name="Overowned LLC",
            registration_number="REG12345",
            account_number="ACC12345",
            ubos=[
                {"name": "Owner A", "tax_id": "TAX11111", "ownership_percentage": Decimal("60.00")},
                {"name": "Owner B", "tax_id": "TAX22222", "ownership_percentage": Decimal("50.00")},
            ],
        )

    # Multi-header X-Forwarded-For spoofing resistance
    fake_req = MagicMock()
    fake_req.client = MagicMock(host="127.0.0.1")
    fake_req.headers = Headers(raw=[(b"x-forwarded-for", b"1.2.3.4"), (b"x-forwarded-for", b"198.51.100.77")])
    assert get_trusted_client_ip(fake_req) == "198.51.100.77"

    # Neo4j bolt+s:// normalization with custom SSLContext
    with patch("database.neo4j_db.get_ssl_context", return_value=object()):
        norm_uri, kw = _normalize_neo4j_uri_and_kwargs("bolt+s://neo4j.internal:7687", "neo4j", "pw")
        assert norm_uri == "bolt://neo4j.internal:7687"
        assert kw["encrypted"] is True
        assert kw["ssl_context"] is not None


@pytest.mark.anyio
async def test_audit_session_timeout_revocation_commits_outside_transaction():
    """H-7: touch_and_validate_user_session_repo exits conn context cleanly (no rollback) before raising 401."""
    from repositories.auth_repo import touch_and_validate_user_session_repo

    exited_exc_types: list[object] = []
    mock_conn = AsyncMock()
    mock_conn.fetchrow = AsyncMock(
        return_value={
            "id": uuid.uuid4(),
            "family_id": "fam_1",
            "auth_time": datetime.now(UTC) - timedelta(hours=1),
            "last_active_at": datetime.now(UTC) - timedelta(hours=2),
            "expires_at": datetime.now(UTC) + timedelta(days=1),
            "revoked_at": None,
        }
    )

    class _TxCtx:
        async def __aenter__(self):
            return mock_conn

        async def __aexit__(self, exc_type, exc_val, exc_tb):
            exited_exc_types.append(exc_type)
            return False

    with pytest.raises(HTTPException) as exc_401:
        await touch_and_validate_user_session_repo(
            session_id=str(uuid.uuid4()),
            family_id="fam_1",
            user_id=str(uuid.uuid4()),
            tenant_id="00000000-0000-0000-0000-000000000001",
            idle_timeout_seconds=1800,
            absolute_max_seconds=86400,
            conn_factory=lambda **_kw: _TxCtx(),
        )
    assert exc_401.value.status_code == 401
    # Critical proof: __aexit__ saw exc_type=None so asyncpg committed the revoked_at UPDATE!
    assert exited_exc_types == [None]
    assert any("revoked_at = NOW()" in str(c.args[0]) for c in mock_conn.execute.await_args_list)


@pytest.mark.anyio
async def test_audit_external_rfi_evidence_deletion_restricted_to_supervisory_roles():
    """F-10: External RFI evidence (uploaded_by IS NULL) cannot be deleted by regular ANALYST/L2_INVESTIGATOR."""
    from repositories.case_repo import delete_case_evidence_atomic

    mock_conn = AsyncMock()
    mock_conn.fetchrow = AsyncMock(
        return_value={
            "storage_key": "t/rfi_doc.pdf",
            "filename": "rfi_doc.pdf",
            "storage_backend": "local",
            "uploaded_by": None,
        }
    )
    ctx = AsyncMock()
    ctx.__aenter__.return_value = mock_conn
    ctx.__aexit__.return_value = None

    with pytest.raises(HTTPException) as exc_403:
        await delete_case_evidence_atomic(
            raw_uuid=uuid.uuid4(),
            ev_uuid=uuid.uuid4(),
            tenant_id="00000000-0000-0000-0000-000000000001",
            evidence_storage_dir="/tmp/aml_ev_unused",
            current_user={"id": str(uuid.uuid4()), "role": "L2_INVESTIGATOR", "username": "inv1"},
            conn_factory=lambda **_kw: ctx,
        )
    assert exc_403.value.status_code == 403
    mock_conn.execute.assert_not_awaited()


@pytest.mark.anyio
async def test_audit_patch_alert_requires_idempotency_and_valid_justification():
    """H-1: PATCH /api/v1/alerts/{id} forwards request (enforcing Idempotency-Key) and rejects short justification."""
    tok = _make_token(role="L2_INVESTIGATOR")
    aid = str(uuid.uuid4())
    headers = {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as ac:
        with patch("services.auth._verify_token_version", AsyncMock(return_value=None)):
            # 1-char justification rejected -> 422
            r_short = await ac.patch(
                f"/api/v1/alerts/{aid}",
                headers={**headers, "Idempotency-Key": f"idem-{uuid.uuid4().hex[:16]}"},
                json={"status": "CLOSE_FALSE_POSITIVE", "justification": "x"},
            )
            assert r_short.status_code == 422

            # Missing Idempotency-Key on status resolution rejected -> 400
            r_missing_key = await ac.patch(
                f"/api/v1/alerts/{aid}",
                headers=headers,
                json={"status": "CLOSE_FALSE_POSITIVE", "justification": "Verified payroll settlement"},
            )
            assert r_missing_key.status_code == 400
            assert "Idempotency-Key" in r_missing_key.json()["detail"]


@pytest.mark.anyio
async def test_audit_logs_keyset_pagination_emits_non_null_next_cursor():
    """H-3/H10: GET /api/v1/audit/logs emits a non-null next_cursor built from created_at when more rows exist."""
    now = datetime.now(UTC)
    fake_rows = [
        {
            "id": 100 - i,
            "action": "ALERT_RESOLVED",
            "actor_id": "u1",
            "actor_username": "analyst1",
            "actor_role": "L1_ANALYST",
            "resource_type": "ALERT",
            "resource_id": f"a-{i}",
            "before_state": None,
            "after_state": None,
            "details": "{}",
            "actor_ip": "127.0.0.1",
            "actor_user_agent": "pytest",
            "session_id": None,
            "created_at": now - timedelta(seconds=i),
            "record_hash": "a" * 64,
            "previous_hash": "0" * 64,
        }
        for i in range(2)
    ]
    mock_conn = AsyncMock()
    mock_conn.fetchval = AsyncMock(return_value=5)
    mock_conn.fetch = AsyncMock(return_value=fake_rows)
    ctx = AsyncMock()
    ctx.__aenter__.return_value = mock_conn
    ctx.__aexit__.return_value = None

    tok = _make_token(role="AUDITOR")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as ac:
        with (
            patch("services.auth._verify_token_version", AsyncMock(return_value=None)),
            patch("routers.audit.get_async_db_read_conn", return_value=ctx),
        ):
            r = await ac.get("/api/v1/audit/logs?limit=2", headers={"Authorization": f"Bearer {tok}"})
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["has_more"] is True
            assert body["next_cursor"] is not None
            assert len(body["next_cursor"]) > 8
            assert r.headers.get("X-Next-Cursor") == body["next_cursor"]
            assert len(body["items"]) == 2


@pytest.mark.anyio
async def test_audit_case_close_ownership_and_sar_deadline_anchored_to_alert_created_at():
    """F-03 & H4: Non-assignee cannot close another investigator's case (403); SAR 30d clock anchors to alerts.created_at."""
    from repositories.case_repo import close_case_atomic
    from repositories.fincen_repo import create_sar_draft_atomic

    owner_id = uuid.uuid4()
    other_id = uuid.uuid4()
    case_id = uuid.uuid4()
    tenant_id = "00000000-0000-0000-0000-000000000001"

    c_case = AsyncMock()
    c_case.fetchrow = AsyncMock(
        return_value={"id": case_id, "status": "INVESTIGATING", "assigned_to": owner_id, "subject_account_id": None}
    )
    ctx_case = AsyncMock()
    ctx_case.__aenter__.return_value = c_case
    ctx_case.__aexit__.return_value = None

    with pytest.raises(HTTPException) as exc_own:
        await close_case_atomic(
            case_uuid=case_id,
            tenant_id=tenant_id,
            closure_reason="FALSE_POSITIVE",
            closing_notes="Unauthorized close attempt",
            current_user={"id": str(other_id), "role": "L2_INVESTIGATOR", "username": "other_inv"},
            conn_factory=lambda **_kw: ctx_case,
        )
    assert exc_own.value.status_code == 403

    # SAR statutory deadline anchored to alerts.created_at (12 days ago -> deadline is +18 days, not +30)
    detected = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
    now_utc = datetime(2026, 11, 13, 12, 0, 0, tzinfo=UTC)
    draft_id = uuid.uuid4()
    c_sar = AsyncMock()
    c_sar.fetchval = AsyncMock(side_effect=[detected, draft_id])
    ctx_sar = AsyncMock()
    ctx_sar.__aenter__.return_value = c_sar
    ctx_sar.__aexit__.return_value = None

    returned_id = await create_sar_draft_atomic(
        tenant_id=tenant_id,
        alert_uuid=uuid.uuid4(),
        case_uuid=None,
        user_uuid=owner_id,
        username="analyst1",
        draft_status="PENDING_MLRO_REVIEW",
        narrative="Structured cash deposits across multiple branches.",
        xml_payload="<SAR/>",
        now_utc=now_utc,
        statutory_deadline=now_utc + timedelta(days=30),
        xsd_ok=False,
        conn_factory=lambda **_kw: ctx_sar,
    )
    assert returned_id == draft_id
    insert_call_args = c_sar.fetchval.await_args_list[1].args
    assert detected in insert_call_args
    assert (detected + timedelta(days=30)) in insert_call_args
