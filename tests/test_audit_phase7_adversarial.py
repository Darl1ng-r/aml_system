"""
Phase 7 Full-Stack Adversarial Audit Verification Suite
=======================================================
Targeted negative security, workflow, API contract, DB integrity, and
encryption/hygiene tests empirically proving each CRITICAL/HIGH finding
discovered during the 7-phase full-stack audit.

Every test asserts the EXPECTED SECURE / CORRECT behavior and is marked
`@pytest.mark.xfail(strict=True, ...)` so:
  - `XFAIL` empirically proves the defect reproduces live today.
  - `XPASS` (fail) would fire immediately if a claim were a false positive.
  - As each finding is remediated, remove its `xfail` marker so it becomes a
    permanent regression guard.
"""

from __future__ import annotations

import inspect
import uuid
from datetime import UTC, date, datetime, timedelta
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from database.postgres import get_async_db_conn
from main import app
from services.auth import create_access_token

DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"


def _make_token(
    *,
    role: str = "ADMIN",
    tenant_id: str = DEFAULT_TENANT,
    username: str = "audit_actor",
    user_id: str | None = None,
    mfa_verified: bool = True,
    auth_time_offset_seconds: int = 0,
) -> str:
    now = datetime.now(UTC)
    return create_access_token(
        {
            "sub": username,
            "id": user_id or str(uuid.uuid4()),
            "role": role,
            "tenant_id": tenant_id,
            "mfa_verified": mfa_verified,
            "auth_time": int(now.timestamp()) - auth_time_offset_seconds,
        },
        expires_delta=timedelta(hours=1),
    )


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


# ── 1. CRITICAL: Cross-Org Takeover via PATCH /enterprise/tenants/{id} ───────


@pytest.mark.xfail(strict=True, reason="AUDIT-CRIT-01: tenant ADMIN can reparent own tenant to foreign organization_id")
@pytest.mark.asyncio
async def test_audit_crit01_cross_org_takeover_via_tenant_patch():
    suffix = uuid.uuid4().hex[:8]
    super_tok = _make_token(role="SUPER_ADMIN", username="super_audit")
    super_hdrs = {"Authorization": f"Bearer {super_tok}", "X-CSRF-Protection": "1"}
    victim_org_id: str | None = None
    attacker_tid: str | None = None

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                # Create a victim organization and a separate attacker tenant
                r_org = await client.post(
                    "/api/v1/enterprise/organizations",
                    headers=super_hdrs,
                    json={"name": f"Victim Bank Group {suffix}", "country_code": "CH"},
                )
                assert r_org.status_code == 201, r_org.text
                victim_org_id = r_org.json()["id"]

                r_ten = await client.post(
                    "/api/v1/enterprise/tenants",
                    headers=super_hdrs,
                    json={"name": f"Attacker Tenant {suffix}", "data_region": "us-east-1"},
                )
                assert r_ten.status_code == 201, r_ten.text
                attacker_tid = r_ten.json()["id"]

                attacker_tok = _make_token(role="ADMIN", tenant_id=attacker_tid, username="attacker_admin")
                attacker_hdrs = {"Authorization": f"Bearer {attacker_tok}", "X-CSRF-Protection": "1"}

                # Tenant ADMIN must be forbidden (403) from binding their tenant to a foreign organization_id
                r_patch = await client.patch(
                    f"/api/v1/enterprise/tenants/{attacker_tid}",
                    headers=attacker_hdrs,
                    json={"organization_id": victim_org_id},
                )
                assert r_patch.status_code == 403
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            if attacker_tid:
                await conn.execute("DELETE FROM tenants WHERE id = $1::uuid;", attacker_tid)
            if victim_org_id:
                await conn.execute("DELETE FROM organizations WHERE id = $1::uuid;", victim_org_id)


# ── 2. CRITICAL: FinCEN Missing-XML Rollback TypeError Deadlock ──────────────


@pytest.mark.xfail(strict=True, reason="AUDIT-CRIT-02: routers/fincen.py:362 passes unsupported draft_id= kwarg")
def test_audit_crit02_fincen_missing_xml_rollback_accepts_draft_id():
    from repositories.fincen_repo import mark_alert_filing_failed_repo

    sig = inspect.signature(mark_alert_filing_failed_repo)
    assert "draft_id" in sig.parameters


# ── 3. CRITICAL: CIP_PENDING Identity Verification Bypass via EDD Workflow ───


@pytest.mark.xfail(strict=True, reason="AUDIT-CRIT-03: create_edd_request overwrites CIP_PENDING -> EDD_REQUIRED, bypassing CIP guard")
@pytest.mark.asyncio
async def test_audit_crit03_cip_pending_bypass_via_edd_workflow():
    from fastapi import HTTPException

    from repositories.account_repo import create_edd_request_atomic, decide_edd_request_atomic

    acc_id = uuid.uuid4()
    edd_id: str | None = None
    analyst_a = {"id": str(uuid.uuid4()), "username": "analyst_a", "role": "ANALYST"}
    mlro_b = {"id": str(uuid.uuid4()), "username": "mlro_b", "role": "MLRO"}

    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        await conn.execute(
            """
            INSERT INTO accounts (id, tenant_id, account_number, owner_name, status, risk_score)
            VALUES ($1, $2::uuid, $3, 'Unverified CIP Subject', 'CIP_PENDING', 0.45);
            """,
            acc_id,
            DEFAULT_TENANT,
            f"CIP-{uuid.uuid4().hex[:10].upper()}",
        )

    try:
        edd = await create_edd_request_atomic(
            acc_uuid=acc_id,
            case_uuid=None,
            tenant_id=DEFAULT_TENANT,
            trigger_reason="Audit CIP bypass test",
            source_of_wealth="Salary",
            source_of_funds="Payroll",
            current_user=analyst_a,
            conn_factory=get_async_db_conn,
        )
        edd_id = edd["edd_id"]

        # Approving EDD for an unverified CIP_PENDING account must be blocked with 409 Conflict
        with pytest.raises(HTTPException) as exc_info:
            await decide_edd_request_atomic(
                edd_uuid=uuid.UUID(edd_id),
                tenant_id=DEFAULT_TENANT,
                decision="APPROVED",
                notes="Attempted activation without CIP",
                current_user=mlro_b,
                conn_factory=get_async_db_conn,
            )
        assert exc_info.value.status_code == 409
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            if edd_id:
                await conn.execute("DELETE FROM edd_requests WHERE id = $1::uuid;", edd_id)
            await conn.execute("DELETE FROM accounts WHERE id = $1;", acc_id)


# ── 4. CRITICAL: Post-Commit ValueError Crash in generate_sar_xml (16 cols) ──


@pytest.mark.xfail(strict=True, reason="AUDIT-CRIT-04: execute_alert_resolution_atomic returns 16 cols; generate_sar_xml unpacks 11/13")
def test_audit_crit04_alert_action_close_sar_xml_unpack_handles_16_columns():
    from routers.alerts import generate_sar_xml

    # Exact 16-column tuple returned by repositories/alert_repo.py:271-278
    sixteen_col_record = (
        str(uuid.uuid4()),  # a.id
        str(uuid.uuid4()),  # a.transaction_id
        "STRUCTURING",      # a.rule_name
        "HIGH",             # a.threat_level
        0.91,               # a.ai_risk_score
        "OPEN",             # a.status
        None,               # a.assigned_officer_id
        9800.00,            # t.amount
        "USD",              # t.currency
        datetime.now(UTC),  # t.timestamp
        str(uuid.uuid4()),  # t.sender_account_id
        str(uuid.uuid4()),  # t.receiver_account_id
        "ACC-SEND-001",     # s.account_number
        "Sender Name",      # s.owner_name
        "ACC-RECV-002",     # r.account_number
        "Receiver Name",    # r.owner_name
    )
    xml_out = generate_sar_xml(sixteen_col_record, "Verified structuring activity")
    assert "<SuspiciousActivityReport>" in xml_out


# ── 5. HIGH: Tenant ADMIN Can Mutate Cluster-Wide IP Blocklist ───────────────


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-01: /api/v1/security/ip-blocklist allows single-tenant ADMIN to ban IPs globally")
@pytest.mark.asyncio
async def test_audit_high01_tenant_admin_cannot_ban_global_ip_blocklist():
    from services.threat_protection import unban_ip

    test_ip = "203.0.113.77"
    admin_tok = _make_token(role="ADMIN", username="tenant_admin_a")
    hdrs = {"Authorization": f"Bearer {admin_tok}", "X-CSRF-Protection": "1"}

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                r = await client.post(
                    "/api/v1/security/ip-blocklist",
                    headers=hdrs,
                    json={"ip": test_ip, "reason": "cross-tenant DoS test", "ttl_seconds": 60},
                )
                assert r.status_code == 403
    finally:
        await unban_ip(test_ip)


# ── 6. HIGH: IT ADMIN Separation-of-Duties Bypass on Account Freeze Saga ─────


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-02: /api/v1/architecture/sagas/account-freeze permits IT ADMIN without accounts:freeze")
@pytest.mark.asyncio
async def test_audit_high02_it_admin_cannot_run_account_freeze_saga():
    admin_tok = _make_token(role="ADMIN", username="it_admin")
    hdrs = {"Authorization": f"Bearer {admin_tok}", "X-CSRF-Protection": "1"}
    created_saga_id: str | None = None

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                r = await client.post(
                    "/api/v1/architecture/sagas/account-freeze",
                    headers=hdrs,
                    json={"account_id": f"ACC-SOD-{uuid.uuid4().hex[:6]}", "reason": "IT admin SoD probe"},
                )
                if r.status_code == 200:
                    created_saga_id = r.json().get("saga_id")
                assert r.status_code == 403
    finally:
        if created_saga_id:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM saga_executions WHERE id = $1::uuid;", created_saga_id)


# ── 7. HIGH: Step-Up MFA Bypass via POST /api/v1/auth/password/change ────────


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-03: /auth/password/change resets auth_time=NOW while preserving mfa_verified=True without step-up MFA")
@pytest.mark.asyncio
async def test_audit_high03_password_change_requires_fresh_step_up_when_mfa_enabled():
    # Stale session (auth_time 1 hour ago, beyond 15-min step-up window)
    stale_tok = _make_token(role="MLRO", username="mlro_stale", mfa_verified=True, auth_time_offset_seconds=3600)
    hdrs = {"Authorization": f"Bearer {stale_tok}", "X-CSRF-Protection": "1"}

    async with _client() as client:
        with (
            patch("services.auth._verify_token_version", new=AsyncMock()),
            patch("services.auth.check_breached_password", new=AsyncMock(return_value=False)),
            patch("routers.auth.change_user_password_atomic", new=AsyncMock(return_value=2)),
            patch("routers.auth.revoke_all_user_sessions_repo", new=AsyncMock()),
            patch("routers.auth.create_user_session_repo", new=AsyncMock(return_value=str(uuid.uuid4()))),
            patch("routers.auth._sync_token_version_redis", new=AsyncMock()),
            patch("routers.auth.log_audit_event", new=AsyncMock()),
        ):
            r = await client.post(
                "/api/v1/auth/password/change",
                headers=hdrs,
                json={
                    "current_password": "OldStrongPassword!2026",
                    "new_password": "NewStrongPassword!2026#",
                },
            )
            # Must reject stale session or not silently mint fresh step-up MFA token without re-verifying MFA
            assert r.status_code == 403


# ── 8. HIGH: TOTP Replay Key Mismatch & Plaintext Code in Redis Keyspace ─────


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-04: _verify_mfa_code_or_recovery uses raw {code} key instead of sha256(code)")
def test_audit_high04_totp_replay_keys_use_consistent_hashed_format():
    import pathlib

    src = (pathlib.Path(__file__).resolve().parent.parent / "routers/auth.py").read_text(encoding="utf-8")
    assert 'f"mfa:totp_consumed:{user_id}:{code}"' not in src


# ── 9. HIGH: Webhook Decryption Failure Fails Open with Empty HMAC Key ───────


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-05: dispatch_webhook_outbox_event falls back to secret_plain='' on decrypt error")
@pytest.mark.asyncio
async def test_audit_high05_webhook_decrypt_error_must_not_deliver_with_empty_secret():
    from services.webhooks import dispatch_webhook_outbox_event

    fake_hook = {
        "id": str(uuid.uuid4()),
        "url": "https://hooks.example.com/aml",
        "signing_secret_enc": "enc:v1:corrupted_ciphertext",
        "previous_secret_enc": None,
        "previous_secret_expires_at": None,
    }
    mock_deliver = AsyncMock(return_value=(True, 200, None))
    with (
        patch("services.webhooks._fetch_matching_webhooks", new=AsyncMock(return_value=[fake_hook])),
        patch("services.webhooks._is_webhook_event_already_delivered", new=AsyncMock(return_value=False)),
        patch("services.webhooks.decrypt_secret_with_aad", side_effect=ValueError("GCM tag mismatch")),
        patch("services.webhooks.deliver_single_webhook", mock_deliver),
    ):
        await dispatch_webhook_outbox_event(
            tenant_id=DEFAULT_TENANT,
            event_type="ALERT_CREATED",
            payload={"alert_id": str(uuid.uuid4())},
        )
        # Must fail closed — NEVER dispatch a compliance webhook signed with an empty HMAC key
        mock_deliver.assert_not_called()


# ── 10. VERIFIED DEFENSE: PIIMaskingMiddleware Masks /onboard/accounts/{id} ──


@pytest.mark.asyncio
async def test_audit_verified_onboarding_get_account_masked_by_middleware_for_auditor():
    """Positive guard: confirms PIIMaskingMiddleware masks owner_name & DOB for AUDITOR."""
    acc_id = uuid.uuid4()
    auditor_tok = _make_token(role="AUDITOR", username="ext_auditor")

    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        await conn.execute(
            """
            INSERT INTO accounts (id, tenant_id, account_number, owner_name, date_of_birth, status, risk_score)
            VALUES ($1, $2::uuid, $3, 'Jane Secret Doe', $4, 'ACTIVE', 0.10);
            """,
            acc_id,
            DEFAULT_TENANT,
            f"AUD-{uuid.uuid4().hex[:10].upper()}",
            date(1988, 4, 15),
        )

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                r = await client.get(
                    f"/api/v1/onboard/accounts/{acc_id}",
                    headers={"Authorization": f"Bearer {auditor_tok}"},
                )
                assert r.status_code == 200, r.text
                body = r.json()
                assert body.get("owner_name") != "Jane Secret Doe"
                assert body.get("date_of_birth") != "1988-04-15"
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            await conn.execute("DELETE FROM accounts WHERE id = $1;", acc_id)


# ── 10b. HIGH: Tenant ADMIN Self-Reactivation of SUPER_ADMIN-Suspended Tenant


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-06: tenant ADMIN can self-reactivate a SUPER_ADMIN-suspended tenant")
@pytest.mark.asyncio
async def test_audit_high06_tenant_admin_cannot_self_reactivate_suspended_tenant():
    suffix = uuid.uuid4().hex[:8]
    super_tok = _make_token(role="SUPER_ADMIN", username="super_suspender")
    super_hdrs = {"Authorization": f"Bearer {super_tok}", "X-CSRF-Protection": "1"}
    created_tid: str | None = None

    try:
        async with _client() as client:
            with patch("services.auth._verify_token_version", new=AsyncMock()):
                r_ten = await client.post(
                    "/api/v1/enterprise/tenants",
                    headers=super_hdrs,
                    json={"name": f"Suspended Corp {suffix}", "data_region": "us-east-1"},
                )
                assert r_ten.status_code == 201, r_ten.text
                created_tid = r_ten.json()["id"]

                r_susp = await client.post(
                    f"/api/v1/enterprise/tenants/{created_tid}/suspend",
                    headers=super_hdrs,
                    json={"reason": "Regulatory sanction hold"},
                )
                assert r_susp.status_code == 200, r_susp.text
                assert r_susp.json()["status"] == "SUSPENDED"

                tenant_admin_tok = _make_token(role="ADMIN", tenant_id=created_tid, username="rogue_tenant_admin")
                tenant_hdrs = {"Authorization": f"Bearer {tenant_admin_tok}", "X-CSRF-Protection": "1"}

                r_react = await client.post(
                    f"/api/v1/enterprise/tenants/{created_tid}/reactivate",
                    headers=tenant_hdrs,
                    json={"reason": "Self-reactivation bypass"},
                )
                assert r_react.status_code == 403
    finally:
        if created_tid:
            async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
                await conn.execute("DELETE FROM tenants WHERE id = $1::uuid;", created_tid)


# ── 11. HIGH: Unhandled HTTP 500 on Malformed SSO tenant_id & Screening HTML ─


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-07: malformed SSO tenant_id and HTML-only screening query return HTTP 500")
@pytest.mark.asyncio
async def test_audit_high07_malformed_inputs_return_4xx_not_500():
    tok = _make_token(role="ANALYST", username="api_tester")
    async with _client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            r_sso = await client.get(
                f"/api/v1/auth/sso/{uuid.uuid4()}/authorize",
                params={"tenant_id": "not-a-valid-uuid"},
            )
            assert r_sso.status_code in (400, 422), f"Expected 400/422, got {r_sso.status_code}"

            r_screen = await client.get(
                "/api/v1/screening/search",
                headers={"Authorization": f"Bearer {tok}"},
                params={"name": "<script></script>"},
            )
            assert r_screen.status_code in (400, 422), f"Expected 400/422, got {r_screen.status_code}"


# ── 12. HIGH: Log Scrubber Misses WebSocket Tickets, Splunk Auth & Vault Tokens


@pytest.mark.xfail(strict=True, reason="AUDIT-HIGH-08: mask_sensitive_text misses ?ticket=wst_, Splunk auth, and hvs. Vault tokens")
def test_audit_high08_log_scrubber_redacts_ws_tickets_splunk_and_vault_tokens():
    from observability.logging import mask_sensitive_text

    ws_line = "GET /ws/live-stream?ticket=wst_AbCdEfGhIjKlMnOpQrStUvWxYz HTTP/1.1"
    splunk_line = "Authorization: Splunk 9a8b7c6d-1234-5678-90ab-cdef12345678"
    vault_line = "X-Vault-Token: hvs.CAESIFakeVaultSecretToken987654321"

    assert "wst_AbCdEfGhIjKlMnOpQrStUvWxYz" not in mask_sensitive_text(ws_line)
    assert "9a8b7c6d-1234-5678-90ab-cdef12345678" not in mask_sensitive_text(splunk_line)
    assert "hvs.CAESIFakeVaultSecretToken987654321" not in mask_sensitive_text(vault_line)
