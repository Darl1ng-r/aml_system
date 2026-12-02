"""
Section 2: Authorization Hardening Test Suite
=============================================
Verifies all 9 enterprise authorization controls:
  1. API Scope Validation & M2M API Key Governance
  2. RBAC & Permission Inheritance Parity (MLRO/AUDITOR, QA_REVIEWER, MLRO-only Freeze/Unfreeze)
  3. Vertical Privilege Escalation Prevention (L1 case close, CLOSED evidence delete, AUDITOR jobs, self/peer role edits)
  4. Horizontal Privilege Escalation & Ownership Validation (jobs, evidence, cases, alerts, SAR drafts, broadcast notifications)
  5. ABAC Policy Engine (pinned auth_time step-up 403 codes, ethical-wall self/VIP shielding, strict FinCEN Four-Eyes SoD)
  6. Admin HTML Route Guards (role checks & live revocation enforcement)
  7. Tenant Isolation (GLOBAL_AUDITOR cross-tenant query vs tenant-scoped AUDITOR block)
"""

from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException

from main import app
from services.abac import enforce_ethical_wall, enforce_step_up_auth
from services.api_keys import validate_api_key_scopes
from services.auth import (
    ALLOWED_M2M_SCOPES,
    PermissionChecker,
    RoleChecker,
    ScopeChecker,
    create_access_token,
    expand_allowed_roles,
)

TENANT_A = "11111111-1111-1111-1111-111111111111"
TENANT_B = "22222222-2222-2222-2222-222222222222"
USER_A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
USER_B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
MLRO_ID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
ADMIN_ID = "dddddddd-dddd-dddd-dddd-dddddddddddd"
SUPER_ID = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"


def _async_client(**kwargs) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
        **kwargs,
    )


def _make_token(
    *,
    user_id: str = USER_A,
    role: str = "L1_ANALYST",
    tenant_id: str = TENANT_A,
    username: str = "analyst_a",
    auth_time: int | None = None,
    mfa_verified: bool = False,
) -> str:
    return create_access_token(
        {
            "sub": user_id,
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": 1,
            "auth_time": auth_time if auth_time is not None else int(time.time()),
            "mfa_verified": mfa_verified,
        }
    )


def _fake_conn_factory(conn: AsyncMock):
    @asynccontextmanager
    async def _ctx(*args, **kwargs):
        yield conn

    return _ctx


# ── 1. API Scope Validation & M2M Governance ───────────────────────────────────


def test_api_key_scope_allowlist_rejects_wildcards_and_privileged_scopes():
    assert validate_api_key_scopes(["transactions:ingest", "alerts:read"]) == [
        "transactions:ingest",
        "alerts:read",
    ]
    for bad in ([], ["*"], ["users:*"], ["sar:submit"], ["accounts:freeze"], ["transactions:*"]):
        with pytest.raises(ValueError):
            validate_api_key_scopes(bad)


def test_permission_checker_enforces_per_key_scopes_for_m2m():
    checker_ingest = PermissionChecker("transactions:ingest")
    checker_alerts = PermissionChecker("alerts:read")

    m2m_identity = {
        "id": str(uuid.uuid4()),
        "tenant_id": TENANT_A,
        "role": "API_CONSUMER",
        "scopes": ["transactions:ingest"],
        "is_m2m": True,
    }
    assert checker_ingest(current_user=m2m_identity) == m2m_identity
    with pytest.raises(HTTPException) as exc:
        checker_alerts(current_user=m2m_identity)
    assert exc.value.status_code == 403


def test_role_checker_rejects_m2m_api_key_on_human_endpoints():
    checker = RoleChecker(["ADMIN"])
    m2m_identity = {
        "id": str(uuid.uuid4()),
        "tenant_id": TENANT_A,
        "role": "ADMIN",  # Even if role were somehow elevated, is_m2m must block
        "scopes": sorted(ALLOWED_M2M_SCOPES),
        "is_m2m": True,
    }
    with pytest.raises(HTTPException) as exc:
        checker(current_user=m2m_identity)
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_scope_checker_validates_x_api_key_and_rejects_ungranted_scope():
    checker = ScopeChecker("alerts:read", fallback_roles=["L1_ANALYST"])
    fake_req = MagicMock()
    fake_req.headers = {"x-api-key": "aml_live_abcd1234_secretvalue"}

    with patch(
        "services.api_keys.verify_api_key",
        new=AsyncMock(
            return_value={
                "id": str(uuid.uuid4()),
                "tenant_id": TENANT_A,
                "role": "API_CONSUMER",
                "scopes": ["transactions:ingest"],
                "is_m2m": True,
            }
        ),
    ):
        with pytest.raises(HTTPException) as exc:
            await checker(request=fake_req, bearer_token=None)
        assert exc.value.status_code == 403

    with patch(
        "services.api_keys.verify_api_key",
        new=AsyncMock(
            return_value={
                "id": str(uuid.uuid4()),
                "tenant_id": TENANT_A,
                "role": "API_CONSUMER",
                "scopes": ["alerts:read"],
                "is_m2m": True,
            }
        ),
    ):
        ident = await checker(request=fake_req, bearer_token=None)
        assert ident["is_m2m"] is True
        assert ident["tenant_id"] == TENANT_A


@pytest.mark.asyncio
async def test_scope_checker_rejects_invalid_or_revoked_api_key_with_401():
    checker = ScopeChecker("transactions:ingest")
    fake_req = MagicMock()
    fake_req.headers = {"x-api-key": "aml_live_revoked_key"}

    with patch("services.api_keys.verify_api_key", new=AsyncMock(return_value=None)):
        with pytest.raises(HTTPException) as exc:
            await checker(request=fake_req, bearer_token=None)
        assert exc.value.status_code == 401


@pytest.mark.asyncio
async def test_api_key_creation_endpoint_blocks_m2m_and_wildcards():
    async with _async_client() as client:
        # 1. API-key-to-API-key creation is rejected (no JWT / M2M key rejected)
        resp_m2m = await client.post(
            "/api/v1/api-keys",
            headers={"X-API-Key": "aml_live_aaaa1111_bbbb2222"},
            json={"name": "nested-key", "scopes": ["transactions:ingest"]},
        )
        assert resp_m2m.status_code in (401, 403)

        # 2. Wildcard scope rejected with 422 even for valid ADMIN
        admin_tok = _make_token(user_id=ADMIN_ID, role="ADMIN", username="admin_user")
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            resp_wild = await client.post(
                "/api/v1/api-keys",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"name": "overprivileged", "scopes": ["*"]},
            )
        assert resp_wild.status_code == 422


# ── 2. Unified RBAC & Permission Inheritance Parity ────────────────────────────


def test_permission_inheritance_mlro_auditor_qa_and_account_freeze_parity():
    # MLRO must inherit AUDITOR read-only access
    assert "MLRO" in expand_allowed_roles(["AUDITOR"])

    # Account freeze & unfreeze strictly restricted to MLRO and SUPER_ADMIN (IT ADMIN excluded!)
    freeze_chk = PermissionChecker("accounts:freeze")
    unfreeze_chk = PermissionChecker("accounts:unfreeze")

    for allowed_role in ("MLRO", "SUPER_ADMIN"):
        user = {"id": MLRO_ID, "role": allowed_role, "tenant_id": TENANT_A}
        assert freeze_chk(current_user=user) == user
        assert unfreeze_chk(current_user=user) == user

    for denied_role in ("ADMIN", "TENANT_ADMIN", "L2_INVESTIGATOR", "L1_ANALYST", "AUDITOR", "QA_REVIEWER"):
        user = {"id": ADMIN_ID, "role": denied_role, "tenant_id": TENANT_A}
        with pytest.raises(HTTPException) as e1:
            freeze_chk(current_user=user)
        assert e1.value.status_code == 403
        with pytest.raises(HTTPException) as e2:
            unfreeze_chk(current_user=user)
        assert e2.value.status_code == 403

    # QA_REVIEWER has read access to alerts & cases, NOT write access
    assert PermissionChecker("alerts:read")(current_user={"id": USER_A, "role": "QA_REVIEWER", "tenant_id": TENANT_A})
    assert PermissionChecker("cases:read")(current_user={"id": USER_A, "role": "QA_REVIEWER", "tenant_id": TENANT_A})
    with pytest.raises(HTTPException) as e_qa:
        RoleChecker(["ANALYST"])(current_user={"id": USER_A, "role": "QA_REVIEWER", "tenant_id": TENANT_A})
    assert e_qa.value.status_code == 403


@pytest.mark.asyncio
async def test_super_admin_unfreezing_mlro_freeze_notifies_mlro():
    from repositories.account_repo import unfreeze_account_atomic

    acc_uuid = uuid.uuid4()
    conn = AsyncMock()
    conn.fetchrow = AsyncMock(
        side_effect=[
            {"id": acc_uuid, "status": "FROZEN"},
            {"actor_id": MLRO_ID, "actor_username": "chief_mlro", "actor_role": "MLRO"},
        ]
    )
    tx_cm = MagicMock()
    tx_cm.__aenter__ = AsyncMock(return_value=None)
    tx_cm.__aexit__ = AsyncMock(return_value=False)
    conn.transaction = MagicMock(return_value=tx_cm)
    conn.execute = AsyncMock()

    with (
        patch("services.notifications.create_notification", new=AsyncMock()) as mock_notify,
        patch("repositories.account_repo.record_audit_event_tx", new=AsyncMock()),
    ):
        res = await unfreeze_account_atomic(
            acc_uuid=acc_uuid,
            tenant_id=TENANT_A,
            current_user={"id": SUPER_ID, "username": "root_admin", "role": "SUPER_ADMIN"},
            conn_factory=_fake_conn_factory(conn),
        )
        assert res["status"] == "ACTIVE"
        mock_notify.assert_awaited_once()
        kwargs = mock_notify.call_args.kwargs
        assert kwargs["recipient_role"] == "MLRO"
        assert kwargs["category"] == "SUPER_ADMIN_UNFREEZE_OVERRIDE"
        assert kwargs["severity"] == "CRITICAL"


# ── 3. Vertical Privilege Escalation Prevention ────────────────────────────────


@pytest.mark.asyncio
async def test_l1_analyst_blocked_from_closing_case_via_patch():
    from repositories.case_repo import update_case_atomic

    tok = _make_token(user_id=USER_A, role="L1_ANALYST", username="tier1")
    async with _async_client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            # 1. Schema layer blocks status=CLOSED at HTTP boundary
            resp = await client.patch(
                f"/api/v1/cases/{uuid.uuid4()}",
                headers={"Authorization": f"Bearer {tok}"},
                json={"status": "CLOSED"},
            )
    assert resp.status_code in (403, 422)

    # 2. Defense-in-depth repo layer blocks L1_ANALYST from closing OR editing another officer's case
    case_id = uuid.uuid4()
    conn = AsyncMock()
    conn.fetchrow = AsyncMock(
        return_value={
            "id": case_id,
            "status": "INVESTIGATING",
            "assigned_to": uuid.UUID(USER_B),
            "subject_account_id": None,
            "created_at": datetime.now(UTC),
            "updated_at": datetime.now(UTC),
        }
    )
    payload_close = MagicMock(status="CLOSED", assigned_to=None)
    with pytest.raises(HTTPException) as exc_close:
        await update_case_atomic(
            case_uuid=case_id,
            tenant_id=TENANT_A,
            payload=payload_close,
            request=None,
            build_updates_fn=lambda p: ([], [], 1),
            current_user={"id": USER_A, "role": "L1_ANALYST", "username": "tier1"},
            conn_factory=_fake_conn_factory(conn),
        )
    assert exc_close.value.status_code == 403

    # 3. IT ADMIN is also excluded from compliance ownership override on another investigator's case
    payload_edit = MagicMock(status="PENDING_SAR", assigned_to=None)
    with pytest.raises(HTTPException) as exc_admin:
        await update_case_atomic(
            case_uuid=case_id,
            tenant_id=TENANT_A,
            payload=payload_edit,
            request=None,
            build_updates_fn=lambda p: ([], [], 1),
            current_user={"id": ADMIN_ID, "role": "ADMIN", "username": "it_admin"},
            conn_factory=_fake_conn_factory(conn),
        )
    assert exc_admin.value.status_code == 403


@pytest.mark.asyncio
async def test_evidence_delete_blocks_closed_case_and_non_uploader():
    from repositories.case_repo import delete_case_evidence_atomic

    case_id = uuid.uuid4()
    ev_id = uuid.uuid4()

    # 1. Closed case blocks deletion even for MLRO
    conn_closed = AsyncMock()
    conn_closed.fetchval = AsyncMock(return_value="CLOSED")
    with (
        patch("repositories.case_repo.resolve_case_uuid_tx", new=AsyncMock(return_value=case_id)),
        pytest.raises(HTTPException) as exc_closed,
    ):
        await delete_case_evidence_atomic(
            raw_uuid=case_id,
            ev_uuid=ev_id,
            tenant_id=TENANT_A,
            evidence_storage_dir="/tmp",
            current_user={"id": MLRO_ID, "role": "MLRO", "username": "mlro"},
            conn_factory=_fake_conn_factory(conn_closed),
        )
    assert exc_closed.value.status_code == 400

    # 2. Open case blocks non-uploader L2_INVESTIGATOR AND blocks IT ADMIN (no compliance override!)
    for role, uid in (("L2_INVESTIGATOR", USER_B), ("ADMIN", ADMIN_ID)):
        conn_open = AsyncMock()
        conn_open.fetchval = AsyncMock(return_value="INVESTIGATING")
        conn_open.fetchrow = AsyncMock(
            return_value={
                "storage_key": "local/doc.pdf",
                "filename": "doc.pdf",
                "storage_backend": "local",
                "uploaded_by": USER_A,
            }
        )
        with (
            patch("repositories.case_repo.resolve_case_uuid_tx", new=AsyncMock(return_value=case_id)),
            pytest.raises(HTTPException) as exc_own,
        ):
            await delete_case_evidence_atomic(
                raw_uuid=case_id,
                ev_uuid=ev_id,
                tenant_id=TENANT_A,
                evidence_storage_dir="/tmp",
                current_user={"id": uid, "role": role, "username": "other_user"},
                conn_factory=_fake_conn_factory(conn_open),
            )
        assert exc_own.value.status_code == 403


@pytest.mark.asyncio
async def test_auditor_blocked_from_enqueuing_email_or_backtest_jobs():
    aud_tok = _make_token(user_id=USER_A, role="AUDITOR", username="readonly_auditor")
    async with _async_client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            r_email = await client.post(
                "/api/v1/jobs",
                headers={"Authorization": f"Bearer {aud_tok}"},
                json={"job_type": "EMAIL_NOTIFICATION", "payload": {"recipient": "victim@example.com", "subject": "hi"}},
            )
            r_backtest = await client.post(
                "/api/v1/jobs",
                headers={"Authorization": f"Bearer {aud_tok}"},
                json={"job_type": "RULE_BACKTEST_ANALYTICS", "payload": {"rule_id": "STRUCTURING", "lookback_days": 30}},
            )
    assert r_email.status_code == 403
    assert r_backtest.status_code == 403


@pytest.mark.asyncio
async def test_admin_blocked_from_self_role_change_and_peer_admin_edit():
    admin_tok = _make_token(user_id=ADMIN_ID, role="ADMIN", username="admin1")
    async with _async_client() as client:
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            # Self-role change blocked
            r_self = await client.patch(
                f"/api/v1/auth/users/{ADMIN_ID}/role",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"role": "MLRO"},
            )
            assert r_self.status_code == 403

            # Assigning GLOBAL_AUDITOR blocked for non-SUPER_ADMIN
            r_ga = await client.patch(
                f"/api/v1/auth/users/{USER_A}/role",
                headers={"Authorization": f"Bearer {admin_tok}"},
                json={"role": "GLOBAL_AUDITOR"},
            )
            assert r_ga.status_code == 403

            # Modifying a peer TENANT_ADMIN blocked for ADMIN
            peer_conn = AsyncMock()
            peer_conn.fetchrow = AsyncMock(
                return_value={"username": "peer_admin", "role": "TENANT_ADMIN", "tenant_id": TENANT_A}
            )
            with patch("repositories.auth_repo._write_factory", return_value=_fake_conn_factory(peer_conn)):
                r_peer = await client.patch(
                    f"/api/v1/auth/users/{USER_B}/role",
                    headers={"Authorization": f"Bearer {admin_tok}"},
                    json={"role": "L1_ANALYST"},
                )
            assert r_peer.status_code == 403


# ── 4. Horizontal Escalation & Ownership Validation ────────────────────────────


@pytest.mark.asyncio
async def test_jobs_ownership_blocks_cross_user_s3_download():
    analyst_tok = _make_token(user_id=USER_B, role="L2_INVESTIGATOR", username="analyst_b")
    admin_tok = _make_token(user_id=ADMIN_ID, role="ADMIN", username="it_admin")
    mlro_tok = _make_token(user_id=MLRO_ID, role="MLRO", username="deputy_mlro")
    job_id = str(uuid.uuid4())
    mlro_job = {
        "job_id": job_id,
        "job_type": "EXAMINER_PACKET_ZIP",
        "status": "COMPLETED",
        "requested_by": "chief_mlro",
        "artifact_storage_key": "s3://bucket/secret-examiner.zip",
        "artifact_filename": "secret-examiner.zip",
    }

    async with _async_client() as client:
        with (
            patch("services.auth._verify_token_version", new=AsyncMock()),
            patch("routers.jobs.get_async_job_repo", new=AsyncMock(return_value=mlro_job)),
        ):
            resp = await client.get(f"/api/v1/jobs/{job_id}", headers={"Authorization": f"Bearer {analyst_tok}"})
            assert resp.status_code == 403

            # IT ADMIN is also blocked from downloading another user's compliance export
            resp_admin = await client.get(f"/api/v1/jobs/{job_id}", headers={"Authorization": f"Bearer {admin_tok}"})
            assert resp_admin.status_code == 403

            # MLRO supervisory access succeeds
            resp_mlro = await client.get(f"/api/v1/jobs/{job_id}", headers={"Authorization": f"Bearer {mlro_tok}"})
            assert resp_mlro.status_code == 200


@pytest.mark.asyncio
async def test_sar_draft_update_enforces_author_ownership_and_excludes_it_admin():
    from repositories.fincen_repo import update_sar_draft_atomic

    draft_id = uuid.uuid4()
    now = datetime.now(UTC)
    draft_row = {
        "id": draft_id,
        "status": "DRAFT",
        "drafted_by": USER_A,
        "created_at": now,
        "updated_at": now,
    }

    for role, uid in (("L2_INVESTIGATOR", USER_B), ("ADMIN", ADMIN_ID)):
        conn = AsyncMock()
        conn.fetchrow = AsyncMock(return_value=draft_row)
        with pytest.raises(HTTPException) as exc:
            await update_sar_draft_atomic(
                draft_uuid=draft_id,
                tenant_id=TENANT_A,
                narrative="Tampered narrative text",
                xml_payload=None,
                requested_status=None,
                request=None,
                current_user={"id": uid, "role": role, "username": "other"},
                conn_factory=_fake_conn_factory(conn),
            )
        assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_alert_resolution_blocks_other_assignee_and_it_admin():
    from repositories.alert_repo import execute_alert_resolution_atomic

    alert_id = str(uuid.uuid4())
    alert_row = {
        "id": uuid.UUID(alert_id),
        "transaction_id": uuid.uuid4(),
        "rule_name": "STRUCTURING",
        "threat_level": "HIGH",
        "ai_risk_score": 0.91,
        "status": "IN_REVIEW",
        "assigned_officer_id": uuid.UUID(USER_A),
        "amount": 9500,
        "currency": "USD",
        "timestamp": datetime.now(UTC),
        "sender_account_id": None,
        "receiver_account_id": None,
    }
    for role, uid in (("ANALYST", USER_B), ("ADMIN", ADMIN_ID)):
        conn = AsyncMock()
        conn.fetchrow = AsyncMock(return_value=alert_row)
        with pytest.raises(HTTPException) as exc:
            await execute_alert_resolution_atomic(
                alert_id=alert_id,
                action="CLOSE_FALSE_POSITIVE",
                justification="Trying to dismiss peer alert",
                sar_xml_generate=False,
                target_status="CLOSED_FALSE_POSITIVE",
                current_user={"id": uid, "role": role, "username": "intruder"},
                tenant_id=TENANT_A,
                conn_factory=_fake_conn_factory(conn),
            )
        assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_broadcast_notification_read_tracks_per_user_without_mutating_shared_row():
    from repositories.ops_repo import mark_notification_read_repo

    nid = uuid.uuid4()
    conn = AsyncMock()
    conn.fetchrow = AsyncMock(return_value={"id": nid, "recipient_user_id": None})
    conn.execute = AsyncMock()
    conn.fetchval = AsyncMock()

    res = await mark_notification_read_repo(
        nid=nid,
        tenant_id=TENANT_A,
        user_uuid=uuid.UUID(USER_A),
        user_role="L1_ANALYST",
        conn_factory=_fake_conn_factory(conn),
    )
    assert res == nid
    # Must insert into notification_reads rather than UPDATE notifications SET is_read = TRUE
    conn.execute.assert_awaited_once()
    assert "notification_reads" in conn.execute.call_args.args[0]
    conn.fetchval.assert_not_awaited()


# ── 5. ABAC Policy Engine (Step-Up, Ethical-Wall, Strict Four-Eyes SoD) ───────


@pytest.mark.asyncio
async def test_step_up_auth_returns_distinct_403_codes_and_blocks_stale_auth_time():
    stale_user = {
        "id": MLRO_ID,
        "role": "MLRO",
        "tenant_id": TENANT_A,
        "auth_time": int(time.time()) - 3600,  # 60 minutes stale
        "mfa_verified": True,
        "is_m2m": False,
    }
    with pytest.raises(HTTPException) as exc_stale:
        await enforce_step_up_auth(stale_user, max_age_minutes=15)
    assert exc_stale.value.status_code == 403
    assert exc_stale.value.detail["code"] == "STEP_UP_AUTH_REQUIRED"

    fresh_unverified = {
        "id": MLRO_ID,
        "role": "MLRO",
        "tenant_id": TENANT_A,
        "auth_time": int(time.time()),
        "mfa_verified": False,
        "is_m2m": False,
    }
    with patch("services.abac._lookup_user_mfa_enrolled", new=AsyncMock(return_value=False)):
        with pytest.raises(HTTPException) as exc_enroll:
            await enforce_step_up_auth(fresh_unverified, require_mfa=True)
        assert exc_enroll.value.status_code == 403
        assert exc_enroll.value.detail["code"] == "MFA_ENROLLMENT_REQUIRED"

    with patch("services.abac._lookup_user_mfa_enrolled", new=AsyncMock(return_value=True)):
        with pytest.raises(HTTPException) as exc_mfa:
            await enforce_step_up_auth(fresh_unverified, require_mfa=True)
        assert exc_mfa.value.status_code == 403
        assert exc_mfa.value.detail["code"] == "STEP_UP_AUTH_REQUIRED"


@pytest.mark.asyncio
async def test_ethical_wall_blocks_self_account_and_restricted_vip():
    own_acc = uuid.uuid4()
    vip_acc = uuid.uuid4()

    # 1. Self-dealing blocked even for MLRO
    conn_self = AsyncMock()
    conn_self.fetchrow = AsyncMock(return_value={"linked_account_id": own_acc})
    with pytest.raises(HTTPException) as exc_self:
        await enforce_ethical_wall(
            conn_self,
            {"id": MLRO_ID, "role": "MLRO", "tenant_id": TENANT_A},
            [own_acc],
        )
    assert exc_self.value.status_code == 403
    assert exc_self.value.detail["code"] == "ETHICAL_WALL_SELF_ACCOUNT"

    # 2. RESTRICTED_VIP blocked for L2_INVESTIGATOR, allowed for MLRO
    conn_vip = AsyncMock()
    conn_vip.fetchrow = AsyncMock(return_value={"linked_account_id": None})
    conn_vip.fetch = AsyncMock(return_value=[{"id": vip_acc, "sensitivity_tier": "RESTRICTED_VIP"}])
    with pytest.raises(HTTPException) as exc_vip:
        await enforce_ethical_wall(
            conn_vip,
            {"id": USER_A, "role": "L2_INVESTIGATOR", "tenant_id": TENANT_A},
            [vip_acc],
        )
    assert exc_vip.value.status_code == 403
    assert exc_vip.value.detail["code"] == "ETHICAL_WALL_RESTRICTED_ENTITY"

    # MLRO passes VIP check
    await enforce_ethical_wall(
        conn_vip,
        {"id": MLRO_ID, "role": "MLRO", "tenant_id": TENANT_A},
        [vip_acc],
    )


@pytest.mark.asyncio
async def test_fincen_sar_strict_four_eyes_blocks_super_admin_self_approval():
    from repositories.fincen_repo import review_sar_draft_atomic

    draft_id = uuid.uuid4()
    conn = AsyncMock()
    conn.fetchrow = AsyncMock(
        return_value={
            "id": draft_id,
            "status": "PENDING_MLRO_REVIEW",
            "drafted_by": SUPER_ID,
        }
    )

    with pytest.raises(HTTPException) as exc:
        await review_sar_draft_atomic(
            draft_uuid=draft_id,
            tenant_id=TENANT_A,
            action="APPROVE",
            rejection_reason=None,
            break_glass_reason="Even with a long reason, ALLOW_SAR_BREAK_GLASS defaults to False!",
            current_user={"id": SUPER_ID, "role": "SUPER_ADMIN", "username": "root"},
            conn_factory=_fake_conn_factory(conn),
        )
    assert exc.value.status_code == 403
    assert "Segregation of Duties" in exc.value.detail


# ── 6. Admin HTML Route Guards (Role + Revocation) ─────────────────────────────


@pytest.mark.asyncio
async def test_admin_html_routes_enforce_role_and_token_revocation():
    l1_tok = _make_token(user_id=USER_A, role="L1_ANALYST", username="l1")
    admin_tok = _make_token(user_id=ADMIN_ID, role="ADMIN", username="admin")

    async with _async_client(follow_redirects=False) as client:
        # 1. L1_ANALYST gets 403 on admin HTML pages
        with patch("services.auth._verify_token_version", new=AsyncMock()):
            for path in ("/admin/users", "/admin/health", "/admin/rules", "/sar/queue", "/audit/logs"):
                resp = await client.get(path, cookies={"access_token": l1_tok})
                assert resp.status_code == 403, f"Expected 403 for L1_ANALYST on {path}, got {resp.status_code}"

        # 2. Revoked ADMIN JWT cookie is redirected (303 -> /login) immediately
        with patch(
            "services.auth._verify_token_version",
            new=AsyncMock(side_effect=HTTPException(status_code=401, detail="Token revoked")),
        ):
            resp_rev = await client.get("/admin/users", cookies={"access_token": admin_tok})
            assert resp_rev.status_code == 303
            assert resp_rev.headers["location"] == "/login"


# ── 7. Tenant Isolation (GLOBAL_AUDITOR vs AUDITOR on /audit/logs) ─────────────


@pytest.mark.asyncio
async def test_audit_logs_tenant_query_param_global_auditor_vs_tenant_auditor():
    aud_tok = _make_token(user_id=USER_A, role="AUDITOR", tenant_id=TENANT_A, username="aud_a")
    ga_tok = _make_token(user_id=USER_B, role="GLOBAL_AUDITOR", tenant_id=TENANT_A, username="global_aud")

    async with _async_client() as client:
        with (
            patch("services.auth._verify_token_version", new=AsyncMock()),
            patch("routers.audit.list_audit_logs_repo", new=AsyncMock(return_value=(0, []))) as mock_repo,
        ):
            # Standard tenant AUDITOR requesting TENANT_B -> 403 Forbidden
            r_denied = await client.get(
                f"/api/v1/audit/logs?tenant_id={TENANT_B}",
                headers={"Authorization": f"Bearer {aud_tok}"},
            )
            assert r_denied.status_code == 403

            # GLOBAL_AUDITOR requesting TENANT_B -> 200 OK scoped to TENANT_B
            r_ok = await client.get(
                f"/api/v1/audit/logs?tenant_id={TENANT_B}",
                headers={"Authorization": f"Bearer {ga_tok}"},
            )
            assert r_ok.status_code == 200
            assert mock_repo.call_args.kwargs["tenant_id"] == TENANT_B
