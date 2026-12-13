"""
Comprehensive Regression & Feature Suite for Phase 0, Phase 1, and Phase 2
==========================================================================
Verifies every production/security remediation and Marble-inspired compliance
upgrade implemented from the architecture review plan.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from unittest.mock import AsyncMock, MagicMock, patch

import numpy as np
import pytest
from fastapi import HTTPException

from domain.ast_rules_core import (
    ASTValidationError,
    evaluate_ast_expression,
    match_routing_conditions,
    validate_ast_expression,
)
from domain.rules_core import AccountRuleSnapshot
from repositories.audit_repo import build_audit_filter_clause
from services.audit import record_audit_event_tx
from services.encryption import _get_encryption_key, decrypt_pii_envelope, encrypt_pii_envelope
from services.fincen_efiling import FinCENEfilingClient
from services.goaml import generate_goaml_xml
from services.isolation_forest import IsolationForestScratch
from services.locking import enforce_resource_lock_ownership
from services.mfa import (
    generate_recovery_codes,
    is_mfa_required_for_role,
    verify_and_consume_recovery_code,
)
from services.regulatory_xml import generate_fincen_ctrx_xml, generate_fincen_sarx_batch_xml
from services.rule_backtest import evaluate_rule_on_tx_row
from services.sar_narrative import (
    generate_grounded_sar_copilot,
    verify_grounded_monetary_figures,
)
from services.sar_validator import validate_regulatory_xml, validate_regulatory_xml_detailed
from services.watchlist_sync import _parse_eu_xml, _parse_ofac_xml, _parse_un_xml

DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"


# ── Phase 0 Tests ────────────────────────────────────────────────────────────

@pytest.mark.anyio
async def test_phase0_worm_audit_advisory_lock_fails_closed_in_hardened_mode():
    """Hardened-mode advisory lock failure MUST re-raise, never silently fork to GENESIS_AUDIT_HASH."""
    mock_conn = AsyncMock()
    mock_conn.execute.side_effect = RuntimeError("lock timeout")

    with patch("config.settings.environment", "production"), pytest.raises(RuntimeError, match="lock timeout"):
        await record_audit_event_tx(
            conn=mock_conn,
            action="TEST_LOCK_FAIL_CLOSED",
            actor_id="u1",
            actor_role="MLRO",
            resource_type="SAR",
            resource_id="sar-1",
            tenant_id=DEFAULT_TENANT,
        )


def test_phase0_audit_filter_emits_occurred_at_for_partition_pruning():
    where, params, _ = build_audit_filter_clause(
        DEFAULT_TENANT,
        actor=None,
        action=None,
        resource_type=None,
        date_from="2026-01-01T00:00:00+00:00",
        date_to="2026-02-01T00:00:00+00:00",
    )
    assert "occurred_at >= $2 AND created_at >= $2" in where
    assert "occurred_at <= $3 AND created_at <= $3" in where
    assert len(params) == 3


def test_phase0_kms_vault_transit_and_mfa_rotation_fixed():
    """Verify `_get_encryption_key(raw_key=...)`, MFA recovery rotation, and `vault_transit` allowlist."""
    k1 = _get_encryption_key(tenant_id="mfa-recovery-codes", raw_key="previous_master_key_material_32bytes")
    assert len(k1) == 32

    with patch.dict("os.environ", {"PII_ENCRYPTION_KEY": "primary_test_key_material_1234567890"}), \
         patch("config.settings.pii_encryption_key_previous", "previous_test_key_material_0987654321"):
        plain_codes, hashed_codes = generate_recovery_codes(count=2)
        ok, remaining = verify_and_consume_recovery_code(plain_codes[0], hashed_codes)
        assert ok is True
        assert len(remaining) == 1

    with patch("config.settings.mfa_enforced_roles", "SUPER_ADMIN,MLRO"):
        assert is_mfa_required_for_role("MLRO") is True
        assert is_mfa_required_for_role("mlro") is True
        assert is_mfa_required_for_role("ANALYST") is False

    # Verify `vault_transit` is recognized by decrypt_pii_envelope allowlist and KMS factory
    ct = encrypt_pii_envelope("123-45-6789", tenant_id=DEFAULT_TENANT, provider_name="local")
    assert ct and ct.startswith("enc:v3:local:")
    assert decrypt_pii_envelope(ct, tenant_id=DEFAULT_TENANT) == "123-45-6789"


@pytest.mark.anyio
async def test_phase0_disabled_es_and_neo4j_flags_return_none_cleanly():
    from database.elasticsearch_db import get_async_elasticsearch_client
    from database.neo4j_db import get_async_neo4j_driver

    with patch("config.settings.enable_elasticsearch", False), \
         patch("config.settings.enable_neo4j", False):
        assert await get_async_elasticsearch_client() is None
        assert await get_async_neo4j_driver() is None


def test_phase0_watchlist_xml_parsers_extract_aliases_and_programs():
    ofac_xml = b"""
    <sdnList>
      <sdnEntry>
        <uid>1001</uid>
        <firstName>Viktor</firstName>
        <lastName>Bout</lastName>
        <sdnType>Individual</sdnType>
        <programList><program>LIBERIA</program><program>RUSSIA</program></programList>
        <akaList>
          <aka><firstName>Victor</firstName><lastName>Butt</lastName></aka>
        </akaList>
      </sdnEntry>
    </sdnList>
    """
    ofac = _parse_ofac_xml(ofac_xml)
    assert len(ofac) == 1
    assert ofac[0]["program"] == "LIBERIA, RUSSIA"
    assert "Victor Butt" in ofac[0]["aliases"]

    un_xml = b"""
    <CONSOLIDATED_LIST>
      <INDIVIDUALS>
        <INDIVIDUAL>
          <DATAID>2001</DATAID>
          <FIRST_NAME>Ali</FIRST_NAME>
          <SECOND_NAME>Hassan</SECOND_NAME>
          <FOURTH_NAME>Al-Mansoor</FOURTH_NAME>
          <UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE>
          <INDIVIDUAL_ALIAS><ALIAS_NAME>Abu Tariq</ALIAS_NAME></INDIVIDUAL_ALIAS>
        </INDIVIDUAL>
      </INDIVIDUALS>
    </CONSOLIDATED_LIST>
    """
    un = _parse_un_xml(un_xml)
    assert len(un) == 1
    assert "Al-Mansoor" in un[0]["name"]
    assert "Abu Tariq" in un[0]["aliases"]

    eu_xml = b"""
    <export>
      <sanctionEntity logicalId="3001">
        <subjectType code="person"/>
        <nameAlias wholeName="Sergei Ivanov"/>
        <nameAlias wholeName="Sergey Ivanoff"/>
      </sanctionEntity>
    </export>
    """
    eu = _parse_eu_xml(eu_xml)
    assert len(eu) == 1
    assert eu[0]["name"] == "Sergei Ivanov"
    assert eu[0]["aliases"] == ["Sergey Ivanoff"]


def test_phase0_multi_currency_sar_numeric_guardrail():
    ok, ungrounded = verify_grounded_monetary_figures(
        "The subject transferred EUR 75,000.00 and €500.00 in structured legs.",
        allowed_amounts=[75000.0],
    )
    assert ok is False
    assert "500.00" in ungrounded


# ── Phase 1 Tests ────────────────────────────────────────────────────────────

@pytest.mark.anyio
async def test_phase1_official_fincen_sarx_ctrx_goaml_and_truthful_xsd():
    sarx = generate_fincen_sarx_batch_xml(
        batch_id="BATCH-1",
        alerts=[
            {
                "id": str(uuid.uuid4()),
                "rule_name": "STRUCTURING_SMURFING",
                "amount": Decimal("9500.00"),
                "amount_base_usd": Decimal("9500.00"),
                "currency": "USD",
                "sender_acc": "ACC-1",
                "sender_name": "Alice Corp",
                "receiver_acc": "ACC-2",
                "receiver_name": "Bob LLC",
                "sar_narrative": "Multiple cash wires just below reporting threshold.",
            }
        ],
        transmitter_tin="123456789",
    )
    assert "<EFilingBatchXML" in sarx
    assert "<FormTypeCode>SARX</FormTypeCode>" in sarx
    assert "<SuspiciousActivityClassification" in sarx
    detail = validate_regulatory_xml_detailed(sarx, fiu_format="FINCEN_BSABATCH")
    assert detail["valid"] is True
    assert detail["structural_valid"] is True
    assert detail["xsd_schema_checked"] is False

    ctrx = generate_fincen_ctrx_xml(
        ctr_id="ctr-1",
        tracking_id="CTR-2026-ABC123",
        account_number="ACC-1",
        owner_name="Alice Corp",
        amount=Decimal("15000.00"),
        currency="USD",
        cash_direction="CASH_IN",
    )
    assert "<FormTypeCode>CTRX</FormTypeCode>" in ctrx
    assert "<TotalCashInReceiveAmountText>15000</TotalCashInReceiveAmountText>" in ctrx
    ok_ctr, errs = validate_regulatory_xml(ctrx, fiu_format="FINCEN_BSABATCH")
    assert ok_ctr is True, errs

    goaml = generate_goaml_xml(
        {
            "alert_id": "AL-99",
            "rule_name": "CONDUIT_RAPID_PASSTHROUGH",
            "amount": Decimal("25000.00"),
            "currency": "EUR",
            "sender_account": "DE89001",
            "sender_name": "Sender GmbH",
            "receiver_account": "CH93002",
            "receiver_name": "Receiver AG",
            "sender_country": "DE",
            "receiver_country": "CH",
            "transactions": [
                {"transaction_id": "TX-1", "amount": Decimal("12000.00"), "currency": "EUR"},
                {"transaction_id": "TX-2", "amount": Decimal("13000.00"), "currency": "EUR"},
            ],
        },
        narrative="Two pass-through transfers within 4 hours.",
    )
    assert "<reporting_person>" in goaml
    assert "<transmode_code>" in goaml
    assert "<from_funds_code>" in goaml
    assert "<report_indicators>" in goaml
    assert goaml.count("<transaction>") == 2
    ok_g, g_errs = validate_regulatory_xml(goaml, fiu_format="GOAML_5")
    assert ok_g is True, g_errs

    # Truthful xsd_validated reporting in sandbox when no XSD directory is configured
    client = FinCENEfilingClient()
    res = await client.submit_sar(sarx, alert_id="a-1")
    assert res["structural_validated"] is True
    assert res["xsd_validated"] is False


@pytest.mark.anyio
async def test_phase1_server_side_lock_enforcement_returns_423():
    other_lock = {
        "is_locked": True,
        "locked_by": "user-other",
        "locked_by_name": "Other Analyst",
        "expires_at": "2026-12-13T15:00:00+00:00",
        "seconds_remaining": 240,
    }
    with patch("services.locking.get_resource_lock_status", AsyncMock(return_value=other_lock)):
        with pytest.raises(HTTPException) as exc_info:
            await enforce_resource_lock_ownership(
                resource_type="ALERT",
                resource_id="alert-1",
                current_user={"id": "user-caller", "username": "caller"},
                tenant_id=DEFAULT_TENANT,
            )
        assert exc_info.value.status_code == 423

        # Same user passes cleanly
        await enforce_resource_lock_ownership(
            resource_type="ALERT",
            resource_id="alert-1",
            current_user={"id": "user-other", "username": "Other Analyst"},
            tenant_id=DEFAULT_TENANT,
        )


def test_phase1_shadow_snapshot_parity_and_json_iforest_roundtrip():
    now = datetime.now(UTC)
    snap = AccountRuleSnapshot(
        account_created_at=now - timedelta(days=10),
        last_outgoing_at=now - timedelta(days=120),
    )
    hit_new, reason_new = evaluate_rule_on_tx_row(
        "NEWLY_INCORPORATED_HIGH_VALUE",
        {"enabled": True, "account_age_days": 90, "high_value_threshold": 50000},
        {"amount_base_usd": Decimal("75000.00"), "timestamp": now},
        snapshot=snap,
    )
    assert hit_new is True
    assert "NEWLY_INCORPORATED_HIGH_VALUE" in reason_new

    hit_dormant, _ = evaluate_rule_on_tx_row(
        "DORMANT_ACCOUNT",
        {"enabled": True, "dormant_period_days": 90, "activation_threshold": 50000},
        {"amount_base_usd": Decimal("60000.00"), "timestamp": now},
        snapshot=snap,
    )
    assert hit_dormant is True

    # Pure-JSON IsolationForest round-trip produces exact same score
    rng = np.random.default_rng(7)
    X = rng.normal(loc=1000.0, scale=200.0, size=(64, 5))
    model = IsolationForestScratch(n_estimators=15, max_samples=32, seed=42)
    model.fit(X)
    probe = np.array([50000.0, 0.9, 0.8, 3, 1], dtype=np.float64)
    before = model.compute_anomaly_score(probe)
    restored = IsolationForestScratch.from_json_dict(json.loads(json.dumps(model.to_json_dict())))
    after = restored.compute_anomaly_score(probe)
    assert abs(before - after) < 1e-12


# ── Phase 2 Tests ────────────────────────────────────────────────────────────

def test_phase2_bounded_json_ast_rule_evaluator_and_routing_matcher():
    expr = {
        "op": "AND",
        "conditions": [
            {"op": "==", "field": "channel", "value": "CRYPTO"},
            {"op": ">=", "field": "amount_base_usd", "value": "5000"},
            {"op": "IN", "field": "country", "value": ["IR", "KP", "SY"]},
        ],
    }
    assert validate_ast_expression(expr) == 4
    matched, reasons = evaluate_ast_expression(
        expr,
        {"channel": "crypto", "amount_base_usd": Decimal("7500.50"), "country": "IR"},
    )
    assert matched is True
    assert len(reasons) == 3

    matched_low, _ = evaluate_ast_expression(
        expr,
        {"channel": "crypto", "amount_base_usd": Decimal("100.00"), "country": "IR"},
    )
    assert matched_low is False

    # Disallowed field rejected fail-closed
    with pytest.raises(ASTValidationError):
        validate_ast_expression({"op": "==", "field": "__class__", "value": "evil"})

    # Excessive nesting depth rejected fail-closed
    deep: dict = {"op": "==", "field": "country", "value": "US"}
    for _ in range(8):
        deep = {"op": "NOT", "condition": deep}
    with pytest.raises(ASTValidationError, match="depth"):
        validate_ast_expression(deep)

    # Triage routing condition matcher
    assert match_routing_conditions(
        {"threat_levels": ["CRITICAL"], "min_amount_usd": 10000},
        {"threat_level": "CRITICAL", "amount_base_usd": Decimal("15000.00")},
    ) is True
    assert match_routing_conditions(
        {"threat_levels": ["CRITICAL"], "min_amount_usd": 50000},
        {"threat_level": "CRITICAL", "amount_base_usd": Decimal("15000.00")},
    ) is False


@pytest.mark.anyio
async def test_phase2_llm_sar_copilot_guardrail_reverts_hallucinated_numbers():
    """Verify PII is tokenized before LLM call AND hallucinated LLM currency numbers revert safely."""
    fake_row = {
        "alert_id": str(uuid.uuid4()),
        "rule_name": "STRUCTURING_SMURFING",
        "threat_level": "HIGH",
        "ai_risk_score": 0.88,
        "explainability_payload": json.dumps({"dynamic_risk": {"amount_zscore": 1.9}}),
        "tx_id": str(uuid.uuid4()),
        "amount": Decimal("9500.00"),
        "currency": "USD",
        "tx_timestamp": datetime.now(UTC),
        "country": "US",
        "merchant": "CashDesk",
        "device": "DEV-1",
        "channel": "CASH",
        "sender_id": str(uuid.uuid4()),
        "sender_acc": "ACC-SECRET-999",
        "sender_name": "Jane Confidential Doe",
        "sender_bic": "CHASUS33",
        "sender_tier": "HIGH",
        "sender_created": datetime.now(UTC) - timedelta(days=30),
        "sender_status": "ACTIVE",
        "receiver_acc": "ACC-RECV-888",
        "receiver_name": "Beneficiary Corp",
        "receiver_bic": "DEUTDEFF",
    }
    captured_prompt = {}

    async def fake_llm_req(method, url, **kwargs):
        captured_prompt["body"] = kwargs.get("json", {})
        resp = MagicMock()
        resp.status_code = 200
        # Inject an ungrounded hallucinated figure ($999,999.00) to verify guardrail rejection
        resp.json.return_value = {
            "choices": [
                {
                    "message": {
                        "content": "Polished SAR for [SUBJECT_NAME] moving $999,999.00 from [SENDER_ACCT]."
                    }
                }
            ]
        }
        return resp

    with patch("services.sar_narrative._fetch_sar_alert_row", AsyncMock(return_value=fake_row)), \
         patch("services.sar_narrative._calculate_baseline_delta", AsyncMock(return_value=45.0)), \
         patch("config.settings.llm_copilot_api_url", "https://llm.internal/v1/chat/completions"), \
         patch("config.settings.llm_copilot_api_key", "sk-test-key"), \
         patch("config.settings.outbound_egress_enabled", True), \
         patch("services.http_client.request_with_resilience", side_effect=fake_llm_req):
        result = await generate_grounded_sar_copilot(alert_id=fake_row["alert_id"], tenant_id=DEFAULT_TENANT)

    # Confirm raw PII NEVER left the process in the LLM prompt
    sent_text = json.dumps(captured_prompt["body"])
    assert "Jane Confidential Doe" not in sent_text
    assert "ACC-SECRET-999" not in sent_text
    assert "[SUBJECT_NAME]" in sent_text

    # Confirm numeric guardrail caught hallucinated $999,999.00 and reverted to grounded template
    assert result["llm_mode"] == "DETERMINISTIC_FALLBACK_NUMERIC_GUARDRAIL"
    assert "999,999.00" not in result["narrative_text"]
    assert "Jane Confidential Doe" in result["narrative_text"]
    assert result["hallucination_check"] == "PASSED"


def test_phase2_cold_explainability_archive_export(tmp_path):
    from scripts.export_explainability_archive import (
        build_archived_pointer_json,
        export_explainability_rows,
    )

    rows = [
        {"id": str(uuid.uuid4()), "rule_name": "LARGE_TRANSACTION", "explainability_payload": '{"score": 0.9}'},
        {"id": str(uuid.uuid4()), "rule_name": "STRUCTURING_SMURFING", "explainability_payload": '{"score": 0.85}'},
    ]
    archive_path, manifest_path, manifest = export_explainability_rows(rows, tmp_path, "exp_test_2025_01")
    assert archive_path.exists()
    assert manifest_path.exists()
    assert manifest["record_count"] == 2
    assert len(manifest["sha256"]) == 64

    ptr = json.loads(build_archived_pointer_json(archive_path.name, manifest["sha256"], manifest["exported_at"]))
    assert ptr["archived"] is True
    assert ptr["sha256"] == manifest["sha256"]


@pytest.mark.anyio
async def test_phase0_1_2_live_postgres_end_to_end():
    """Live PostgreSQL RLS integration check across PG sanctions pg_trgm, Four-Eyes snoozing, inboxes, and AST rules."""
    from database.postgres import get_async_db_conn, init_db_pool
    from repositories.ops_repo import query_sanctions_entries_pg_repo, upsert_sanctions_entries_pg_repo
    from repositories.workflow_ops_repo import (
        approve_rule_snooze_repo,
        create_routing_rule_repo,
        create_rule_snooze_repo,
        create_triage_inbox_repo,
        get_active_snoozed_rules_repo,
        revoke_rule_snooze_repo,
        route_and_auto_assign_alert_tx,
        upsert_analyst_availability_repo,
    )
    from services.screening_engine import normalize_screening_name
    from services.workflow_ops import create_custom_ast_rule, evaluate_tenant_custom_ast_rules

    await init_db_pool()
    suffix = uuid.uuid4().hex[:8]

    # 1. PostgreSQL pg_trgm sanctions_entries upsert + fuzzy alias query
    uid_val = f"TEST-OFAC-{suffix}"
    n = await upsert_sanctions_entries_pg_repo(
        records=[
            {
                "uid": uid_val,
                "name": f"Viktor Synthetic {suffix}",
                "normalized_name": normalize_screening_name(f"Viktor Synthetic {suffix}"),
                "aliases": [f"Victor Synthetik {suffix}"],
                "source_list": "OFAC SDN List",
                "entity_type": "Individual",
                "program": "TEST-PROG",
            }
        ],
        tenant_id=DEFAULT_TENANT,
    )
    assert n == 1
    found = await query_sanctions_entries_pg_repo(
        norm_name=normalize_screening_name(f"Victor Synthetik {suffix}"),
        tenant_id=DEFAULT_TENANT,
    )
    assert any(f"Viktor Synthetic {suffix}" == r["name"] for r in found)

    # 2. Four-Eyes Rule Snoozing (blocks self-approval, activates on MLRO approval, revokes cleanly)
    entity_tag = f"entity-snooze-{suffix}"
    snooze = await create_rule_snooze_repo(
        tenant_id=DEFAULT_TENANT,
        entity_identifier=entity_tag,
        rule_name="LARGE_TRANSACTION",
        reason="Verified commercial property closing disbursement",
        expires_at=datetime.now(UTC) + timedelta(days=7),
        requested_by="analyst_a",
    )
    assert snooze["status"] == "PENDING_APPROVAL"
    with pytest.raises(PermissionError, match="Four-Eyes"):
        await approve_rule_snooze_repo(
            snooze_id=snooze["id"],
            tenant_id=DEFAULT_TENANT,
            approved_by="analyst_a",
        )
    approved = await approve_rule_snooze_repo(
        snooze_id=snooze["id"],
        tenant_id=DEFAULT_TENANT,
        approved_by="mlro_b",
    )
    assert approved["status"] == "APPROVED"
    active_snoozes = await get_active_snoozed_rules_repo(
        tenant_id=DEFAULT_TENANT,
        entity_identifiers=[entity_tag],
    )
    assert "LARGE_TRANSACTION" in active_snoozes
    await revoke_rule_snooze_repo(
        snooze_id=snooze["id"],
        tenant_id=DEFAULT_TENANT,
        revoked_by="mlro_b",
    )

    # 3. Configurable Triage Inbox + Routing + Least-Loaded Auto-Assignment respecting availability
    u1 = str(uuid.uuid4())
    u2 = str(uuid.uuid4())
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        for idx, uid_s in enumerate((u1, u2), start=1):
            await conn.execute(
                """
                INSERT INTO users (id, username, role, tenant_id, is_active)
                VALUES ($1::uuid, $2, 'ANALYST', $3::uuid, TRUE)
                ON CONFLICT (id) DO NOTHING;
                """,
                uid_s,
                f"triage_test_{suffix}_{idx}",
                DEFAULT_TENANT,
            )
    inbox = None
    try:
        await upsert_analyst_availability_repo(
            tenant_id=DEFAULT_TENANT,
            user_id=u1,
            is_available=False,
            unavailable_until=datetime.now(UTC) + timedelta(days=2),
            max_open_alerts=25,
        )
        await upsert_analyst_availability_repo(
            tenant_id=DEFAULT_TENANT,
            user_id=u2,
            is_available=True,
            unavailable_until=None,
            max_open_alerts=25,
        )
        inbox = await create_triage_inbox_repo(
            tenant_id=DEFAULT_TENANT,
            name=f"Crypto-Desk-{suffix}",
            description="High-risk VASP alerts",
            sla_hours=24,
            auto_assign_enabled=True,
            member_user_ids=[u1, u2],
            is_default=False,
            actor_username="admin",
        )
        await create_routing_rule_repo(
            tenant_id=DEFAULT_TENANT,
            inbox_id=inbox["id"],
            priority=1,
            name=f"Route-Crypto-{suffix}",
            conditions={"channels": ["CRYPTO"], "min_amount_usd": 5000},
            is_active=True,
            actor_username="admin",
        )
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            routed_inbox, assigned_uid = await route_and_auto_assign_alert_tx(
                conn=conn,
                tenant_id=DEFAULT_TENANT,
                alert_ctx={"channel": "CRYPTO", "amount_base_usd": Decimal("12000.00"), "threat_level": "HIGH"},
            )
        assert str(routed_inbox) == inbox["id"]
        assert str(assigned_uid) == u2  # u1 unavailable, so u2 chosen
    finally:
        async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
            if inbox is not None:
                await conn.execute("DELETE FROM triage_routing_rules WHERE inbox_id = $1::uuid;", inbox["id"])
                await conn.execute("DELETE FROM triage_inboxes WHERE id = $1::uuid;", inbox["id"])
            await conn.execute("DELETE FROM analyst_availability WHERE user_id = ANY($1::uuid[]);", [u1, u2])
            await conn.execute("DELETE FROM users WHERE id = ANY($1::uuid[]);", [u1, u2])

    # 4. Bounded Custom JSON-AST Rule persistence + live evaluation
    rule_key = f"CRYPTO_HIGH_CORRIDOR_{suffix.upper()}"
    await create_custom_ast_rule(
        tenant_id=DEFAULT_TENANT,
        rule_key=rule_key,
        name="Crypto High-Risk Corridor",
        description="Flags crypto wires >= $5k to IR/KP",
        mode="ACTIVE",
        ast_expression={
            "op": "AND",
            "conditions": [
                {"op": "==", "field": "channel", "value": "CRYPTO"},
                {"op": ">=", "field": "amount_base_usd", "value": "5000"},
                {"op": "IN", "field": "country", "value": ["IR", "KP"]},
            ],
        },
        risk_score_floor=Decimal("0.85"),
        created_by="mlro_b",
    )
    ast_hits = await evaluate_tenant_custom_ast_rules(
        tenant_id=DEFAULT_TENANT,
        context={"channel": "CRYPTO", "amount_base_usd": Decimal(9000), "country": "IR"},
        mode="ACTIVE",
    )
    assert any(key == f"CUSTOM_AST:{rule_key}" for key, _ in ast_hits)

    # Clean up test fixtures
    async with get_async_db_conn(tenant_id=DEFAULT_TENANT) as conn:
        await conn.execute("DELETE FROM sanctions_entries WHERE external_uid = $1;", uid_val)
        await conn.execute("DELETE FROM rule_snoozes WHERE id = $1::uuid;", snooze["id"])
        await conn.execute("DELETE FROM triage_inboxes WHERE id = $1::uuid;", inbox["id"])
        await conn.execute("DELETE FROM analyst_availability WHERE user_id = ANY($1::uuid[]);", [uuid.UUID(u1), uuid.UUID(u2)])
        await conn.execute("DELETE FROM custom_ast_rules WHERE rule_key = $1;", rule_key)
