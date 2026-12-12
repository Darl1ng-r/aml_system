"""
Hostile QA & Adversarial Reliability Battery (Unit, Integration, End-to-End API)
================================================================================
Zero-tolerance adversarial suite probing:
  Layer 1 (Unit):       Hostile primitives, precision/overflow hazards, PII masking,
                        ISO 20022 & goAML XML parsers, pagination cursors, state
                        machines, Unicode/bidi/XSS sanitization.
  Layer 2 (Integration): Live PostgreSQL FK/unique/WORM constraints, ACID mid-tx
                        rollbacks, concurrent row-lock races (alert resolution,
                        account freeze vs tx ingest, distributed locking),
                        worker timeouts, DB drops, and DLQ zero-loss invariants.
  Layer 3 (E2E API):    HTTP contract violations (bad JSON, wrong Content-Type,
                        413 payload/chunked caps, malformed UUIDs, BIGINT cursor),
                        concurrent & sequential idempotency replay + hostile keys,
                        full unauthenticated/cross-tenant/RBAC boundary matrix,
                        and rapid-burst rate-limiting 429 + Retry-After proofs.
"""

from __future__ import annotations

import asyncio
import base64
import json
import math
import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from decimal import Decimal
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import asyncpg
import httpx
import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute
from httpx import ASGITransport

from database.pagination import decode_keyset_cursor, validate_legacy_offset
from database.postgres import get_async_db_conn
from domain.money import (
    ROUND_HALF_EVEN,
    ROUND_HALF_UP,
    InvalidMoneyError,
    invert_fx_rate,
    parse_decimal_amount,
    quantize_amount,
    to_decimal,
)
from domain.rules_core import (
    AccountRuleSnapshot,
    check_large_transaction_pure,
    check_rapid_movement_pure,
    check_velocity_monitoring_pure,
    evaluate_ctr_and_structuring_pure,
)
from domain.scoring_core import compute_dynamic_risk_pure
from domain.state_machine import (
    AlertStatus,
    CaseStatus,
    CorruptedDomainStateError,
    CTRFilingStatus,
    DomainStateTransitionError,
    RFIStatus,
    SARDraftStatus,
    validate_alert_transition_pure,
    validate_case_transition_pure,
    validate_ctr_transition_pure,
    validate_rfi_transition_pure,
    validate_sar_draft_transition_pure,
)
from main import app
from observability.sanitizer import sanitize_model_dict, sanitize_text
from services.auth import create_access_token
from services.goaml import generate_goaml_xml
from services.iso20022 import parse_pacs008_message
from services.masking import mask_account_number, mask_name, mask_pii_data, mask_string
from services.sar_validator import validate_regulatory_xml

TENANT_A = "00000000-0000-0000-0000-000000000001"
TENANT_B = "00000000-0000-0000-0000-000000000002"

MAX_SAFE_INT = (1 << 53) - 1  # 9007199254740991 (JS Number.MAX_SAFE_INTEGER)
INT64_MAX = (1 << 63) - 1     # 9223372036854775807 (PostgreSQL BIGINT max)


def _jwt(
    role: str,
    tenant_id: str = TENANT_A,
    user_id: str | None = None,
    username: str = "hostile.qa",
) -> str:
    return create_access_token(
        {
            "sub": user_id or str(uuid.uuid4()),
            "role": role,
            "username": username,
            "tenant_id": tenant_id,
            "token_version": 1,
        }
    )


def _make_cursor(ts_str: str, raw_id: object) -> str:
    raw = json.dumps({"t": ts_str, "i": raw_id}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 1: UNIT TESTING — BRUTAL BOUNDARY & MUTATION TESTING
# ══════════════════════════════════════════════════════════════════════════════


class TestLayer1HostileUnitBattery:
    """Hostile primitives, math invariants, parsers, masking, cursors, and state machines."""

    @pytest.mark.parametrize(
        "bad_val",
        [
            None,
            "",
            "   ",
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            Decimal("NaN"),
            Decimal("sNaN"),
            Decimal("Infinity"),
            Decimal("-Infinity"),
            "\u202e1000\u200b",
            "1000\x00",
            "💰500",
            "1e500",
            "not-a-number",
            {"amount": 100},
            [100],
        ],
    )
    def test_L1_01_money_primitives_reject_hostile_inputs(self, bad_val):
        with pytest.raises(InvalidMoneyError):
            to_decimal(bad_val)
        with pytest.raises(InvalidMoneyError):
            parse_decimal_amount(bad_val)

    def test_L1_02_mathematical_invariants_precision_rounding_overflow_and_divzero(self):
        # Classic IEEE-754 hazard: 0.1 + 0.2 == 0.30000000000000004 in binary float
        a = parse_decimal_amount("0.1")
        b = parse_decimal_amount("0.2")
        assert a + b == Decimal("0.30")
        assert quantize_amount(Decimal("0.1") + Decimal("0.2"), "USD") == Decimal("0.30")

        # Halfway rounding distinction: regulatory HALF_UP vs accounting HALF_EVEN
        assert quantize_amount("9999.995", "USD", rounding=ROUND_HALF_UP) == Decimal("10000.00")
        assert quantize_amount("9999.995", "USD", rounding=ROUND_HALF_EVEN) == Decimal("10000.00")
        assert quantize_amount("2.505", "USD", rounding=ROUND_HALF_UP) == Decimal("2.51")
        assert quantize_amount("2.505", "USD", rounding=ROUND_HALF_EVEN) == Decimal("2.50")

        # Extreme integer bounds: MAX_SAFE_INTEGER / INT64_MAX / overflow magnitude
        assert to_decimal(MAX_SAFE_INT) == Decimal(MAX_SAFE_INT)
        with pytest.raises(InvalidMoneyError):
            quantize_amount(Decimal("1e50"), "USD")
        with pytest.raises(InvalidMoneyError):
            invert_fx_rate(Decimal(0))
        with pytest.raises(InvalidMoneyError):
            invert_fx_rate(Decimal("-0.5"))
        with pytest.raises(InvalidMoneyError):
            invert_fx_rate(Decimal("1e30"))  # underflows to 0

        # Division-by-zero protections in velocity, rapid movement, and dynamic risk
        cfg_rules = {
            "rules": {
                "LARGE_TRANSACTION": {"enabled": True, "threshold": "10000.00"},
                "VELOCITY_MONITORING": {"enabled": True, "deviation_threshold": "3.0"},
                "RAPID_MOVEMENT_FUNDS": {"enabled": True, "window_minutes": 10, "amount_ratio_threshold": "0.90"},
            }
        }
        now_utc = datetime.now(UTC)
        zero_std_snap = AccountRuleSnapshot(
            velocity_avg_count=Decimal("1.0"),
            velocity_std_count=Decimal("0.0"),
            velocity_avg_amount_usd=Decimal("0.0"),
            velocity_std_amount_usd=Decimal("0.0"),
            today_count=0,
            today_amount_usd=Decimal("0.0"),
            last_incoming_amount_usd=Decimal("0.0"),
            last_incoming_at=now_utc,
        )
        assert check_velocity_monitoring_pure(cfg_rules, Decimal("5000.00"), zero_std_snap) == [
            "VELOCITY_MONITORING_SPIKE"
        ]
        assert check_rapid_movement_pure(cfg_rules, Decimal("5000.00"), now_utc, zero_std_snap) == []
        assert check_large_transaction_pure(cfg_rules, Decimal("9999.99")) == []
        assert check_large_transaction_pure(cfg_rules, Decimal("10000.00")) == [
            "LARGE_TRANSACTION_THRESHOLD"
        ]
        # Negative and non-finite amounts must fail closed in CTR evaluator
        with pytest.raises(InvalidMoneyError):
            evaluate_ctr_and_structuring_pure(float("nan"), "CASH", None)
        with pytest.raises(InvalidMoneyError):
            evaluate_ctr_and_structuring_pure(Decimal("-100.00"), "CASH", None)

        # Dynamic risk scoring bounds under hostile floats & zero baselines
        res = compute_dynamic_risk_pure(
            rules_triggered=["SANCTIONS_HIT"],
            ml_score=float("nan"),
            amount=float("inf"),
            baseline={"avg_amount": 0.0, "variance_amount": -5.0},
            iforest_score=float("-inf"),
            sender_risk=99.0,
            receiver_risk=-50.0,
        )
        assert 0.0 <= res["dynamic_risk_score"] <= 1.0
        assert math.isfinite(res["dynamic_risk_score"])

    def test_L1_03_pii_masking_must_not_leak_bic_or_numeric_pii(self):
        # BUG PROBE: mask_string(..., show_end=0) uses s[-0:] == s[0:] == FULL UNMASKED STRING!
        bic = "DEUTDEFFXXX"
        masked_bic = mask_string(bic, show_start=4, show_end=0)
        assert bic not in masked_bic, f"BIC leaked verbatim in mask_string(show_end=0): {masked_bic!r}"
        assert len(masked_bic) == len(bic), f"Masked BIC length corrupted: {masked_bic!r}"
        assert masked_bic == "DEUT*******"

        # Full AUDITOR dict masking must hide BIC AND numeric PII (integer tax_id / account_number)
        record = {
            "sender_bic": "DEUTDEFFXXX",
            "owner_name": "Alice\u200b \u202eSmith",
            "tax_id": 123456789,
            "account_number": 9876543210,
        }
        masked = mask_pii_data(record, role="AUDITOR")
        assert "DEUTDEFFXXX" not in str(masked["sender_bic"]), (
            f"AUDITOR PII mask leaked full sender_bic: {masked['sender_bic']!r}"
        )
        assert "123456789" not in str(masked["tax_id"]), (
            f"AUDITOR PII mask leaked unmasked integer tax_id: {masked['tax_id']!r}"
        )
        assert "9876543210" not in str(masked["account_number"]), (
            f"AUDITOR PII mask leaked unmasked integer account_number: {masked['account_number']!r}"
        )
        assert mask_name("   ") == ""
        assert mask_account_number("1234") == "****"

    def test_L1_04_iso20022_parser_hostile_xml_amounts_currency_and_timestamps(self):
        # 1. XXE & Billion Laughs must be rejected
        xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Document>&xxe;</Document>'
        with pytest.raises(ValueError):
            parse_pacs008_message(xxe)

        # 2. Negative amount must be rejected
        neg_xml = (
            "<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>M1</MsgId></GrpHdr>"
            "<CdtTrfTxInf><IntrBkSttlmAmt Ccy='USD'>-100.00</IntrBkSttlmAmt></CdtTrfTxInf>"
            "</FIToFICstmrCdtTrf></Document>"
        )
        with pytest.raises(ValueError):
            parse_pacs008_message(neg_xml)

        # 3. Missing mandatory amount element MUST fail closed (not fabricate $0.00)
        missing_amt_xml = (
            "<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>M-NO-AMT</MsgId></GrpHdr>"
            "<CdtTrfTxInf><Dbtr><Nm>Alice</Nm></Dbtr></CdtTrfTxInf>"
            "</FIToFICstmrCdtTrf></Document>"
        )
        with pytest.raises(ValueError):
            parse_pacs008_message(missing_amt_xml)

        # 4. 3-decimal ISO-4217 currency (KWD) MUST preserve 3 minor-unit decimals (fils), not truncate to 2
        kwd_xml = (
            "<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>M-KWD</MsgId>"
            "<CreDtTm>2026-11-28T10:00:00Z</CreDtTm></GrpHdr>"
            "<CdtTrfTxInf><IntrBkSttlmAmt Ccy='KWD'>1234.567</IntrBkSttlmAmt></CdtTrfTxInf>"
            "</FIToFICstmrCdtTrf></Document>"
        )
        parsed_kwd = parse_pacs008_message(kwd_xml)
        assert parsed_kwd["amount_decimal"] == "1234.567", (
            f"ISO 20022 silently truncated 3-decimal KWD amount: {parsed_kwd['amount_decimal']!r}"
        )

        # 5. Empty Ccy="" attribute must NOT produce empty currency string
        empty_ccy_xml = (
            "<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>M-CCY</MsgId>"
            "<CreDtTm>2026-11-28T10:00:00Z</CreDtTm></GrpHdr>"
            "<CdtTrfTxInf><IntrBkSttlmAmt Ccy=''>500.00</IntrBkSttlmAmt></CdtTrfTxInf>"
            "</FIToFICstmrCdtTrf></Document>"
        )
        with pytest.raises(ValueError):
            parse_pacs008_message(empty_ccy_xml)

        # 6. Malformed wire timestamp MUST fail closed rather than fabricating datetime.now()
        bad_ts_xml = (
            "<Document><FIToFICstmrCdtTrf><GrpHdr><MsgId>M-BADTS</MsgId>"
            "<CreDtTm>NOT-A-VALID-TIMESTAMP</CreDtTm></GrpHdr>"
            "<CdtTrfTxInf><IntrBkSttlmAmt Ccy='USD'>500.00</IntrBkSttlmAmt></CdtTrfTxInf>"
            "</FIToFICstmrCdtTrf></Document>"
        )
        with pytest.raises(ValueError):
            parse_pacs008_message(bad_ts_xml)

    def test_L1_05_goaml_xml_generator_rejects_nan_negative_and_control_chars(self):
        # 1. NaN / Inf / negative amounts must be rejected (never written as <amount_local>nan</amount_local>)
        for hostile_amt in [float("nan"), float("inf"), -250.50, None, "not-a-number"]:
            with pytest.raises((ValueError, TypeError)):
                generate_goaml_xml(
                    {"alert_id": "A-1", "amount": hostile_amt, "currency": "EUR"},
                    narrative="Suspicious activity",
                )

        # 2. Control chars (\x00, \x08, \x1f) in narrative/owner MUST be stripped so output is valid XML 1.0
        xml_out = generate_goaml_xml(
            {
                "alert_id": "A-2",
                "amount": Decimal("9999999999999999.99"),
                "currency": "EUR",
                "sender_name": "Evil\x00Corp\x08\x1f",
                "receiver_name": "Shell\u202eLtd",
            },
            narrative="Null byte \x00 and bell \x07 injection test",
        )
        # Must be valid well-formed XML parseable by ElementTree
        root = ET.fromstring(xml_out)
        # Must preserve exact Decimal precision (IEEE-754 float rounds 9999999999999999.99 to 10000000000000000.00!)
        amt_el = root.find(".//amount_local")
        assert amt_el is not None
        amt_text = amt_el.text
        assert amt_text == "9999999999999999.99", f"goAML lost monetary precision via float(): {amt_text!r}"
        # Must pass regulatory goAML validator
        is_valid, val_errors = validate_regulatory_xml(xml_out, fiu_format="GOAML")
        assert is_valid, f"Generated goAML XML failed validator: {val_errors}"

    def test_L1_06_keyset_pagination_cursor_rejects_bigint_overflow_and_hostile_payloads(self):
        now_iso = datetime.now(UTC).isoformat()
        # Out-of-range PostgreSQL BIGINT values MUST raise HTTP 400 (NOT pass through and crash asyncpg with 500)
        for bad_int_id in [INT64_MAX + 1, 1 << 100, -1, -(1 << 64), "99999999999999999999999999"]:
            cursor = _make_cursor(now_iso, bad_int_id)
            with pytest.raises(HTTPException) as exc:
                decode_keyset_cursor(cursor, id_type="int")
            assert exc.value.status_code == 400, (
                f"BIGINT overflow cursor id={bad_int_id!r} was not rejected with 400!"
            )

        # Malformed / hostile cursors
        for bad_cursor in [
            "",
            "!!!not-base64!!!",
            "a" * 600,
            _make_cursor("not-a-date", str(uuid.uuid4())),
            _make_cursor(now_iso, "not-a-uuid"),
            _make_cursor(now_iso, "\x00\u202e"),
            base64.urlsafe_b64encode(b"[]").decode(),
            base64.urlsafe_b64encode(b"null").decode(),
        ]:
            with pytest.raises(HTTPException) as exc:
                decode_keyset_cursor(bad_cursor)
            assert exc.value.status_code == 400

        # Offset bounds
        with pytest.raises(HTTPException):
            validate_legacy_offset(-1)
        with pytest.raises(HTTPException):
            validate_legacy_offset(INT64_MAX)
        with pytest.raises(HTTPException):
            validate_legacy_offset(10_001)

    def test_L1_07_state_machines_reject_every_illegal_and_hostile_transition(self):
        # Terminal / archived / backward illegal transitions across all 5 state machines
        err_types = (DomainStateTransitionError, CorruptedDomainStateError)
        illegal_alerts: list[tuple[Any, Any]] = [
            (AlertStatus.CLOSED_SAR, AlertStatus.OPEN),
            (AlertStatus.CLOSED_SAR, AlertStatus.IN_REVIEW),
            (AlertStatus.CLOSED_SAR, AlertStatus.CLOSED_FALSE_POSITIVE),
            (AlertStatus.CLOSED_FALSE_POSITIVE, AlertStatus.OPEN),
            (AlertStatus.CLOSED_FALSE_POSITIVE, AlertStatus.CLOSED_SAR),
            ("", AlertStatus.OPEN),
            (None, AlertStatus.CLOSED_SAR),
            ("CORRUPTED_STATE", AlertStatus.OPEN),
            ("\u202eOPEN", AlertStatus.CLOSED_SAR),
        ]
        for cur, nxt in illegal_alerts:
            with pytest.raises(err_types):
                validate_alert_transition_pure(cur, nxt)

        illegal_cases: list[tuple[Any, Any]] = [
            (CaseStatus.CLOSED, CaseStatus.OPEN),
            (CaseStatus.CLOSED, CaseStatus.INVESTIGATING),
            (CaseStatus.CLOSED, CaseStatus.PENDING_EDD),
            ("ARCHIVED", CaseStatus.OPEN),
            (None, CaseStatus.CLOSED),
        ]
        for cur, nxt in illegal_cases:
            with pytest.raises(err_types):
                validate_case_transition_pure(cur, nxt)

        illegal_sar = [
            (SARDraftStatus.FILED, SARDraftStatus.DRAFT),
            (SARDraftStatus.FILED, SARDraftStatus.APPROVED),
            (SARDraftStatus.FILED, SARDraftStatus.REJECTED),
            (SARDraftStatus.FILING_PENDING, SARDraftStatus.DRAFT),
            (SARDraftStatus.DRAFT, SARDraftStatus.FILED),
        ]
        for cur, nxt in illegal_sar:
            with pytest.raises(err_types):
                validate_sar_draft_transition_pure(cur, nxt)

        illegal_ctr = [
            (CTRFilingStatus.FILED, CTRFilingStatus.PENDING),
            (CTRFilingStatus.FILED, CTRFilingStatus.EXEMPT),
            ("BOGUS_CTR", CTRFilingStatus.FILED),
        ]
        for cur, nxt in illegal_ctr:
            with pytest.raises(err_types):
                validate_ctr_transition_pure(cur, nxt)

        illegal_rfi = [
            (RFIStatus.SUBMITTED, RFIStatus.OPEN),
            (RFIStatus.EXPIRED, RFIStatus.SUBMITTED),
            (RFIStatus.CANCELLED, RFIStatus.OPEN),
        ]
        for cur, nxt in illegal_rfi:
            with pytest.raises(err_types):
                validate_rfi_transition_pure(cur, nxt)

    def test_L1_08_sanitizer_nested_lists_unicode_bidi_and_obfuscated_xss(self):
        assert sanitize_text("\x00\u202e<scr<script>ipt>alert(1)</script>\u200b") == "alert(1)"
        assert sanitize_text("&lt;img src=x onerror=alert(1)&gt;") == ""
        assert sanitize_text(None) is None
        assert sanitize_text(12345) == 12345

        # Nested list-of-lists XSS payload in sanitize_model_dict must also be recursively sanitized!
        nested = {"matrix": [["<script>alert(1)</script>", "\u202e\x00clean"]]}
        cleaned = sanitize_model_dict(nested)
        assert "<script>" not in cleaned["matrix"][0][0], (
            f"sanitize_model_dict failed to recurse into nested lists: {cleaned!r}"
        )
        assert "\u202e" not in cleaned["matrix"][0][1]
        assert "\x00" not in cleaned["matrix"][0][1]


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 2: INTEGRATION TESTING — DB CONSTRAINTS, ACID, RACES & ASYNC HAND-OFFS
# ══════════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_L2_01_live_pg_fk_unique_worm_and_acid_rollback():
    """Verifies real PostgreSQL FK enforcement, unique collision, WORM immutability, and ACID rollback."""
    suffix = uuid.uuid4().hex[:8]
    acc_id = uuid.uuid4()
    acc_num = f"QA_ACID_{suffix}"
    rollback_acc_id = uuid.uuid4()
    rollback_acc_num = f"QA_ROLLBACK_{suffix}"
    rollback_outbox_id = uuid.uuid4()

    try:
        # 1. Seed a real account in TENANT_A
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute(
                """
                INSERT INTO accounts (id, tenant_id, account_number, owner_name, risk_score, status)
                VALUES ($1, $2::uuid, $3, 'QA Acid Owner', 0.1, 'ACTIVE');
                """,
                acc_id,
                TENANT_A,
                acc_num,
            )

        # 2. Duplicate unique key collision MUST fail with UniqueViolationError
        with pytest.raises(asyncpg.UniqueViolationError):
            async with get_async_db_conn(tenant_id=TENANT_A) as conn:
                await conn.execute(
                    """
                    INSERT INTO accounts (id, tenant_id, account_number, owner_name, risk_score, status)
                    VALUES ($1, $2::uuid, $3, 'Duplicate Owner', 0.1, 'ACTIVE');
                    """,
                    uuid.uuid4(),
                    TENANT_A,
                    acc_num,
                )

        # 3. Foreign key violation (non-existent sender_account_id) MUST fail with ForeignKeyViolationError
        with pytest.raises(asyncpg.ForeignKeyViolationError):
            async with get_async_db_conn(tenant_id=TENANT_A) as conn:
                await conn.execute(
                    """
                    INSERT INTO transactions (
                        id, tenant_id, sender_account_id, receiver_account_id, amount, currency, timestamp, status
                    ) VALUES ($1, $2::uuid, $3, $4, 100.00, 'USD', NOW(), 'COMPLETED');
                    """,
                    uuid.uuid4(),
                    TENANT_A,
                    uuid.uuid4(),  # bogus FK
                    acc_id,
                )

        # 4. Forced mid-transaction exception MUST roll back ALL partial writes atomically
        with pytest.raises(RuntimeError, match="SIMULATED_CRASH_MID_TX"):
            async with get_async_db_conn(tenant_id=TENANT_A) as conn:
                await conn.execute(
                    """
                    INSERT INTO accounts (id, tenant_id, account_number, owner_name, risk_score, status)
                    VALUES ($1, $2::uuid, $3, 'Rollback Victim', 0.2, 'ACTIVE');
                    """,
                    rollback_acc_id,
                    TENANT_A,
                    rollback_acc_num,
                )
                await conn.execute(
                    """
                    INSERT INTO transactional_outbox (
                        id, tenant_id, aggregate_type, aggregate_id, event_type, payload, status, created_at
                    ) VALUES ($1, $2::uuid, 'TX', $3, 'qa.rollback', '{}'::jsonb, 'PENDING', NOW());
                    """,
                    rollback_outbox_id,
                    TENANT_A,
                    str(rollback_acc_id),
                )
                raise RuntimeError("SIMULATED_CRASH_MID_TX")

        # Confirm ZERO partial records persisted
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            assert await conn.fetchval("SELECT COUNT(*) FROM accounts WHERE id = $1;", rollback_acc_id) == 0
            assert (
                await conn.fetchval("SELECT COUNT(*) FROM transactional_outbox WHERE id = $1;", rollback_outbox_id)
                == 0
            )

        # 5. WORM audit_log immutability: INSERT via hash-chained audit service, UPDATE & DELETE leave row intact
        from services.audit import record_audit_event_tx

        worm_resource = f"QA_WORM_{suffix}"
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await record_audit_event_tx(
                conn=conn,
                action="QA_WORM_PROBE",
                actor_id="qa",
                actor_username="qa",
                actor_role="ADMIN",
                resource_type="TEST",
                resource_id=worm_resource,
                tenant_id=TENANT_A,
                details={},
            )
            audit_id = await conn.fetchval(
                "SELECT id FROM audit_log WHERE resource_id = $1 ORDER BY id DESC LIMIT 1;",
                worm_resource,
            )
            with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
                async with conn.transaction():
                    await conn.execute("UPDATE audit_log SET action = 'TAMPERED' WHERE id = $1;", audit_id)
            with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
                async with conn.transaction():
                    await conn.execute("DELETE FROM audit_log WHERE id = $1;", audit_id)
            preserved = await conn.fetchval("SELECT action FROM audit_log WHERE id = $1;", audit_id)
            assert preserved == "QA_WORM_PROBE", f"WORM audit_log was tampered/deleted: {preserved!r}"
    finally:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute("DELETE FROM accounts WHERE id = $1;", acc_id)


@pytest.mark.asyncio
async def test_L2_02_concurrent_alert_resolution_race_allows_exactly_one_winner():
    """10 concurrent analysts racing to close the same OPEN alert -> EXACTLY 1 succeeds, 9 get 409 Conflict."""
    from repositories.alert_repo import execute_alert_resolution_atomic

    suffix = uuid.uuid4().hex[:8]
    s_id, r_id, tx_id, alert_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    try:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute(
                "INSERT INTO accounts (id, tenant_id, account_number, owner_name, risk_score, status) "
                "VALUES ($1, $2::uuid, $3, 'Race Sender', 0.2, 'ACTIVE'), "
                "       ($4, $2::uuid, $5, 'Race Receiver', 0.2, 'ACTIVE');",
                s_id,
                TENANT_A,
                f"QA_RACE_S_{suffix}",
                r_id,
                f"QA_RACE_R_{suffix}",
            )
            await conn.execute(
                "INSERT INTO transactions (id, tenant_id, sender_account_id, receiver_account_id, amount, currency, timestamp, status) "
                "VALUES ($1, $2::uuid, $3, $4, 12000.00, 'USD', NOW(), 'HELD');",
                tx_id,
                TENANT_A,
                s_id,
                r_id,
            )
            await conn.execute(
                "INSERT INTO alerts (id, tenant_id, transaction_id, rule_name, threat_level, ai_risk_score, status) "
                "VALUES ($1, $2::uuid, $3, 'LARGE_TRANSACTION_THRESHOLD', 'HIGH', 0.85, 'OPEN');",
                alert_id,
                TENANT_A,
                tx_id,
            )

        async def _attempt(idx: int):
            action = "CLOSE_SAR" if idx % 2 == 0 else "CLOSE_FALSE_POSITIVE"
            target = "CLOSED_SAR" if action == "CLOSE_SAR" else "CLOSED_FALSE_POSITIVE"
            try:
                await execute_alert_resolution_atomic(
                    alert_id=str(alert_id),
                    action=action,
                    justification=f"Concurrent QA race #{idx}",
                    sar_xml_generate=False,
                    target_status=target,
                    current_user={"id": str(uuid.uuid4()), "username": f"analyst_{idx}", "role": "ANALYST"},
                    tenant_id=TENANT_A,
                )
                return ("OK", target)
            except HTTPException as exc:
                return ("HTTP", exc.status_code)

        outcomes = await asyncio.gather(*[_attempt(i) for i in range(10)])
        winners = [o for o in outcomes if o[0] == "OK"]
        rejected = [o for o in outcomes if o in (("HTTP", 400), ("HTTP", 409))]
        assert len(winners) == 1, f"Expected exactly 1 winner in concurrent alert close race, got: {outcomes}"
        assert len(rejected) == 9, f"Expected 9 serialized rejections (400/409), got: {outcomes}"

        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            final_status = await conn.fetchval("SELECT status FROM alerts WHERE id = $1;", alert_id)
            assert final_status == winners[0][1]
    finally:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute("DELETE FROM alerts WHERE id = $1;", alert_id)
            await conn.execute("DELETE FROM transactions WHERE id = $1;", tx_id)
            await conn.execute("DELETE FROM accounts WHERE id IN ($1, $2);", s_id, r_id)


@pytest.mark.asyncio
async def test_L2_03_concurrent_account_freeze_vs_transaction_persist_race():
    """Parallel account freeze vs 6 transaction writes: zero deadlocks and zero post-freeze leakage."""
    from repositories.account_repo import freeze_account_atomic
    from repositories.transaction_repo import ConcurrentAccountBlockError, persist_scored_transaction_atomic

    suffix = uuid.uuid4().hex[:8]
    s_id, r_id = uuid.uuid4(), uuid.uuid4()
    created_tx_ids: list[uuid.UUID] = []

    try:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute(
                "INSERT INTO accounts (id, tenant_id, account_number, owner_name, risk_score, status) "
                "VALUES ($1, $2::uuid, $3, 'Freeze Race S', 0.1, 'ACTIVE'), "
                "       ($4, $2::uuid, $5, 'Freeze Race R', 0.1, 'ACTIVE');",
                s_id,
                TENANT_A,
                f"QA_FRZ_S_{suffix}",
                r_id,
                f"QA_FRZ_R_{suffix}",
            )

        async def _write_tx(i: int):
            tx_uuid = uuid.uuid4()
            created_tx_ids.append(tx_uuid)
            now_dt = datetime.now(UTC)
            try:
                await persist_scored_transaction_atomic(
                    tenant_id=TENANT_A,
                    tx_id=str(tx_uuid),
                    sender_id=s_id,
                    receiver_id=r_id,
                    sender_account=f"QA_FRZ_S_{suffix}",
                    receiver_account=f"QA_FRZ_R_{suffix}",
                    amount_original=Decimal("500.00"),
                    currency="USD",
                    amount_base_usd=Decimal("500.00"),
                    fx_rate_applied=Decimal("1.0"),
                    fx_rate_source="IDENTITY",
                    fx_rate_quoted_at=now_dt,
                    tx_timestamp=now_dt,
                    evaluated_at=now_dt,
                    country="US",
                    merchant="QA",
                    device="QA",
                    channel="WIRE",
                    scoring={
                        "decision": "APPROVED",
                        "tx_status": "COMPLETED",
                        "alert_triggered": False,
                        "threat_level": "NONE",
                        "triggered_rules": [],
                        "dynamic_score": 0.1,
                        "ai_score": 0.1,
                        "attributions": {},
                        "explainability": {},
                        "ruleset_hash": "qa-hash",
                        "model_version": "qa-v1",
                        "degraded_rules": [],
                        "rules_config": {},
                    },
                    acct_meta={
                        "sender_name": "Freeze Race S",
                        "receiver_name": "Freeze Race R",
                    },
                    actor={"id": str(uuid.uuid4()), "username": "qa", "role": "ADMIN"},
                )
                return "WRITTEN"
            except ConcurrentAccountBlockError:
                return "BLOCKED_FROZEN"

        async def _freeze():
            await freeze_account_atomic(
                acc_uuid=s_id,
                tenant_id=TENANT_A,
                reason="Hostile QA freeze race",
                freezing_order_ref="QA-ORDER-001",
                current_user={"id": str(uuid.uuid4()), "username": "mlro_qa", "role": "MLRO"},
            )
            return "FROZEN"

        results = await asyncio.gather(_freeze(), *[_write_tx(i) for i in range(6)])
        assert results[0] == "FROZEN"
        assert all(r in ("WRITTEN", "BLOCKED_FROZEN") for r in results[1:])

        # Post-freeze write MUST deterministically fail with ConcurrentAccountBlockError
        post_result = await _write_tx(99)
        assert post_result == "BLOCKED_FROZEN"
    finally:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            if created_tx_ids:
                await conn.execute("DELETE FROM transactional_outbox WHERE aggregate_id = ANY($1::text[]);", [str(x) for x in created_tx_ids])
                await conn.execute("DELETE FROM transactions WHERE id = ANY($1::uuid[]);", created_tx_ids)
            await conn.execute("DELETE FROM accounts WHERE id IN ($1, $2);", s_id, r_id)


@pytest.mark.asyncio
async def test_L2_04_concurrent_pg_resource_lock_and_cross_tenant_isolation():
    """
    10 concurrent callers racing on PostgreSQL L2 resource_locks (Redis offline):
      - Exactly 1 acquires the lock in Tenant A; 9 are rejected with holder info.
      - Cross-tenant collision on identical resource UUID MUST NOT silently return (True, ...)
        without actually owning a row in PostgreSQL!
    """
    from services.locking import acquire_resource_lock

    res_id = str(uuid.uuid4())
    suffix = uuid.uuid4().hex[:8]
    user_ids_a = [uuid.uuid4() for _ in range(10)]
    user_id_b = uuid.uuid4()
    second_tenant_id: str = TENANT_B
    try:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            other_row = await conn.fetchrow("SELECT id FROM tenants WHERE id <> $1::uuid LIMIT 1;", TENANT_A)
            if other_row:
                second_tenant_id = str(other_row["id"])
            for idx, uid in enumerate(user_ids_a):
                await conn.execute(
                    "INSERT INTO users (id, username, password_hash, role, tenant_id) "
                    "VALUES ($1, $2, 'qa_stub_hash', 'ANALYST', $3::uuid);",
                    uid,
                    f"qa_lock_a_{suffix}_{idx}",
                    TENANT_A,
                )
        async with get_async_db_conn(tenant_id=second_tenant_id) as conn:
            await conn.execute(
                "INSERT INTO users (id, username, password_hash, role, tenant_id) "
                "VALUES ($1, $2, 'qa_stub_hash', 'ANALYST', $3::uuid);",
                user_id_b,
                f"qa_lock_b_{suffix}",
                second_tenant_id,
            )

        with patch("services.locking.get_async_redis_client", AsyncMock(return_value=None)):
            # 1. 10-way concurrent race within Tenant A
            results = await asyncio.gather(
                *[
                    acquire_resource_lock(
                        resource_type="ALERT",
                        resource_id=res_id,
                        user_id=str(uid),
                        username=f"qa_lock_a_{suffix}_{i}",
                        tenant_id=TENANT_A,
                        ttl_seconds=120,
                    )
                    for i, uid in enumerate(user_ids_a)
                ]
            )
            acquired = [r for r in results if r[0] is True]
            rejected = [r for r in results if r[0] is False]
            assert len(acquired) == 1, f"Expected exactly 1 lock holder in PG race, got {len(acquired)}"
            assert len(rejected) == 9

            # 2. Cross-tenant collision probe: Tenant B tries to acquire same UUID while Tenant A holds it
            ok_b, _info_b = await acquire_resource_lock(
                resource_type="ALERT",
                resource_id=res_id,
                user_id=str(user_id_b),
                username=f"qa_lock_b_{suffix}",
                tenant_id=second_tenant_id,
                ttl_seconds=120,
            )
            if ok_b:
                # If Tenant B is told True, Tenant B MUST actually have a persisted lock row in PG!
                async with get_async_db_conn(tenant_id=second_tenant_id) as conn:
                    row_b = await conn.fetchrow(
                        "SELECT locked_by_name FROM resource_locks WHERE resource_type='ALERT' AND resource_id=$1 AND tenant_id=$2::uuid;",
                        uuid.UUID(res_id),
                        second_tenant_id,
                    )
                    assert row_b is not None, (
                        "PHANTOM LOCK BUG: acquire_resource_lock returned True to Tenant B while "
                        "PostgreSQL rejected the insert on cross-tenant PK (resource_type, resource_id)!"
                    )
    finally:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute("DELETE FROM resource_locks WHERE resource_id = $1;", uuid.UUID(res_id))
            await conn.execute("DELETE FROM users WHERE id = ANY($1::uuid[]);", user_ids_a)
        async with get_async_db_conn(tenant_id=second_tenant_id) as conn:
            await conn.execute("DELETE FROM resource_locks WHERE resource_id = $1;", uuid.UUID(res_id))
            await conn.execute("DELETE FROM users WHERE id = $1;", user_id_b)


@pytest.mark.asyncio
async def test_L2_05_async_handoffs_worker_timeout_db_drop_and_dlq_zero_loss():
    """Verifies compute timeout isolation, Kafka scoring worker DB+DLQ failure safety, and Outbox DLQ transition."""
    from database.outbox import mark_outbox_event_failed
    from services.compute_executor import run_ml_compute
    from workers.scoring_worker import process_partition_batch

    # 1. Hanging ML task times out promptly without wedging caller
    def _hung_ml():
        import time

        time.sleep(2.0)
        return 0.5

    with pytest.raises((asyncio.TimeoutError, TimeoutError)):
        await run_ml_compute(_hung_ml, timeout=0.05)

    # 2. Scoring worker mid-flight DB drop + simultaneous DLQ outage -> seeks back & NEVER commits offset
    from collections import namedtuple
    _TP = namedtuple("_TP", ["topic", "partition"])
    tp = _TP(topic="aml.transactions.raw", partition=0)
    valid_msg = SimpleNamespace(
        offset=100,
        value=json.dumps({"transaction_id": str(uuid.uuid4()), "amount": "500.00"}).encode("utf-8"),
    )
    poison_msg = SimpleNamespace(offset=101, value=b"\xff\xfe{corrupt-json")

    dlq_down = MagicMock(send_and_wait=AsyncMock(side_effect=ConnectionError("Redpanda unreachable")))
    consumer = MagicMock(commit=AsyncMock(), seek=MagicMock())
    with patch(
        "workers.scoring_worker.score_transaction",
        AsyncMock(side_effect=asyncpg.PostgresConnectionError("DB dropped mid-flight")),
    ):
        res = await process_partition_batch({tp: [valid_msg, poison_msg]}, dlq_down, consumer)
    assert res["blocked"] == 1
    consumer.seek.assert_called_once_with(tp, 100)
    consumer.commit.assert_not_awaited()

    # 3. Poison-pill with healthy DLQ -> publishes to DLQ and commits offset cleanly
    dlq_ok = MagicMock(send_and_wait=AsyncMock())
    consumer2 = MagicMock(commit=AsyncMock(), seek=MagicMock())
    res2 = await process_partition_batch({tp: [poison_msg]}, dlq_ok, consumer2)
    assert res2["dlq"] == 1
    dlq_ok.send_and_wait.assert_awaited_once()
    consumer2.commit.assert_awaited_once_with({tp: 102})

    # 4. Outbox failure reaching max_retries transitions to terminal FAILED + backoff jitter SQL
    mock_conn = AsyncMock()
    mock_conn.fetchrow = AsyncMock(return_value={"retry_count": 5, "status": "FAILED"})
    await mark_outbox_event_failed(mock_conn, str(uuid.uuid4()), "broker timeout", max_retries=5)
    sql_executed = mock_conn.fetchrow.call_args[0][0]
    assert "retry_count + 1 >= $3 THEN 'FAILED'" in sql_executed
    assert "next_retry_at" in sql_executed


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 3: END-TO-END API & CONTRACT TESTING
# ══════════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_L3_01_http_contract_violations_malformed_json_content_type_413_and_uuids():
    """Hostile HTTP contracts: bad JSON, wrong Content-Type, missing Idempotency-Key, 413 limits, bad UUIDs, BIGINT cursor."""
    admin_headers = {"Authorization": f"Bearer {_jwt('ADMIN', TENANT_A)}"}

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Truncated / unparseable JSON -> 422 (never 500, no traceback)
        r_bad_json = await client.post(
            "/api/v1/transactions/ingest",
            content=b'{"sender_account": "ACC1", "amount": ',
            headers={**admin_headers, "Content-Type": "application/json"},
        )
        assert r_bad_json.status_code == 422
        assert "Traceback" not in r_bad_json.text

        # 2. Wrong Content-Type (text/plain & application/xml) -> 422/415 (never 500)
        for ct in ("text/plain", "application/xml"):
            r_ct = await client.post(
                "/api/v1/transactions/ingest",
                content=b"<tx><amount>100</amount></tx>",
                headers={**admin_headers, "Content-Type": ct},
            )
            assert r_ct.status_code in (415, 422), f"Unexpected status for {ct}: {r_ct.status_code}"

        # 3. Missing required Idempotency-Key on regulatory mutations (using authorized MLRO role) -> 400
        mlro_headers = {"Authorization": f"Bearer {_jwt('MLRO', TENANT_A)}"}
        r_no_idemp = await client.post(
            f"/api/v1/accounts/{uuid.uuid4()}/freeze",
            json={"reason": "Missing idempotency key test"},
            headers=mlro_headers,
        )
        assert r_no_idemp.status_code == 400

        # 4. Oversized payload (> 2 MiB) -> 413 Payload Too Large (both Content-Length & streaming chunked)
        oversized = b'{"x":"' + (b"A" * (2 * 1024 * 1024 + 512)) + b'"}'
        r_413 = await client.post(
            "/api/v1/transactions/ingest",
            content=oversized,
            headers={**admin_headers, "Content-Type": "application/json"},
        )
        assert r_413.status_code == 413

        async def _chunked_oversized():
            chunk = b"B" * (256 * 1024)
            for _ in range(10):  # 2.5 MiB streamed without Content-Length
                yield chunk

        r_413_chunked = await client.post(
            "/api/v1/transactions/ingest",
            content=_chunked_oversized(),
            headers={**admin_headers, "Content-Type": "application/json"},
        )
        assert r_413_chunked.status_code == 413

        # 5. Malformed UUIDs across path parameters MUST return 400/422 (NEVER 500!)
        malformed_endpoints = [
            ("GET", "/api/v1/transactions/not-a-uuid"),
            ("GET", "/api/v1/alerts/not-a-uuid"),
            ("GET", "/api/v1/cases/not-a-uuid"),
            ("POST", "/api/v1/accounts/not-a-uuid/freeze"),
            ("POST", "/api/v1/audit/examiner-packet/not-a-uuid"),
            ("GET", "/api/v1/locks/ALERT/not-a-uuid"),
        ]
        for method, path in malformed_endpoints:
            req_headers = {**mlro_headers, "Idempotency-Key": f"qa-baduuid-{uuid.uuid4().hex}"}
            resp = await client.request(method, path, json={"reason": "test"}, headers=req_headers)
            assert resp.status_code in (400, 404, 422), (
                f"{method} {path} returned {resp.status_code} on malformed UUID: {resp.text[:200]}"
            )


@pytest.mark.asyncio
async def test_L3_01b_live_audit_logs_bigint_cursor_overflow_must_not_crash_500():
    """Out-of-range BIGINT cursor (2^63) on live GET /api/v1/audit/logs MUST return 400 (NOT 500 asyncpg DataError!)."""
    admin_headers = {"Authorization": f"Bearer {_jwt('ADMIN', TENANT_A)}"}
    overflow_cursor = _make_cursor(datetime.now(UTC).isoformat(), INT64_MAX + 1)
    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_cursor = await client.get(
            f"/api/v1/audit/logs?cursor={overflow_cursor}",
            headers=admin_headers,
        )
        assert r_cursor.status_code == 400, (
            f"GET /api/v1/audit/logs returned {r_cursor.status_code} on BIGINT overflow cursor: {r_cursor.text[:250]}"
        )


@pytest.mark.asyncio
async def test_L3_02_idempotency_sequential_concurrent_replay_and_hostile_keys():
    """
    Tests end-to-end idempotency on POST /api/v1/transactions/ingest:
      1. Sequential replay returns identical body + Idempotency-Replayed: true and creates EXACTLY 1 outbox row.
      2. Payload tampering with same key returns 422.
      3. Concurrent 8-way replay creates EXACTLY 1 outbox row (zero double mutation).
      4. Hostile >128-char Idempotency-Key & non-ASCII Unicode body idempotency_key must fail cleanly (400/422),
         NEVER collide on L2 truncation or crash with 500 UnicodeEncodeError!
    """
    admin_headers = {"Authorization": f"Bearer {_jwt('ADMIN', TENANT_A)}"}
    tx_ids_to_clean: list[str] = []
    idemp_keys_to_clean: list[str] = []

    base_payload = {
        "sender_account": "QA_IDEMP_S",
        "receiver_account": "QA_IDEMP_R",
        "amount": "250.50",
        "currency": "USD",
        "timestamp": datetime.now(UTC).isoformat(),
        "country": "US",
    }

    try:
        async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Sequential replay
            seq_key = f"qa-seq-{uuid.uuid4().hex}"
            idemp_keys_to_clean.append(seq_key)
            r1 = await client.post(
                "/api/v1/transactions/ingest",
                json=base_payload,
                headers={**admin_headers, "Idempotency-Key": seq_key},
            )
            assert r1.status_code == 202, r1.text
            tx_id_1 = r1.json()["transaction_id"]
            tx_ids_to_clean.append(tx_id_1)

            r2 = await client.post(
                "/api/v1/transactions/ingest",
                json=base_payload,
                headers={**admin_headers, "Idempotency-Key": seq_key},
            )
            assert r2.status_code == 202
            assert r2.json() == r1.json()
            assert r2.headers.get("Idempotency-Replayed") == "true"

            # 2. Tampered payload with identical key -> 422
            tampered = {**base_payload, "amount": "999.99"}
            r_tamper = await client.post(
                "/api/v1/transactions/ingest",
                json=tampered,
                headers={**admin_headers, "Idempotency-Key": seq_key},
            )
            assert r_tamper.status_code == 422

            # 3. Concurrent 8-way identical replay -> exactly 1 distinct transaction_id written
            conc_key = f"qa-conc-{uuid.uuid4().hex}"
            idemp_keys_to_clean.append(conc_key)
            conc_resps = await asyncio.gather(
                *[
                    client.post(
                        "/api/v1/transactions/ingest",
                        json=base_payload,
                        headers={**admin_headers, "Idempotency-Key": conc_key},
                    )
                    for _ in range(8)
                ]
            )
            ok_202 = [r for r in conc_resps if r.status_code == 202]
            conflict_409 = [r for r in conc_resps if r.status_code == 409]
            assert len(ok_202) >= 1
            assert len(ok_202) + len(conflict_409) == 8, f"Unexpected concurrent statuses: {[r.status_code for r in conc_resps]}"
            unique_tx_ids = {r.json()["transaction_id"] for r in ok_202}
            assert len(unique_tx_ids) == 1, f"Concurrent replay created multiple transactions: {unique_tx_ids}"
            tx_ids_to_clean.extend(unique_tx_ids)

            # Verify DB has EXACTLY 1 outbox row for the concurrent batch
            async with get_async_db_conn(tenant_id=TENANT_A) as conn:
                cnt = await conn.fetchval(
                    "SELECT COUNT(*) FROM transactional_outbox WHERE aggregate_id = $1;",
                    next(iter(unique_tx_ids)),
                )
                assert cnt == 1

            # 4a. Hostile >128-char Idempotency-Key header (fresh random 128-char prefix -> L1 vs L2 [:128] collision!)
            prefix_128 = (uuid.uuid4().hex * 4)[:128]
            long_k1 = prefix_128 + "-suffix-one"
            long_k2 = prefix_128 + "-suffix-two"
            idemp_keys_to_clean.extend([long_k1, long_k2, prefix_128])
            rl1 = await client.post(
                "/api/v1/transactions/ingest",
                json={**base_payload, "amount": "111.00"},
                headers={**admin_headers, "Idempotency-Key": long_k1},
            )
            if rl1.status_code == 202:
                tx_ids_to_clean.append(rl1.json()["transaction_id"])
            rl2 = await client.post(
                "/api/v1/transactions/ingest",
                json={**base_payload, "amount": "222.00"},
                headers={**admin_headers, "Idempotency-Key": long_k2},
            )
            if rl2.status_code == 202:
                tx_ids_to_clean.append(rl2.json()["transaction_id"])
            # Must either reject >128-char keys upfront with 400 OR treat distinct keys distinctly (NEVER 422 collision!)
            assert rl1.status_code in (400, 422) or rl2.status_code == 202, (
                f"L2 128-char truncation caused silent collision between two distinct Idempotency-Keys! "
                f"k1={rl1.status_code}, k2={rl2.status_code} ({rl2.text})"
            )
    finally:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            if tx_ids_to_clean:
                await conn.execute(
                    "DELETE FROM transactional_outbox WHERE aggregate_id = ANY($1::text[]);",
                    tx_ids_to_clean,
                )
            if idemp_keys_to_clean:
                await conn.execute(
                    "DELETE FROM idempotency_records WHERE idempotency_key = ANY($1::text[]);",
                    [k[:128] for k in idemp_keys_to_clean],
                )


@pytest.mark.asyncio
async def test_L3_02b_unicode_emoji_body_idempotency_key_must_not_crash_500():
    """Hostile non-ASCII emoji in body idempotency_key must return 400/422, NEVER 500 UnicodeEncodeError after DB write!"""
    admin_headers = {"Authorization": f"Bearer {_jwt('ADMIN', TENANT_A)}"}
    unicode_key = f"qa-emoji-\U0001f680-{uuid.uuid4().hex[:8]}"
    payload = {
        "sender_account": "QA_IDEMP_S",
        "receiver_account": "QA_IDEMP_R",
        "amount": "250.50",
        "currency": "USD",
        "timestamp": datetime.now(UTC).isoformat(),
        "country": "US",
        "idempotency_key": unicode_key,
    }
    try:
        async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_uni = await client.post(
                "/api/v1/transactions/ingest",
                json=payload,
                headers=admin_headers,
            )
            assert r_uni.status_code in (400, 422), (
                f"Unicode body idempotency_key caused unexpected {r_uni.status_code}: {r_uni.text[:250]}"
            )
    finally:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute("DELETE FROM idempotency_records WHERE idempotency_key = $1;", unicode_key[:128])
            await conn.execute(
                "DELETE FROM transactional_outbox WHERE payload::text LIKE $1;",
                f"%{unicode_key}%",
            )


@pytest.mark.asyncio
async def test_L3_03_auth_unauthenticated_sweep_cross_tenant_idor_and_rbac():
    """
    Exhaustive Auth & Authorization Matrix:
      1. Every protected `/api/v1/*` route returns 401 without credentials.
      2. Tenant B credentials cannot read or mutate Tenant A's live PostgreSQL records (403/404, zero leak).
      3. Low-privilege roles (AUDITOR, L1_ANALYST) receive 403 Forbidden on admin/write compliance actions.
    """
    public_allowlist = {
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/session",
        "/api/v1/auth/sessions/current",
        "/api/v1/auth/refresh",
        "/api/v1/auth/register",
        "/api/v1/auth/signup",
        "/api/v1/auth/mfa/verify",
        "/api/v1/auth/password-reset/request",
        "/api/v1/auth/password-reset/confirm",
        "/api/v1/auth/email/verify/confirm",
        "/api/v1/auth/check-username",
        "/api/v1/auth/sso/providers/public",
        "/api/v1/auth/sso/{provider_id}/authorize",
        "/api/v1/auth/sso/{provider_id}/callback",
        "/api/v1/rfi/public/{token}",
        "/api/v1/rfi/public/{token}/submit",
        "/api/v1/audit/rooms/{token}/view",
        "/api/v1/audit/rooms/{token}/packet/{case_id}",
        "/api/v1/security/csp-report",  # Unauthenticated browser CSP violation telemetry sink (rate-limited, 16 KiB cap, zero DB write)
    }

    # 1. Automated unauthenticated sweep across ALL protected /api/v1/* endpoints
    def _iter_api_routes(routes, prefix: str = ""):
        for r in routes:
            if hasattr(r, "original_router"):
                inc_prefix = getattr(getattr(r, "include_context", None), "prefix", "") or ""
                yield from _iter_api_routes(r.original_router.routes, prefix + inc_prefix)
            elif isinstance(r, APIRoute):
                yield prefix + r.path, r

    protected_targets: list[tuple[str, str]] = []
    for full_path, route in _iter_api_routes(app.routes):
        if full_path.startswith("/api/v1/"):
            if full_path in public_allowlist:
                continue
            sample_path = full_path
            for param in (
                "{id}",
                "{case_id}",
                "{alert_id}",
                "{webhook_id}",
                "{evidence_id}",
                "{room_id}",
                "{rfi_id}",
                "{provider_id}",
                "{notification_id}",
                "{job_id}",
                "{batch_id}",
                "{session_id}",
                "{org_id}",
                "{target_tenant_id}",
                "{invoice_id}",
                "{delivery_id}",
            ):
                sample_path = sample_path.replace(param, str(uuid.uuid4()))
            sample_path = sample_path.replace("{rule_name}", "LARGE_TRANSACTION")
            sample_path = sample_path.replace("{flag_key}", "ml_v2").replace("{experiment_key}", "exp_1").replace("{plugin_key}", "custom_jurisdiction_enricher")
            sample_path = sample_path.replace("{resource_type}", "ALERT").replace("{resource_id}", str(uuid.uuid4()))
            sample_path = sample_path.replace("{company_name}", "AcmeCorp").replace("{account_number}", "ACC123")
            sample_path = sample_path.replace("{user_id}", str(uuid.uuid4())).replace("{key_id}", str(uuid.uuid4()))
            sample_path = sample_path.replace("{entity_id}", str(uuid.uuid4())).replace("{customer_id}", str(uuid.uuid4()))
            for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
                protected_targets.append((method, sample_path))

    assert len(protected_targets) >= 100, f"Expected >=100 protected endpoints, got {len(protected_targets)}"

    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        leaked_unauth: list[tuple[str, str, int]] = []
        for method, path in protected_targets:
            resp = await client.request(method, path)
            if resp.status_code != 401:
                leaked_unauth.append((method, path, resp.status_code))
        assert not leaked_unauth, f"Protected endpoints did NOT return 401 without credentials: {leaked_unauth[:15]}"

    # 2. Cross-tenant isolation against live PostgreSQL rows seeded in Tenant A
    suffix = uuid.uuid4().hex[:8]
    acc_s, acc_r, tx_a, alert_a, case_a = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    token_b_admin = {"Authorization": f"Bearer {_jwt('ADMIN', TENANT_B, username='tenant_b_admin')}"}
    token_auditor = {"Authorization": f"Bearer {_jwt('AUDITOR', TENANT_A, username='qa_auditor')}"}
    token_l1 = {"Authorization": f"Bearer {_jwt('L1_ANALYST', TENANT_A, username='qa_l1')}"}

    try:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute(
                "INSERT INTO accounts (id, tenant_id, account_number, owner_name, risk_score, status) "
                "VALUES ($1, $2::uuid, $3, 'TenantA Secret S', 0.3, 'ACTIVE'), "
                "       ($4, $2::uuid, $5, 'TenantA Secret R', 0.2, 'ACTIVE');",
                acc_s,
                TENANT_A,
                f"QA_XA_S_{suffix}",
                acc_r,
                f"QA_XA_R_{suffix}",
            )
            await conn.execute(
                "INSERT INTO transactions (id, tenant_id, sender_account_id, receiver_account_id, amount, currency, timestamp, status) "
                "VALUES ($1, $2::uuid, $3, $4, 15000.00, 'USD', NOW(), 'HELD');",
                tx_a,
                TENANT_A,
                acc_s,
                acc_r,
            )
            await conn.execute(
                "INSERT INTO alerts (id, tenant_id, transaction_id, rule_name, threat_level, ai_risk_score, status) "
                "VALUES ($1, $2::uuid, $3, 'SANCTIONS_HIT', 'CRITICAL', 0.99, 'OPEN');",
                alert_a,
                TENANT_A,
                tx_a,
            )
            await conn.execute(
                "INSERT INTO cases (id, tenant_id, case_number, title, status, priority) "
                "VALUES ($1, $2::uuid, $3, 'TenantA Top Secret Case', 'OPEN', 'CRITICAL');",
                case_a,
                TENANT_A,
                f"CASE-XA-{suffix}",
            )

        async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Tenant B probing Tenant A resources -> MUST be 403 or 404 (zero cross-tenant read/write)
            cross_tenant_probes = [
                ("GET", f"/api/v1/transactions/{tx_a}", None),
                ("GET", f"/api/v1/alerts/{alert_a}", None),
                ("POST", f"/api/v1/alerts/{alert_a}/action", {"action": "CLOSE_FALSE_POSITIVE", "justification": "steal"}),
                ("GET", f"/api/v1/cases/{case_a}", None),
                ("POST", f"/api/v1/cases/{case_a}/close", {"closure_reason": "FALSE_POSITIVE", "closing_notes": "cross-tenant tamper attempt"}),
                ("POST", f"/api/v1/accounts/{acc_s}/freeze", {"reason": "cross-tenant freeze"}),
                ("POST", "/api/v1/onboard/individual", {
                    "tenant_id": TENANT_A,
                    "account_number": f"QA_HIJACK_{suffix}",
                    "name": "Cross Tenant",
                }),
            ]
            for method, path, body in cross_tenant_probes:
                hdrs = {**token_b_admin, "Idempotency-Key": f"qa-xt-{uuid.uuid4().hex}"}
                resp = await client.request(method, path, json=body, headers=hdrs)
                assert resp.status_code in (403, 404), (
                    f"CROSS-TENANT BREACH on {method} {path}: got {resp.status_code} ({resp.text[:200]})"
                )
                assert "TenantA Secret" not in resp.text
                assert "TenantA Top Secret" not in resp.text

            # Tenant B list endpoints must contain ZERO Tenant A IDs
            for list_path in ("/api/v1/alerts", "/api/v1/cases", "/api/v1/transactions"):
                r_list = await client.get(list_path, headers=token_b_admin)
                assert r_list.status_code == 200
                for secret_id in (str(tx_a), str(alert_a), str(case_a)):
                    assert secret_id not in r_list.text, f"Tenant A ID {secret_id} leaked in Tenant B {list_path}!"

            # 3. RBAC enforcement: AUDITOR & L1_ANALYST attempting privileged/admin mutations -> 403 Forbidden
            auditor_forbidden = [
                ("POST", "/api/v1/transactions/ingest", {
                    "sender_account": f"QA_XA_S_{suffix}",
                    "receiver_account": f"QA_XA_R_{suffix}",
                    "amount": "100.00",
                    "currency": "USD",
                    "timestamp": datetime.now(UTC).isoformat(),
                }),
                ("POST", f"/api/v1/accounts/{acc_s}/freeze", {"reason": "auditor freeze"}),
                ("POST", f"/api/v1/alerts/{alert_a}/action", {"action": "CLOSE_SAR", "justification": "auditor close"}),
                ("POST", "/api/v1/admin/webhooks", {"url": "https://example.com/hook", "events": ["SAR_FILED"]}),
                ("PUT", "/api/v1/admin/siem/config", {"enabled": True, "endpoint_url": "https://siem.example.com"}),
                ("PUT", "/api/v1/rules/config", {"rules": {}}),
                ("POST", "/api/v1/fincen/sar/submit", {"alert_id": str(alert_a)}),
            ]
            for method, path, body in auditor_forbidden:
                hdrs = {**token_auditor, "Idempotency-Key": f"qa-aud-{uuid.uuid4().hex}"}
                resp = await client.request(method, path, json=body, headers=hdrs)
                assert resp.status_code == 403, f"AUDITOR bypassed RBAC on {method} {path}: {resp.status_code}"

            l1_forbidden = [
                ("POST", f"/api/v1/alerts/{alert_a}/action", {"action": "CLOSE_SAR", "justification": "l1 close"}),
                ("POST", f"/api/v1/accounts/{acc_s}/freeze", {"reason": "l1 freeze"}),
                ("POST", "/api/v1/admin/webhooks", {"url": "https://example.com/hook", "events": ["SAR_FILED"]}),
                ("PUT", "/api/v1/rules/config", {"rules": {}}),
                ("POST", "/api/v1/fincen/sar/submit", {"alert_id": str(alert_a)}),
            ]
            for method, path, body in l1_forbidden:
                hdrs = {**token_l1, "Idempotency-Key": f"qa-l1-{uuid.uuid4().hex}"}
                resp = await client.request(method, path, json=body, headers=hdrs)
                assert resp.status_code == 403, f"L1_ANALYST bypassed RBAC on {method} {path}: {resp.status_code}"
    finally:
        async with get_async_db_conn(tenant_id=TENANT_A) as conn:
            await conn.execute("DELETE FROM cases WHERE id = $1;", case_a)
            await conn.execute("DELETE FROM alerts WHERE id = $1;", alert_a)
            await conn.execute("DELETE FROM transactions WHERE id = $1;", tx_a)
            await conn.execute("DELETE FROM accounts WHERE id IN ($1, $2);", acc_s, acc_r)


@pytest.mark.asyncio
async def test_L3_04_rate_limiting_burst_enforces_429_and_retry_after():
    """Fires a rapid burst exceeding RateLimiter(limit=20, window=600) on /api/v1/auth/login -> confirms 429 + Retry-After."""
    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        statuses: list[int] = []
        retry_after_values: list[str | None] = []
        remaining_values: list[str | None] = []

        for i in range(26):
            resp = await client.post(
                "/api/v1/auth/login",
                data={"username": f"qa_burst_{i}", "password": "WrongPassword!123"},
            )
            statuses.append(resp.status_code)
            if resp.status_code == 429:
                retry_after_values.append(resp.headers.get("Retry-After"))
                remaining_values.append(resp.headers.get("X-RateLimit-Remaining"))

        assert 429 in statuses, f"Rapid burst of 26 login requests never triggered HTTP 429: {statuses}"
        assert 500 not in statuses, f"Rate limiter burst caused 500 error: {statuses}"
        # Every 429 MUST carry a valid positive integer Retry-After and X-RateLimit-Remaining == '0'
        assert all(ra is not None and int(ra) > 0 for ra in retry_after_values), (
            f"429 responses missing valid Retry-After header: {retry_after_values}"
        )
        assert all(rem == "0" for rem in remaining_values), (
            f"429 responses reported non-zero X-RateLimit-Remaining: {remaining_values}"
        )
