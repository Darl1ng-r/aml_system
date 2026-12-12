"""
Hostile QA Battery — Layer 1: Unit Testing (Brutal Boundary, Math, Unicode & FSM)
=================================================================================
Zero-tolerance adversarial unit tests targeting:
  - domain/money.py (precision, overflow, NaN/Inf, Unicode homoglyphs, FX division-by-zero)
  - domain/state_machine.py & domain/events.py (all 5 compliance FSMs + event-sourcing aggregate)
  - services/billing.py (proration bounds, large-int float loss, NaN/Inf/negative tax & prices)
  - services/ab_testing.py (bool/float weight confusion, conversions > exposures, zero-division)
  - services/feature_flags.py (zero-width/RTL denylist bypass, Python bool/int attribute confusion)
  - services/quotas.py (negative usage underflow, zero/negative limit handling)
"""

from __future__ import annotations

from datetime import UTC, datetime
from decimal import ROUND_HALF_EVEN, ROUND_HALF_UP, Decimal
from typing import Any, ClassVar

import pytest

from domain.aggregates import ComplianceCaseAggregate
from domain.events import DomainInvariantError
from domain.money import (
    MAX_MONEY_MAGNITUDE,
    InvalidMoneyError,
    Money,
    convert_money,
    invert_fx_rate,
    normalize_currency,
    parse_decimal_amount,
    quantize_amount,
    to_decimal,
)
from domain.state_machine import (
    CorruptedDomainStateError,
    DomainStateTransitionError,
    validate_alert_transition_pure,
    validate_case_transition_pure,
    validate_ctr_transition_pure,
    validate_rfi_transition_pure,
    validate_sar_draft_transition_pure,
)
from services.ab_testing import (
    assign_variant,
    compute_experiment_results,
    validate_experiment_variants,
)
from services.billing import calculate_invoice_totals, calculate_proration, q_usd
from services.feature_flags import evaluate_flag
from services.quotas import evaluate_tenant_quotas

# ── 1. domain/money.py: Precision, Overflow, NaN/Inf & Unicode Injection ──────


class TestHostileMoneyInvariants:
    @pytest.mark.parametrize(
        "bad_val",
        [
            None,
            True,
            False,
            "",
            "   ",
            "\u200b",
            "NaN",
            "-NaN",
            "Infinity",
            "-Infinity",
            float("nan"),
            float("inf"),
            float("-inf"),
            Decimal("NaN"),
            Decimal("Infinity"),
            Decimal("-Infinity"),
            "1e500",
            2**63 - 1,  # Exceeds NUMERIC(18,2) MAX_MONEY_MAGNITUDE (10^16 - 0.01)
            -(2**63 - 1),
            "DROP TABLE transactions;--",
            "100.00\u202e",
            "💵100",
        ],
    )
    def test_to_decimal_rejects_hostile_non_finite_and_overflow_inputs(self, bad_val):
        with pytest.raises(InvalidMoneyError):
            to_decimal(bad_val)

    def test_classic_ieee754_0_1_plus_0_2_exact_decimal_invariant(self):
        a = Money.of("0.1", "USD")
        b = Money.of("0.2", "USD")
        total = a + b
        assert total.amount == Decimal("0.3")
        assert total.to_minor_units() == 30
        assert (Money.of(0.1, "USD") + Money.of(0.2, "USD")).quantize().amount == Decimal("0.30")

    def test_cross_currency_addition_strictly_rejected(self):
        with pytest.raises(InvalidMoneyError):
            _ = Money.of("100.00", "USD") + Money.of("100.00", "EUR")

    def test_rounding_boundaries_bankers_vs_regulatory_half_up(self):
        # 10000.005: HALF_EVEN -> 10000.00, HALF_UP -> 10000.01 (never understates BSA threshold)
        assert quantize_amount("10000.005", "USD", rounding=ROUND_HALF_EVEN) == Decimal("10000.00")
        assert quantize_amount("10000.005", "USD", rounding=ROUND_HALF_UP) == Decimal("10000.01")
        # 0-decimal JPY and 3-decimal KWD
        assert quantize_amount("100.5", "JPY", rounding=ROUND_HALF_EVEN) == Decimal(100)
        assert quantize_amount("100.5", "JPY", rounding=ROUND_HALF_UP) == Decimal(101)
        assert quantize_amount("1.2345", "KWD", rounding=ROUND_HALF_UP) == Decimal("1.235")

    @pytest.mark.parametrize("bad_rate", [0, "0", "0.00000000", -1.5, "-0.0001", "1e10", float("nan"), float("inf")])
    def test_invert_fx_rate_blocks_div_by_zero_negative_and_underflow(self, bad_rate):
        with pytest.raises(InvalidMoneyError):
            invert_fx_rate(bad_rate)

    def test_convert_money_rejects_underflowing_fx_rate_and_negative_amount(self):
        now = datetime.now(UTC)
        with pytest.raises(InvalidMoneyError):
            convert_money("100.00", "EUR", "0.000000001", quoted_at=now)
        with pytest.raises(InvalidMoneyError):
            convert_money("-0.01", "EUR", "1.10", quoted_at=now)
        with pytest.raises(InvalidMoneyError):
            convert_money("100.00", "EUR", "0", quoted_at=now)

    def test_parse_decimal_amount_blocks_excess_scale_zero_and_negatives(self):
        with pytest.raises(InvalidMoneyError):
            parse_decimal_amount("1.12345", currency="USD")
        with pytest.raises(InvalidMoneyError):
            parse_decimal_amount("0", allow_zero=False)
        with pytest.raises(InvalidMoneyError):
            parse_decimal_amount("-0.01", allow_zero=True)
        # Exact ledger ceiling accepted; ceiling + 0.01 rejected
        assert parse_decimal_amount(MAX_MONEY_MAGNITUDE) == MAX_MONEY_MAGNITUDE
        with pytest.raises(InvalidMoneyError):
            parse_decimal_amount(MAX_MONEY_MAGNITUDE + Decimal("0.01"))

    @pytest.mark.parametrize(
        "homoglyph_code",
        [
            "U\u0405D",       # Cyrillic DZE (Ѕ) homoglyph — .isalpha() is True in Python!
            "\U0001d448\U0001d446\U0001d437",  # Mathematical Italic USD — .isalpha() is True!
            "ÄÖÜ",            # Non-ASCII Latin letters — not ISO-4217!
            "US\u200bD",      # Zero-width space embedded
            "U$D",
            "US1",
            "USDD",
            "US",
        ],
    )
    def test_normalize_currency_rejects_unicode_homoglyphs_and_non_ascii_letters(self, homoglyph_code):
        """ISO-4217 currency codes MUST be strictly ASCII [A-Z]{3}, never Cyrillic/Math Unicode homoglyphs."""
        with pytest.raises(InvalidMoneyError):
            normalize_currency(homoglyph_code)

    def test_to_decimal_rejects_non_ascii_unicode_numerals(self):
        """Arabic-Indic digits '١٠٠' or fullwidth '１００' should be rejected at financial boundaries."""
        with pytest.raises(InvalidMoneyError):
            to_decimal("١٠٠")


# ── 2. services/billing.py: Math Precision, NaN/Inf, Div-by-Zero & Bounds ─────


class TestHostileBillingCalculations:
    _STARTER: ClassVar[dict[str, Any]] = {
        "code": "STARTER",
        "name": "Starter",
        "monthly_price_usd": "499.00",
        "annual_price_usd": "4990.00",
        "monthly_tx_quota": 50000,
        "overage_per_1k_tx_usd": "2.50",
    }
    _ENTERPRISE: ClassVar[dict[str, Any]] = {
        "code": "ENTERPRISE",
        "name": "Enterprise",
        "monthly_price_usd": "4999.00",
        "annual_price_usd": "49990.00",
        "monthly_tx_quota": 2000000,
        "overage_per_1k_tx_usd": "1.20",
    }

    def test_q_usd_rejects_nan_infinity_and_none_with_value_error(self):
        """q_usd() must raise clean ValueError (not raw decimal.InvalidOperation) on NaN/Inf/None."""
        for hostile in (float("nan"), float("inf"), float("-inf"), Decimal("NaN"), Decimal("Infinity"), None, ""):
            with pytest.raises(ValueError):
                q_usd(hostile)

    def test_invoice_overage_ceiling_has_zero_float_precision_loss_above_2_pow_53(self):
        """
        overage_tx = 10**18 + 1 exceeds IEEE-754 float64 53-bit exact integer ceiling (2^53).
        Exact ceil((10**18 + 1) / 1000) == 10**15 + 1.
        Using float division `overage_tx / 1000.0` silently loses the +1 unit and underbills!
        """
        huge_overage = 10**18 + 1
        plan = {**self._STARTER, "monthly_tx_quota": 50000, "overage_per_1k_tx_usd": "1.00"}
        res = calculate_invoice_totals(
            plan,
            {"transactions_ingested": 50000 + huge_overage},
            billing_cycle="MONTHLY",
            tax_rate_pct=Decimal("0.00"),
        )
        expected_units = (huge_overage + 999) // 1000  # 1_000_000_000_000_001
        expected_overage = Decimal(expected_units) * Decimal("1.00")
        assert res["overage_usd"] == expected_overage

    def test_invoice_totals_rejects_nan_inf_and_negative_tax_rate(self):
        for bad_tax in (Decimal("NaN"), Decimal("Infinity"), Decimal("-15.00")):
            with pytest.raises(ValueError):
                calculate_invoice_totals(self._STARTER, {"transactions_ingested": 1000}, tax_rate_pct=bad_tax)

    def test_proration_rejects_zero_negative_total_days_and_out_of_range_remaining_days(self):
        """calculate_proration must reject impossible billing windows instead of silently clamping."""
        with pytest.raises(ValueError):
            calculate_proration(self._STARTER, self._ENTERPRISE, remaining_days=15, total_days=0)
        with pytest.raises(ValueError):
            calculate_proration(self._STARTER, self._ENTERPRISE, remaining_days=15, total_days=-30)
        with pytest.raises(ValueError):
            calculate_proration(self._STARTER, self._ENTERPRISE, remaining_days=-5, total_days=30)
        with pytest.raises(ValueError):
            calculate_proration(self._STARTER, self._ENTERPRISE, remaining_days=999, total_days=30)


# ── 3. services/ab_testing.py: Booleans, Floats & Probability Invariants ──────


class TestHostileABTesting:
    def test_validate_variants_rejects_boolean_and_float_weights(self):
        """In Python isinstance(True, int) is True; weights must reject bools and fractional floats."""
        with pytest.raises(ValueError):
            validate_experiment_variants([{"key": "control", "weight": True}, {"key": "treatment", "weight": 99}])
        with pytest.raises(ValueError):
            validate_experiment_variants([{"key": "control", "weight": 50.9}, {"key": "treatment", "weight": 50.1}])

    def test_compute_experiment_results_clamps_or_rejects_conversions_exceeding_exposures(self):
        """A conversion rate must NEVER exceed 1.0 (100%) even if duplicate conversion rows exist."""
        exp = {
            "experiment_key": "exp_corrupt_conv",
            "status": "RUNNING",
            "variants": [{"key": "control", "weight": 50}, {"key": "treatment", "weight": 50}],
        }
        agg_rows = [
            {"variant_key": "control", "event_type": "EXPOSURE", "unique_subjects": 100},
            {"variant_key": "control", "event_type": "CONVERSION", "unique_subjects": 150},
            {"variant_key": "treatment", "event_type": "EXPOSURE", "unique_subjects": 100},
            {"variant_key": "treatment", "event_type": "CONVERSION", "unique_subjects": 250},
        ]
        res = compute_experiment_results(exp, agg_rows)
        for v in res["variants"]:
            assert 0.0 <= v["conversion_rate"] <= 1.0, (
                f"Impossible conversion_rate={v['conversion_rate']} (> 100%) for variant {v['variant_key']}"
            )

    def test_compute_experiment_results_zero_exposures_no_div_by_zero(self):
        exp = {
            "experiment_key": "exp_empty",
            "status": "RUNNING",
            "variants": [{"key": "control", "weight": 50}, {"key": "treatment", "weight": 50}],
        }
        res = compute_experiment_results(exp, [])
        assert res["winning_variant"] is None
        for v in res["variants"]:
            assert v["conversion_rate"] == 0.0
            assert v["p_value"] == 1.0

    def test_assign_variant_handles_unicode_emojis_and_empty_variants(self):
        with pytest.raises(ValueError):
            assign_variant({"experiment_key": "empty", "variants": []}, subject_id="u1")
        exp = {
            "tenant_id": "t1",
            "experiment_key": "exp_uni",
            "variants": [{"key": "control", "weight": 50}, {"key": "treatment", "weight": 50}],
        }
        r1 = assign_variant(exp, subject_id="user_🔥_\u200b_\u202e")
        r2 = assign_variant(exp, subject_id="user_🔥_\u200b_\u202e")
        assert r1["variant_key"] == r2["variant_key"]
        assert 0 <= r1["bucket"] < 100


# ── 4. services/feature_flags.py & services/quotas.py: Hostile Edge Cases ─────


class TestHostileFeatureFlagsAndQuotas:
    def test_blocked_user_cannot_bypass_denylist_with_zero_width_or_rtl_unicode(self):
        """Invisible Unicode chars (ZWSP U+200B, RLO U+202E) must NOT bypass blocked_users denylist."""
        flag = {
            "tenant_id": "t1",
            "flag_key": "ml_override",
            "enabled": True,
            "rollout_percentage": 100,
            "targeting_rules": {"blocked_users": ["rogue_user"]},
        }
        for sneaky_id in ("rogue_user\u200b", "\u202erogue_user", "rogue_user\ufeff"):
            res = evaluate_flag(flag, subject_id=sneaky_id)
            assert res["enabled"] is False, (
                f"Denylist bypassed with invisible Unicode subject_id={sneaky_id!r}: {res}"
            )
            assert res["reason"] == "user_blocked", (
                f"Denylist bypassed with invisible Unicode subject_id={sneaky_id!r}: {res}"
            )

    def test_attribute_match_does_not_confuse_python_bool_true_with_int_1(self):
        """In Python `True == 1` is True; attribute targeting rule `{tier: 1}` must NOT match `{tier: True}`."""
        flag = {
            "tenant_id": "t1",
            "flag_key": "vip_only",
            "enabled": True,
            "rollout_percentage": 0,
            "targeting_rules": {"attributes": {"tier": 1}},
        }
        res = evaluate_flag(flag, subject_id="user-1", attributes={"tier": True})
        assert res["enabled"] is False, f"Boolean True falsely matched integer rule tier=1: {res}"

    def test_evaluate_tenant_quotas_never_produces_negative_utilization_or_remaining_above_limit(self):
        """Negative corrupted usage counts must never produce negative utilization or inflated remaining quota."""
        sub = {"tenant_id": "t1", "plan_code": "STARTER", "monthly_tx_quota": 50000}
        usage = {"tenant_id": "t1", "transactions_ingested": -25000, "api_calls": -100}
        res = evaluate_tenant_quotas(sub, usage)
        tx_m = res["metrics"]["transactions_ingested"]
        assert tx_m["used"] >= 0, f"Negative used count leaked: {tx_m}"
        assert tx_m["utilization_pct"] >= 0.0, f"Negative utilization_pct leaked: {tx_m}"
        assert tx_m["remaining"] <= tx_m["limit"], f"Remaining ({tx_m['remaining']}) exceeded limit ({tx_m['limit']})"


# ── 5. domain/state_machine.py & domain/events.py: Hostile FSM Transitions ────


class TestHostileComplianceStateMachines:
    @pytest.mark.parametrize(
        ("fn", "current", "target"),
        [
            # Terminal re-opening attacks across all 5 compliance entities
            (validate_case_transition_pure, "CLOSED", "OPEN"),
            (validate_case_transition_pure, "CLOSED", "INVESTIGATING"),
            (validate_case_transition_pure, "OPEN", "PENDING_SAR"),  # Skips investigation/review
            (validate_alert_transition_pure, "CLOSED_SAR", "OPEN"),
            (validate_alert_transition_pure, "CLOSED_FALSE_POSITIVE", "ESCALATED"),
            (validate_alert_transition_pure, "NEW", "CLOSED_SAR"),  # Skips triage
            (validate_sar_draft_transition_pure, "FILED", "DRAFT"),
            (validate_sar_draft_transition_pure, "FILED", "APPROVED"),
            (validate_sar_draft_transition_pure, "DRAFT", "APPROVED"),  # Bypasses MLRO review!
            (validate_sar_draft_transition_pure, "DRAFT", "FILED"),     # Bypasses four-eyes!
            (validate_ctr_transition_pure, "FILED", "PENDING"),
            (validate_ctr_transition_pure, "EXEMPT", "FILED"),
            (validate_rfi_transition_pure, "SUBMITTED", "OPEN"),
            (validate_rfi_transition_pure, "EXPIRED", "SUBMITTED"),
        ],
    )
    def test_illegal_and_terminal_transitions_strictly_blocked(self, fn, current, target):
        with pytest.raises(DomainStateTransitionError):
            fn(current, target)

    @pytest.mark.parametrize(
        "corrupt_state",
        ["", "   ", "ARCHIVED", "OPEN\u200b", "CLOSED; DROP TABLE cases", "NULL", "🔥"],
    )
    def test_corrupted_persisted_state_raises_corrupted_domain_error(self, corrupt_state):
        for fn in (
            validate_case_transition_pure,
            validate_alert_transition_pure,
            validate_sar_draft_transition_pure,
            validate_ctr_transition_pure,
            validate_rfi_transition_pure,
        ):
            with pytest.raises(CorruptedDomainStateError):
                fn(corrupt_state, "OPEN")

    def test_event_sourced_case_aggregate_rejects_mutation_after_close_and_unknown_events(self):
        now = datetime.now(UTC)
        agg = ComplianceCaseAggregate(aggregate_id="case-hostile-1", tenant_id="t1")
        agg.dispatch_event_command(event_type="CASE_OPENED", actor_id="a1", payload={"title": "Test"}, occurred_at=now)
        agg.dispatch_event_command(
            event_type="CASE_CLOSED",
            actor_id="mlro1",
            payload={"disposition": "FALSE_POSITIVE"},
            occurred_at=now,
        )
        assert agg.status == "CLOSED"

        with pytest.raises((DomainStateTransitionError, DomainInvariantError)):
            agg.dispatch_event_command(
                event_type="CASE_ASSIGNED", actor_id="a2", payload={"assignee_id": "a2"}, occurred_at=now
            )

        with pytest.raises(DomainInvariantError):
            agg.dispatch_event_command(event_type="CASE_HACKED_EVENT", actor_id="a2", payload={}, occurred_at=now)
