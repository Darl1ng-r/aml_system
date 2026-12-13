"""
Enterprise Billing, Proration & Subscription Provider Adapters (Section 15)
===========================================================================
All monetary arithmetic uses fixed-point `Decimal` (`ROUND_HALF_UP`, `0.01`)
aligned with PostgreSQL `NUMERIC(18,2)` columns — zero floating-point drift.

Open-Source Zero-Cost Posture:
  - Defaults to `ManualInvoiceBillingAdapter` (`BILLING_PROVIDER=manual`), which
    stores authoritative invoices in PostgreSQL at $0 external infrastructure cost.
  - Includes an opt-in `StripeBillingAdapter` seam for self-hosters who set
    `BILLING_PROVIDER=stripe` and supply their own `STRIPE_API_KEY`.
"""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Protocol

from config import settings

_CENT = Decimal("0.01")


def q_usd(val: Decimal | str | float) -> Decimal:
    """Quantizes any finite monetary value cleanly to 2 decimal places (`ROUND_HALF_UP`)."""
    if val is None or isinstance(val, bool):
        raise ValueError(f"Monetary value must be a finite number, got {val!r}")
    try:
        dec = val if isinstance(val, Decimal) else Decimal(str(val))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid monetary value: {val!r}") from exc
    if not dec.is_finite():
        raise ValueError(f"Monetary value must be finite, got {val!r}")
    return dec.quantize(_CENT, rounding=ROUND_HALF_UP)


class BillingProvider(Protocol):
    """Pluggable billing backend interface."""

    name: str

    def generate_invoice_number(self, tenant_id: str, period_start: datetime) -> str: ...

    def create_external_invoice_ref(
        self,
        *,
        tenant_id: str,
        invoice_number: str,
        total_usd: Decimal,
    ) -> str | None: ...

    def sync_subscription_ref(
        self,
        *,
        tenant_id: str,
        plan_code: str,
        billing_cycle: str,
    ) -> str | None: ...


class ManualInvoiceBillingAdapter:
    """Default zero-cost open-source billing adapter backed strictly by PostgreSQL."""

    name: str = "manual"

    def generate_invoice_number(self, tenant_id: str, period_start: datetime) -> str:
        ps = period_start.replace(tzinfo=UTC) if period_start.tzinfo is None else period_start.astimezone(UTC)
        ym = ps.strftime("%Y%m")
        suffix = secrets.token_hex(4).upper()
        return f"INV-{ym}-{suffix}"

    def create_external_invoice_ref(
        self,
        *,
        tenant_id: str,
        invoice_number: str,
        total_usd: Decimal,
    ) -> str | None:
        return f"manual:{invoice_number}"

    def sync_subscription_ref(
        self,
        *,
        tenant_id: str,
        plan_code: str,
        billing_cycle: str,
    ) -> str | None:
        return f"manual_sub_{tenant_id[:8]}_{plan_code.lower()}"


class StripeBillingAdapter:
    """
    Opt-in Stripe billing interface seam for self-hosted deployments.
    Validates configuration fail-closed without bundling live credentials or
    requiring paid SaaS accounts in open-source installations.
    """

    name: str = "stripe"

    def __init__(self, api_key: str) -> None:
        cleaned = (api_key or "").strip()
        if not cleaned or not cleaned.startswith(("sk_live_", "sk_test_", "rk_")):
            raise ValueError(
                "StripeBillingAdapter requires a valid STRIPE_API_KEY (sk_test_/sk_live_/rk_). "
                "Leave BILLING_PROVIDER=manual for zero-cost local invoice billing."
            )
        self._api_key = cleaned

    def generate_invoice_number(self, tenant_id: str, period_start: datetime) -> str:
        ps = period_start.replace(tzinfo=UTC) if period_start.tzinfo is None else period_start.astimezone(UTC)
        ym = ps.strftime("%Y%m")
        return f"STRP-{ym}-{secrets.token_hex(4).upper()}"

    def create_external_invoice_ref(
        self,
        *,
        tenant_id: str,
        invoice_number: str,
        total_usd: Decimal,
    ) -> str | None:
        # Interface seam: ready to bind to Stripe REST API when deployed with live Stripe keys
        return f"in_pending_{secrets.token_hex(8)}"

    def sync_subscription_ref(
        self,
        *,
        tenant_id: str,
        plan_code: str,
        billing_cycle: str,
    ) -> str | None:
        return f"sub_pending_{secrets.token_hex(8)}"


def get_billing_provider(provider_name: str | None = None) -> BillingProvider:
    chosen = (provider_name or getattr(settings, "billing_provider", "manual") or "manual").strip().lower()
    if chosen == "stripe":
        return StripeBillingAdapter(getattr(settings, "stripe_api_key", ""))
    return ManualInvoiceBillingAdapter()


def calculate_proration(
    old_plan: Mapping[str, Any],
    new_plan: Mapping[str, Any],
    *,
    remaining_days: int,
    total_days: int = 30,
    billing_cycle: str = "MONTHLY",
) -> dict[str, Any]:
    """
    Computes exact `Decimal` mid-cycle subscription upgrade/downgrade proration.
    """
    cycle = billing_cycle.strip().upper()
    price_key = "annual_price_usd" if cycle == "ANNUAL" else "monthly_price_usd"
    old_price = q_usd(old_plan[price_key])
    new_price = q_usd(new_plan[price_key])

    if isinstance(total_days, bool) or not isinstance(total_days, int) or total_days <= 0:
        raise ValueError(f"total_days must be a positive integer (got {total_days!r}).")
    if isinstance(remaining_days, bool) or not isinstance(remaining_days, int) or remaining_days < 0 or remaining_days > total_days:
        raise ValueError(
            f"remaining_days must be an integer between 0 and total_days={total_days} (got {remaining_days!r})."
        )
    tot = total_days
    rem = remaining_days
    ratio = Decimal(rem) / Decimal(tot)

    unused_credit = q_usd(old_price * ratio)
    prorated_new_charge = q_usd(new_price * ratio)
    net_due = q_usd(prorated_new_charge - unused_credit)

    if net_due > Decimal("0.00"):
        direction = "UPGRADE"
    elif net_due < Decimal("0.00"):
        direction = "DOWNGRADE"
    else:
        direction = "LATERAL"

    return {
        "from_plan": str(old_plan["code"]),
        "to_plan": str(new_plan["code"]),
        "billing_cycle": cycle,
        "remaining_days": rem,
        "total_days": tot,
        "unused_credit_usd": f"{unused_credit:.2f}",
        "prorated_charge_usd": f"{prorated_new_charge:.2f}",
        "net_immediate_due_usd": f"{net_due:.2f}",
        "direction": direction,
    }


def calculate_invoice_totals(
    plan: Mapping[str, Any],
    usage: Mapping[str, Any],
    *,
    billing_cycle: str = "MONTHLY",
    tax_rate_pct: Decimal = Decimal("0.00"),
) -> dict[str, Any]:
    """
    Computes base subscription fee, metered transaction overage (per 1,000 tx above
    monthly plan quota), tax, total USD, and itemized invoice line items in `Decimal`.
    """
    cycle = billing_cycle.strip().upper()
    base_price = q_usd(plan["annual_price_usd"] if cycle == "ANNUAL" else plan["monthly_price_usd"])
    tx_used = max(0, int(usage.get("transactions_ingested") or 0))
    raw_q = plan.get("monthly_tx_quota")
    monthly_quota = 50000 if raw_q is None else max(0, int(raw_q))
    tx_quota = monthly_quota * 12 if cycle == "ANNUAL" else monthly_quota
    overage_rate = q_usd(plan.get("overage_per_1k_tx_usd", "0.00"))

    overage_tx = max(0, tx_used - tx_quota)
    overage_units = (overage_tx + 999) // 1000 if overage_tx > 0 else 0
    overage_usd = q_usd(Decimal(overage_units) * overage_rate)

    taxable = base_price + overage_usd
    if tax_rate_pct is None or isinstance(tax_rate_pct, bool):
        raise ValueError(f"tax_rate_pct must be a finite non-negative number (got {tax_rate_pct!r}).")
    try:
        raw_tax_rate = tax_rate_pct if isinstance(tax_rate_pct, Decimal) else Decimal(str(tax_rate_pct))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(f"Invalid tax_rate_pct: {tax_rate_pct!r}") from exc
    if not raw_tax_rate.is_finite() or raw_tax_rate < Decimal("0.00"):
        raise ValueError(f"tax_rate_pct must be finite and non-negative (got {tax_rate_pct!r}).")
    eff_tax_rate = raw_tax_rate
    tax_usd = q_usd(taxable * (eff_tax_rate / Decimal(100)))
    total_usd = q_usd(taxable + tax_usd)

    line_items: list[dict[str, Any]] = [
        {
            "description": f"{plan.get('name', plan.get('code'))} ({cycle} subscription)",
            "quantity": 1,
            "unit_price_usd": f"{base_price:.2f}",
            "amount_usd": f"{base_price:.2f}",
        }
    ]
    if overage_units > 0:
        line_items.append(
            {
                "description": f"Metered transaction overage ({overage_tx:,} tx = {overage_units} x 1k blocks)",
                "quantity": overage_units,
                "unit_price_usd": f"{overage_rate:.2f}",
                "amount_usd": f"{overage_usd:.2f}",
            }
        )
    if tax_usd > Decimal("0.00"):
        line_items.append(
            {
                "description": f"Estimated tax ({eff_tax_rate:.2f}%)",
                "quantity": 1,
                "unit_price_usd": f"{tax_usd:.2f}",
                "amount_usd": f"{tax_usd:.2f}",
            }
        )

    return {
        "subtotal_usd": base_price,
        "overage_usd": overage_usd,
        "tax_usd": tax_usd,
        "total_usd": total_usd,
        "overage_tx": overage_tx,
        "overage_units_1k": overage_units,
        "line_items": line_items,
    }
