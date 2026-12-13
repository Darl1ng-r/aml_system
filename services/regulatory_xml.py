"""
Official FinCEN BSA EFilingBatchXML (SARX & CTRX) Compilers
===========================================================
Generates schema-aligned FinCEN BSA E-Filing XML 2.0 payloads:
  - `generate_fincen_sarx_batch_xml`: FormTypeCode="SARX" (`31 CFR § 1020.320`)
  - `generate_fincen_ctrx_xml`:       FormTypeCode="CTRX" (`31 CFR § 1010.311`)

Design Guarantees:
  - Strict Decimal monetary arithmetic (`domain.money`) — zero float drift
  - XML 1.0 control-char & Trojan Source bidi override stripping
  - FinCEN 4,000-character narrative chunking (`ActivityNarrativeSequenceNumber`)
  - Supports multi-transaction / multi-activity batches
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from domain.money import InvalidMoneyError, normalize_currency, quantize_amount, to_decimal

FINCEN_BASE_NS = "www.fincen.gov/base"
_XML_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069\ufeff]")

# FinCEN SAR Activity Classification Codes (subset mapped from AML Sentinel typologies)
_TYPOLOGY_TO_FINCEN_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "STRUCTURING_SMURFING": ("1", "106"),  # Structuring — Multiple transactions below CTR threshold
    "STRUCTURING_EXTENDED_7D": ("1", "106"),
    "CTR_STRUCTURING_DETECTION": ("1", "106"),
    "AMOUNT_ANOMALY_HEURISTICS": ("1", "106"),
    "RAPID_MOVEMENT_FUNDS": ("12", "1206"),  # Money Laundering — Suspicious exchange/pass-through
    "CONDUIT_RAPID_PASSTHROUGH": ("12", "1206"),
    "ROUND_TRIP_DETECTION": ("12", "1204"),  # Money Laundering — Layering / round-trip
    "TRADE_BASED_ML_OVER_UNDER_INVOICING": ("12", "1209"),  # Trade-Based Money Laundering
    "CRYPTO_FIAT_VASP_STRUCTURING": ("12", "1208"),  # Virtual currency / VASP laundering
    "GEOGRAPHIC_SANCTIONS": ("12", "1205"),  # Suspicious offshore / high-risk jurisdiction
    "SANCTIONS_HIT": ("12", "1205"),
    "DORMANT_ACCOUNT": ("12", "1201"),  # Suspicious use of dormant / newly activated account
    "NEWLY_INCORPORATED_HIGH_VALUE": ("12", "1201"),
    "VELOCITY_MONITORING": ("12", "1201"),
    "LARGE_TRANSACTION": ("12", "1201"),
}


def _xml_safe(val: Any) -> str:
    return _XML_FORBIDDEN_CHARS_RE.sub("", str(val if val is not None else "")).strip()


def _format_fincen_date(val: Any) -> str:
    if isinstance(val, datetime):
        return val.astimezone(UTC).strftime("%Y%m%d") if val.tzinfo else val.strftime("%Y%m%d")
    raw = str(val or "").strip()
    if len(raw) >= 10 and raw[4] == "-" and raw[7] == "-":
        return raw[:10].replace("-", "")
    if len(raw) == 8 and raw.isdigit():
        return raw
    return datetime.now(UTC).strftime("%Y%m%d")


def _exact_usd_decimal(raw_val: Any) -> Decimal:
    try:
        dec = to_decimal(raw_val if raw_val is not None else 0, allow_negative=False, allow_zero=True)
        return quantize_amount(dec, "USD", rounding=ROUND_HALF_UP)
    except InvalidMoneyError:
        return Decimal("0.00")


def _chunk_narrative(text: str, max_len: int = 4000) -> list[str]:
    clean = _xml_safe(text) or "No narrative text supplied."
    return [clean[i : i + max_len] for i in range(0, len(clean), max_len)]


def generate_fincen_sarx_batch_xml(
    *,
    batch_id: str,
    alerts: Sequence[Mapping[str, Any]],
    transmitter_tin: str = "",
    filing_institution_name: str = "AML Sentinel Reporting Institution",
) -> str:
    """
    Compiles one or more SAR records into an official FinCEN BSA `EFilingBatchXML`
    container (`FormTypeCode="SARX"`).
    """
    seq = 1

    def next_seq() -> str:
        nonlocal seq
        val = str(seq)
        seq += 1
        return val

    total_amount_exact = Decimal("0.00")
    total_parties = 0
    for a in alerts:
        total_amount_exact += _exact_usd_decimal(a.get("amount_base_usd") if a.get("amount_base_usd") is not None else a.get("amount"))
        total_parties += 4  # Transmitter, Filing Institution, Subject, Counterparty

    total_amount_display = total_amount_exact.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    root = ET.Element(
        "EFilingBatchXML",
        {
            "xmlns": FINCEN_BASE_NS,
            "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
            "SeqNum": next_seq(),
            "ActivityCount": str(len(alerts)),
            "TotalAmount": f"{total_amount_display:.2f}",
            "PartyCount": str(total_parties),
            "ActivityAttachmentCount": "0",
            "AttachmentCount": "0",
        },
    )
    ET.SubElement(root, "FormTypeCode").text = "SARX"

    tin_text = _xml_safe(transmitter_tin) or "UNCONFIGURED"
    inst_name = _xml_safe(filing_institution_name) or "Reporting Financial Institution"
    today_fincen = datetime.now(UTC).strftime("%Y%m%d")

    for alert in alerts:
        amt_usd = _exact_usd_decimal(
            alert.get("amount_base_usd") if alert.get("amount_base_usd") is not None else alert.get("amount")
        )
        curr = normalize_currency(str(alert.get("currency") or "USD"), default="USD")
        rule_name = str(alert.get("rule_name") or "SUSPICIOUS_ACTIVITY").upper().strip()
        tx_date = _format_fincen_date(alert.get("tx_timestamp") or alert.get("timestamp"))
        from_date = _format_fincen_date(alert.get("activity_from_date") or tx_date)
        to_date = _format_fincen_date(alert.get("activity_to_date") or tx_date)

        activity = ET.SubElement(root, "Activity", {"SeqNum": next_seq()})
        ET.SubElement(activity, "EFilingPriorDocumentNumber").text = _xml_safe(alert.get("prior_bsa_id") or "")
        ET.SubElement(activity, "FilingDateText").text = today_fincen

        assoc = ET.SubElement(activity, "ActivityAssociation", {"SeqNum": next_seq()})
        ET.SubElement(assoc, "InitialReportIndicator").text = "Y"
        ET.SubElement(assoc, "CorrectsAmendsPriorReportIndicator").text = "N"
        ET.SubElement(assoc, "ContinuingActivityReportIndicator").text = (
            "Y" if alert.get("is_continuing_activity") else "N"
        )

        # Party 35: Transmitter
        p_tx = ET.SubElement(activity, "Party", {"SeqNum": next_seq()})
        ET.SubElement(p_tx, "ActivityPartyTypeCode").text = "35"
        pn_tx = ET.SubElement(p_tx, "PartyName", {"SeqNum": next_seq()})
        ET.SubElement(pn_tx, "PartyNameTypeCode").text = "L"
        ET.SubElement(pn_tx, "RawPartyFullName").text = inst_name
        pi_tx = ET.SubElement(p_tx, "PartyIdentification", {"SeqNum": next_seq()})
        ET.SubElement(pi_tx, "PartyIdentificationNumberText").text = tin_text
        ET.SubElement(pi_tx, "PartyIdentificationTypeCode").text = "4"  # TIN

        # Party 30: Filing Institution
        p_fi = ET.SubElement(activity, "Party", {"SeqNum": next_seq()})
        ET.SubElement(p_fi, "ActivityPartyTypeCode").text = "30"
        pn_fi = ET.SubElement(p_fi, "PartyName", {"SeqNum": next_seq()})
        ET.SubElement(pn_fi, "PartyNameTypeCode").text = "L"
        ET.SubElement(pn_fi, "RawPartyFullName").text = inst_name

        # Party 33: Subject (Sender)
        p_sub = ET.SubElement(activity, "Party", {"SeqNum": next_seq()})
        ET.SubElement(p_sub, "ActivityPartyTypeCode").text = "33"
        pn_sub = ET.SubElement(p_sub, "PartyName", {"SeqNum": next_seq()})
        ET.SubElement(pn_sub, "PartyNameTypeCode").text = "L"
        ET.SubElement(pn_sub, "RawPartyFullName").text = _xml_safe(
            alert.get("sender_name") or alert.get("sender_acc") or "UNKNOWN_SUBJECT"
        )
        acct_sub = ET.SubElement(p_sub, "Account", {"SeqNum": next_seq()})
        ET.SubElement(acct_sub, "AccountNumberText").text = _xml_safe(
            alert.get("sender_acc") or alert.get("sender_account") or "UNKNOWN"
        )

        # Party 34: Counterparty / Beneficiary
        p_cp = ET.SubElement(activity, "Party", {"SeqNum": next_seq()})
        ET.SubElement(p_cp, "ActivityPartyTypeCode").text = "34"
        pn_cp = ET.SubElement(p_cp, "PartyName", {"SeqNum": next_seq()})
        ET.SubElement(pn_cp, "PartyNameTypeCode").text = "L"
        ET.SubElement(pn_cp, "RawPartyFullName").text = _xml_safe(
            alert.get("receiver_name") or alert.get("receiver_acc") or "UNKNOWN_COUNTERPARTY"
        )
        acct_cp = ET.SubElement(p_cp, "Account", {"SeqNum": next_seq()})
        ET.SubElement(acct_cp, "AccountNumberText").text = _xml_safe(
            alert.get("receiver_acc") or alert.get("receiver_account") or "UNKNOWN"
        )

        # SuspiciousActivity block
        sa_el = ET.SubElement(activity, "SuspiciousActivity", {"SeqNum": next_seq()})
        ET.SubElement(sa_el, "AmountUnknownIndicator").text = "N"
        ET.SubElement(sa_el, "NoAmountInvolvedIndicator").text = "N"
        ET.SubElement(sa_el, "TotalSuspiciousAmountText").text = f"{amt_usd:.0f}"
        ET.SubElement(sa_el, "SuspiciousActivityFromDateText").text = from_date
        ET.SubElement(sa_el, "SuspiciousActivityToDateText").text = to_date
        ET.SubElement(sa_el, "CurrencyCode").text = curr
        ET.SubElement(sa_el, "AmountUSD").text = f"{amt_usd:.2f}"

        cat_code, sub_code = _TYPOLOGY_TO_FINCEN_CLASSIFICATION.get(rule_name, ("12", "1201"))
        sac = ET.SubElement(sa_el, "SuspiciousActivityClassification", {"SeqNum": next_seq()})
        ET.SubElement(sac, "SuspiciousActivityTypeID").text = cat_code
        ET.SubElement(sac, "SuspiciousActivitySubtypeID").text = sub_code

        # Narrative chunked cleanly at 4,000 chars per FinCEN BSABatch rules
        narrative_text = str(alert.get("sar_narrative") or alert.get("narrative") or "").strip() or (
            f"Suspicious activity alert {alert.get('id', batch_id)} triggered by {rule_name}."
        )
        for idx, chunk in enumerate(_chunk_narrative(narrative_text), start=1):
            narr_el = ET.SubElement(activity, "ActivityNarrativeInformation", {"SeqNum": next_seq()})
            ET.SubElement(narr_el, "ActivityNarrativeSequenceNumber").text = str(idx)
            ET.SubElement(narr_el, "ActivityNarrativeText").text = chunk

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8")


def generate_fincen_ctrx_xml(
    *,
    ctr_id: str,
    tracking_id: str,
    account_number: str,
    owner_name: str,
    amount: Any,
    currency: str = "USD",
    cash_direction: str = "CASH_IN",
    transaction_date: Any = None,
    transmitter_tin: str = "",
    filing_institution_name: str = "AML Sentinel Reporting Institution",
) -> str:
    """
    Compiles a FinCEN BSA Currency Transaction Report (`31 CFR § 1010.311`)
    into an official `EFilingBatchXML` container (`FormTypeCode="CTRX"`).
    """
    amt_dec = _exact_usd_decimal(amount)
    curr = normalize_currency(str(currency or "USD"), default="USD")
    tx_date = _format_fincen_date(transaction_date)
    today_fincen = datetime.now(UTC).strftime("%Y%m%d")
    direction = str(cash_direction or "CASH_IN").upper().strip()
    is_cash_out = direction in ("CASH_OUT", "WITHDRAWAL", "OUT")

    root = ET.Element(
        "EFilingBatchXML",
        {
            "xmlns": FINCEN_BASE_NS,
            "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
            "SeqNum": "1",
            "ActivityCount": "1",
            "TotalAmount": f"{amt_dec:.2f}",
            "PartyCount": "3",
            "ActivityAttachmentCount": "0",
            "AttachmentCount": "0",
        },
    )
    ET.SubElement(root, "FormTypeCode").text = "CTRX"

    activity = ET.SubElement(root, "Activity", {"SeqNum": "2"})
    ET.SubElement(activity, "FilingDateText").text = today_fincen
    ET.SubElement(activity, "BSATrackingID").text = _xml_safe(tracking_id)

    assoc = ET.SubElement(activity, "ActivityAssociation", {"SeqNum": "3"})
    ET.SubElement(assoc, "InitialReportIndicator").text = "Y"

    # Party 35: Transmitter
    p_tx = ET.SubElement(activity, "Party", {"SeqNum": "4"})
    ET.SubElement(p_tx, "ActivityPartyTypeCode").text = "35"
    pn_tx = ET.SubElement(p_tx, "PartyName", {"SeqNum": "5"})
    ET.SubElement(pn_tx, "RawPartyFullName").text = _xml_safe(filing_institution_name)
    pi_tx = ET.SubElement(p_tx, "PartyIdentification", {"SeqNum": "6"})
    ET.SubElement(pi_tx, "PartyIdentificationNumberText").text = _xml_safe(transmitter_tin) or "UNCONFIGURED"
    ET.SubElement(pi_tx, "PartyIdentificationTypeCode").text = "4"

    # Party 50: Person Conducting Transaction on Own Behalf
    p_sub = ET.SubElement(activity, "Party", {"SeqNum": "7"})
    ET.SubElement(p_sub, "ActivityPartyTypeCode").text = "50"
    pn_sub = ET.SubElement(p_sub, "PartyName", {"SeqNum": "8"})
    ET.SubElement(pn_sub, "PartyNameTypeCode").text = "L"
    ET.SubElement(pn_sub, "RawPartyFullName").text = _xml_safe(owner_name or account_number or "UNKNOWN")
    acct_sub = ET.SubElement(p_sub, "Account", {"SeqNum": "9"})
    ET.SubElement(acct_sub, "AccountNumberText").text = _xml_safe(account_number or "UNKNOWN")

    amt_whole = amt_dec.quantize(Decimal(1), rounding=ROUND_HALF_UP)

    # CurrencyTransactionActivity
    cta = ET.SubElement(activity, "CurrencyTransactionActivity", {"SeqNum": "10"})
    ET.SubElement(cta, "AggregateTransactionIndicator").text = "Y"
    ET.SubElement(cta, "TransactionDateText").text = tx_date
    ET.SubElement(cta, "CurrencyCode").text = curr
    ET.SubElement(cta, "TotalCashInReceiveAmountText").text = "0" if is_cash_out else str(amt_whole)
    ET.SubElement(cta, "TotalCashOutAmountText").text = str(amt_whole) if is_cash_out else "0"
    ET.SubElement(cta, "AmountUSD").text = f"{amt_dec:.2f}"

    detail = ET.SubElement(cta, "CurrencyTransactionActivityDetail", {"SeqNum": "11"})
    ET.SubElement(detail, "CurrencyTransactionActivityDetailTypeCode").text = "55" if is_cash_out else "46"
    ET.SubElement(detail, "DetailTransactionAmountText").text = str(amt_whole)
    ET.SubElement(detail, "InternalCTRReference").text = _xml_safe(ctr_id)

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True).decode("utf-8")
