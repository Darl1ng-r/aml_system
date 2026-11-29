"""
EU goAML (UNODC) XML Export Generator
=====================================
Generates regulatory XML filings conforming to the United Nations Office on Drugs and Crime
(UNODC) goAML Schema 4.0/5.0 used by European Financial Intelligence Units (FIUs) and global
regulators for Suspicious Transaction Reports (STRs) and Suspicious Activity Reports (SARs).
"""

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP
from typing import Any, Dict, Tuple, Union, List

from domain.money import InvalidMoneyError, normalize_currency, quantize_amount, to_decimal

# XML 1.0 forbids NUL and ASCII control chars outside TAB/LF/CR; also strip Trojan Source bidi overrides
_XML_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069\ufeff]")


def _xml_safe_text(val: Any) -> str:
    return _XML_FORBIDDEN_CHARS_RE.sub("", str(val if val is not None else ""))


def _first_present(data: dict[str, Any], keys: list[str], default: Any) -> Any:
    for k in keys:
        if k in data:
            val = data.get(k)
            if val != "":
                return val
    return default


def _normalize_goaml_input(data: tuple | list | dict[str, Any]) -> dict[str, Any]:
    if isinstance(data, (list, tuple)):
        alert_id, rule_name, threat, score, amt, curr, ts, s_acc, s_owner, r_acc, r_owner = data
        return {
            "alert_id": alert_id,
            "rule_name": rule_name,
            "threat": threat,
            "score": score,
            "amt": amt,
            "curr": curr,
            "ts": ts,
            "s_acc": s_acc,
            "s_owner": s_owner,
            "r_acc": r_acc,
            "r_owner": r_owner,
            "txn_id": f"TX-{alert_id}"
        }

    alert_id = _first_present(data, ["alert_id", "id"], "UNKNOWN")
    return {
        "alert_id": alert_id,
        "rule_name": _first_present(data, ["rule_name", "reason"], "SUSPICIOUS_TRANSACTION"),
        "threat": _first_present(data, ["threat_level", "threat"], "HIGH"),
        "score": _first_present(data, ["risk_score", "score"], 0.85),
        "amt": _first_present(data, ["amount", "amt"], 0.0),
        "curr": _first_present(data, ["currency", "curr"], "EUR"),
        "ts": _first_present(data, ["timestamp", "ts"], datetime.now(timezone.utc)),
        "s_acc": _first_present(data, ["sender_account", "sender_account_id", "s_acc"], ""),
        "s_owner": _first_present(data, ["sender_name", "s_owner"], ""),
        "r_acc": _first_present(data, ["receiver_account", "receiver_account_id", "r_acc"], ""),
        "r_owner": _first_present(data, ["receiver_name", "r_owner"], ""),
        "txn_id": _first_present(data, ["transaction_id"], f"TX-{alert_id}")
    }


def generate_goaml_xml(
    data: tuple | list | dict[str, Any],
    narrative: str,
    reporting_entity: str = "AML-SENTINEL-FIU",
    report_code: str = "STR",
    submission_code: str = "E"
) -> str:
    """
    Constructs a UNODC goAML XML payload.

    Args:
        data: Tuple/List format (alert_id, rule_name, threat, score, amt, curr, ts, s_acc, s_owner, r_acc, r_owner)
              or dictionary containing equivalent fields.
        narrative: Analyst/MLRO reasoning narrative.
        reporting_entity: Registered FIU reporting institution code.
        report_code: goAML report type ('STR', 'SAR', 'AIF', 'CTR').
        submission_code: 'E' (Electronic), 'M' (Manual).

    Returns:
        Formatted XML string matching UNODC goAML specifications.
    """
    norm = _normalize_goaml_input(data)
    alert_id = norm["alert_id"]
    rule_name = norm["rule_name"]
    threat = norm["threat"]
    score = norm["score"]
    amt = norm["amt"]
    curr = norm["curr"]
    ts = norm["ts"]
    s_acc = norm["s_acc"]
    s_owner = norm["s_owner"]
    r_acc = norm["r_acc"]
    r_owner = norm["r_owner"]
    txn_id = norm["txn_id"]

    if hasattr(ts, "isoformat"):
        ts_str = ts.isoformat()
    else:
        ts_str = str(ts)

    # Strictly validate currency and finite non-negative Decimal amount (never lossy float())
    try:
        curr_code = normalize_currency(str(curr) if curr is not None else "EUR", default="EUR")
        amt_dec = quantize_amount(
            to_decimal(amt, allow_negative=False, allow_zero=True, field_name="amount_local"),
            curr_code,
            rounding=ROUND_HALF_UP,
        )
    except InvalidMoneyError as exc:
        raise ValueError(f"Invalid goAML monetary payload: {exc}") from exc

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    root = ET.Element("report", {
        "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "schemaVersion": "5.0.0"
    })

    # Header / Reporting Entity Metadata
    ET.SubElement(root, "rentity_id").text = _xml_safe_text(reporting_entity)
    ET.SubElement(root, "rentity_branch").text = "HEADQUARTERS"
    ET.SubElement(root, "submission_code").text = _xml_safe_text(submission_code)
    ET.SubElement(root, "report_code").text = _xml_safe_text(report_code)
    ET.SubElement(root, "entity_reference").text = _xml_safe_text(alert_id)
    ET.SubElement(root, "submission_date").text = now_iso
    ET.SubElement(root, "currency_code_local").text = curr_code

    # Narrative & Reason
    ET.SubElement(root, "reason").text = _xml_safe_text(f"[{rule_name} | {threat} | Score: {score}] {narrative}")
    ET.SubElement(root, "action").text = "TRANSACTION_BLOCKED_AND_REFERRED"

    # Transaction node
    txn_elem = ET.SubElement(root, "transaction")
    ET.SubElement(txn_elem, "transactionnumber").text = _xml_safe_text(txn_id)
    ET.SubElement(txn_elem, "internal_ref_number").text = _xml_safe_text(alert_id)
    ET.SubElement(txn_elem, "transaction_location").text = "CORE_BANKING_SWIFT"
    ET.SubElement(txn_elem, "transaction_description").text = _xml_safe_text(f"Triggered AML rule: {rule_name}")
    ET.SubElement(txn_elem, "date_transaction").text = _xml_safe_text(ts_str)
    ET.SubElement(txn_elem, "amount_local").text = format(amt_dec, "f")

    # Originator / From Client
    from_client = ET.SubElement(txn_elem, "t_from_my_client")
    from_account = ET.SubElement(from_client, "from_account")
    ET.SubElement(from_account, "institution_name").text = "AML Sentinel Partner Bank"
    ET.SubElement(from_account, "account_number").text = _xml_safe_text(s_acc)
    ET.SubElement(from_account, "account_name").text = _xml_safe_text(s_owner)
    ET.SubElement(from_account, "currency_code").text = curr_code

    # Beneficiary / To Counterparty
    to_client = ET.SubElement(txn_elem, "t_to")
    to_account = ET.SubElement(to_client, "to_account")
    ET.SubElement(to_account, "institution_name").text = "External Beneficiary Institution"
    ET.SubElement(to_account, "account_number").text = _xml_safe_text(r_acc)
    ET.SubElement(to_account, "account_name").text = _xml_safe_text(r_owner)
    ET.SubElement(to_account, "currency_code").text = curr_code

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8").decode("utf-8")
