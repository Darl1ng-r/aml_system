"""
EU goAML (UNODC) XML Export Generator
=====================================
Generates regulatory XML filings conforming to the United Nations Office on Drugs and Crime
(UNODC) goAML Schema 4.0/5.0 used by European Financial Intelligence Units (FIUs) and global
regulators for Suspicious Transaction Reports (STRs) and Suspicious Activity Reports (SARs).
"""

import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP
from typing import Any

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
            "txn_id": f"TX-{alert_id}",
            "rentity_branch": "MAIN_BRANCH",
            "action": "UNDER_INVESTIGATION_REFERRED",
            "transaction_location": "ELECTRONIC_CHANNEL",
            "transmode_code": "A",
            "from_funds_code": "A",
            "to_funds_code": "A",
            "sender_country": "XX",
            "receiver_country": "XX",
            "sender_institution": "REPORTING_INSTITUTION",
            "receiver_institution": "COUNTERPARTY_INSTITUTION",
            "reporting_person": {"first_name": "MLRO", "last_name": "ComplianceOfficer"},
            "report_indicators": [str(rule_name or "SUSPICIOUS_TRANSACTION")],
            "transactions": None,
        }

    alert_id = _first_present(data, ["alert_id", "id"], "UNKNOWN")
    rule_name = _first_present(data, ["rule_name", "reason"], "SUSPICIOUS_TRANSACTION")
    raw_indicators = data.get("report_indicators")
    if isinstance(raw_indicators, (list, tuple)) and raw_indicators:
        indicators = [str(ind) for ind in raw_indicators if str(ind).strip()]
    else:
        indicators = [str(rule_name)]
    return {
        "alert_id": alert_id,
        "rule_name": rule_name,
        "threat": _first_present(data, ["threat_level", "threat"], "HIGH"),
        "score": _first_present(data, ["risk_score", "score"], 0.85),
        "amt": _first_present(data, ["amount", "amt"], 0.0),
        "curr": _first_present(data, ["currency", "curr"], "EUR"),
        "ts": _first_present(data, ["timestamp", "ts"], datetime.now(UTC)),
        "s_acc": _first_present(data, ["sender_account", "sender_account_id", "s_acc"], ""),
        "s_owner": _first_present(data, ["sender_name", "s_owner"], ""),
        "r_acc": _first_present(data, ["receiver_account", "receiver_account_id", "r_acc"], ""),
        "r_owner": _first_present(data, ["receiver_name", "r_owner"], ""),
        "txn_id": _first_present(data, ["transaction_id"], f"TX-{alert_id}"),
        "rentity_branch": _first_present(data, ["rentity_branch", "branch"], "MAIN_BRANCH"),
        "action": _first_present(data, ["action", "disposition_action"], "UNDER_INVESTIGATION_REFERRED"),
        "transaction_location": _first_present(data, ["transaction_location", "channel"], "ELECTRONIC_CHANNEL"),
        "transmode_code": _first_present(data, ["transmode_code"], "A"),
        "from_funds_code": _first_present(data, ["from_funds_code"], "A"),
        "to_funds_code": _first_present(data, ["to_funds_code"], "A"),
        "sender_country": _first_present(data, ["sender_country", "origin_country", "country"], "XX"),
        "receiver_country": _first_present(data, ["receiver_country", "destination_country", "country"], "XX"),
        "sender_institution": _first_present(data, ["sender_institution", "reporting_institution_name"], "REPORTING_INSTITUTION"),
        "receiver_institution": _first_present(data, ["receiver_institution", "counterparty_institution_name"], "COUNTERPARTY_INSTITUTION"),
        "reporting_person": data.get("reporting_person") or {"first_name": "MLRO", "last_name": "ComplianceOfficer"},
        "report_indicators": indicators,
        "transactions": data.get("transactions"),
    }


def _append_goaml_transaction(
    root: ET.Element,
    *,
    txn_id: Any,
    alert_id: Any,
    rule_name: Any,
    ts: Any,
    amt: Any,
    curr: Any,
    s_acc: Any,
    s_owner: Any,
    r_acc: Any,
    r_owner: Any,
    tx_location: str,
    transmode_code: str,
    from_funds_code: str,
    to_funds_code: str,
    sender_country: str,
    receiver_country: str,
    sender_institution: str,
    receiver_institution: str,
) -> str:
    ts_str = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
    try:
        curr_code = normalize_currency(str(curr) if curr is not None else "EUR", default="EUR")
        amt_dec = quantize_amount(
            to_decimal(amt, allow_negative=False, allow_zero=True, field_name="amount_local"),
            curr_code,
            rounding=ROUND_HALF_UP,
        )
    except InvalidMoneyError as exc:
        raise ValueError(f"Invalid goAML monetary payload: {exc}") from exc

    txn_elem = ET.SubElement(root, "transaction")
    ET.SubElement(txn_elem, "transactionnumber").text = _xml_safe_text(txn_id)
    ET.SubElement(txn_elem, "internal_ref_number").text = _xml_safe_text(alert_id)
    ET.SubElement(txn_elem, "transaction_location").text = _xml_safe_text(tx_location)
    ET.SubElement(txn_elem, "transaction_description").text = _xml_safe_text(f"Triggered AML rule: {rule_name}")
    ET.SubElement(txn_elem, "date_transaction").text = _xml_safe_text(ts_str)
    ET.SubElement(txn_elem, "transmode_code").text = _xml_safe_text(transmode_code)
    ET.SubElement(txn_elem, "amount_local").text = format(amt_dec, "f")

    from_client = ET.SubElement(txn_elem, "t_from_my_client")
    ET.SubElement(from_client, "from_funds_code").text = _xml_safe_text(from_funds_code)
    from_account = ET.SubElement(from_client, "from_account")
    ET.SubElement(from_account, "institution_name").text = _xml_safe_text(sender_institution)
    ET.SubElement(from_account, "account_number").text = _xml_safe_text(s_acc)
    ET.SubElement(from_account, "account_name").text = _xml_safe_text(s_owner)
    ET.SubElement(from_account, "currency_code").text = curr_code
    ET.SubElement(from_client, "from_country").text = _xml_safe_text(sender_country).upper()[:2] or "XX"

    to_client = ET.SubElement(txn_elem, "t_to")
    ET.SubElement(to_client, "to_funds_code").text = _xml_safe_text(to_funds_code)
    to_account = ET.SubElement(to_client, "to_account")
    ET.SubElement(to_account, "institution_name").text = _xml_safe_text(receiver_institution)
    ET.SubElement(to_account, "account_number").text = _xml_safe_text(r_acc)
    ET.SubElement(to_account, "account_name").text = _xml_safe_text(r_owner)
    ET.SubElement(to_account, "currency_code").text = curr_code
    ET.SubElement(to_client, "to_country").text = _xml_safe_text(receiver_country).upper()[:2] or "XX"
    return curr_code


def generate_goaml_xml(
    data: tuple | list | dict[str, Any],
    narrative: str,
    reporting_entity: str = "AML-SENTINEL-FIU",
    report_code: str = "STR",
    submission_code: str = "E"
) -> str:
    """
    Constructs a UNODC goAML 5.0 XML payload including mandatory reporting_person,
    transmode_code, from_funds_code/to_funds_code, country codes, report_indicators,
    and optional multi-transaction lists.
    """
    norm = _normalize_goaml_input(data)
    alert_id = norm["alert_id"]
    rule_name = norm["rule_name"]
    threat = norm["threat"]
    score = norm["score"]

    # Validate primary currency upfront so report header currency is guaranteed ISO-4217
    try:
        curr_code = normalize_currency(str(norm["curr"]) if norm["curr"] is not None else "EUR", default="EUR")
    except InvalidMoneyError as exc:
        raise ValueError(f"Invalid goAML monetary payload: {exc}") from exc

    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    root = ET.Element("report", {
        "xmlns:xsi": "http://www.w3.org/2001/XMLSchema-instance",
        "schemaVersion": "5.0.0"
    })

    # Header / Reporting Entity Metadata
    ET.SubElement(root, "rentity_id").text = _xml_safe_text(reporting_entity)
    ET.SubElement(root, "rentity_branch").text = _xml_safe_text(norm["rentity_branch"])
    ET.SubElement(root, "submission_code").text = _xml_safe_text(submission_code)
    ET.SubElement(root, "report_code").text = _xml_safe_text(report_code)
    ET.SubElement(root, "entity_reference").text = _xml_safe_text(alert_id)
    ET.SubElement(root, "submission_date").text = now_iso
    ET.SubElement(root, "currency_code_local").text = curr_code

    # Mandatory UNODC goAML 5.0 reporting_person
    rp_data = norm["reporting_person"] if isinstance(norm["reporting_person"], dict) else {}
    rp_elem = ET.SubElement(root, "reporting_person")
    ET.SubElement(rp_elem, "first_name").text = _xml_safe_text(rp_data.get("first_name") or "MLRO")
    ET.SubElement(rp_elem, "last_name").text = _xml_safe_text(rp_data.get("last_name") or "ComplianceOfficer")
    if rp_data.get("email"):
        ET.SubElement(rp_elem, "email").text = _xml_safe_text(rp_data["email"])

    # Narrative & Reason
    ET.SubElement(root, "reason").text = _xml_safe_text(f"[{rule_name} | {threat} | Score: {score}] {narrative}")
    ET.SubElement(root, "action").text = _xml_safe_text(norm["action"])

    # One or more transactions
    multi_txs = norm.get("transactions")
    if isinstance(multi_txs, list) and multi_txs:
        for idx, tx_item in enumerate(multi_txs, start=1):
            _append_goaml_transaction(
                root,
                txn_id=tx_item.get("transaction_id") or f"TX-{alert_id}-{idx}",
                alert_id=alert_id,
                rule_name=tx_item.get("rule_name") or rule_name,
                ts=tx_item.get("timestamp") or norm["ts"],
                amt=tx_item.get("amount", 0.0),
                curr=tx_item.get("currency") or curr_code,
                s_acc=tx_item.get("sender_account") or norm["s_acc"],
                s_owner=tx_item.get("sender_name") or norm["s_owner"],
                r_acc=tx_item.get("receiver_account") or norm["r_acc"],
                r_owner=tx_item.get("receiver_name") or norm["r_owner"],
                tx_location=str(tx_item.get("transaction_location") or norm["transaction_location"]),
                transmode_code=str(tx_item.get("transmode_code") or norm["transmode_code"]),
                from_funds_code=str(tx_item.get("from_funds_code") or norm["from_funds_code"]),
                to_funds_code=str(tx_item.get("to_funds_code") or norm["to_funds_code"]),
                sender_country=str(tx_item.get("sender_country") or norm["sender_country"]),
                receiver_country=str(tx_item.get("receiver_country") or norm["receiver_country"]),
                sender_institution=str(tx_item.get("sender_institution") or norm["sender_institution"]),
                receiver_institution=str(tx_item.get("receiver_institution") or norm["receiver_institution"]),
            )
    else:
        _append_goaml_transaction(
            root,
            txn_id=norm["txn_id"],
            alert_id=alert_id,
            rule_name=rule_name,
            ts=norm["ts"],
            amt=norm["amt"],
            curr=curr_code,
            s_acc=norm["s_acc"],
            s_owner=norm["s_owner"],
            r_acc=norm["r_acc"],
            r_owner=norm["r_owner"],
            tx_location=str(norm["transaction_location"]),
            transmode_code=str(norm["transmode_code"]),
            from_funds_code=str(norm["from_funds_code"]),
            to_funds_code=str(norm["to_funds_code"]),
            sender_country=str(norm["sender_country"]),
            receiver_country=str(norm["receiver_country"]),
            sender_institution=str(norm["sender_institution"]),
            receiver_institution=str(norm["receiver_institution"]),
        )

    # Mandatory UNODC goAML 5.0 report_indicators
    ind_elem = ET.SubElement(root, "report_indicators")
    for ind in norm["report_indicators"]:
        ET.SubElement(ind_elem, "indicator").text = _xml_safe_text(ind)

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="utf-8").decode("utf-8")
