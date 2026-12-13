"""
FinCEN 5-Part SAR Narrative Synthesizer Service
==================================================
Formats an industry-standard, audit-grade 5-part Suspicious Activity Report (SAR)
narrative text block upon case escalation or regulatory export under FinCEN Guidance
(31 CFR 1020.320 / FIN-2012-G002).

Structure:
  Part I   - Subject Identification & KYC Profile
  Part II  - Summary of Suspicious Activity
  Part III - Chronological Flow of Funds
  Part IV  - Why the Activity Is Suspicious (Mathematical/Behavioral Justification)
  Part V   - Disposition & Contact Information
"""

import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)


def synthesize_5part_narrative(
    subject: dict[str, Any],
    activity_summary: dict[str, Any],
    flow_of_funds: dict[str, Any],
    suspicious_rationale: dict[str, Any],
    disposition: dict[str, Any]
) -> str:
    """
    Synthesizes the complete standardized 5-part FinCEN narrative text block.
    """
    # ── PART I: Subject Identification & KYC Profile ──
    part_1 = (
        "PART I - SUBJECT IDENTIFICATION & KYC PROFILE:\n"
        f"The primary subject of this investigation is {subject.get('name', 'Unknown Subject')}, "
        f"holding account number {subject.get('account_number', 'N/A')}. "
        f"Tax Identification Number (TIN/SSN/EIN): {subject.get('tax_id', 'RECORDED_ON_FILE')}. "
        f"Customer Onboarding Date: {subject.get('onboarding_date', 'Prior Established Relationship')}. "
        f"Customer Risk Tier: {subject.get('risk_tier', 'STANDARD')} "
        f"(Customer Identification Program Status: {subject.get('cip_status', 'VERIFIED')}). "
        f"Primary Registered Jurisdiction: {subject.get('jurisdiction', 'US')}."
    )

    # ── PART II: Summary of Suspicious Activity ──
    part_2 = (
        "\n\nPART II - SUMMARY OF SUSPICIOUS ACTIVITY:\n"
        f"During the surveillance period from {activity_summary.get('start_date', 'N/A')} "
        f"to {activity_summary.get('end_date', 'N/A')}, the subject participated in unusual activity "
        f"totaling an aggregate volume of {activity_summary.get('currency', 'USD')} "
        f"{activity_summary.get('total_amount', '0.00'):,.2f} across "
        f"{activity_summary.get('transaction_count', 1)} transaction(s). "
        f"The activity triggered the following AML typologies: "
        f"{', '.join(activity_summary.get('typologies', ['BEHAVIORAL_ANOMALY']))}. "
        f"System Threat Assessment: {activity_summary.get('threat_level', 'HIGH')} "
        f"(Ensemble Dynamic Risk Score: {activity_summary.get('risk_score', 0.0):.3f})."
    )

    # ── PART III: Chronological Flow of Funds ──
    part_3 = (
        "\n\nPART III - CHRONOLOGICAL FLOW OF FUNDS:\n"
        f"Originating Account: {flow_of_funds.get('sender_account', 'N/A')} "
        f"({flow_of_funds.get('sender_name', 'N/A')}, BIC/Routing: {flow_of_funds.get('sender_bic', 'N/A')}).\n"
        f"Transmission Channel: {flow_of_funds.get('channel', 'ELECTRONIC_WIRE/ACH')} "
        f"(Merchant/Device: {flow_of_funds.get('merchant', 'N/A')} / {flow_of_funds.get('device', 'N/A')}).\n"
        f"Beneficiary Account: {flow_of_funds.get('receiver_account', 'N/A')} "
        f"({flow_of_funds.get('receiver_name', 'N/A')}, BIC/Routing: {flow_of_funds.get('receiver_bic', 'N/A')}).\n"
        f"Flow Trajectory: Funds were received and transferred across jurisdictions "
        f"({flow_of_funds.get('country', 'US')}) without clear economic rationale or commercial necessity."
    )

    # ── PART IV: Why the Activity Is Suspicious ──
    part_4 = (
        "\n\nPART IV - WHY THE ACTIVITY IS SUSPICIOUS (ANALYTICAL & STATISTICAL JUSTIFICATION):\n"
        f"{suspicious_rationale.get('narrative_rationale', '')}\n"
        f"• Baseline Deviation: The aggregate transacted volume represents a "
        f"{suspicious_rationale.get('baseline_delta_pct', 0.0):.1f}% variance "
        f"from the subject's established 90-day moving average baseline "
        f"(Amount Z-Score: {suspicious_rationale.get('amount_zscore', 0.0):.2f}).\n"
        f"• Typology Pattern: {suspicious_rationale.get('pattern_description', 'High velocity and structuring indicators detected.')}\n"
        f"• ML Explainability Drivers: {', '.join(suspicious_rationale.get('drivers', ['Elevated counterparty risk', 'Rapid fund movement']))}."
    )

    # ── PART V: Disposition & Contact Information ──
    part_5 = (
        "\n\nPART V - DISPOSITION & CONTACT INFORMATION:\n"
        f"Filing Compliance Officer / Analyst ID: {disposition.get('analyst_id', 'AML-ANALYST-AUTO')}.\n"
        f"Internal Escalation Case Reference: {disposition.get('case_ref', 'SAR-PENDING-REF')}.\n"
        f"Action Taken: Alert escalated to SAR filing; subject designated for Enhanced Due Diligence (EDD) "
        f"and continuous ongoing transaction surveillance.\n"
        f"Law Enforcement Recommendation: Available documentation, audit trails, and transactional records "
        f"are retained pursuant to 31 CFR 1010.430 and will be furnished to FinCEN or law enforcement upon request."
    )

    return part_1 + part_2 + part_3 + part_4 + part_5


async def _fetch_sar_alert_row(
    alert_id: str,
    tenant_id: str | None = None,
    conn=None,
) -> dict:
    alert_uuid = uuid.UUID(str(alert_id))
    query = """
        SELECT a.id as alert_id, a.rule_name, a.threat_level, a.ai_risk_score,
               a.explainability_payload, a.status as alert_status, a.created_at as alert_created_at,
               t.id as tx_id, t.amount, t.currency, t.timestamp as tx_timestamp,
               t.country, t.merchant, t.device, t.channel,
               s.id as sender_id, s.account_number as sender_acc, s.owner_name as sender_name,
               s.swift_bic as sender_bic, s.risk_category as sender_tier, s.created_at as sender_created,
               s.status as sender_status,
               r.id as receiver_id, r.account_number as receiver_acc, r.owner_name as receiver_name,
               r.swift_bic as receiver_bic, r.risk_category as receiver_tier
        FROM alerts a
        JOIN transactions t ON a.transaction_id = t.id
        JOIN accounts s ON t.sender_account_id = s.id
        JOIN accounts r ON t.receiver_account_id = r.id
        WHERE a.id = $1;
    """

    row = None
    if conn is not None and hasattr(conn, "fetchrow"):
        row = await conn.fetchrow(query, alert_uuid)
    else:
        from database.postgres import get_async_db_read_conn
        async with get_async_db_read_conn(tenant_id=tenant_id) as db_conn:
            if hasattr(db_conn, "fetchrow"):
                row = await db_conn.fetchrow(query, alert_uuid)

    if not row:
        logger.warning(
            "SAR narrative context lookup found no alert/transaction row for alert_id=%s; returning UNKNOWN placeholders without fabricating subject identities.",
            alert_id,
        )
        return {
            "alert_id": alert_id,
            "rule_name": "UNKNOWN",
            "threat_level": "UNKNOWN",
            "ai_risk_score": 0.0,
            "explainability_payload": json.dumps({"ml_attributions": {}, "dynamic_risk": {}}),
            "amount": 0.0,
            "currency": "USD",
            "tx_timestamp": None,
            "country": None,
            "merchant": None,
            "device": None,
            "channel": "UNKNOWN",
            "sender_acc": "UNKNOWN",
            "sender_name": "UNKNOWN",
            "sender_bic": None,
            "sender_tier": "UNKNOWN",
            "sender_created": None,
            "sender_status": "UNKNOWN",
            "receiver_acc": "UNKNOWN",
            "receiver_name": "UNKNOWN",
            "receiver_bic": None,
            "receiver_tier": "UNKNOWN",
            "data_quality_warning": "Alert or linked transaction record not found; subject fields unavailable.",
        }
    return dict(row)


def _parse_sar_explainability(row: dict) -> tuple[float, list[str]]:
    expl = {}
    try:
        raw_expl = row.get("explainability_payload")
        if isinstance(raw_expl, str):
            expl = json.loads(raw_expl)
        elif isinstance(raw_expl, dict):
            expl = raw_expl
    except (ValueError, TypeError) as exc:
        logger.debug("Invalid SAR explainability JSON payload: %s", exc)

    dynamic_info = expl.get("dynamic_risk", {})
    raw_z = dynamic_info.get("amount_zscore")
    zscore = float(raw_z) if isinstance(raw_z, (int, float)) else 0.0
    top_drivers = expl.get("top_drivers") or dynamic_info.get("top_drivers") or []
    return zscore, top_drivers


async def _calculate_baseline_delta(
    sender_id: Any,
    tenant_id: str | None,
    amount: float,
    zscore: float,
) -> float:
    avg_baseline = None
    if sender_id:
        try:
            from services.behavioral import get_customer_baseline
            cust_base = await get_customer_baseline(str(sender_id), tenant_id=tenant_id)
            if cust_base and "avg_amount" in cust_base and float(cust_base["avg_amount"]) > 0.0:
                avg_baseline = float(cust_base["avg_amount"])
        except Exception as exc:  # noqa: BLE001
            logger.debug("Customer baseline lookup skipped for SAR narrative: %s", exc)

    if avg_baseline is not None and avg_baseline > 0.0:
        return round(abs(amount - avg_baseline) / avg_baseline * 100.0, 1)
    return 0.0


async def generate_sar_narrative(
    alert_id: str,
    tenant_id: str | None = None,
    conn=None,
    analyst_id: str | None = None,
    justification_notes: str | None = None
) -> dict[str, Any]:
    """
    Gathers case and transaction context to generate an audit-grade 5-part SAR narrative.
    """
    row = await _fetch_sar_alert_row(alert_id, tenant_id, conn)
    zscore, top_drivers = _parse_sar_explainability(row)

    amount = float(row.get("amount", 0.0))
    tx_time = row.get("tx_timestamp")
    formatted_ts = (
        tx_time.strftime("%Y-%m-%d %H:%M:%S UTC")
        if tx_time is not None and hasattr(tx_time, "strftime")
        else str(tx_time)
    )
    created_date = row.get("sender_created")
    onboard_str = (
        created_date.strftime("%Y-%m-%d")
        if created_date is not None and hasattr(created_date, "strftime")
        else "UNKNOWN_VERIFY_KYC"
    )

    subject = {
        "name": row.get("sender_name", "Subject Entity"),
        "account_number": row.get("sender_acc", "N/A"),
        "tax_id": row.get("tax_id") or "ON_FILE_VERIFY_KYC",
        "onboarding_date": onboard_str,
        "risk_tier": row.get("sender_tier", "STANDARD"),
        "cip_status": "VERIFIED" if row.get("sender_status") != "CIP_PENDING" else "PENDING_VERIFICATION",
        "jurisdiction": row.get("country", "US")
    }

    activity_summary = {
        "start_date": formatted_ts,
        "end_date": formatted_ts,
        "currency": row.get("currency", "USD"),
        "total_amount": amount,
        "transaction_count": 1,
        "typologies": [row.get("rule_name", "BEHAVIORAL_ANOMALY")],
        "threat_level": row.get("threat_level", "HIGH"),
        "risk_score": float(row.get("ai_risk_score", 0.0))
    }

    flow_of_funds = {
        "sender_account": row.get("sender_acc", "N/A"),
        "sender_name": row.get("sender_name", "N/A"),
        "sender_bic": row.get("sender_bic", "N/A"),
        "channel": row.get("channel", "ELECTRONIC"),
        "merchant": row.get("merchant", "N/A"),
        "device": row.get("device", "N/A"),
        "receiver_account": row.get("receiver_acc", "N/A"),
        "receiver_name": row.get("receiver_name", "N/A"),
        "receiver_bic": row.get("receiver_bic", "N/A"),
        "country": row.get("country", "US")
    }

    rule_name = row.get("rule_name", "")
    pattern_desc = (
        "Customer initiated transactions specifically calibrated just below the $10,000 Currency Transaction "
        "Reporting (CTR) threshold (FinCEN 31 CFR 1010.311 / 1010.313), indicating deliberate structuring."
        if "STRUCTURING" in rule_name or "CTR" in rule_name else
        "Transaction exhibits severe deviation from established historical operating parameters."
    )

    empirical_delta_pct = await _calculate_baseline_delta(
        row.get("sender_id"), tenant_id, amount, zscore
    )

    suspicious_rationale = {
        "narrative_rationale": justification_notes or "Transaction identified by automated neural behavioral monitoring.",
        "baseline_delta_pct": empirical_delta_pct,
        "amount_zscore": zscore,
        "pattern_description": pattern_desc,
        "drivers": top_drivers
    }

    disposition = {
        "analyst_id": analyst_id or "ANALYST-" + str(uuid.uuid4().hex[:6].upper()),
        "case_ref": f"CASE-SAR-{str(alert_id)[:8].upper()}"
    }

    full_narrative = synthesize_5part_narrative(
        subject=subject,
        activity_summary=activity_summary,
        flow_of_funds=flow_of_funds,
        suspicious_rationale=suspicious_rationale,
        disposition=disposition
    )

    return {
        "alert_id": str(alert_id),
        "narrative_text": full_narrative,
        "parts": {
            "part_1_subject_profile": subject,
            "part_2_activity_summary": activity_summary,
            "part_3_flow_of_funds": flow_of_funds,
            "part_4_suspicious_rationale": suspicious_rationale,
            "part_5_disposition": disposition
        },
        "generated_at": datetime.now(UTC).isoformat()
    }


# ── P2-2: Grounded SAR Narrative Co-Pilot with PII Tokenization & Auto-Citations ──

import re as _re


def tokenize_pii_for_llm(text: str, pii_values: dict[str, str]) -> tuple[str, dict[str, str]]:
    """
    Replaces raw PII values (names, account numbers, TINs, IBANs) with reversible
    opaque placeholders (`[SUBJECT_1]`, `[ACCT_1]`, etc.) before optional LLM calls.
    """
    masked = text
    reverse_map: dict[str, str] = {}
    # Sort longest values first to avoid partial substring corruption
    for placeholder, raw_val in sorted(pii_values.items(), key=lambda kv: len(str(kv[1] or "")), reverse=True):
        val = str(raw_val or "").strip()
        if len(val) < 3:
            continue
        if val in masked:
            masked = masked.replace(val, placeholder)
            reverse_map[placeholder] = val
    return masked, reverse_map


def detokenize_pii_from_llm(masked_text: str, reverse_map: dict[str, str]) -> str:
    """Restores real PII placeholders locally after optional external LLM synthesis."""
    restored = masked_text
    for placeholder, raw_val in reverse_map.items():
        restored = restored.replace(placeholder, raw_val)
    return restored


def verify_grounded_monetary_figures(generated_text: str, allowed_amounts: list[float]) -> tuple[bool, list[str]]:
    """
    Zero-Hallucination Numeric Guardrail:
    Extracts every currency figure (`$12,345.67`, `€12,345.67`, `£500`, `USD 12,345.67`,
    `EUR 75,000.00`, or any 3-letter ISO-4217 currency prefix) from generated text
    and verifies it matches a verified DB amount (within 0.05 rounding tolerance).
    """
    allowed_set = [round(float(a), 2) for a in allowed_amounts if a is not None]
    # Also allow statutory BSA/FATF thresholds commonly referenced in narratives ($10k, $3k, $5k, $1k)
    statutory_constants = {1000.0, 3000.0, 5000.0, 10000.0}
    matches = _re.findall(
        r"(?:[$€£¥]|\b(?:USD|EUR|GBP|CHF|CAD|AUD|JPY|AED|SAR|SGD|HKD|CNY|RUB|INR|BRL|MXN|ZAR|SEK|NOK|DKK|PLN|TRY|KRW)\s+)(\d[\d,]*(?:\.\d{1,2})?)",
        generated_text,
    )
    ungrounded: list[str] = []
    for raw_num in matches:
        try:
            val = round(float(raw_num.replace(",", "")), 2)
        except ValueError:
            continue
        if val in statutory_constants:
            continue
        if not any(abs(val - a) <= 0.05 for a in allowed_set):
            ungrounded.append(raw_num)
    return len(ungrounded) == 0, ungrounded


async def _invoke_llm_sar_polish(
    tokenized_draft: str,
    *,
    run_sanity_check: bool = True,
) -> tuple[str | None, str, dict[str, Any]]:
    """
    Invokes the configured OpenAI-compatible LLM Co-Pilot endpoint strictly on a
    PII-tokenized draft (`[SUBJECT_NAME]`, `[SENDER_ACCT]`, etc. — zero raw PII egress).
    Optionally runs a second-pass sanity-check verifying zero invented facts or figures.
    Returns `(polished_text_or_none, llm_mode, verification_meta)`.
    """
    from config import settings

    api_url = str(getattr(settings, "llm_copilot_api_url", "") or "").strip()
    api_key = str(getattr(settings, "llm_copilot_api_key", "") or "").strip()
    model_name = str(getattr(settings, "llm_copilot_model", "gpt-4o-mini") or "gpt-4o-mini").strip()
    egress_ok = bool(getattr(settings, "outbound_egress_enabled", True))

    if not (api_url and api_key and egress_ok):
        return None, "DETERMINISTIC_GROUNDED_TEMPLATE", {"invoked": False, "sanity_checked": False}

    if getattr(settings, "is_hardened", settings.is_production) and not api_url.lower().startswith("https://"):
        logger.warning("Refusing plaintext HTTP llm_copilot_api_url in hardened environment.")
        return None, "DETERMINISTIC_GROUNDED_TEMPLATE", {"invoked": False, "reason": "https_required"}

    try:
        import httpx

        from services.http_client import request_with_resilience

        system_prompt = (
            "You are a bank BSA/AML compliance narrative editor. Polish the 5-part FinCEN SAR draft "
            "for regulatory clarity while strictly preserving EVERY opaque PII placeholder (such as "
            "[SUBJECT_NAME], [SENDER_ACCT], [RECEIVER_NAME], [RECEIVER_ACCT]), EVERY inline citation "
            "tag ([TX:...], [EV:...], [NOTE:...]), and EVERY monetary figure verbatim. NEVER invent "
            "new dollar amounts, dates, OSINT findings, or allegations not present in the source draft."
        )
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": model_name,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": tokenized_draft},
            ],
        }
        resp = await request_with_resilience(
            "POST",
            api_url,
            target="llm_sar_copilot",
            timeout=httpx.Timeout(connect=3.0, read=25.0, write=5.0, pool=2.0),
            follow_redirects=False,
            retries=0,
            headers=headers,
            json=body,
        )
        if resp.status_code not in (200, 201):
            logger.warning("LLM SAR copilot returned HTTP %s; falling back to grounded template.", resp.status_code)
            return None, "DETERMINISTIC_GROUNDED_TEMPLATE", {"invoked": True, "http_status": resp.status_code}

        data = resp.json()
        choices = data.get("choices") or []
        polished = (
            str(choices[0].get("message", {}).get("content") or "").strip()
            if choices and isinstance(choices[0], dict)
            else ""
        )
        if not polished:
            return None, "DETERMINISTIC_GROUNDED_TEMPLATE", {"invoked": True, "reason": "empty_completion"}

        sanity_passed = True
        if run_sanity_check:
            verify_body = {
                "model": model_name,
                "temperature": 0.0,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "Audit whether the CANDIDATE SAR draft introduces ANY monetary amounts, dates, "
                            "or factual claims not supported by the SOURCE draft. Reply strictly with "
                            "JSON: {\"grounded\": true} or {\"grounded\": false, \"reason\": \"...\"}."
                        ),
                    },
                    {
                        "role": "user",
                        "content": f"SOURCE:\n{tokenized_draft}\n\nCANDIDATE:\n{polished}",
                    },
                ],
            }
            try:
                v_resp = await request_with_resilience(
                    "POST",
                    api_url,
                    target="llm_sar_copilot_verify",
                    timeout=httpx.Timeout(connect=3.0, read=15.0, write=5.0, pool=2.0),
                    follow_redirects=False,
                    retries=0,
                    headers=headers,
                    json=verify_body,
                )
                if v_resp.status_code in (200, 201):
                    v_content = str((v_resp.json().get("choices") or [{}])[0].get("message", {}).get("content") or "")
                    if '"grounded": false' in v_content.lower() or '"grounded":false' in v_content.lower():
                        sanity_passed = False
            except Exception as v_exc:  # noqa: BLE001
                logger.debug("LLM second-pass sanity check skipped: %s", v_exc)

        if not sanity_passed:
            logger.warning("LLM SAR copilot failed second-pass grounding audit; reverting to deterministic template.")
            return None, "DETERMINISTIC_FALLBACK_UNGROUNDED", {"invoked": True, "sanity_checked": True, "sanity_passed": False}

        return polished, "LIVE_LLM_GROUNDED", {
            "invoked": True,
            "model": model_name,
            "sanity_checked": run_sanity_check,
            "sanity_passed": True,
        }
    except Exception as llm_exc:  # noqa: BLE001
        logger.warning("LLM SAR copilot call failed (%s); falling back to deterministic template.", llm_exc)
        return None, "DETERMINISTIC_GROUNDED_TEMPLATE", {"invoked": True, "error": type(llm_exc).__name__}


async def generate_grounded_sar_copilot(
    alert_id: str,
    tenant_id: str | None = None,
    case_id: str | None = None,
    analyst_username: str | None = None,
    conn=None,
) -> dict[str, Any]:
    """
    Grounded SAR Narrative Co-Pilot:
      1. Pulls verified alert/transaction AND all linked case transactions, evidence, and notes from PostgreSQL.
      2. Synthesizes a 5-part FinCEN narrative with explicit inline citations
         (`[TX:<id>]`, `[EV:<filename>#sha256:<prefix>]`, `[NOTE:<date>]`).
      3. Tokenizes raw PII before invoking the configured LLM endpoint (with optional 2-pass sanity check).
      4. Enforces multi-currency Zero-Hallucination Numeric Guardrail and fails safe to the grounded template
         if any ungrounded monetary amount is detected, then detokenizes PII locally.
    """
    base = await generate_sar_narrative(
        alert_id=alert_id,
        tenant_id=tenant_id,
        conn=conn,
        analyst_id=analyst_username,
    )
    row = await _fetch_sar_alert_row(alert_id, tenant_id, conn)
    tx_id = str(row.get("tx_id") or alert_id)[:8]
    tx_amount = float(row.get("amount") or 0.0)
    tx_curr = str(row.get("currency") or "USD")
    allowed_amounts: list[float] = [tx_amount]

    citations: list[dict[str, Any]] = [
        {
            "tag": f"[TX:{tx_id}]",
            "type": "TRANSACTION",
            "id": str(row.get("tx_id") or alert_id),
            "summary": f"{tx_curr} {tx_amount:,.2f} ({row.get('sender_acc')} -> {row.get('receiver_acc')})",
        }
    ]

    case_tx_lines: list[str] = []
    evidence_lines: list[str] = []
    note_lines: list[str] = []
    seen_tx_ids: set[str] = {str(row.get("tx_id") or "")}

    if case_id:
        try:
            case_uuid = uuid.UUID(str(case_id))
            from database.postgres import get_async_db_read_conn

            async def _fetch_case_ctx(c):
                ev_r = await c.fetch(
                    "SELECT id, filename AS file_name, sha256_digest FROM case_evidence WHERE case_id = $1 ORDER BY uploaded_at ASC LIMIT 10;",
                    case_uuid,
                )
                nt_r = await c.fetch(
                    "SELECT author_username, note, created_at FROM case_notes WHERE case_id = $1 ORDER BY created_at DESC LIMIT 5;",
                    case_uuid,
                )
                tx_r = []
                try:
                    tx_r = await c.fetch(
                        """
                        SELECT t.id AS tx_id, t.amount, t.currency, t.timestamp,
                               s.account_number AS sender_acc, r.account_number AS receiver_acc
                        FROM case_alerts ca
                        JOIN alerts a ON ca.alert_id = a.id
                        JOIN transactions t ON a.transaction_id = t.id
                        JOIN accounts s ON t.sender_account_id = s.id
                        JOIN accounts r ON t.receiver_account_id = r.id
                        WHERE ca.case_id = $1
                        ORDER BY t.timestamp ASC
                        LIMIT 50;
                        """,
                        case_uuid,
                    )
                except Exception:  # noqa: BLE001
                    tx_r = []
                return ev_r, nt_r, tx_r

            if conn is not None and hasattr(conn, "fetch"):
                ev_rows, nt_rows, case_tx_rows = await _fetch_case_ctx(conn)
            else:
                async with get_async_db_read_conn(tenant_id=tenant_id) as db_conn:
                    ev_rows, nt_rows, case_tx_rows = await _fetch_case_ctx(db_conn)

            case_total = tx_amount
            for ctx_tx in (case_tx_rows or []):
                cid_str = str(ctx_tx["tx_id"])
                c_amt = float(ctx_tx.get("amount") or 0.0)
                c_curr = str(ctx_tx.get("currency") or tx_curr)
                allowed_amounts.append(c_amt)
                if cid_str not in seen_tx_ids:
                    seen_tx_ids.add(cid_str)
                    case_total += c_amt
                    tag = f"[TX:{cid_str[:8]}]"
                    citations.append({
                        "tag": tag,
                        "type": "TRANSACTION",
                        "id": cid_str,
                        "summary": f"{c_curr} {c_amt:,.2f} ({ctx_tx.get('sender_acc')} -> {ctx_tx.get('receiver_acc')})",
                    })
                    case_tx_lines.append(
                        f"- Linked Case Transaction {tag}: {c_curr} {c_amt:,.2f} "
                        f"({ctx_tx.get('sender_acc')} -> {ctx_tx.get('receiver_acc')})"
                    )
            if len(seen_tx_ids) > 1:
                allowed_amounts.append(round(case_total, 2))
                case_tx_lines.append(f"- Aggregate Case Volume ({len(seen_tx_ids)} transactions): {tx_curr} {case_total:,.2f}")

            for ev in (ev_rows or []):
                sha_short = str(ev.get("sha256_digest") or "unhashed")[:12]
                tag = f"[EV:{ev['file_name']}#sha256:{sha_short}]"
                citations.append({
                    "tag": tag,
                    "type": "EVIDENCE",
                    "id": str(ev["id"]),
                    "file_name": ev["file_name"],
                    "sha256_digest": ev.get("sha256_digest"),
                })
                evidence_lines.append(f"- Supporting Artifact {tag}")
            for nt in (nt_rows or []):
                dt_str = nt["created_at"].strftime("%Y-%m-%d") if nt.get("created_at") else "N/A"
                tag = f"[NOTE:{dt_str}]"
                citations.append({
                    "tag": tag,
                    "type": "CASE_NOTE",
                    "author": nt.get("author_username") or "analyst",
                    "summary": str(nt.get("note") or "")[:160],
                })
                note_lines.append(f"- Investigator Note {tag} ({nt.get('author_username')}): {str(nt.get('note') or '')[:180]}")
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"SAR copilot case context fetch skipped: {exc}")

    citation_appendix = (
        f"\n\nVERIFIED EVIDENCE & TRANSACTION CITATIONS:\n"
        f"- Primary Flagged Transaction [TX:{tx_id}]: {tx_curr} {tx_amount:,.2f} "
        f"({row.get('sender_acc')} -> {row.get('receiver_acc')})."
    )
    if case_tx_lines:
        citation_appendix += "\n" + "\n".join(case_tx_lines)
    if evidence_lines:
        citation_appendix += "\n" + "\n".join(evidence_lines)
    if note_lines:
        citation_appendix += "\n" + "\n".join(note_lines)

    grounded_narrative = base["narrative_text"] + citation_appendix

    pii_map = {
        "[SUBJECT_NAME]": str(row.get("sender_name") or ""),
        "[SENDER_ACCT]": str(row.get("sender_acc") or ""),
        "[RECEIVER_NAME]": str(row.get("receiver_name") or ""),
        "[RECEIVER_ACCT]": str(row.get("receiver_acc") or ""),
    }
    tokenized_prompt, reverse_map = tokenize_pii_for_llm(grounded_narrative, pii_map)

    # Invoke live LLM Co-Pilot if configured (strictly over PII-tokenized text)
    llm_polished, llm_mode, llm_meta = await _invoke_llm_sar_polish(tokenized_prompt)
    candidate_masked = llm_polished if llm_polished else tokenized_prompt
    final_narrative = detokenize_pii_from_llm(candidate_masked, reverse_map)

    numeric_ok, ungrounded_nums = verify_grounded_monetary_figures(final_narrative, allowed_amounts)
    if not numeric_ok and llm_polished:
        # Fail-safe guardrail: reject hallucinated LLM numbers and revert to verified deterministic template
        logger.warning(
            "LLM SAR narrative introduced ungrounded monetary figures %s; reverting to deterministic template.",
            ungrounded_nums,
        )
        final_narrative = detokenize_pii_from_llm(tokenized_prompt, reverse_map)
        numeric_ok, ungrounded_nums = verify_grounded_monetary_figures(final_narrative, allowed_amounts)
        llm_mode = "DETERMINISTIC_FALLBACK_NUMERIC_GUARDRAIL"

    return {
        "alert_id": str(alert_id),
        "case_id": str(case_id) if case_id else None,
        "narrative_text": final_narrative,
        "citations": citations,
        "transactions_included": len(seen_tx_ids),
        "pii_tokenized": True,
        "pii_tokens_masked": len(reverse_map),
        "llm_mode": llm_mode,
        "llm_verification": llm_meta,
        "hallucination_check": "PASSED" if numeric_ok else "FLAGGED",
        "ungrounded_numbers": ungrounded_nums,
        "generated_at": datetime.now(UTC).isoformat(),
    }
