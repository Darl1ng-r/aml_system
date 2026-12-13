"""
Automated Notification & SLA Escalation Engine (P1-4)
======================================================
Persists tenant-scoped in-app notifications, sweeps for breached Alert SLAs
and approaching 30-day BSA SAR statutory deadlines with 12-hour deduplication,
and forwards SLA escalation events into the durable transactional outbox so
configured Slack/Teams/Email webhook bridges receive signed escalations.
"""

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from services.webhooks import enqueue_webhook_event_tx

logger = logging.getLogger("aml.notifications")

# Enterprise SLA windows (hours)
SLA_HOURS_BY_THREAT = {
    "CRITICAL": 24,
    "HIGH": 72,
    "MEDIUM": 168,
}
BSA_SAR_STATUTORY_DAYS = 30
DEDUP_WINDOW_HOURS = 12

_last_sla_sweep_by_tenant: dict[str, dict[str, Any]] = {}


def get_last_sla_sweep_summary(tenant_id: str | uuid.UUID | None = None) -> dict[str, Any] | None:
    """Returns the most recent cached compliance SLA sweep summary scoped strictly to `tenant_id`."""
    if not tenant_id:
        return None
    snap = _last_sla_sweep_by_tenant.get(str(tenant_id))
    return dict(snap) if snap is not None else None


async def create_notification(
    conn: Any,
    tenant_id: str | uuid.UUID,
    category: str,
    title: str,
    body: str,
    severity: str = "INFO",
    recipient_user_id: str | uuid.UUID | None = None,
    recipient_role: str | None = None,
    link_url: str = "",
    resource_type: str | None = None,
    resource_id: str | None = None,
    dedup_hours: int = DEDUP_WINDOW_HOURS,
) -> str | None:
    """
    Inserts a tenant-scoped notification if no identical (category, resource_id)
    notification was already emitted within `dedup_hours`.
    """
    tenant_uuid = uuid.UUID(str(tenant_id))
    rec_uuid = uuid.UUID(str(recipient_user_id)) if recipient_user_id else None

    if resource_id and dedup_hours > 0:
        exists = await conn.fetchval(
            """
            SELECT 1
            FROM notifications
            WHERE tenant_id = $1
              AND category = $2
              AND resource_id = $3
              AND created_at >= NOW() - ($4::int * INTERVAL '1 hour')
            LIMIT 1;
            """,
            tenant_uuid,
            category,
            str(resource_id),
            int(dedup_hours),
        )
        if exists:
            return None

    notif_id = await conn.fetchval(
        """
        INSERT INTO notifications (
            tenant_id, recipient_user_id, recipient_role, category, severity,
            title, body, link_url, resource_type, resource_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        RETURNING id;
        """,
        tenant_uuid,
        rec_uuid,
        recipient_role.upper() if recipient_role else None,
        category.upper(),
        severity.upper(),
        title[:240],
        body,
        link_url[:300],
        resource_type,
        str(resource_id) if resource_id else None,
    )
    return str(notif_id)


async def run_sla_escalation_sweep(
    conn: Any,
    tenant_id: str | uuid.UUID,
) -> dict[str, Any]:
    """
    Scans open alerts and pending SAR drafts under tenant RLS for SLA / statutory
    breaches, persists deduplicated notifications, and emits signed `SLA_ESCALATION`
    outbox webhook events for external Slack/Teams/Email bridges.
    """
    tenant_uuid = uuid.UUID(str(tenant_id))
    alert_escalations = 0
    sar_escalations = 0
    created_ids: list[str] = []

    # 1. Breached Open Alert SLAs (CRITICAL > 24h, HIGH > 72h, MEDIUM > 168h)
    breached_alerts = await conn.fetch(
        """
        SELECT id, rule_name, threat_level, status, created_at
        FROM alerts
        WHERE status IN ('NEW', 'OPEN', 'CLAIMED', 'IN_REVIEW', 'ESCALATED', 'PENDING_SAR')
          AND (
              (threat_level = 'CRITICAL' AND created_at < NOW() - INTERVAL '24 hours')
              OR (threat_level = 'HIGH' AND created_at < NOW() - INTERVAL '72 hours')
              OR (threat_level = 'MEDIUM' AND created_at < NOW() - INTERVAL '168 hours')
          )
        ORDER BY created_at ASC
        LIMIT 50;
        """
    )

    for a in (breached_alerts or []):
        aid = str(a["id"])
        threat = a["threat_level"] or "HIGH"
        rule = a["rule_name"] or "AML_ALERT"
        nid = await create_notification(
            conn=conn,
            tenant_id=tenant_uuid,
            category="SLA_BREACH",
            severity="CRITICAL" if threat == "CRITICAL" else "WARNING",
            recipient_role="MLRO",
            title=f"SLA Breach: {threat} Alert ({rule})",
            body=f"Alert {aid[:8]} has exceeded the {SLA_HOURS_BY_THREAT.get(threat, 72)}h SLA window in state {a['status']}.",
            link_url=f"/alerts/triage?search={aid[:8]}",
            resource_type="ALERT",
            resource_id=aid,
        )
        if nid:
            alert_escalations += 1
            created_ids.append(nid)
            await enqueue_webhook_event_tx(
                conn=conn,
                tenant_id=str(tenant_uuid),
                event_type="SLA_ESCALATION",
                aggregate_id=aid,
                payload={
                    "category": "SLA_BREACH",
                    "alert_id": aid,
                    "threat_level": threat,
                    "rule_name": rule,
                    "status": a["status"],
                },
            )

    # 2. Approaching / Overdue 30-Day BSA SAR Statutory Deadlines (<= 5 days)
    urgent_sars = await conn.fetch(
        """
        SELECT id, alert_id, status, statutory_deadline_at
        FROM sar_drafts
        WHERE status IN ('DRAFT', 'PENDING_MLRO_REVIEW', 'APPROVED')
          AND statutory_deadline_at IS NOT NULL
          AND statutory_deadline_at <= NOW() + INTERVAL '5 days'
        ORDER BY statutory_deadline_at ASC
        LIMIT 50;
        """
    )
    min_sar_days_remaining: int | None = None
    now_utc = datetime.now(UTC)
    for s in (urgent_sars or []):
        sid = str(s["id"])
        dl = s["statutory_deadline_at"]
        if dl.tzinfo is None:
            dl = dl.replace(tzinfo=UTC)
        days_left = int((dl - now_utc).total_seconds() // 86400)
        if min_sar_days_remaining is None or days_left < min_sar_days_remaining:
            min_sar_days_remaining = days_left
        is_overdue = days_left < 0
        title = (
            f"OVERDUE BSA SAR Filing ({abs(days_left)}d past deadline)"
            if is_overdue
            else f"BSA 30-Day SAR Deadline in {days_left}d"
        )
        nid = await create_notification(
            conn=conn,
            tenant_id=tenant_uuid,
            category="SAR_DEADLINE_WARNING",
            severity="CRITICAL" if is_overdue or days_left <= 2 else "WARNING",
            recipient_role="MLRO",
            title=title,
            body=f"SAR Draft {sid[:8]} (status: {s['status']}) requires immediate MLRO review and FinCEN transmission.",
            link_url=f"/sar/editor?draft_id={sid}",
            resource_type="SAR_DRAFT",
            resource_id=sid,
        )
        if nid:
            sar_escalations += 1
            created_ids.append(nid)
            try:
                from observability.prometheus import record_sla_breach

                record_sla_breach(
                    "sar_deadline",
                    "CRITICAL" if is_overdue or days_left <= 2 else "WARNING",
                )
            except Exception as metric_exc:  # noqa: BLE001
                logger.debug("SAR SLA metric increment skipped: %s", metric_exc)
            await enqueue_webhook_event_tx(
                conn=conn,
                tenant_id=str(tenant_uuid),
                event_type="SLA_ESCALATION",
                aggregate_id=sid,
                payload={
                    "category": "SAR_DEADLINE_WARNING",
                    "sar_draft_id": sid,
                    "days_until_deadline": days_left,
                    "is_overdue": is_overdue,
                },
            )

    # 3. Breached Open Case SLAs (honoring RFI `sla_paused_at` and `sla_paused_seconds`)
    case_escalations = 0
    active_case_breaches = 0
    try:
        breached_cases = await conn.fetch(
            """
            SELECT id, title, priority, status, created_at,
                   COALESCE(sla_paused_seconds, 0) AS sla_paused_seconds
            FROM cases
            WHERE status IN ('OPEN', 'IN_REVIEW', 'INVESTIGATING', 'PENDING_SAR')
              AND sla_paused_at IS NULL
              AND (
                  (priority = 'CRITICAL' AND EXTRACT(EPOCH FROM (NOW() - created_at)) - COALESCE(sla_paused_seconds, 0) > 24 * 3600)
                  OR (priority = 'HIGH' AND EXTRACT(EPOCH FROM (NOW() - created_at)) - COALESCE(sla_paused_seconds, 0) > 72 * 3600)
                  OR (priority = 'MEDIUM' AND EXTRACT(EPOCH FROM (NOW() - created_at)) - COALESCE(sla_paused_seconds, 0) > 168 * 3600)
              )
            ORDER BY created_at ASC
            LIMIT 50;
            """
        )
        active_case_breaches = len(breached_cases or [])
        for c in (breached_cases or []):
            cid = str(c["id"])
            prio = c["priority"] or "HIGH"
            nid = await create_notification(
                conn=conn,
                tenant_id=tenant_uuid,
                category="CASE_SLA_BREACH",
                severity="CRITICAL" if prio == "CRITICAL" else "WARNING",
                recipient_role="MLRO",
                title=f"Case SLA Breach: {prio} Case ({str(c.get('title') or cid[:8])[:60]})",
                body=(
                    f"Case {cid[:8]} exceeded its active {SLA_HOURS_BY_THREAT.get(prio, 72)}h SLA window "
                    f"(excluding {int(c.get('sla_paused_seconds') or 0)}s paused for customer RFI)."
                ),
                link_url=f"/compliance/ops?case_id={cid}",
                resource_type="CASE",
                resource_id=cid,
            )
            if nid:
                case_escalations += 1
                created_ids.append(nid)
                await enqueue_webhook_event_tx(
                    conn=conn,
                    tenant_id=str(tenant_uuid),
                    event_type="SLA_ESCALATION",
                    aggregate_id=cid,
                    payload={
                        "category": "CASE_SLA_BREACH",
                        "case_id": cid,
                        "priority": prio,
                        "status": c["status"],
                        "sla_paused_seconds": int(c.get("sla_paused_seconds") or 0),
                    },
                )
    except Exception as case_sla_exc:  # noqa: BLE001
        logger.debug("Case SLA sweep skipped (table/columns unavailable): %s", case_sla_exc)

    active_alert_breaches = len(breached_alerts or [])
    active_sar_urgent = len(urgent_sars or [])
    try:
        from observability.prometheus import (
            record_sla_breach,
            set_sar_deadline_days_remaining_min,
            set_sla_active_breaches,
        )

        set_sla_active_breaches("alert_triage", active_alert_breaches)
        set_sla_active_breaches("sar_deadline", active_sar_urgent)
        set_sla_active_breaches("case_investigation", active_case_breaches)
        if min_sar_days_remaining is not None:
            set_sar_deadline_days_remaining_min(float(min_sar_days_remaining))
        if alert_escalations > 0:
            record_sla_breach("alert_triage", "ESCALATED", count=alert_escalations)
        if case_escalations > 0:
            record_sla_breach("case_investigation", "ESCALATED", count=case_escalations)
    except Exception as metric_exc:  # noqa: BLE001
        logger.debug("SLA gauge update skipped: %s", metric_exc)

    summary = {
        "checked_at": now_utc.isoformat(),
        "alert_sla_escalations": alert_escalations,
        "case_sla_escalations": case_escalations,
        "sar_deadline_escalations": sar_escalations,
        "active_alert_breaches": active_alert_breaches,
        "active_case_breaches": active_case_breaches,
        "active_urgent_sars": active_sar_urgent,
        "min_sar_days_remaining": min_sar_days_remaining,
        "total_notifications_created": len(created_ids),
        "notification_ids": created_ids,
    }
    if len(_last_sla_sweep_by_tenant) > 512:
        _last_sla_sweep_by_tenant.clear()
    _last_sla_sweep_by_tenant[str(tenant_uuid)] = {
        k: v for k, v in summary.items() if k != "notification_ids"
    }
    return summary
