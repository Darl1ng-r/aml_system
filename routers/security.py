"""
Defense-in-Depth Security Telemetry & Perimeter Control Router (Section 9)
==========================================================================
Exposes:
  - `POST /api/v1/security/csp-report`: Rate-limited, payload-capped (16 KiB),
    PII-scrubbed browser CSP violation reporting collector (supports both legacy
    `application/csp-report` and W3C Reporting API `application/reports+json`).
  - `GET /api/v1/security/posture`: Authenticated security posture snapshot
    for `ADMIN` / `SUPER_ADMIN` / `AUDITOR` / `GLOBAL_AUDITOR`.
  - `GET /api/v1/security/ip-blocklist`, `POST /api/v1/security/ip-blocklist`,
    `DELETE /api/v1/security/ip-blocklist/{ip}`: Authenticated SecOps IP ban
    management (`ADMIN` / `SUPER_ADMIN`, zero raw SQL, refuses trusted proxies).
"""

from __future__ import annotations

import ipaddress
import json
import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import Field

from config import settings
from observability.logging import log_audit_event, mask_sensitive_text
from observability.prometheus import record_csp_violation
from schemas.base import StrictBaseModel
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.cert_pinning import get_configured_pin_map, get_effective_pin_mode
from services.rate_limiter import RateLimiter
from services.threat_protection import (
    HONEYPOT_EXACT_PATHS,
    HONEYPOT_PREFIX_PATHS,
    ban_ip,
    list_banned_ips,
    unban_ip,
)

logger = logging.getLogger("aml.security_router")

router = APIRouter(prefix="/api/v1/security", tags=["Security Defense"])

MAX_CSP_REPORT_BYTES = 16 * 1024  # 16 KiB hard ceiling


def _build_file_upload_posture() -> dict[str, Any]:
    from services.upload_security import get_upload_policy_snapshot

    return dict(get_upload_policy_snapshot())


class IPBlockRequest(StrictBaseModel):
    ip: str = Field(..., min_length=3, max_length=64, description="IPv4 or IPv6 address to block.")
    reason: str = Field(..., min_length=3, max_length=120, description="Incident or ticket justification.")
    ttl_seconds: int = Field(default=3600, ge=60, le=86400 * 30, description="Temporary ban duration in seconds.")


def _extract_csp_reports(parsed: Any) -> list[dict[str, str]]:
    """Normalizes legacy `csp-report` and modern Reporting API `reports+json` payloads."""
    items: list[dict[str, str]] = []
    raw_list: list[dict[str, Any]] = []

    if isinstance(parsed, dict):
        if isinstance(parsed.get("csp-report"), dict):
            raw_list.append(parsed["csp-report"])
        elif isinstance(parsed.get("body"), dict):
            raw_list.append(parsed["body"])
        else:
            raw_list.append(parsed)
    elif isinstance(parsed, list):
        for entry in parsed[:10]:
            if isinstance(entry, dict):
                body = entry.get("body")
                raw_list.append(body if isinstance(body, dict) else entry)

    for rep in raw_list[:10]:
        directive = str(
            rep.get("effective-directive")
            or rep.get("effectiveDirective")
            or rep.get("violated-directive")
            or rep.get("violatedDirective")
            or "unknown"
        ).split()[0][:48]
        blocked_uri = mask_sensitive_text(
            str(rep.get("blocked-uri") or rep.get("blockedURL") or "")[:300]
        )
        doc_uri = mask_sensitive_text(
            str(rep.get("document-uri") or rep.get("documentURL") or "")[:300]
        )
        disposition = str(rep.get("disposition") or "enforce")[:16]
        items.append({
            "violated_directive": directive or "unknown",
            "blocked_uri": blocked_uri,
            "document_uri": doc_uri,
            "disposition": disposition,
        })
    return items


@router.post(
    "/csp-report",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Browser Content-Security-Policy Violation Collector",
)
async def ingest_csp_report(
    request: Request,
    _rate_limit=Depends(RateLimiter(limit=30, window=60, ip_only=True)),
) -> Response:
    """
    Receives browser-originated CSP violation reports (`application/csp-report`
    or `application/reports+json`), enforces a 16 KiB ceiling, scrubs PII/tokens
    from reported URIs, logs structured telemetry, and increments `aml_csp_violations_total`.
    """
    raw = await request.body()
    if len(raw) > MAX_CSP_REPORT_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="CSP report payload exceeds 16 KiB limit.",
        )
    if not raw.strip():
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except (json.JSONDecodeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed CSP report JSON.",
        )

    reports = _extract_csp_reports(parsed)
    for rep in reports:
        record_csp_violation(rep["violated_directive"])
        logger.warning(
            "CSP violation reported: directive=%s blocked=%s doc=%s",
            rep["violated_directive"],
            rep["blocked_uri"],
            rep["document_uri"],
            extra={"csp_report": rep},
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/posture",
    summary="Defense-in-Depth Security Posture Snapshot",
)
async def get_security_posture(
    current_user: dict = Depends(RoleChecker(["ADMIN", "SUPER_ADMIN", "AUDITOR", "GLOBAL_AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
) -> dict[str, Any]:
    """Returns non-sensitive live configuration status across all Section 9 security controls."""
    enforce_tenant_data_scope(current_user)
    pin_map = get_configured_pin_map()
    banned = await list_banned_ips()
    blocked_geos = sorted({
        c.strip().upper()
        for c in str(getattr(settings, "geo_blocked_countries", "")).split(",")
        if c.strip()
    })
    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "headers": {
            "csp_reporting_endpoint": "/api/v1/security/csp-report",
            "hsts_max_age_seconds": max(31536000, int(getattr(settings, "hsts_max_age_seconds", 63072000))),
            "x_frame_options": "DENY",
            "coep_api": "require-corp",
            "x_permitted_cross_domain_policies": "none",
        },
        "certificate_pinning": {
            "mode": get_effective_pin_mode(),
            "pinned_hosts_count": len(pin_map),
        },
        "cryptography": {
            "kms_provider": str(getattr(settings, "kms_provider", "local")),
            "jwt_algorithm": str(getattr(settings, "jwt_algorithm", "RS256")),
            "pii_key_rotation_grace_active": bool(getattr(settings, "pii_encryption_key_previous", "")),
            "metrics_secret_rotation_grace_active": bool(getattr(settings, "metrics_secret_previous", "")),
        },
        "upload_malware_defense": {
            "clamav_enabled": bool(getattr(settings, "clamav_enabled", False)),
            "clamav_required_in_hardened": bool(getattr(settings, "clamav_required_in_hardened", True)),
            "strict_upload_magic_bytes": bool(getattr(settings, "strict_upload_magic_bytes", True)),
            "reject_active_pdf_content": bool(getattr(settings, "reject_active_pdf_content", True)),
        },
        "file_uploads": _build_file_upload_posture(),
        "ransomware_protection": {
            "delete_velocity_threshold_5m": int(getattr(settings, "ransomware_delete_threshold_5m", 10)),
            "isolated_backup_bucket_configured": bool(getattr(settings, "backup_s3_bucket", "")),
            "evidence_worm_enabled": bool(getattr(settings, "evidence_worm_enabled", False)),
        },
        "perimeter_threat_protection": {
            "enabled": bool(getattr(settings, "threat_protection_enabled", True)),
            "geo_blocked_countries": blocked_geos,
            "active_dynamic_ip_bans": len(banned),
            "honeypot_exact_traps": len(HONEYPOT_EXACT_PATHS),
            "honeypot_prefix_traps": len(HONEYPOT_PREFIX_PATHS),
            "per_ip_max_concurrent_requests": int(getattr(settings, "per_ip_max_concurrent_requests", 100)),
        },
    }


@router.get("/ip-blocklist", summary="List Active Dynamic IP Bans")
async def get_ip_blocklist(
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
) -> dict[str, Any]:
    enforce_tenant_data_scope(current_user)
    items = await list_banned_ips()
    return {"items": items, "count": len(items)}


@router.post("/ip-blocklist", status_code=status.HTTP_201_CREATED, summary="Temporarily Block a Client IP")
async def add_ip_to_blocklist(
    payload: IPBlockRequest,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
) -> dict[str, Any]:
    from services.abac import enforce_step_up_auth

    await enforce_step_up_auth(current_user)
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        normalized_ip = str(ipaddress.ip_address(payload.ip.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IPv4 or IPv6 address.")

    ok, ban_status = await ban_ip(
        normalized_ip,
        reason=f"admin:{payload.reason.strip()}",
        ttl_seconds=payload.ttl_seconds,
        allow_loopback=False,
    )
    if not ok:
        raise HTTPException(
            status_code=400,
            detail=f"Refusing to block protected IP address ({ban_status}).",
        )

    log_audit_event(
        event_type="SECURITY_POLICY_CHANGE",
        actor_id=str(current_user.get("id", "")),
        actor_role=str(current_user.get("role", "ADMIN")),
        action="IP_BLOCKLIST_ADD",
        resource_type="IP_ADDRESS",
        resource_id=normalized_ip,
        tenant_id=str(tenant_id),
        details={"reason": payload.reason.strip(), "ttl_seconds": payload.ttl_seconds},
    )
    return {"status": "BLOCKED", "ip": normalized_ip, "ttl_seconds": payload.ttl_seconds}


@router.delete("/ip-blocklist/{ip}", summary="Remove a Dynamic IP Ban")
async def remove_ip_from_blocklist(
    ip: str,
    current_user: dict = Depends(RoleChecker(["SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
) -> dict[str, Any]:
    from services.abac import enforce_step_up_auth

    await enforce_step_up_auth(current_user)
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        normalized_ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IPv4 or IPv6 address.")

    removed = await unban_ip(normalized_ip)
    log_audit_event(
        event_type="SECURITY_POLICY_CHANGE",
        actor_id=str(current_user.get("id", "")),
        actor_role=str(current_user.get("role", "ADMIN")),
        action="IP_BLOCKLIST_REMOVE",
        resource_type="IP_ADDRESS",
        resource_id=normalized_ip,
        tenant_id=str(tenant_id),
        details={"removed": removed},
    )
    return {"status": "REMOVED" if removed else "NOT_FOUND", "ip": normalized_ip}
