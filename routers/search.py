"""
Unified Global Search Router for Cmd+K Command Palette (P1-3)
==============================================================
Thin HTTP controller executing parallel read-only tenant-RLS searches across
Accounts, Cases, Alerts, and SAR Drafts.
All PostgreSQL SQL lives in `repositories/analytics_repo.py`.
"""

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, Query

from database.postgres import get_async_db_read_conn
from repositories.analytics_repo import (
    search_accounts_global_repo,
    search_alerts_global_repo,
    search_cases_global_repo,
    search_sars_global_repo,
)
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.masking import MASKED_ROLES, mask_account_number, mask_name
from services.rate_limiter import RateLimiter

logger = logging.getLogger("aml.search")

router = APIRouter(prefix="/api/v1/search", tags=["Global Search"])


@router.get("/global")
async def global_search(
    q: str = Query(..., min_length=1, max_length=120),
    limit: int = Query(default=6, ge=1, le=20),
    current_user: dict = Depends(
        RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN", "AUDITOR", "SUPER_ADMIN"])
    ),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
) -> dict[str, Any]:
    """Searches Accounts, Cases, Alerts, and SAR Drafts in parallel under strict tenant RLS."""
    tenant_id = enforce_tenant_data_scope(current_user)
    is_masked_role = str(current_user.get("role") or "").upper() in MASKED_ROLES
    escaped_q = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped_q}%"

    async def _search_accounts() -> list[dict[str, Any]]:
        try:
            rows = await search_accounts_global_repo(
                tenant_id=str(tenant_id),
                pattern=pattern,
                limit=limit,
                read_conn_factory=get_async_db_read_conn,
            )
            results = []
            for r in rows:
                disp_acct = mask_account_number(str(r["account_number"] or "")) if is_masked_role else str(r["account_number"] or "")
                disp_owner = mask_name(str(r["owner_name"])) if (is_masked_role and r["owner_name"]) else (r["owner_name"] or disp_acct)
                results.append(
                    {
                        "type": "ACCOUNT",
                        "id": str(r["id"]),
                        "title": disp_owner or disp_acct,
                        "subtitle": f"{disp_acct} · {r['status'] or 'ACTIVE'}",
                        "badge": f"Risk {round(float(r['risk_score'] or 0.0) * 100)}%",
                        "url": f"/customers?id={r['id']}" if is_masked_role else f"/customers?id={r['id']}&account={r['account_number']}",
                    }
                )
            return results
        except Exception as exc:  # noqa: BLE001
            logger.debug("Global search accounts error: %s", exc)
            return []

    async def _search_cases() -> list[dict[str, Any]]:
        try:
            rows = await search_cases_global_repo(
                tenant_id=str(tenant_id),
                pattern=pattern,
                limit=limit,
                read_conn_factory=get_async_db_read_conn,
            )
            return [
                {
                    "type": "CASE",
                    "id": str(r["id"]),
                    "title": f"{r['case_number']} — {r['title']}",
                    "subtitle": f"{r['status']} · {r['priority']}",
                    "badge": r["priority"] or "MEDIUM",
                    "url": f"/compliance/ops?case_id={r['id']}",
                }
                for r in rows
            ]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Global search cases error: %s", exc)
            return []

    async def _search_alerts() -> list[dict[str, Any]]:
        try:
            rows = await search_alerts_global_repo(
                tenant_id=str(tenant_id),
                pattern=pattern,
                limit=limit,
                read_conn_factory=get_async_db_read_conn,
            )
            return [
                {
                    "type": "ALERT",
                    "id": str(r["id"]),
                    "title": f"{r['rule_name'] or 'AML_ALERT'} ({str(r['id'])[:8]})",
                    "subtitle": f"{r['status']} · Risk {round(float(r['ai_risk_score'] or 0.0) * 100)}%",
                    "badge": r["threat_level"] or "HIGH",
                    "url": f"/alerts/triage?search={str(r['id'])[:8]}",
                }
                for r in rows
            ]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Global search alerts error: %s", exc)
            return []

    async def _search_sars() -> list[dict[str, Any]]:
        try:
            rows = await search_sars_global_repo(
                tenant_id=str(tenant_id),
                pattern=pattern,
                limit=limit,
                read_conn_factory=get_async_db_read_conn,
            )
            return [
                {
                    "type": "SAR",
                    "id": str(r["id"]),
                    "title": f"SAR {str(r['id'])[:8]} ({r['status']})",
                    "subtitle": r["fincen_tracking_id"] or f"Drafted by {r['drafted_by_username'] or 'Analyst'}",
                    "badge": r["status"] or "DRAFT",
                    "url": f"/sar/editor?draft_id={r['id']}",
                }
                for r in rows
            ]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Global search sars error: %s", exc)
            return []

    accounts, cases, alerts, sars = await asyncio.gather(
        _search_accounts(),
        _search_cases(),
        _search_alerts(),
        _search_sars(),
    )

    items = accounts + cases + alerts + sars
    return {
        "query": q.strip(),
        "total": len(items),
        "accounts": accounts,
        "cases": cases,
        "alerts": alerts,
        "sars": sars,
        "items": items,
    }
