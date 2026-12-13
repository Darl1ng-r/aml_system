"""
Currency Transaction Report (CTR) Regulatory Filing Router
==========================================================
Thin HTTP transport controller over `repositories/ctr_repo.py` and `domain/state_machine.py`.
Enforces:
  - Mandatory `Idempotency-Key` (`400 Bad Request` if missing) on `POST /filings/{id}/submit`
  - Row-level `FOR UPDATE` locking + deterministic `CTRFilingStatus` FSM guard (`PENDING -> FILED`)
  - Atomic cryptographic WORM `audit_log` persistence inside the same ACID transaction.
"""

import logging
import uuid
from typing import cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from database.pagination import encode_keyset_cursor
from domain.state_machine import CorruptedDomainStateError, DomainStateTransitionError
from repositories.ctr_repo import get_ctr_filing_xml_repo, list_ctr_filings_repo, submit_ctr_filing_atomic
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.idempotency import run_idempotent_operation
from services.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/ctr", tags=["Currency Transaction Reports (CTR)"])
_DEFAULT_REQUEST: Request = cast(Request, None)


@router.get("/filings")
async def list_ctr_filings(
    response: Response,
    page: int = Query(default=1, ge=1, le=1000),
    limit: int = Query(default=50, ge=1, le=100),
    cursor: str | None = Query(default=None, max_length=512),
    status_filter: str | None = None,
    current_user: dict = Depends(RoleChecker(["ANALYST", "L1_ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    offset = (page - 1) * limit
    rows = await list_ctr_filings_repo(
        tenant_id=tenant_id,
        limit=limit,
        offset=offset,
        status_filter=status_filter,
        cursor=cursor,
    )
    if cursor:
        has_more = len(rows) > limit
        rows = rows[:limit]
    else:
        has_more = len(rows) == limit

    response.headers["X-Has-More"] = "true" if has_more else "false"
    if rows and has_more and rows[-1].get("created_at") and rows[-1].get("id"):
        response.headers["X-Next-Cursor"] = encode_keyset_cursor(rows[-1]["created_at"], str(rows[-1]["id"]))
    response.headers["Access-Control-Expose-Headers"] = "X-Next-Cursor, X-Has-More"

    return [
        {
            "ctr_id": str(r["id"]),
            "transaction_id": str(r["transaction_id"]) if r["transaction_id"] else None,
            "account_id": str(r["account_id"]),
            "account_number": r["account_number"],
            "owner_name": r["owner_name"],
            "amount": float(r["amount"]),
            "amount_str": str(r["amount"]),
            "currency": r["currency"],
            "cash_direction": r["cash_in_out"],
            "status": r["status"],
            "due_date": r["due_date"].isoformat() if r["due_date"] else None,
            "fincen_tracking_id": r["fincen_tracking_id"],
            "filed_at": r["filed_at"].isoformat() if r["filed_at"] else None,
        }
        for r in rows
    ]


@router.post("/filings/{id}/submit")
async def submit_ctr_filing(
    id: str,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    from services.abac import enforce_step_up_auth

    await enforce_step_up_auth(current_user)
    try:
        ctr_uuid = uuid.UUID(id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid CTR ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)

    async def _execute_submit():
        try:
            result = await submit_ctr_filing_atomic(
                ctr_uuid=ctr_uuid,
                tenant_id=tenant_id,
                current_user=current_user,
            )
        except CorruptedDomainStateError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except DomainStateTransitionError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        if result is None:
            raise HTTPException(status_code=404, detail="CTR filing record not found.")
        return result

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id) if tenant_id else None,
        scope=f"ctr_submit:{ctr_uuid}",
        body={"ctr_id": str(ctr_uuid)},
        handler=_execute_submit,
        success_status_code=status.HTTP_200_OK,
        required=True,
    )


@router.get("/filings/{id}/xml")
async def export_ctr_filing_xml(
    id: str,
    current_user: dict = Depends(RoleChecker(["ANALYST", "L1_ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Exports an official FinCEN BSA `EFilingBatchXML` (`FormTypeCode="CTRX"`) XML payload."""
    try:
        ctr_uuid = uuid.UUID(id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid CTR ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    res = await get_ctr_filing_xml_repo(ctr_uuid=ctr_uuid, tenant_id=tenant_id)
    if res is None:
        raise HTTPException(status_code=404, detail="CTR filing record not found.")
    tracking_id, xml_payload = res
    return Response(
        content=xml_payload,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="{tracking_id}.xml"'},
    )
