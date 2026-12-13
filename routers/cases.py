"""
Enterprise Case Management System Router
========================================
Thin HTTP controller for case lifecycle investigation, alert correlation,
notes, optimistic concurrency, and disposition tracking.
All PostgreSQL SQL lives in `repositories/case_repo.py`.
"""

import logging
import uuid
from typing import Any, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator

from database.postgres import get_async_db_conn, get_async_db_read_conn
from observability.sanitizer import sanitize_text
from repositories.case_repo import (
    add_case_note_atomic,
    close_case_atomic,
    correlate_alerts_into_cases_repo,
    create_case_atomic,
    get_case_detail_repo,
    list_cases_repo,
    reassign_case_atomic,
    update_case_atomic,
)
from schemas.base import StrictBaseModel
from schemas.responses import CaseNoteResponse, CaseReassignResponse, CaseUpdateResponse
from services.auth import RoleChecker, ScopeChecker, enforce_tenant_data_scope
from services.http_cache import build_conditional_json_response
from services.idempotency import run_idempotent_operation
from services.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

INVALID_CASE_ID = "Invalid case ID format."

router = APIRouter(prefix="/api/v1/cases", tags=["Case Management"])
_DEFAULT_REQUEST: Request = cast(Request, None)
_DEFAULT_RESPONSE: Response = cast(Response, None)


class CaseCreateRequest(StrictBaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    priority: str = Field("MEDIUM", pattern=r"^(LOW|MEDIUM|HIGH|CRITICAL)$")
    subject_account_id: str | None = Field(None, max_length=64)
    alert_ids: list[str] = Field(default_factory=list, max_length=100)
    narrative: str | None = Field(None, max_length=5000)

    @field_validator("alert_ids")
    @classmethod
    def validate_alert_ids_elements(cls, v: list[str]) -> list[str]:
        return [str(x).strip()[:64] for x in v]

    @field_validator("title", "narrative", mode="before")
    @classmethod
    def sanitize_strings(cls, v: str | None) -> str | None:
        return sanitize_text(v) if v else None


class CaseUpdateRequest(StrictBaseModel):
    title: str | None = Field(None, min_length=3, max_length=200)
    priority: str | None = Field(None, pattern=r"^(LOW|MEDIUM|HIGH|CRITICAL)$")
    status: str | None = Field(None, pattern=r"^(OPEN|INVESTIGATING|PENDING_EDD|PENDING_SAR)$")
    assigned_to: str | None = Field(None, max_length=64)
    narrative: str | None = Field(None, max_length=5000)

    @field_validator("title", "narrative", mode="before")
    @classmethod
    def sanitize_strings(cls, v: str | None) -> str | None:
        return sanitize_text(v) if v else None


class CaseNoteRequest(StrictBaseModel):
    note: str = Field(..., min_length=2, max_length=2000)

    @field_validator("note", mode="before")
    @classmethod
    def sanitize_note(cls, v: str) -> str:
        return sanitize_text(v)


class CaseCloseRequest(StrictBaseModel):
    closure_reason: str = Field(..., pattern=r"^(FALSE_POSITIVE|SAR_FILED|LAW_ENFORCEMENT_REFERRAL|CLOSED_CLEARED)$")
    closing_notes: str = Field(..., min_length=3, max_length=2000)

    @field_validator("closing_notes", mode="before")
    @classmethod
    def sanitize_notes(cls, v: str) -> str:
        return sanitize_text(v)


class CaseCorrelateRequest(StrictBaseModel):
    alert_ids: list[str] = Field(..., min_length=1, max_length=100)
    window_days: int = Field(default=7, ge=1, le=90)


@router.post("/correlate")
async def correlate_alerts_into_cases(
    payload: CaseCorrelateRequest,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Entity-Centric Case Auto-Correlation (P1-1)."""
    for aid in payload.alert_ids:
        try:
            uuid.UUID(aid)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"Invalid alert UUID: {aid}")

    tenant_id = enforce_tenant_data_scope(current_user)
    return await correlate_alerts_into_cases_repo(
        tenant_id=str(tenant_id),
        alert_ids=payload.alert_ids,
        actor_id=current_user.get("id"),
        actor_username=current_user.get("username", "analyst"),
        window_days=payload.window_days,
        conn_factory=get_async_db_conn,
    )


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_case(
    payload: CaseCreateRequest,
    request: Request = _DEFAULT_REQUEST,
    response: Response = _DEFAULT_RESPONSE,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)

    async def _execute_create():
        subject_acc_uuid = None
        if payload.subject_account_id:
            try:
                subject_acc_uuid = uuid.UUID(payload.subject_account_id)
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid subject_account_id format.")

        user_uuid = None
        if current_user.get("id"):
            try:
                user_uuid = uuid.UUID(str(current_user["id"]))
            except ValueError:
                user_uuid = None

        parsed_uuids: list[uuid.UUID] = []
        for alert_str in payload.alert_ids:
            try:
                parsed_uuids.append(uuid.UUID(alert_str))
            except ValueError:
                raise HTTPException(status_code=400, detail=f"Invalid alert UUID format: {alert_str}")

        body = await create_case_atomic(
            tenant_id=str(tenant_id),
            title=payload.title,
            priority=payload.priority,
            subject_acc_uuid=subject_acc_uuid,
            parsed_alert_uuids=parsed_uuids,
            narrative=payload.narrative,
            user_uuid=user_uuid,
            username=current_user.get("username", "investigator"),
            conn_factory=get_async_db_conn,
        )
        case_id = body["case_id"]
        if request is None:
            if response:
                response.headers["Location"] = f"/api/v1/cases/{case_id}"
            return body
        return JSONResponse(
            content=body,
            status_code=status.HTTP_201_CREATED,
            headers={"Location": f"/api/v1/cases/{case_id}"},
        )

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="cases:create",
        body=payload.model_dump(),
        handler=_execute_create,
        success_status_code=status.HTTP_201_CREATED,
        required=True,
    )


@router.get("")
async def list_cases(
    response: Response,
    page: int = Query(default=1, ge=1, le=1000),
    limit: int = Query(default=50, ge=1, le=100),
    cursor: str | None = Query(default=None, max_length=512),
    status_filter: str | None = None,
    priority_filter: str | None = None,
    current_user: dict = Depends(
        ScopeChecker(
            "cases:read",
            fallback_roles=["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN", "AUDITOR", "QA_REVIEWER"],
        )
    ),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    from database.pagination import encode_keyset_cursor

    tenant_id = enforce_tenant_data_scope(current_user)
    offset = (page - 1) * limit
    items = await list_cases_repo(
        tenant_id=str(tenant_id),
        limit=limit,
        offset=offset,
        status_filter=status_filter,
        priority_filter=priority_filter,
        cursor=cursor,
        read_conn_factory=get_async_db_read_conn,
    )
    if cursor:
        has_more = len(items) > limit
        items = items[:limit]
    else:
        has_more = len(items) == limit
    response.headers["X-Has-More"] = "true" if has_more else "false"
    if items and has_more and items[-1].get("created_at") and items[-1].get("case_id"):
        response.headers["X-Next-Cursor"] = encode_keyset_cursor(items[-1]["created_at"], items[-1]["case_id"])
    response.headers["Access-Control-Expose-Headers"] = "X-Next-Cursor, X-Has-More"
    return items


@router.get("/{id}")
async def get_case_detail(
    id: str,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(
        ScopeChecker(
            "cases:read",
            fallback_roles=["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN", "AUDITOR", "QA_REVIEWER"],
        )
    ),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    try:
        case_uuid = uuid.UUID(id)
    except ValueError:
        raise HTTPException(status_code=400, detail=INVALID_CASE_ID)

    tenant_id = enforce_tenant_data_scope(current_user)
    payload, etag = await get_case_detail_repo(
        case_uuid=case_uuid,
        tenant_id=str(tenant_id),
        current_user=current_user,
        read_conn_factory=get_async_db_read_conn,
    )
    return build_conditional_json_response(request, payload, etag=etag)


@router.post("/{id}/notes", response_model=CaseNoteResponse)
async def add_case_note(
    id: str,
    payload: CaseNoteRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    try:
        case_uuid = uuid.UUID(id)
    except ValueError:
        raise HTTPException(status_code=400, detail=INVALID_CASE_ID)

    tenant_id = enforce_tenant_data_scope(current_user)
    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope=f"cases:note:{case_uuid}",
        body=payload.model_dump(mode="json"),
        handler=lambda: add_case_note_atomic(
            case_uuid=case_uuid,
            tenant_id=str(tenant_id),
            note=payload.note,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        ),
        success_status_code=status.HTTP_200_OK,
        required=False,
    )


def _build_case_updates(payload: CaseUpdateRequest) -> tuple[list[str], list[Any], int]:
    updates: list[str] = []
    params: list[Any] = []
    p_idx = 1

    if payload.title is not None:
        updates.append(f"title = ${p_idx}")
        params.append(payload.title)
        p_idx += 1
    if payload.priority is not None:
        updates.append(f"priority = ${p_idx}")
        params.append(payload.priority)
        p_idx += 1
    if payload.status is not None:
        updates.append(f"status = ${p_idx}")
        params.append(payload.status)
        p_idx += 1
    if payload.assigned_to is not None:
        if payload.assigned_to == "":
            assigned_uuid = None
        else:
            try:
                assigned_uuid = uuid.UUID(payload.assigned_to)
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Invalid 'assigned_to' user UUID format.",
                )
        updates.append(f"assigned_to = ${p_idx}")
        params.append(assigned_uuid)
        p_idx += 1
    if payload.narrative is not None:
        updates.append(f"narrative = ${p_idx}")
        params.append(payload.narrative)
        p_idx += 1

    return updates, params, p_idx


class CaseReassignRequest(StrictBaseModel):
    assignee_id: str = Field(..., min_length=36, max_length=36)
    reason: str = Field(..., min_length=5, max_length=500)

    @field_validator("reason", mode="before")
    @classmethod
    def sanitize_reason(cls, v: str) -> str:
        return sanitize_text(str(v or "").strip())


@router.patch("/{id}", response_model=CaseUpdateResponse)
async def update_case(
    id: str,
    payload: CaseUpdateRequest,
    request: Request = _DEFAULT_REQUEST,
    response: Response = _DEFAULT_RESPONSE,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    try:
        case_uuid = uuid.UUID(id)
    except ValueError:
        raise HTTPException(status_code=400, detail=INVALID_CASE_ID)

    if payload.status and str(payload.status).upper() == "CLOSED" and current_user.get("role") == "L1_ANALYST":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Vertical privilege restriction: L1_ANALYST cannot close cases. Escalate to L2_INVESTIGATOR or MLRO.",
        )

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.locking import enforce_resource_lock_ownership

    await enforce_resource_lock_ownership(
        resource_type="CASE",
        resource_id=str(case_uuid),
        current_user=current_user,
        tenant_id=str(tenant_id),
    )
    result = await update_case_atomic(
        case_uuid=case_uuid,
        tenant_id=str(tenant_id),
        payload=payload,
        request=request,
        build_updates_fn=_build_case_updates,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    if response is not None:
        response.headers["ETag"] = result["etag"]
    return result


@router.post("/{id}/reassign", response_model=CaseReassignResponse, summary="Explicitly reassign a case for PTO/workload handover (WORM-audited)")
async def reassign_case(
    id: str,
    payload: CaseReassignRequest,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    try:
        case_uuid = uuid.UUID(id)
        target_assignee_uuid = uuid.UUID(payload.assignee_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID or assignee_id UUID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(case_uuid),
        conn_factory=get_async_db_read_conn,
    )
    return await reassign_case_atomic(
        case_uuid=case_uuid,
        target_assignee_uuid=target_assignee_uuid,
        reason=payload.reason,
        tenant_id=str(tenant_id),
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )


@router.post("/{id}/close")
async def close_case(
    id: str,
    payload: CaseCloseRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["L2_INVESTIGATOR", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    try:
        case_uuid = uuid.UUID(id)
    except ValueError:
        raise HTTPException(status_code=400, detail=INVALID_CASE_ID)

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.locking import enforce_resource_lock_ownership

    await enforce_resource_lock_ownership(
        resource_type="CASE",
        resource_id=str(case_uuid),
        current_user=current_user,
        tenant_id=str(tenant_id),
    )

    async def _execute_close():
        return await close_case_atomic(
            case_uuid=case_uuid,
            tenant_id=str(tenant_id),
            closure_reason=payload.closure_reason,
            closing_notes=payload.closing_notes,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope=f"cases:close:{case_uuid}",
        body=payload.model_dump(),
        handler=_execute_close,
        required=True,
    )
