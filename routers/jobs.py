"""
Async Background Jobs Router (Scale Pillar Stage 2 — Queue-Based Load Leveling)
===============================================================================
Thin HTTP controller for enqueueing and tracking asynchronous exports,
analytical rule backtests, and email notifications backed by the
Transactional Outbox, partitioned Redpanda queues, and DLQs.
All PostgreSQL SQL lives in `repositories/jobs_repo.py`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import Field, model_validator

from database.postgres import get_async_db_conn, get_async_db_read_conn
from observability.logging import log_audit_event
from observability.middleware import correlation_id_var
from repositories.jobs_repo import (
    cancel_async_job_atomic,
    enqueue_async_job_atomic,
    get_async_job_repo,
    list_async_jobs_repo,
)
from schemas.base import StrictBaseModel
from schemas.responses import AsyncJobDetailResponse, AsyncJobEnqueueResponse, AsyncJobListResponse
from services.async_jobs import ALLOWED_JOB_TYPES, resolve_topic_for_job_type
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.rate_limiter import RateLimiter

logger = logging.getLogger("aml.jobs.router")

router = APIRouter(prefix="/api/v1/jobs", tags=["Async Jobs & Exports"])


_EMAIL_RE = re.compile(r"^[^@\s]+@(?:[^@\s.]+\.)+[^@\s.]+$")
_MAX_JOB_PAYLOAD_KEYS = 32
_MAX_JOB_PAYLOAD_DEPTH = 4
_MAX_JOB_PAYLOAD_BYTES = 32 * 1024


def _validate_job_payload_bounds(payload: dict[str, Any]) -> None:
    if len(payload) > _MAX_JOB_PAYLOAD_KEYS:
        raise ValueError(f"Job payload cannot exceed {_MAX_JOB_PAYLOAD_KEYS} top-level keys.")

    def _walk(obj: Any, depth: int) -> None:
        if depth > _MAX_JOB_PAYLOAD_DEPTH:
            raise ValueError(f"Job payload nesting depth cannot exceed {_MAX_JOB_PAYLOAD_DEPTH}.")
        if isinstance(obj, dict):
            if len(obj) > _MAX_JOB_PAYLOAD_KEYS:
                raise ValueError(f"Nested payload object cannot exceed {_MAX_JOB_PAYLOAD_KEYS} keys.")
            for v in obj.values():
                _walk(v, depth + 1)
        elif isinstance(obj, list):
            if len(obj) > _MAX_JOB_PAYLOAD_KEYS:
                raise ValueError(f"Nested payload array cannot exceed {_MAX_JOB_PAYLOAD_KEYS} items.")
            for item in obj:
                _walk(item, depth + 1)

    _walk(payload, 1)
    if len(json.dumps(payload, default=str).encode("utf-8")) > _MAX_JOB_PAYLOAD_BYTES:
        raise ValueError(f"Serialized job payload exceeds {_MAX_JOB_PAYLOAD_BYTES // 1024} KB limit.")


class AsyncJobCreateRequest(StrictBaseModel):
    job_type: str = Field(..., min_length=3, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_typed_payload(self) -> AsyncJobCreateRequest:
        _validate_job_payload_bounds(self.payload)
        jt = self.job_type.upper().strip()

        if jt == "EMAIL_NOTIFICATION":
            recipient = str(self.payload.get("recipient") or "").strip()
            if not recipient or not _EMAIL_RE.match(recipient) or len(recipient) > 254:
                raise ValueError("EMAIL_NOTIFICATION payload requires a valid 'recipient' email address.")
            subject = self.payload.get("subject")
            if subject is not None and (not isinstance(subject, str) or len(subject) > 256):
                raise ValueError("EMAIL_NOTIFICATION 'subject' must be a string <= 256 characters.")
        elif jt == "EXAMINER_PACKET_ZIP":
            case_id = str(self.payload.get("case_id") or "").strip()
            if not case_id:
                raise ValueError("EXAMINER_PACKET_ZIP payload requires a valid UUID 'case_id'.")
            try:
                uuid.UUID(case_id)
            except ValueError as exc:
                raise ValueError("EXAMINER_PACKET_ZIP 'case_id' must be a valid UUID.") from exc
        elif jt == "RULE_BACKTEST_ANALYTICS":
            rule_id = str(self.payload.get("rule_id") or "").strip()
            if not rule_id or len(rule_id) > 128:
                raise ValueError("RULE_BACKTEST_ANALYTICS payload requires a non-empty 'rule_id' (<= 128 chars).")
            if "lookback_days" in self.payload:
                lb = self.payload["lookback_days"]
                if not isinstance(lb, int) or isinstance(lb, bool) or not (1 <= lb <= 180):
                    raise ValueError("RULE_BACKTEST_ANALYTICS 'lookback_days' must be an integer between 1 and 180.")
        elif jt == "ALERT_PDF_EXPORT" and "limit" in self.payload:
            lim = self.payload["limit"]
            if not isinstance(lim, int) or isinstance(lim, bool) or not (1 <= lim <= 5000):
                raise ValueError("ALERT_PDF_EXPORT 'limit' must be an integer between 1 and 5000.")

        return self


# Strict per-job-type RBAC matrix preventing read-only roles (AUDITOR) from triggering
# outbound email notifications or heavy rule backtest analytics jobs.
JOB_TYPE_ALLOWED_ROLES: dict[str, frozenset[str]] = {
    "EMAIL_NOTIFICATION": frozenset({"MLRO", "ADMIN", "TENANT_ADMIN", "SUPER_ADMIN"}),
    "RULE_BACKTEST_ANALYTICS": frozenset({"MLRO", "ADMIN", "TENANT_ADMIN", "SUPER_ADMIN"}),
    "EXAMINER_PACKET_ZIP": frozenset({"AUDITOR", "GLOBAL_AUDITOR", "MLRO", "ADMIN", "TENANT_ADMIN", "SUPER_ADMIN"}),
    "ALERT_PDF_EXPORT": frozenset({"L1_ANALYST", "ANALYST", "L2_INVESTIGATOR", "AUDITOR", "GLOBAL_AUDITOR", "MLRO", "ADMIN", "TENANT_ADMIN", "SUPER_ADMIN"}),
    "ALERT_CSV_EXPORT": frozenset({"L1_ANALYST", "ANALYST", "L2_INVESTIGATOR", "AUDITOR", "GLOBAL_AUDITOR", "MLRO", "ADMIN", "TENANT_ADMIN", "SUPER_ADMIN"}),
}
_COMPLIANCE_EXPORT_JOB_TYPES: frozenset[str] = frozenset({"EXAMINER_PACKET_ZIP", "ALERT_PDF_EXPORT", "ALERT_CSV_EXPORT"})


def _actor_job_identifiers(current_user: dict) -> set[str]:
    ids: set[str] = set()
    for field in ("username", "id"):
        val = str(current_user.get(field) or "").strip()
        if val:
            ids.add(val)
    return ids


@router.post("", status_code=status.HTTP_202_ACCEPTED, response_model=AsyncJobEnqueueResponse)
async def enqueue_async_job(
    body: AsyncJobCreateRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Enqueues a heavy export, analytics, or notification job onto the Transactional Outbox + Redpanda."""
    job_type = body.job_type.upper().strip()
    if job_type not in ALLOWED_JOB_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported job_type '{job_type}'. Allowed: {sorted(ALLOWED_JOB_TYPES)}",
        )

    caller_role = str(current_user.get("role") or "")
    allowed_for_type = JOB_TYPE_ALLOWED_ROLES.get(job_type, frozenset({"SUPER_ADMIN"}))
    if caller_role not in allowed_for_type:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{caller_role}' is not permitted to enqueue '{job_type}' jobs.",
        )

    tenant_id = enforce_tenant_data_scope(current_user)
    if job_type == "EXAMINER_PACKET_ZIP":
        from services.abac import enforce_resource_ethical_wall

        case_id_val = str(body.payload.get("case_id") or "").strip()
        if case_id_val:
            await enforce_resource_ethical_wall(
                current_user,
                tenant_id=str(tenant_id),
                resource_type="CASE",
                resource_id=case_id_val,
                conn_factory=get_async_db_read_conn,
            )
    topic = resolve_topic_for_job_type(job_type)
    job, deduplicated = await enqueue_async_job_atomic(
        tenant_id=str(tenant_id),
        job_type=job_type,
        payload=body.payload,
        requested_by=str(current_user.get("username") or current_user.get("id") or "analyst"),
        requested_role=caller_role or "ANALYST",
        topic=topic,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id_var.get(None),
        conn_factory=get_async_db_conn,
    )

    log_audit_event(
        event_type="ASYNC_JOB_QUEUED",
        actor_id=str(current_user.get("id", "")),
        actor_role=caller_role or "ANALYST",
        action="ENQUEUE_ASYNC_JOB",
        resource_type="ASYNC_JOB",
        resource_id=job["job_id"],
        tenant_id=str(tenant_id),
        details={"job_type": job_type, "topic": topic, "deduplicated": deduplicated},
    )

    return {
        "job_id": job["job_id"],
        "job_type": job["job_type"],
        "status": job["status"],
        "topic": topic,
        "deduplicated": deduplicated,
        "status_url": f"/api/v1/jobs/{job['job_id']}",
    }


@router.get("", response_model=AsyncJobListResponse)
async def list_async_jobs(
    limit: int = Query(default=25, ge=1, le=100),
    cursor: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    mine_only: bool = Query(default=False),
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    """Lists tenant-scoped async jobs using deterministic keyset cursor pagination with owner isolation."""
    from services.auth import COMPLIANCE_SUPERVISORY_ROLES

    tenant_id = enforce_tenant_data_scope(current_user)
    caller_role = str(current_user.get("role") or "")
    # Non-supervisory roles strictly see only their own requested jobs (prevents cross-user export enumeration).
    owner_filter: list[str] | None = None
    if mine_only or caller_role not in COMPLIANCE_SUPERVISORY_ROLES:
        owner_filter = sorted(_actor_job_identifiers(current_user))

    items, next_cursor, has_more = await list_async_jobs_repo(
        tenant_id=str(tenant_id),
        limit=limit,
        cursor=cursor,
        status_filter=status_filter,
        requested_by_values=owner_filter,
        read_conn_factory=get_async_db_read_conn,
    )
    return {
        "items": items,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }


@router.get("/{job_id}", response_model=AsyncJobDetailResponse)
async def get_async_job_status(
    job_id: str,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=120, window=60)),
):
    """Returns current job status and a short-lived pre-signed S3 download URL when completed (owner-enforced)."""
    from services.auth import COMPLIANCE_SUPERVISORY_ROLES

    try:
        job_uuid = uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid job ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    job = await get_async_job_repo(
        tenant_id=str(tenant_id),
        job_id=job_uuid,
        read_conn_factory=get_async_db_read_conn,
    )
    if not job:
        raise HTTPException(status_code=404, detail="Async job not found.")

    caller_role = str(current_user.get("role") or "")
    caller_ids = _actor_job_identifiers(current_user)
    owner_val = str(job.get("requested_by") or "").strip()
    is_owner = bool(owner_val and owner_val in caller_ids)
    if not is_owner and caller_role not in COMPLIANCE_SUPERVISORY_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Ownership violation: You can only access async jobs and export artifacts that you requested.",
        )

    download_url: str | None = None
    storage_key = job.get("artifact_storage_key")
    if job["status"] == "COMPLETED" and storage_key and str(storage_key).startswith("s3://"):
        try:
            from services.evidence_storage import S3EvidenceBackend

            signed = S3EvidenceBackend().generate_presigned_get_url(
                str(tenant_id),
                str(storage_key),
                expires_in=300,
                download_filename=job.get("artifact_filename"),
                content_type=job.get("artifact_content_type"),
                allowed_prefixes=("exports", "evidence"),
            )
            download_url = signed["url"]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Pre-signed download URL generation skipped for job %s: %s", job_id, exc)

    return {
        **job,
        "download_url": download_url,
    }


_TERMINAL_JOB_STATUSES: frozenset[str] = frozenset({"COMPLETED", "FAILED", "CANCELLED", "DEAD_LETTERED"})


@router.get("/{job_id}/events")
async def stream_async_job_events(
    job_id: str,
    request: Request,
    poll_interval_seconds: float = Query(default=1.0, ge=0.2, le=5.0),
    max_seconds: int = Query(default=55, ge=1, le=55),
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "AUDITOR", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """
    Server-Sent Events (SSE) live status stream for an async background job.
    Eliminates aggressive client polling loops; emits `event: status`, periodic
    `event: heartbeat`, and `event: done` once the job reaches a terminal state.
    """
    from services.auth import COMPLIANCE_SUPERVISORY_ROLES

    try:
        job_uuid = uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid job ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    initial_job = await get_async_job_repo(
        tenant_id=str(tenant_id),
        job_id=job_uuid,
        read_conn_factory=get_async_db_read_conn,
    )
    if not initial_job:
        raise HTTPException(status_code=404, detail="Async job not found.")

    caller_role = str(current_user.get("role") or "")
    caller_ids = _actor_job_identifiers(current_user)
    owner_val = str(initial_job.get("requested_by") or "").strip()
    if not (owner_val and owner_val in caller_ids) and caller_role not in COMPLIANCE_SUPERVISORY_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Ownership violation: You can only stream events for async jobs that you requested.",
        )

    from services.masking import MASKED_ROLES, mask_pii_data

    must_mask = caller_role in MASKED_ROLES

    def _sanitize_sse_job(job_dict: dict[str, Any]) -> dict[str, Any]:
        safe = {k: v for k, v in job_dict.items() if k not in ("artifact_storage_key", "idempotency_key")}
        return mask_pii_data(safe, role=caller_role) if must_mask else safe

    async def _sse_generator():
        deadline = time.monotonic() + float(max_seconds)
        last_sig: tuple[Any, ...] | None = None
        current = initial_job
        while True:
            sig = (current.get("status"), current.get("retry_count"), current.get("updated_at"))
            if sig != last_sig:
                last_sig = sig
                yield f"event: status\ndata: {json.dumps(_sanitize_sse_job(current), default=str)}\n\n"
            if str(current.get("status") or "").upper() in _TERMINAL_JOB_STATUSES:
                yield f"event: done\ndata: {json.dumps({'job_id': job_id, 'status': current.get('status')})}\n\n"
                return
            if time.monotonic() >= deadline or await request.is_disconnected():
                yield f"event: heartbeat\ndata: {json.dumps({'job_id': job_id, 'status': current.get('status')})}\n\n"
                return
            await asyncio.sleep(poll_interval_seconds)
            refreshed = await get_async_job_repo(
                tenant_id=str(tenant_id),
                job_id=job_uuid,
                read_conn_factory=get_async_db_read_conn,
            )
            if not refreshed:
                return
            current = refreshed

    return StreamingResponse(
        _sse_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/{job_id}/cancel")
async def cancel_async_job(
    job_id: str,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "ANALYST", "L2_INVESTIGATOR", "MLRO", "ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
) -> dict[str, Any]:
    """Cancels a QUEUED async job atomically (owner or supervisory compliance role required)."""
    from services.auth import COMPLIANCE_SUPERVISORY_ROLES

    try:
        job_uuid = uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid job ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    existing = await get_async_job_repo(
        tenant_id=str(tenant_id),
        job_id=job_uuid,
        read_conn_factory=get_async_db_read_conn,
    )
    if not existing:
        raise HTTPException(status_code=404, detail="Async job not found.")

    caller_role = str(current_user.get("role") or "")
    caller_ids = _actor_job_identifiers(current_user)
    owner_val = str(existing.get("requested_by") or "").strip()
    if not (owner_val and owner_val in caller_ids) and caller_role not in COMPLIANCE_SUPERVISORY_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Ownership violation: You can only cancel async jobs that you requested.",
        )

    job, outcome = await cancel_async_job_atomic(
        tenant_id=str(tenant_id),
        job_id=job_uuid,
        actor_id=str(current_user.get("id") or current_user.get("username") or "unknown"),
        actor_role=caller_role,
        actor_username=current_user.get("username"),
        conn_factory=get_async_db_conn,
    )
    if outcome == "NOT_FOUND" or job is None:
        raise HTTPException(status_code=404, detail="Async job not found.")
    if outcome == "CONFLICT":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Job cannot be cancelled from status '{job.get('status')}'. Only QUEUED jobs can be cancelled.",
        )
    return {
        "job_id": job["job_id"],
        "status": job["status"],
        "message": "Queued async job cancelled.",
    }
