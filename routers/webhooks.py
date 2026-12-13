"""
Core-Banking Outbound Webhooks Administration Router (P0-2 / Section 3 API Security)
====================================================================================
Thin HTTP controller for registering, rotating secrets (zero-downtime dual-secret
grace period), testing, auditing, and removing HMAC-SHA256 signed outbound webhooks.
All PostgreSQL SQL lives in `repositories/ops_repo.py`.
"""

import asyncio
import json
import logging
import uuid
from datetime import UTC, datetime
from typing import cast

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import Field, HttpUrl

from database.postgres import get_async_db_conn, get_async_db_read_conn
from observability.logging import log_audit_event
from observability.sanitizer import sanitize_text
from services.idempotency import run_idempotent_operation

_DEFAULT_REQUEST: Request = cast(Request, None)
from repositories.ops_repo import (
    create_webhook_repo,
    delete_webhook_atomic,
    fetch_webhook_delivery_for_replay_repo,
    fetch_webhook_for_test_repo,
    list_webhook_deliveries_repo,
    list_webhooks_repo,
    record_webhook_replay_outcome_repo,
    rotate_webhook_secret_atomic,
)
from schemas.base import StrictBaseModel
from schemas.responses import (
    WebhookCreateResponse,
    WebhookDeleteResponse,
    WebhookDeliveryReplayResponse,
    WebhookDeliveryResponse,
    WebhookRotateSecretResponse,
    WebhookSummaryResponse,
    WebhookTestResponse,
)
from services.abac import enforce_step_up_auth
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.encryption import decrypt_secret_with_aad, encrypt_pii
from services.rate_limiter import RateLimiter
from services.siem_forwarder import validate_siem_destination_url
from services.webhooks import (
    SUPPORTED_WEBHOOK_EVENTS,
    deliver_single_webhook,
    generate_webhook_secret,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/admin/webhooks", tags=["Core-Banking Webhooks"])


class WebhookCreateRequest(StrictBaseModel):
    name: str = Field(..., min_length=2, max_length=150)
    url: HttpUrl
    subscribed_events: list[str] = Field(
        default_factory=lambda: ["ACCOUNT_FROZEN", "ACCOUNT_UNFROZEN", "TRANSACTION_HELD", "SAR_FILED"],
        max_length=20,
    )
    enabled: bool = True


class WebhookRotateSecretRequest(StrictBaseModel):
    grace_period_hours: int = Field(default=24, ge=1, le=168)


@router.get("", response_model=list[WebhookSummaryResponse])
async def list_webhooks(
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    rows = await list_webhooks_repo(
        tenant_id=str(tenant_id),
        read_conn_factory=get_async_db_read_conn,
    )
    now_utc = datetime.now(UTC)
    return [
        {
            "id": str(r["id"]),
            "name": r["name"],
            "url": r["url"],
            "subscribed_events": list(r["subscribed_events"] or []),
            "enabled": bool(r["enabled"]),
            "created_by": r["created_by"],
            "created_at": r["created_at"].isoformat() if r["created_at"] else None,
            "has_active_rotation_grace": bool(
                r.get("previous_secret_expires_at") and r["previous_secret_expires_at"] > now_utc
            ),
            "previous_secret_expires_at": (
                r["previous_secret_expires_at"].isoformat() if r.get("previous_secret_expires_at") else None
            ),
        }
        for r in rows
    ]


@router.post("", status_code=status.HTTP_201_CREATED, response_model=WebhookCreateResponse)
async def create_webhook(
    payload: WebhookCreateRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        safe_url = await asyncio.to_thread(validate_siem_destination_url, str(payload.url))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    normalized_events = [e.strip().upper() for e in payload.subscribed_events if e.strip()]
    invalid = [e for e in normalized_events if e != "*" and e not in SUPPORTED_WEBHOOK_EVENTS]
    if invalid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported webhook event types: {invalid}. Allowed: {sorted(SUPPORTED_WEBHOOK_EVENTS)}",
        )

    async def _execute_create_webhook():
        signing_secret = generate_webhook_secret()
        encrypted_secret = encrypt_pii(
            signing_secret,
            tenant_id=str(tenant_id),
            aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
        )
        if not encrypted_secret:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to encrypt webhook signing secret.",
            )
        safe_name = sanitize_text(payload.name)

        hook_id = await create_webhook_repo(
            tenant_id=str(tenant_id),
            safe_name=safe_name,
            safe_url=safe_url,
            encrypted_secret=encrypted_secret,
            normalized_events=normalized_events,
            enabled=payload.enabled,
            username=current_user.get("username", "admin"),
            conn_factory=get_async_db_conn,
        )

        log_audit_event(
            event_type="WEBHOOK_CREATED",
            actor_id=str(current_user.get("id", "")),
            actor_role=current_user.get("role", "ADMIN"),
            action="CREATE_WEBHOOK",
            resource_type="WEBHOOK",
            resource_id=str(hook_id),
            tenant_id=str(tenant_id),
            details={"name": safe_name, "url": safe_url, "events": normalized_events},
        )

        return {
            "id": str(hook_id),
            "name": safe_name,
            "url": safe_url,
            "subscribed_events": normalized_events,
            "enabled": payload.enabled,
            "signing_secret": signing_secret,
            "warning": "Store this signing_secret securely; it will not be shown again.",
        }

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="admin:webhook:create",
        body=payload.model_dump(mode="json"),
        handler=_execute_create_webhook,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
        redact_cached_fields=("signing_secret", "secret"),
    )


@router.post(
    "/{webhook_id}/rotate-secret",
    response_model=WebhookRotateSecretResponse,
    summary="Rotate webhook HMAC signing secret with dual-secret grace window",
)
async def rotate_webhook_secret(
    webhook_id: str,
    payload: WebhookRotateSecretRequest | None = None,
    current_user: dict = Depends(RoleChecker(["ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=10, window=3600)),
):
    await enforce_step_up_auth(current_user)
    try:
        hook_uuid = uuid.UUID(webhook_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid webhook ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    grace_hours = payload.grace_period_hours if payload else 24
    new_secret = generate_webhook_secret()
    new_enc = encrypt_pii(
        new_secret,
        tenant_id=str(tenant_id),
        aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
    )
    if not new_enc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to encrypt rotated webhook signing secret.",
        )

    rotated = await rotate_webhook_secret_atomic(
        hook_uuid=hook_uuid,
        tenant_id=str(tenant_id),
        new_encrypted_secret=new_enc,
        grace_period_hours=grace_hours,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    return {
        "id": rotated["id"],
        "signing_secret": new_secret,
        "previous_secret_expires_at": rotated["previous_secret_expires_at"],
        "grace_period_hours": grace_hours,
        "warning": "Store this new signing_secret securely; both current and previous secrets remain valid during the grace window.",
    }


@router.delete("/{webhook_id}", response_model=WebhookDeleteResponse)
async def delete_webhook(
    webhook_id: str,
    current_user: dict = Depends(RoleChecker(["ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    try:
        hook_uuid = uuid.UUID(webhook_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid webhook ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    await delete_webhook_atomic(
        hook_uuid=hook_uuid,
        tenant_id=str(tenant_id),
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    return {"status": "DELETED", "id": webhook_id}


@router.get("/{webhook_id}/deliveries", response_model=list[WebhookDeliveryResponse])
async def list_webhook_deliveries(
    webhook_id: str,
    limit: int = 50,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    try:
        hook_uuid = uuid.UUID(webhook_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid webhook ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    clamped = max(1, min(limit, 200))
    rows = await list_webhook_deliveries_repo(
        hook_uuid=hook_uuid,
        tenant_id=str(tenant_id),
        limit=clamped,
        read_conn_factory=get_async_db_read_conn,
    )
    return [
        {
            "id": str(r["id"]),
            "event_type": r["event_type"],
            "status": r["status"],
            "http_status": r["http_status"],
            "attempts": r["attempts"],
            "last_error": r["last_error"],
            "delivered_at": r["delivered_at"].isoformat() if r["delivered_at"] else None,
            "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        }
        for r in rows
    ]


@router.post("/{webhook_id}/test", response_model=WebhookTestResponse)
async def test_webhook_delivery(
    webhook_id: str,
    current_user: dict = Depends(RoleChecker(["ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=10, window=60)),
):
    try:
        hook_uuid = uuid.UUID(webhook_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid webhook ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    row = await fetch_webhook_for_test_repo(
        hook_uuid=hook_uuid,
        tenant_id=str(tenant_id),
        read_conn_factory=get_async_db_read_conn,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Webhook not found.")

    secret_plain = decrypt_secret_with_aad(
        row["signing_secret_enc"],
        tenant_id=str(tenant_id),
        aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
    ) or ""
    prev_secret_plain = None
    if row.get("previous_secret_enc") and row.get("previous_secret_expires_at") and row["previous_secret_expires_at"] > datetime.now(UTC):
        prev_secret_plain = decrypt_secret_with_aad(
            row["previous_secret_enc"],
            tenant_id=str(tenant_id),
            aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
        ) or None

    envelope = {
        "event_id": str(uuid.uuid4()),
        "event_type": "WEBHOOK_TEST_PROBE",
        "tenant_id": str(tenant_id),
        "occurred_at": datetime.now(UTC).isoformat(),
        "data": {"message": "AML Sentinel HMAC-SHA256 signed webhook verification probe."},
    }
    ok, http_status, last_error = await deliver_single_webhook(
        webhook_id=str(row["id"]),
        tenant_id=str(tenant_id),
        url=row["url"],
        secret_plain=secret_plain,
        event_type="WEBHOOK_TEST_PROBE",
        envelope=envelope,
        previous_secret_plain=prev_secret_plain,
    )
    return {
        "delivered": ok,
        "http_status": http_status,
        "error": last_error,
        "target_url": row["url"],
    }


@router.post(
    "/deliveries/{delivery_id}/replay",
    response_model=WebhookDeliveryReplayResponse,
    summary="Replay a failed or dead-lettered webhook delivery with a fresh HMAC signature",
)
async def replay_webhook_delivery(
    delivery_id: str,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=60)),
):
    try:
        delivery_uuid = uuid.UUID(delivery_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid delivery ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)

    async def _execute_replay():
        row = await fetch_webhook_delivery_for_replay_repo(
            delivery_uuid=delivery_uuid,
            tenant_id=str(tenant_id),
            read_conn_factory=get_async_db_read_conn,
        )
        if not row:
            raise HTTPException(status_code=404, detail="Webhook delivery not found.")
        if not bool(row.get("enabled", True)):
            raise HTTPException(status_code=409, detail="Parent webhook is disabled; enable it before replaying.")

        raw_payload = row.get("payload")
        if isinstance(raw_payload, str):
            try:
                envelope = json.loads(raw_payload)
            except (TypeError, ValueError):
                envelope = {"event_type": row["event_type"], "data": {}}
        elif isinstance(raw_payload, dict):
            envelope = dict(raw_payload)
        else:
            envelope = {"event_type": row["event_type"], "data": {}}

        # Stamp fresh replay metadata & delivery ID so downstream receivers can accept the replay cleanly
        if envelope.get("event_id"):
            envelope["original_event_id"] = envelope["event_id"]
        envelope["event_id"] = str(uuid.uuid4())
        envelope["replayed_from_delivery_id"] = str(delivery_uuid)
        envelope["replayed_at"] = datetime.now(UTC).isoformat()

        secret_plain = decrypt_secret_with_aad(
            row["signing_secret_enc"],
            tenant_id=str(tenant_id),
            aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
        ) or ""
        prev_secret_plain = None
        if row.get("previous_secret_enc") and row.get("previous_secret_expires_at") and row["previous_secret_expires_at"] > datetime.now(UTC):
            prev_secret_plain = decrypt_secret_with_aad(
                row["previous_secret_enc"],
                tenant_id=str(tenant_id),
                aad=f"{tenant_id}:tenant_webhooks:signing_secret_enc",
            ) or None

        ok, http_status, last_error = await deliver_single_webhook(
            webhook_id=str(row["webhook_id"]),
            tenant_id=str(tenant_id),
            url=row["url"],
            secret_plain=secret_plain,
            event_type=row["event_type"],
            envelope=envelope,
            previous_secret_plain=prev_secret_plain,
        )
        attempts = await record_webhook_replay_outcome_repo(
            delivery_uuid=delivery_uuid,
            tenant_id=str(tenant_id),
            delivered=ok,
            http_status=http_status,
            last_error=last_error,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )
        return {
            "delivery_id": str(delivery_uuid),
            "webhook_id": str(row["webhook_id"]),
            "event_type": row["event_type"],
            "replayed": True,
            "delivered": ok,
            "http_status": http_status,
            "attempts": attempts,
            "error": last_error,
            "target_url": row["url"],
        }

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope=f"admin:webhook:replay:{delivery_id}",
        body={"delivery_id": delivery_id},
        handler=_execute_replay,
        success_status_code=status.HTTP_200_OK,
        required=False,
    )
