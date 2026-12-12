"""
M2M API Key Lifecycle Management Router
=======================================
Tenant-scoped creation, listing, rotation, and revocation of scoped Machine-to-Machine
API keys (`/api/v1/api-keys`).
Strictly requires a human ADMIN/TENANT_ADMIN/SUPER_ADMIN session with fresh step-up
authentication (API-key-to-API-key creation is explicitly blocked).
"""

from __future__ import annotations

import logging
import uuid
from typing import cast

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import Field, field_validator

from observability.logging import log_audit_event
from observability.sanitizer import sanitize_text
from services.idempotency import run_idempotent_operation

_DEFAULT_REQUEST: Request = cast(Request, None)
from schemas.base import StrictBaseModel
from schemas.responses import (
    APIKeyCreateResponse,
    APIKeyListResponse,
    APIKeyRevokeResponse,
    APIKeyScopesResponse,
)
from services.abac import enforce_step_up_auth
from services.api_keys import (
    generate_api_key,
    list_api_keys,
    revoke_api_key,
    rotate_api_key,
    validate_api_key_scopes,
)
from services.auth import ALLOWED_M2M_SCOPES, RoleChecker, enforce_tenant_data_scope
from services.rate_limiter import RateLimiter

logger = logging.getLogger("aml.api_keys.router")

router = APIRouter(prefix="/api/v1/api-keys", tags=["API Keys (M2M)"])


class APIKeyCreateRequest(StrictBaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    scopes: list[str] = Field(..., min_length=1, max_length=10)
    expires_in_days: int | None = Field(default=90, ge=1, le=365)
    require_signing: bool | None = None

    @field_validator("name", mode="before")
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        return sanitize_text(str(v or "").strip())

    @field_validator("scopes")
    @classmethod
    def check_scopes_allowlist(cls, v: list[str]) -> list[str]:
        return validate_api_key_scopes(v)


class APIKeyRotateRequest(StrictBaseModel):
    expires_in_days: int | None = Field(default=None, ge=1, le=365)
    require_signing: bool | None = None


@router.get("/scopes", response_model=APIKeyScopesResponse, summary="List supported M2M API key scopes")
async def get_supported_scopes(
    current_user: dict = Depends(RoleChecker(["ADMIN"])),
):
    return {"allowed_scopes": sorted(ALLOWED_M2M_SCOPES)}


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=APIKeyCreateResponse,
    summary="Create a scoped M2M API key (Admin + Step-Up)",
)
async def create_api_key_endpoint(
    payload: APIKeyCreateRequest,
    request: Request = _DEFAULT_REQUEST,
    current_user: dict = Depends(RoleChecker(["ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=3600)),
):
    await enforce_step_up_auth(current_user)
    tenant_id = enforce_tenant_data_scope(current_user)
    actor_id = str(current_user.get("id") or "")

    async def _execute_create_key():
        try:
            metadata, raw_key = await generate_api_key(
                tenant_id=str(tenant_id),
                name=payload.name,
                scopes=payload.scopes,
                created_by=actor_id or None,
                expires_in_days=payload.expires_in_days,
                require_signing=payload.require_signing,
            )
        except ValueError as err:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(err))

        log_audit_event(
            event_type="API_KEY_CREATED",
            actor_id=actor_id,
            actor_role=str(current_user.get("role") or "ADMIN"),
            action="CREATE_API_KEY",
            resource_type="API_KEY",
            resource_id=metadata["id"],
            tenant_id=str(tenant_id),
            details={
                "name": metadata["name"],
                "key_prefix": metadata["key_prefix"],
                "scopes": metadata["scopes"],
                "require_signing": metadata["require_signing"],
                "expires_at": metadata["expires_at"],
            },
        )
        return {
            **metadata,
            "api_key": raw_key,
            "warning": "Store this API key and signing_secret securely now. They will not be shown again.",
        }

    return await run_idempotent_operation(
        request=request,
        tenant_id=str(tenant_id),
        scope="api_keys:create",
        body=payload.model_dump(mode="json"),
        handler=_execute_create_key,
        success_status_code=status.HTTP_201_CREATED,
        required=False,
        redact_cached_fields=("api_key", "raw_key", "signing_secret"),
    )


@router.get("", response_model=APIKeyListResponse, summary="List tenant M2M API keys (secrets redacted)")
async def list_api_keys_endpoint(
    current_user: dict = Depends(RoleChecker(["ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    keys = await list_api_keys(str(tenant_id))
    return {"items": keys, "total": len(keys)}


@router.delete("/{key_id}", response_model=APIKeyRevokeResponse, summary="Revoke an M2M API key")
async def revoke_api_key_endpoint(
    key_id: str,
    current_user: dict = Depends(RoleChecker(["ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    await enforce_step_up_auth(current_user)
    try:
        uuid.UUID(key_id)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid API key ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    actor_id = str(current_user.get("id") or "")
    revoked = await revoke_api_key(str(tenant_id), key_id, revoked_by=actor_id or None)
    if not revoked:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    log_audit_event(
        event_type="API_KEY_REVOKED",
        actor_id=actor_id,
        actor_role=str(current_user.get("role") or "ADMIN"),
        action="REVOKE_API_KEY",
        resource_type="API_KEY",
        resource_id=key_id,
        tenant_id=str(tenant_id),
        details={"key_prefix": revoked["key_prefix"], "name": revoked["name"]},
    )
    return {"status": "REVOKED", **revoked}


@router.post(
    "/{key_id}/rotate",
    status_code=status.HTTP_201_CREATED,
    response_model=APIKeyCreateResponse,
    summary="Atomically rotate an M2M API key",
)
async def rotate_api_key_endpoint(
    key_id: str,
    payload: APIKeyRotateRequest | None = None,
    current_user: dict = Depends(RoleChecker(["ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=20, window=3600)),
):
    await enforce_step_up_auth(current_user)
    try:
        uuid.UUID(key_id)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid API key ID format.")

    tenant_id = enforce_tenant_data_scope(current_user)
    actor_id = str(current_user.get("id") or "")
    result = await rotate_api_key(
        str(tenant_id),
        key_id,
        actor_id=actor_id or None,
        expires_in_days=payload.expires_in_days if payload else None,
        require_signing=payload.require_signing if payload else None,
    )
    if not result:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active API key not found.")

    metadata, raw_key = result
    log_audit_event(
        event_type="API_KEY_ROTATED",
        actor_id=actor_id,
        actor_role=str(current_user.get("role") or "ADMIN"),
        action="ROTATE_API_KEY",
        resource_type="API_KEY",
        resource_id=metadata["id"],
        tenant_id=str(tenant_id),
        details={
            "rotated_from_id": key_id,
            "key_prefix": metadata["key_prefix"],
            "scopes": metadata["scopes"],
            "require_signing": metadata["require_signing"],
        },
    )
    return {
        **metadata,
        "api_key": raw_key,
        "warning": "Store this rotated API key and signing_secret securely now. The previous key has been immediately revoked.",
    }
