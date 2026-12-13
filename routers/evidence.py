"""
Case Evidence Locker Router (Task 1.9 / Sections 9 & 10 Hardening)
==================================================================
Thin HTTP controller for uploading, confirming quarantined pre-signed S3 uploads,
listing, downloading, and deleting evidence documents attached to AML cases.
All PostgreSQL SQL lives in `repositories/case_repo.py`.
"""

import hmac
import logging
import os
import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile, status
from pydantic import Field

from config import settings
from database.postgres import get_async_db_conn, get_async_db_read_conn
from observability.logging import log_audit_event
from observability.sanitizer import sanitize_text
from repositories.case_repo import (
    delete_case_evidence_atomic,
    fetch_case_evidence_for_download_repo,
    insert_case_evidence_atomic,
    list_case_evidence_repo,
    verify_case_exists_for_evidence_repo,
)
from repositories.case_repo import (
    resolve_case_uuid_tx as _resolve_case_uuid,  # noqa: F401 — retained for test mock patches
)
from schemas.base import StrictBaseModel
from schemas.responses import ResponseBaseModel
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.image_sanitizer import ImageSanitizationError, sanitize_image_async
from services.malware_scanner import detect_csv_formula_cells
from services.rate_limiter import RateLimiter
from services.upload_security import (
    ALLOWED_EVIDENCE_EXTENSIONS,
    ALLOWED_EVIDENCE_MIMES,
    FORBIDDEN_EXTENSIONS,
    IMAGE_RECOMPRESS_MIMES,
    MAX_GLOBAL_UPLOAD_BYTES,
    build_download_security_headers,
    build_opaque_object_key,
    is_scan_status_downloadable,
    mask_storage_key_for_api,
    sanitize_download_filename,
    sanitize_upload_filename,
    validate_upload_metadata,
)

logger = logging.getLogger(__name__)

DEFAULT_CONTENT_TYPE = "application/octet-stream"
MAX_EVIDENCE_BYTES = MAX_GLOBAL_UPLOAD_BYTES  # 25 MiB global hard ceiling
CHUNK_SIZE_BYTES = 64 * 1024  # 64 KiB streaming chunks
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Re-exported for tests and routers importing from routers.evidence
ALLOWED_EVIDENCE_MIMES_SET = set(ALLOWED_EVIDENCE_MIMES)
FORBIDDEN_EXTENSIONS_SET = set(FORBIDDEN_EXTENSIONS)


def _sanitize_evidence_filename(raw_filename: str | None) -> str:
    """Strictly validates and sanitizes an uploaded filename against positive allowlist & traversal rules."""
    safe_display, _ = sanitize_upload_filename(
        raw_filename,
        allowed_extensions=ALLOWED_EVIDENCE_EXTENSIONS,
        surface="evidence",
        enforce_allowlist=True,
    )
    return safe_display


def _validate_content_type(content_type: str | None) -> str:
    """Validates declared MIME strictly (rejects wildcard application/octet-stream)."""
    normalized = (content_type or "").split(";")[0].strip().lower()
    if normalized not in ALLOWED_EVIDENCE_MIMES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported content type '{normalized or 'missing'}'. "
                "Permitted types: PDF, PNG, JPEG, WEBP, CSV, TXT, JSON, DOCX, XLSX."
            ),
        )
    return normalized


def _ensure_within_tenant_dir(tenant_dir: str, candidate_path: str) -> str:
    real_base = os.path.realpath(tenant_dir)
    real_target = os.path.realpath(candidate_path)
    if os.path.commonpath([real_base, real_target]) != real_base:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid storage path outside tenant evidence boundary.",
        )
    return real_target


def _format_mb_limit(limit_bytes: int) -> str:
    mb = limit_bytes / (1024 * 1024)
    return f"{int(mb)} MB" if mb.is_integer() else f"{mb:.1f} MB"


def _quarantine_prefix() -> str:
    raw = str(getattr(settings, "evidence_quarantine_prefix", "quarantine") or "quarantine").strip().strip("/").lower()
    return raw if raw in {"quarantine", "evidence"} else "quarantine"


def _record_upload_metric(outcome: str, reason: str) -> None:
    try:
        from observability.prometheus import record_upload_validation

        record_upload_validation("evidence", outcome, reason)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Upload validation metric skipped: %s", exc)


def _record_quarantine_metric(outcome: str) -> None:
    try:
        from observability.prometheus import record_quarantine_promotion

        record_quarantine_promotion(outcome)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Quarantine promotion metric skipped: %s", exc)


router = APIRouter(prefix="/api/v1/cases/{case_id}/evidence", tags=["Case Evidence Locker"])

EVIDENCE_STORAGE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "storage", "evidence"))


def _ensure_local_evidence_dir() -> str:
    """P0-01: Lazily create local evidence directory only when backend=='local'."""
    if str(getattr(settings, "evidence_storage_backend", "local")).strip().lower() == "local":
        os.makedirs(EVIDENCE_STORAGE_DIR, mode=0o700, exist_ok=True)
    return EVIDENCE_STORAGE_DIR


class EvidenceMetadata(ResponseBaseModel):
    id: str
    case_id: str
    filename: str
    content_type: str
    file_size: int
    storage_key: str
    sha256_digest: str | None = None
    storage_backend: str = "local"
    scan_status: str = "CLEAN"
    uploaded_by: str | None = None
    uploaded_by_name: str
    uploaded_at: str
    description: str | None = None
    tags: list[str] = Field(default_factory=list)


class EvidenceCreatePayload(StrictBaseModel):
    filename: str = Field(..., max_length=500)
    description: str | None = Field(None, max_length=2000)
    tags: list[str] | None = Field(default_factory=list)
    content_type: str | None = None


class EvidencePresignUploadRequest(StrictBaseModel):
    filename: str = Field(..., min_length=1, max_length=255)
    content_type: str = Field(..., min_length=3, max_length=150)
    file_size: int = Field(..., ge=1, le=MAX_EVIDENCE_BYTES)
    expires_in: int = Field(default=300, ge=60, le=900)


class EvidenceConfirmUploadRequest(StrictBaseModel):
    evidence_id: str = Field(..., min_length=32, max_length=64)
    filename: str = Field(..., min_length=1, max_length=255)
    content_type: str = Field(..., min_length=3, max_length=150)
    expected_sha256: str | None = Field(default=None, min_length=64, max_length=64)
    description: str | None = Field(default=None, max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=25)


async def _scan_and_prepare_bytes(
    raw_bytes: bytes,
    *,
    display_filename: str,
    canonical_mime: str,
    max_bytes: int,
    case_id: str,
    tenant_id: str,
    actor_id: str,
    actor_role: str,
) -> tuple[bytes, str, str, str, dict[str, Any]]:
    """
    Runs layered malware/AV scan + optional Pillow image recompression + CSV formula check.
    Returns `(stored_bytes, stored_sha256, original_sha256, scan_status, extra_meta)`.
    """
    from services.evidence_storage import compute_sha256_hex, scan_bytes_for_malware

    is_clean, scan_status = await scan_bytes_for_malware(
        raw_bytes, filename=display_filename, content_type=canonical_mime
    )
    if not is_clean:
        _record_upload_metric("rejected", "malware_scan")
        log_audit_event(
            event_type="SECURITY_ALERT",
            actor_id=actor_id,
            actor_role=actor_role,
            action="MALWARE_UPLOAD_BLOCKED",
            resource_type="CASE",
            resource_id=case_id,
            tenant_id=tenant_id,
            details={"filename": display_filename, "scan_status": scan_status},
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Evidence upload rejected by security malware scan.",
        )

    original_sha256 = compute_sha256_hex(raw_bytes)
    original_size = len(raw_bytes)
    stored_bytes = raw_bytes
    stored_sha256 = original_sha256
    extra_meta: dict[str, Any] = {
        "original_sha256": original_sha256,
        "original_size": original_size,
        "image_recompressed": False,
        "metadata_stripped": False,
    }

    if canonical_mime in IMAGE_RECOMPRESS_MIMES:
        try:
            img_res = await sanitize_image_async(
                raw_bytes,
                canonical_mime,
                max_output_bytes=max_bytes,
            )
        except ImageSanitizationError as img_err:
            _record_upload_metric("rejected", f"image_{img_err.code.lower()[:24]}")
            log_audit_event(
                event_type="SECURITY_ALERT",
                actor_id=actor_id,
                actor_role=actor_role,
                action="IMAGE_SANITIZATION_BLOCKED",
                resource_type="CASE",
                resource_id=case_id,
                tenant_id=tenant_id,
                details={
                    "filename": display_filename,
                    "error_code": img_err.code,
                    "original_sha256": original_sha256,
                },
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Evidence image rejected by security sanitization ({img_err.code}).",
            )
        stored_bytes = img_res.data
        stored_sha256 = img_res.sanitized_sha256
        extra_meta.update({
            "image_recompressed": img_res.recompressed,
            "metadata_stripped": img_res.metadata_stripped,
            "dimensions": f"{img_res.width}x{img_res.height}" if img_res.width and img_res.height else None,
        })

    if canonical_mime == "text/csv" and detect_csv_formula_cells(stored_bytes):
        extra_meta["csv_formula_warning"] = True

    return stored_bytes, stored_sha256, original_sha256, scan_status, extra_meta


@router.get("", response_model=list[EvidenceMetadata])
async def list_case_evidence(
    case_id: str,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    """List all evidence attachments registered to an AML case (masking raw host filesystem paths)."""
    try:
        raw_uuid = uuid.UUID(case_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID format")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(raw_uuid),
        conn_factory=get_async_db_read_conn,
    )

    try:
        rows = await list_case_evidence_repo(
            raw_uuid=raw_uuid,
            tenant_id=str(tenant_id),
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )
        items: list[EvidenceMetadata] = []
        for r in rows:
            backend_name = (r.get("storage_backend") if hasattr(r, "get") else None) or "local"
            ev_id_str = str(r["id"])
            fname = r["filename"]
            masked_key = mask_storage_key_for_api(
                r["storage_key"],
                backend_name=backend_name,
                evidence_id=ev_id_str,
                filename=fname,
            )
            items.append(
                EvidenceMetadata(
                    id=ev_id_str,
                    case_id=str(r["case_id"]),
                    filename=fname,
                    content_type=r["content_type"] or DEFAULT_CONTENT_TYPE,
                    file_size=r["file_size"] or 0,
                    storage_key=masked_key,
                    sha256_digest=r.get("sha256_digest") if hasattr(r, "get") else None,
                    storage_backend=backend_name,
                    scan_status=(r.get("scan_status") if hasattr(r, "get") else None) or "CLEAN",
                    uploaded_by=str(r["uploaded_by"]) if r["uploaded_by"] else None,
                    uploaded_by_name=r["uploaded_by_name"],
                    uploaded_at=r["uploaded_at"].isoformat() if r["uploaded_at"] else "",
                    description=r["description"],
                    tags=list(r["tags"]) if r["tags"] else [],
                )
            )
        return items
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to query case evidence")
        raise HTTPException(status_code=500, detail="Failed to query case evidence.")


@router.post("", status_code=status.HTTP_201_CREATED)
async def upload_case_evidence(
    case_id: str,
    file: UploadFile = File(...),
    description: str | None = Form(None, max_length=2000),
    tags: str | None = Form("", max_length=500),
    current_user: dict = Depends(RoleChecker(["L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Upload a document, screenshot, or audit artifact to the Case Evidence Locker."""
    try:
        case_uuid = uuid.UUID(case_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID format")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(case_uuid),
        conn_factory=get_async_db_read_conn,
    )
    user_id = current_user.get("id")
    user_uuid = None
    if user_id:
        try:
            user_uuid = uuid.UUID(str(user_id))
        except (ValueError, TypeError):
            user_uuid = None
    username = current_user.get("username", "Investigator")
    actor_role = str(current_user.get("role", "ANALYST"))

    meta = validate_upload_metadata(
        file.filename,
        file.content_type,
        allowed_extensions=ALLOWED_EVIDENCE_EXTENSIONS,
        surface="evidence",
    )
    safe_description = sanitize_text(description or "")
    parsed_tags = [sanitize_text(t.strip()) for t in tags.split(",") if t.strip()][:25] if tags else []

    # Fast-path declared UploadFile size guard before reading bytes into RAM
    declared_size = getattr(file, "size", None)
    if isinstance(declared_size, int) and not isinstance(declared_size, bool):
        if declared_size == 0:
            _record_upload_metric("rejected", "empty_file")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded evidence file cannot be empty (0 bytes).",
            )
        if declared_size > meta.max_bytes:
            _record_upload_metric("rejected", "size_limit_exceeded")
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"Evidence file exceeds maximum allowed size of "
                    f"{_format_mb_limit(meta.max_bytes)} for {meta.canonical_mime}."
                ),
            )

    buf = bytearray()
    raw_size = 0
    while True:
        chunk = await file.read(CHUNK_SIZE_BYTES)
        if not chunk:
            break
        raw_size += len(chunk)
        if raw_size > meta.max_bytes:
            _record_upload_metric("rejected", "size_limit_exceeded")
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"Evidence file exceeds maximum allowed size of "
                    f"{_format_mb_limit(meta.max_bytes)} for {meta.canonical_mime}."
                ),
            )
        buf.extend(chunk)

    if raw_size == 0:
        _record_upload_metric("rejected", "empty_file")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded evidence file cannot be empty (0 bytes).",
        )

    raw_bytes = bytes(buf)
    stored_bytes, sha256_digest, original_sha256, scan_status, extra_meta = await _scan_and_prepare_bytes(
        raw_bytes,
        display_filename=meta.display_filename,
        canonical_mime=meta.canonical_mime,
        max_bytes=meta.max_bytes,
        case_id=case_id,
        tenant_id=str(tenant_id),
        actor_id=str(user_id),
        actor_role=actor_role,
    )
    stored_size = len(stored_bytes)

    from services.evidence_storage import get_evidence_storage_backend

    evidence_id = uuid.uuid4()
    backend = get_evidence_storage_backend(_ensure_local_evidence_dir())
    # Opaque UUID-only physical object key (zero user filename text on disk/S3)
    object_key = build_opaque_object_key(evidence_id, meta.canonical_ext)
    try:
        stored_key = await backend.put_object(
            str(tenant_id), object_key, stored_bytes, meta.canonical_mime
        )
    except Exception:
        logger.exception("Failed to persist evidence artifact")
        raise HTTPException(status_code=500, detail="Failed to persist evidence artifact.")

    audit_extra = {"source": "direct_upload", **extra_meta}
    try:
        await insert_case_evidence_atomic(
            evidence_id=evidence_id,
            raw_case_uuid=case_uuid,
            tenant_id=str(tenant_id),
            safe_filename=meta.display_filename,
            safe_content_type=meta.canonical_mime,
            file_size=stored_size,
            stored_key=stored_key,
            sha256_digest=sha256_digest,
            backend_name=backend.backend_name,
            scan_status=scan_status,
            user_id=user_id,
            user_uuid=user_uuid,
            username=username,
            actor_role=actor_role,
            safe_description=safe_description,
            parsed_tags=parsed_tags,
            current_user=current_user,
            audit_extra=audit_extra,
            conn_factory=get_async_db_conn,
        )

        _record_upload_metric("accepted", "clean")
        log_audit_event(
            event_type="CASE_EVIDENCE_ATTACHED",
            actor_id=str(user_id),
            actor_role=actor_role,
            action="UPLOAD_EVIDENCE",
            resource_type="CASE",
            resource_id=case_id,
            tenant_id=tenant_id,
            details={
                "evidence_id": str(evidence_id),
                "filename": meta.display_filename,
                "content_type": meta.canonical_mime,
                "size": stored_size,
                "original_size": raw_size,
                "sha256": sha256_digest,
                "original_sha256": original_sha256,
                "image_recompressed": extra_meta["image_recompressed"],
                "storage_backend": backend.backend_name,
                "scan_status": scan_status,
            },
        )

        resp_body: dict[str, Any] = {
            "status": "UPLOADED",
            "evidence_id": str(evidence_id),
            "filename": meta.display_filename,
            "content_type": meta.canonical_mime,
            "file_size": stored_size,
            "original_file_size": raw_size,
            "sha256_digest": sha256_digest,
            "original_sha256": original_sha256,
            "image_recompressed": extra_meta["image_recompressed"],
            "storage_backend": backend.backend_name,
            "scan_status": scan_status,
            "uploaded_by": username,
        }
        if extra_meta.get("csv_formula_warning"):
            resp_body["csv_formula_warning"] = True
        return resp_body
    except HTTPException:
        try:
            await backend.delete_object(str(tenant_id), stored_key)
        except Exception as cleanup_err:  # noqa: BLE001
            logger.warning("Failed to clean up orphaned evidence object %s: %s", stored_key, cleanup_err)
        raise
    except Exception:
        try:
            await backend.delete_object(str(tenant_id), stored_key)
        except Exception as cleanup_err:  # noqa: BLE001
            logger.warning("Failed to clean up orphaned evidence object %s: %s", stored_key, cleanup_err)
        logger.exception("Failed to record evidence metadata")
        raise HTTPException(status_code=500, detail="Failed to record evidence.")


@router.post("/presign-upload", status_code=status.HTTP_200_OK)
async def presign_evidence_upload(
    case_id: str,
    payload: EvidencePresignUploadRequest,
    current_user: dict = Depends(RoleChecker(["L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """
    Mints a short-lived SigV4 pre-signed S3 PUT URL targeting the isolated `quarantine/`
    staging prefix with a SigV4-signed `content-length` header and opaque UUID key.
    Callers MUST follow up with `POST /confirm-upload` to scan, recompress, and promote
    the object into live `evidence/` storage.
    """
    try:
        case_uuid = uuid.UUID(case_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID format")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(case_uuid),
        conn_factory=get_async_db_read_conn,
    )
    meta = validate_upload_metadata(
        payload.filename,
        payload.content_type,
        allowed_extensions=ALLOWED_EVIDENCE_EXTENSIONS,
        surface="presign",
    )
    if payload.file_size > meta.max_bytes:
        _record_upload_metric("rejected", "presign_size_limit_exceeded")
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Declared file size ({payload.file_size} bytes) exceeds maximum allowed size of "
                f"{_format_mb_limit(meta.max_bytes)} for {meta.canonical_mime}."
            ),
        )

    resolved_case_uuid = await verify_case_exists_for_evidence_repo(
        raw_uuid=case_uuid,
        tenant_id=str(tenant_id),
        current_user=current_user,
    )

    from services.evidence_storage import get_evidence_storage_backend

    try:
        backend = get_evidence_storage_backend(_ensure_local_evidence_dir())
    except RuntimeError:
        logger.exception("Evidence storage backend initialization failed during presign request")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Evidence storage service is temporarily unavailable.",
        )

    presign_fn = getattr(backend, "generate_presigned_put_url", None)
    if getattr(backend, "backend_name", "") != "s3" or not callable(presign_fn):
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Direct pre-signed uploads require S3-compatible object storage (EVIDENCE_STORAGE_BACKEND=s3).",
        )

    evidence_id = uuid.uuid4()
    object_key = build_opaque_object_key(evidence_id, meta.canonical_ext)
    q_prefix = _quarantine_prefix()
    try:
        signed: Any = presign_fn(
            str(tenant_id),
            object_key,
            meta.canonical_mime,
            expires_in=payload.expires_in,
            prefix=q_prefix,
            content_length=payload.file_size,
        )
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))

    log_audit_event(
        event_type="CASE_EVIDENCE_PRESIGN_UPLOAD",
        actor_id=str(current_user.get("id", "")),
        actor_role=current_user.get("role", "ANALYST"),
        action="PRESIGN_UPLOAD_EVIDENCE",
        resource_type="CASE",
        resource_id=str(resolved_case_uuid),
        tenant_id=tenant_id,
        details={
            "evidence_id": str(evidence_id),
            "filename": meta.display_filename,
            "content_type": meta.canonical_mime,
            "declared_size": payload.file_size,
            "prefix": q_prefix,
            "expires_in": signed["expires_in"],
        },
    )

    return {
        "evidence_id": str(evidence_id),
        "case_id": str(resolved_case_uuid),
        "filename": meta.display_filename,
        "content_type": meta.canonical_mime,
        "upload_url": signed["url"],
        "method": signed["method"],
        "storage_prefix": q_prefix,
        "storage_key": signed["storage_key"],
        "object_key": signed["object_key"],
        "required_headers": signed["required_headers"],
        "expires_in": signed["expires_in"],
        "expires_at": signed["expires_at"],
        "max_bytes": meta.max_bytes,
        "scan_required": True,
        "confirm_endpoint": f"/api/v1/cases/{resolved_case_uuid}/evidence/confirm-upload",
    }


@router.post("/confirm-upload", status_code=status.HTTP_201_CREATED)
async def confirm_presigned_evidence_upload(
    case_id: str,
    payload: EvidenceConfirmUploadRequest,
    current_user: dict = Depends(RoleChecker(["L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """
    Completes a direct-to-S3 pre-signed upload staged in `quarantine/{tenant_id}/`:
      1. Verifies size via S3 HEAD before reading into memory.
      2. Runs layered malware + ClamAV AV scan + Pillow image recompression.
      3. Verifies optional client-supplied `expected_sha256` against raw staged bytes.
      4. Promotes clean sanitized bytes to immutable `evidence/{tenant_id}/{uuid}{ext}`.
      5. Persists `case_evidence` + dual-hash WORM audit record (enforcing quotas).
      6. Always purges the ephemeral `quarantine/` object (including on rejection).
    """
    try:
        case_uuid = uuid.UUID(case_id)
        evidence_uuid = uuid.UUID(payload.evidence_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid UUID format")

    if payload.expected_sha256 is not None and not _SHA256_HEX_RE.match(payload.expected_sha256.lower()):
        raise HTTPException(status_code=400, detail="Invalid expected_sha256: must be 64 lowercase hex characters.")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(case_uuid),
        conn_factory=get_async_db_read_conn,
    )
    user_id = current_user.get("id")
    user_uuid = None
    if user_id:
        try:
            user_uuid = uuid.UUID(str(user_id))
        except (ValueError, TypeError):
            user_uuid = None
    username = current_user.get("username", "Investigator")
    actor_role = str(current_user.get("role", "ANALYST"))

    meta = validate_upload_metadata(
        payload.filename,
        payload.content_type,
        allowed_extensions=ALLOWED_EVIDENCE_EXTENSIONS,
        surface="presign_confirm",
    )
    safe_description = sanitize_text(payload.description or "")
    parsed_tags = [sanitize_text(str(t).strip()) for t in (payload.tags or []) if str(t).strip()][:25]

    resolved_case_uuid = await verify_case_exists_for_evidence_repo(
        raw_uuid=case_uuid,
        tenant_id=str(tenant_id),
        current_user=current_user,
    )

    from services.evidence_storage import compute_sha256_hex, get_evidence_storage_backend

    try:
        backend: Any = get_evidence_storage_backend(_ensure_local_evidence_dir())
    except RuntimeError:
        logger.exception("Evidence storage backend initialization failed during confirm-upload")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Evidence storage service is temporarily unavailable.",
        )

    if getattr(backend, "backend_name", "") != "s3":
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Quarantine upload confirmation requires S3-compatible object storage (EVIDENCE_STORAGE_BACKEND=s3).",
        )

    q_prefix = _quarantine_prefix()
    opaque_key = build_opaque_object_key(evidence_uuid, meta.canonical_ext)
    quarantine_uri = f"s3://{backend.bucket}/{q_prefix}/{tenant_id}/{opaque_key}"

    promoted_key: str | None = None
    try:
        head_fn = getattr(backend, "head_object", None)
        if callable(head_fn):
            try:
                head_info = await head_fn(
                    str(tenant_id), quarantine_uri, allowed_prefixes=(q_prefix,)
                )
            except FileNotFoundError:
                _record_quarantine_metric("missing")
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Staged quarantine upload not found or expired.",
                )
            staged_len = int(head_info.get("content_length", 0))
            if staged_len <= 0:
                _record_quarantine_metric("rejected")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Staged evidence file cannot be empty (0 bytes).",
                )
            if staged_len > meta.max_bytes:
                _record_quarantine_metric("rejected")
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=(
                        f"Staged evidence file exceeds maximum allowed size of "
                        f"{_format_mb_limit(meta.max_bytes)} for {meta.canonical_mime}."
                    ),
                )

        try:
            raw_bytes = await backend.get_object(
                str(tenant_id), quarantine_uri, allowed_prefixes=(q_prefix,)
            )
        except FileNotFoundError:
            _record_quarantine_metric("missing")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Staged quarantine upload not found or expired.",
            )

        if len(raw_bytes) == 0:
            _record_quarantine_metric("rejected")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Staged evidence file cannot be empty (0 bytes).",
            )
        if len(raw_bytes) > meta.max_bytes:
            _record_quarantine_metric("rejected")
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"Staged evidence file exceeds maximum allowed size of "
                    f"{_format_mb_limit(meta.max_bytes)} for {meta.canonical_mime}."
                ),
            )

        if payload.expected_sha256:
            actual_raw_sha = compute_sha256_hex(raw_bytes)
            if not hmac.compare_digest(actual_raw_sha, payload.expected_sha256.lower()):
                _record_quarantine_metric("rejected")
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Staged upload SHA-256 digest does not match expected_sha256.",
                )

        stored_bytes, sha256_digest, original_sha256, scan_status, extra_meta = await _scan_and_prepare_bytes(
            raw_bytes,
            display_filename=meta.display_filename,
            canonical_mime=meta.canonical_mime,
            max_bytes=meta.max_bytes,
            case_id=str(resolved_case_uuid),
            tenant_id=str(tenant_id),
            actor_id=str(user_id),
            actor_role=actor_role,
        )
        stored_size = len(stored_bytes)

        promoted_key = await backend.put_object(
            str(tenant_id),
            opaque_key,
            stored_bytes,
            meta.canonical_mime,
            prefix="evidence",
        )

        await insert_case_evidence_atomic(
            evidence_id=evidence_uuid,
            raw_case_uuid=resolved_case_uuid,
            tenant_id=str(tenant_id),
            safe_filename=meta.display_filename,
            safe_content_type=meta.canonical_mime,
            file_size=stored_size,
            stored_key=promoted_key,
            sha256_digest=sha256_digest,
            backend_name=backend.backend_name,
            scan_status=scan_status,
            user_id=user_id,
            user_uuid=user_uuid,
            username=username,
            actor_role=actor_role,
            safe_description=safe_description,
            parsed_tags=parsed_tags,
            current_user=current_user,
            audit_extra={"source": "presigned_quarantine", **extra_meta},
            conn_factory=get_async_db_conn,
        )

        _record_quarantine_metric("promoted")
        _record_upload_metric("accepted", "quarantine_promoted")
        log_audit_event(
            event_type="CASE_EVIDENCE_ATTACHED",
            actor_id=str(user_id),
            actor_role=actor_role,
            action="PROMOTE_QUARANTINED_EVIDENCE",
            resource_type="CASE",
            resource_id=str(resolved_case_uuid),
            tenant_id=tenant_id,
            details={
                "evidence_id": str(evidence_uuid),
                "filename": meta.display_filename,
                "content_type": meta.canonical_mime,
                "size": stored_size,
                "original_size": len(raw_bytes),
                "sha256": sha256_digest,
                "original_sha256": original_sha256,
                "image_recompressed": extra_meta["image_recompressed"],
                "scan_status": scan_status,
            },
        )
        resp_body: dict[str, Any] = {
            "status": "PROMOTED",
            "evidence_id": str(evidence_uuid),
            "case_id": str(resolved_case_uuid),
            "filename": meta.display_filename,
            "content_type": meta.canonical_mime,
            "file_size": stored_size,
            "original_file_size": len(raw_bytes),
            "sha256_digest": sha256_digest,
            "original_sha256": original_sha256,
            "image_recompressed": extra_meta["image_recompressed"],
            "storage_backend": backend.backend_name,
            "scan_status": scan_status,
            "uploaded_by": username,
        }
        if extra_meta.get("csv_formula_warning"):
            resp_body["csv_formula_warning"] = True
        return resp_body
    except HTTPException:
        if promoted_key:
            try:
                await backend.delete_object(str(tenant_id), promoted_key, allowed_prefixes=("evidence",))
            except Exception as cleanup_err:  # noqa: BLE001
                logger.warning("Failed to roll back promoted object %s: %s", promoted_key, cleanup_err)
        _record_quarantine_metric("rejected")
        raise
    except Exception:
        if promoted_key:
            try:
                await backend.delete_object(str(tenant_id), promoted_key, allowed_prefixes=("evidence",))
            except Exception as cleanup_err:  # noqa: BLE001
                logger.warning("Failed to roll back promoted object %s: %s", promoted_key, cleanup_err)
        _record_quarantine_metric("error")
        logger.exception("Failed to confirm/promote quarantined evidence upload")
        raise HTTPException(status_code=500, detail="Failed to confirm quarantined evidence upload.")
    finally:
        # Always purge temporary quarantine object (clean or infected)
        try:
            await backend.delete_object(str(tenant_id), quarantine_uri, allowed_prefixes=(q_prefix,))
        except Exception as purge_err:  # noqa: BLE001
            logger.warning("Quarantine object purge skipped for %s: %s", quarantine_uri, purge_err)


@router.get("/{evidence_id}/presign-download", status_code=status.HTTP_200_OK)
async def presign_evidence_download(
    case_id: str,
    evidence_id: str,
    expires_in: int = Query(default=300, ge=60, le=900),
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    """
    Mints a short-lived SigV4 pre-signed S3 GET URL for direct object-store downloads,
    strictly enforcing `scan_status=CLEAN*` and forced `attachment` disposition.
    """
    try:
        raw_uuid = uuid.UUID(case_id)
        ev_uuid = uuid.UUID(evidence_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid UUID format")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(raw_uuid),
        conn_factory=get_async_db_read_conn,
    )
    row = await fetch_case_evidence_for_download_repo(
        raw_uuid=raw_uuid,
        ev_uuid=ev_uuid,
        tenant_id=str(tenant_id),
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Evidence not found")

    scan_status = row.get("scan_status") if hasattr(row, "get") else None
    if not is_scan_status_downloadable(scan_status):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Evidence artifact is quarantined or has not passed security malware screening.",
        )

    storage_key = row["storage_key"]
    backend_type = (row.get("storage_backend") if hasattr(row, "get") else None) or (
        "s3" if str(storage_key).startswith("s3://") else "local"
    )
    if backend_type != "s3":
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Pre-signed downloads are only available for S3-backed evidence artifacts.",
        )

    from services.evidence_storage import S3EvidenceBackend

    safe_download_name = sanitize_download_filename(row["filename"])
    stored_mime = (row.get("content_type") if hasattr(row, "get") else None) or DEFAULT_CONTENT_TYPE
    stored_mime = stored_mime.split(";")[0].strip().lower()
    safe_media_type = stored_mime if stored_mime in ALLOWED_EVIDENCE_MIMES else DEFAULT_CONTENT_TYPE

    try:
        backend = S3EvidenceBackend()
        signed = backend.generate_presigned_get_url(
            str(tenant_id),
            storage_key,
            expires_in=expires_in,
            download_filename=safe_download_name,
            content_type=safe_media_type,
        )
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))

    log_audit_event(
        event_type="CASE_EVIDENCE_PRESIGN_DOWNLOAD",
        actor_id=str(current_user.get("id", "")),
        actor_role=current_user.get("role", "ANALYST"),
        action="PRESIGN_DOWNLOAD_EVIDENCE",
        resource_type="CASE",
        resource_id=case_id,
        tenant_id=tenant_id,
        details={
            "evidence_id": evidence_id,
            "filename": safe_download_name,
            "expires_in": signed["expires_in"],
        },
    )

    return {
        "evidence_id": evidence_id,
        "case_id": case_id,
        "filename": safe_download_name,
        "download_url": signed["url"],
        "method": signed["method"],
        "sha256_digest": row.get("sha256_digest") if hasattr(row, "get") else None,
        "expires_in": signed["expires_in"],
        "expires_at": signed["expires_at"],
    }


@router.get("/{evidence_id}/download")
async def download_case_evidence(
    case_id: str,
    evidence_id: str,
    current_user: dict = Depends(RoleChecker(["L1_ANALYST", "L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN", "AUDITOR"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    """Downloads a clean, integrity-verified evidence attachment with sandbox isolation headers."""
    try:
        raw_uuid = uuid.UUID(case_id)
        ev_uuid = uuid.UUID(evidence_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid UUID format")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(raw_uuid),
        conn_factory=get_async_db_read_conn,
    )
    row = await fetch_case_evidence_for_download_repo(
        raw_uuid=raw_uuid,
        ev_uuid=ev_uuid,
        tenant_id=str(tenant_id),
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    if not row:
        raise HTTPException(status_code=404, detail="Evidence not found")

    scan_status = row.get("scan_status") if hasattr(row, "get") else None
    if not is_scan_status_downloadable(scan_status):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Evidence artifact is quarantined or has not passed security malware screening.",
        )

    from services.evidence_storage import LocalEvidenceBackend, S3EvidenceBackend, compute_sha256_hex

    storage_key = row["storage_key"]
    backend_type = (row.get("storage_backend") if hasattr(row, "get") else None) or (
        "s3" if str(storage_key).startswith("s3://") else "local"
    )
    backend = S3EvidenceBackend() if backend_type == "s3" else LocalEvidenceBackend(EVIDENCE_STORAGE_DIR)

    try:
        payload_bytes = await backend.get_object(str(tenant_id), storage_key)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Evidence file missing from storage")
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))

    expected_sha = row.get("sha256_digest") if hasattr(row, "get") else None
    actual_sha = compute_sha256_hex(payload_bytes)
    if expected_sha and not hmac.compare_digest(actual_sha, str(expected_sha)):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Evidence integrity verification failed: SHA-256 chain-of-custody mismatch.",
        )

    stored_mime = (row["content_type"] or DEFAULT_CONTENT_TYPE).split(";")[0].strip().lower()
    safe_media_type = stored_mime if stored_mime in ALLOWED_EVIDENCE_MIMES else DEFAULT_CONTENT_TYPE
    has_csv_formula = safe_media_type == "text/csv" and detect_csv_formula_cells(payload_bytes)

    headers = build_download_security_headers(
        row["filename"],
        sha256_digest=actual_sha,
        scan_status=scan_status or "CLEAN",
        csv_formula_warning=has_csv_formula,
    )
    return Response(
        content=payload_bytes,
        media_type=safe_media_type,
        headers=headers,
    )


@router.delete("/{evidence_id}")
async def delete_case_evidence(
    case_id: str,
    evidence_id: str,
    current_user: dict = Depends(RoleChecker(["L2_INVESTIGATOR", "ANALYST", "MLRO", "ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Removes an evidence attachment from a case (authorized investigator/MLRO only)."""
    try:
        raw_uuid = uuid.UUID(case_id)
        ev_uuid = uuid.UUID(evidence_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid UUID format")

    tenant_id = enforce_tenant_data_scope(current_user)
    from services.abac import enforce_resource_ethical_wall

    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(raw_uuid),
        conn_factory=get_async_db_read_conn,
    )

    from services.ransomware_guard import (
        RansomwareContainmentError,
        check_and_record_evidence_deletion,
    )

    try:
        await check_and_record_evidence_deletion(
            tenant_id=str(tenant_id),
            actor_id=str(current_user.get("id") or "unknown"),
            actor_role=str(current_user.get("role") or "ANALYST"),
            resource_id=evidence_id,
        )
    except RansomwareContainmentError:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Bulk evidence deletion temporarily throttled by security anomaly containment.",
            headers={"Retry-After": "300"},
        )

    try:
        result = await delete_case_evidence_atomic(
            raw_uuid=raw_uuid,
            ev_uuid=ev_uuid,
            tenant_id=str(tenant_id),
            evidence_storage_dir=EVIDENCE_STORAGE_DIR,
            current_user=current_user,
            conn_factory=get_async_db_conn,
        )

        log_audit_event(
            event_type="CASE_EVIDENCE_DELETED",
            actor_id=str(current_user.get("id")),
            actor_role=current_user.get("role", "ANALYST"),
            action="DELETE_EVIDENCE",
            resource_type="CASE",
            resource_id=case_id,
            tenant_id=tenant_id,
            details={"evidence_id": evidence_id, "filename": result["filename"]},
        )

        return {"status": "DELETED", "evidence_id": evidence_id}
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to delete case evidence")
        raise HTTPException(status_code=500, detail="Failed to delete evidence.")
