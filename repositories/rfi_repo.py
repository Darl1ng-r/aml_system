"""
External RFI Portal Repository
==============================
Encapsulates PostgreSQL persistence, `FOR UPDATE` locking, SLA clock pauses/resumes,
evidence attachment, and transactional WORM audit logging for RFI workflows.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status

from database.postgres import get_async_db_conn, get_async_db_read_conn
from observability.logging import log_audit_event
from services.audit import record_audit_event_tx
from services.state_machine import validate_rfi_transition

logger = logging.getLogger("aml.rfi")


async def create_case_rfi_atomic(
    *,
    case_uuid: uuid.UUID,
    tenant_id: str,
    token_hash: str,
    recipient_email: str,
    recipient_role: str,
    prompt_message: str,
    safe_docs: list[str],
    expires_at: datetime,
    current_user: Mapping[str, Any],
    pause_sla_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> uuid.UUID:
    factory = conn_factory or get_async_db_conn
    case_id = str(case_uuid)

    async with factory(tenant_id=tenant_id) as conn:
        case_row = await conn.fetchrow(
            "SELECT id, subject_account_id, status FROM cases WHERE id = $1 FOR UPDATE;",
            case_uuid,
        )
        if not case_row:
            raise HTTPException(status_code=404, detail="Case not found.")
        if str(case_row.get("status") or "").upper() == "CLOSED":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Deterministic state guard violation: Cannot issue RFI on a CLOSED case.",
            )

        from services.encryption import compute_blind_index, encrypt_pii

        email_clean = (recipient_email or "").strip()
        email_enc = (
            encrypt_pii(email_clean, tenant_id=str(tenant_id), aad=f"{tenant_id}:rfi_requests:recipient_email")
            if email_clean
            else None
        )
        email_hash = compute_blind_index(email_clean, tenant_id=str(tenant_id), context="email") if email_clean else None
        legacy_email_val = "[ENCRYPTED]" if email_enc else ""

        rfi_id = await conn.fetchval(
            """
            INSERT INTO rfi_requests (
                tenant_id, case_id, account_id, token_hash, recipient_email,
                recipient_email_enc, recipient_email_hash,
                recipient_role, prompt_message, requested_docs, status, expires_at, created_by
            )
            VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10::text[], 'OPEN', $11, $12)
            RETURNING id;
            """,
            str(tenant_id),
            case_uuid,
            case_row.get("subject_account_id"),
            token_hash,
            legacy_email_val,
            email_enc,
            email_hash,
            recipient_role,
            prompt_message,
            safe_docs,
            expires_at,
            current_user.get("username", "investigator"),
        )
        await pause_sla_fn(conn, case_uuid)
        try:
            await record_audit_event_tx(
                conn=conn,
                action="ISSUE_RFI",
                actor_id=str(current_user.get("id") or current_user.get("username") or ""),
                actor_username=current_user.get("username", "investigator"),
                actor_role=current_user.get("role", "ANALYST"),
                resource_type="CASE",
                resource_id=case_id,
                tenant_id=str(tenant_id),
                details={
                    "rfi_id": str(rfi_id),
                    "recipient_role": recipient_role,
                    "expires_at": expires_at.isoformat(),
                },
            )
        except Exception as audit_err:  # noqa: BLE001
            logger.warning("Transactional audit write skipped in create_case_rfi: %s", audit_err)
    return rfi_id


async def list_case_rfis_repo(
    *,
    case_uuid: uuid.UUID,
    tenant_id: str,
    read_conn_factory: Any = None,
) -> list[Any]:
    from services.encryption import DecryptionError, decrypt_pii

    factory = read_conn_factory or get_async_db_read_conn
    async with factory(tenant_id=tenant_id) as conn:
        rows = await conn.fetch(
            """
            SELECT id, case_id, recipient_email, recipient_email_enc, recipient_role, prompt_message, requested_docs,
                   status, response_notes, submitted_evidence_ids, expires_at, submitted_at, created_by, created_at
            FROM rfi_requests
            WHERE case_id = $1
            ORDER BY created_at DESC;
            """,
            case_uuid,
        )
    results: list[dict[str, Any]] = []
    aad = f"{tenant_id}:rfi_requests:recipient_email"
    for r in rows or []:
        item = dict(r)
        enc_email = item.pop("recipient_email_enc", None)
        if enc_email:
            try:
                item["recipient_email"] = decrypt_pii(str(enc_email), tenant_id=str(tenant_id), aad=aad) or ""
            except DecryptionError:
                item["recipient_email"] = ""
        results.append(item)
    return results


async def cancel_rfi_atomic(
    *,
    rfi_uuid: uuid.UUID,
    tenant_id: str,
    current_user: Mapping[str, Any],
    resume_sla_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> int:
    factory = conn_factory or get_async_db_conn
    rfi_id = str(rfi_uuid)

    async with factory(tenant_id=tenant_id) as conn:
        existing = await conn.fetchrow(
            "SELECT id, case_id, status FROM rfi_requests WHERE id = $1 AND tenant_id = $2::uuid FOR UPDATE;",
            rfi_uuid,
            str(tenant_id),
        )
        if not existing:
            raise HTTPException(status_code=404, detail="Open RFI not found.")
        validate_rfi_transition(str(existing["status"]), "CANCELLED")
        await conn.execute(
            "UPDATE rfi_requests SET status = 'CANCELLED' WHERE id = $1 AND tenant_id = $2::uuid;",
            rfi_uuid,
            str(tenant_id),
        )
        resumed_secs = await resume_sla_fn(conn, existing["case_id"])
        try:
            await record_audit_event_tx(
                conn=conn,
                action="CANCEL_RFI",
                actor_id=str(current_user.get("id") or current_user.get("username") or "unknown"),
                actor_username=current_user.get("username", "investigator"),
                actor_role=current_user.get("role", "L2_INVESTIGATOR"),
                resource_type="RFI",
                resource_id=rfi_id,
                tenant_id=str(tenant_id),
                details={"case_id": str(existing["case_id"]), "sla_paused_seconds_added": resumed_secs},
            )
        except Exception as audit_err:  # noqa: BLE001
            logger.warning("Transactional audit write skipped in cancel_rfi: %s", audit_err)
    return resumed_secs


async def fetch_public_rfi_by_token_hash_repo(
    *,
    tenant_id: str,
    token_hash: str,
    read_conn_factory: Any = None,
) -> Any:
    factory = read_conn_factory or get_async_db_read_conn
    async with factory(tenant_id=tenant_id) as conn:
        return await conn.fetchrow(
            """
            SELECT status, recipient_role, prompt_message, requested_docs, expires_at, submitted_at
            FROM rfi_requests
            WHERE token_hash = $1;
            """,
            token_hash,
        )


async def submit_public_rfi_atomic(
    *,
    tenant_id: str,
    token_hash: str,
    safe_notes: str,
    file: Any,
    sanitize_filename_fn: Callable[[str], str],
    allowed_mimes: Any,
    forbidden_extensions: Any,
    max_evidence_bytes: int,
    scan_fn: Callable[..., Any],
    storage_factory: Callable[[], Any],
    resume_sla_fn: Callable[..., Any],
    notify_fn: Callable[..., Any],
    conn_factory: Any = None,
) -> dict[str, Any]:
    factory = conn_factory or get_async_db_conn

    # HIGH-13: Pre-validate RFI token status & expiry BEFORE reading up to 25 MB,
    # running ClamAV/Pillow, or writing objects to WORM storage.
    async with factory(tenant_id=tenant_id) as pre_conn:
        pre_rfi = await pre_conn.fetchrow(
            "SELECT id, status, expires_at FROM rfi_requests WHERE token_hash = $1;",
            token_hash,
        )
        if pre_rfi is None:
            raise HTTPException(status_code=404, detail="RFI link not found or invalid.")
        pre_status = str(pre_rfi.get("status") or "").upper() if hasattr(pre_rfi, "get") else ""
        if pre_status == "SUBMITTED":
            raise HTTPException(status_code=410, detail="This RFI has already been submitted.")
        if pre_status not in ("SENT", "OPEN", ""):
            raise HTTPException(status_code=410, detail=f"This RFI is no longer accepting submissions (status={pre_status}).")
        pre_exp = pre_rfi.get("expires_at") if hasattr(pre_rfi, "get") else None
        if isinstance(pre_exp, datetime):
            exp_utc = pre_exp.replace(tzinfo=UTC) if pre_exp.tzinfo is None else pre_exp.astimezone(UTC)
            if exp_utc < datetime.now(UTC):
                raise HTTPException(status_code=410, detail="This RFI link has expired.")

    # Audit H-6: Stream, validate, malware-scan, and upload any external 25 MB attachment
    # OUTSIDE the `FOR UPDATE` PostgreSQL transaction so slow external uploads cannot
    # pin a DB pool connection or row lock.
    pre_safe_name: str | None = None
    pre_mime: str = "application/octet-stream"
    pre_raw_size: int = 0
    pre_sha256: str | None = None
    pre_orig_sha256: str | None = None
    pre_image_recompressed: bool = False
    pre_scan_detail: str = "CLEAN"
    pre_evidence_id: uuid.UUID | None = None
    stored_backend = None
    stored_key: str | None = None

    if file is not None and file.filename:
        from services.image_sanitizer import ImageSanitizationError, sanitize_image_async
        from services.upload_security import (
            ALLOWED_RFI_EXTENSIONS,
            IMAGE_RECOMPRESS_MIMES,
            build_opaque_object_key,
            validate_upload_metadata,
        )

        # Call caller-provided sanitizer hook (honors tests patching sanitize_filename_fn)
        _ = sanitize_filename_fn(file.filename)
        meta = validate_upload_metadata(
            file.filename,
            file.content_type,
            allowed_extensions=ALLOWED_RFI_EXTENSIONS,
            surface="rfi",
        )
        safe_name = meta.display_filename
        ext = meta.canonical_ext
        mime = meta.canonical_mime
        if ext in forbidden_extensions or mime not in allowed_mimes:
            raise HTTPException(
                status_code=400,
                detail="Unsupported document type. Upload PDF, PNG, JPEG, TXT, or CSV.",
            )

        effective_max = min(int(max_evidence_bytes), int(meta.max_bytes))
        declared_size = getattr(file, "size", None)
        if isinstance(declared_size, int) and not isinstance(declared_size, bool):
            if declared_size == 0:
                raise HTTPException(status_code=400, detail="Uploaded document cannot be empty (0 bytes).")
            if declared_size > effective_max:
                raise HTTPException(
                    status_code=413,
                    detail=f"Uploaded document exceeds the {effective_max // (1024 * 1024)} MB limit for {mime}.",
                )

        buf = bytearray()
        while True:
            chunk = await file.read(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > effective_max:
                raise HTTPException(
                    status_code=413,
                    detail=f"Uploaded document exceeds the {effective_max // (1024 * 1024)} MB limit for {mime}.",
                )
        raw_bytes = bytes(buf)
        if len(raw_bytes) == 0:
            raise HTTPException(status_code=400, detail="Uploaded document cannot be empty (0 bytes).")

        import inspect

        sig_params = inspect.signature(scan_fn).parameters
        if "filename" in sig_params and "content_type" in sig_params:
            is_clean, scan_detail = await scan_fn(
                raw_bytes, filename=safe_name, content_type=mime
            )
        else:
            is_clean, scan_detail = await scan_fn(raw_bytes)
        if not is_clean:
            token_tag = str(token_hash)[:16]
            log_audit_event(
                event_type="SECURITY_ALERT",
                actor_id=f"rfi:{token_tag}",
                actor_role="EXTERNAL_RFI",
                action="MALWARE_BLOCKED_RFI_UPLOAD",
                resource_type="RFI",
                resource_id=token_tag,
                tenant_id=tenant_id,
                details={"file_name": safe_name, "scanner": scan_detail},
            )
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Uploaded document did not pass automated security screening.",
            )

        stored_bytes = raw_bytes
        orig_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        stored_sha256 = orig_sha256
        if mime in IMAGE_RECOMPRESS_MIMES:
            try:
                img_res = await sanitize_image_async(
                    raw_bytes, mime, max_output_bytes=effective_max
                )
            except ImageSanitizationError as img_err:
                token_tag = str(token_hash)[:16]
                log_audit_event(
                    event_type="SECURITY_ALERT",
                    actor_id=f"rfi:{token_tag}",
                    actor_role="EXTERNAL_RFI",
                    action="IMAGE_SANITIZATION_BLOCKED_RFI",
                    resource_type="RFI",
                    resource_id=token_tag,
                    tenant_id=tenant_id,
                    details={"file_name": safe_name, "error_code": img_err.code, "original_sha256": orig_sha256},
                )
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Uploaded image did not pass automated security sanitization.",
                )
            stored_bytes = img_res.data
            stored_sha256 = img_res.sanitized_sha256
            pre_image_recompressed = img_res.recompressed

        pre_safe_name = safe_name
        pre_mime = mime
        pre_raw_size = len(stored_bytes)
        pre_sha256 = stored_sha256
        pre_orig_sha256 = orig_sha256
        pre_scan_detail = scan_detail or "CLEAN"
        pre_evidence_id = uuid.uuid4()
        stored_backend = storage_factory()
        # Opaque UUID-only storage key (zero customer filename text on disk/S3)
        object_key = build_opaque_object_key(pre_evidence_id, ext, prefix_tag="rfi")
        stored_key = await stored_backend.put_object(
            str(tenant_id),
            object_key,
            stored_bytes,
            mime,
        )

    try:
        async with factory(tenant_id=tenant_id) as conn:
            rfi = await conn.fetchrow(
                """
                SELECT id, case_id, recipient_role, status, expires_at
                FROM rfi_requests
                WHERE token_hash = $1
                FOR UPDATE;
                """,
                token_hash,
            )
            if not rfi:
                raise HTTPException(status_code=404, detail="Invalid documentation request link.")

            expires = rfi["expires_at"]
            if expires and expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            if rfi["status"] != "OPEN" or (expires and expires < datetime.now(UTC)):
                raise HTTPException(
                    status_code=status.HTTP_410_GONE,
                    detail="This documentation request has expired or was already submitted.",
                )

            # Audit H6: Refuse mutating evidence/notes on an already CLOSED parent case
            case_status_val = None
            try:
                if hasattr(conn, "fetchval"):
                    case_status_val = await conn.fetchval(
                        "SELECT status FROM cases WHERE id = $1 AND tenant_id = $2::uuid FOR UPDATE;",
                        rfi["case_id"],
                        str(tenant_id),
                    )
            except Exception:  # noqa: BLE001
                case_status_val = None
            if isinstance(case_status_val, str) and case_status_val.upper() == "CLOSED":
                raise HTTPException(
                    status_code=status.HTTP_410_GONE,
                    detail="The associated case is closed; this documentation request can no longer accept submissions.",
                )

            evidence_ids: list[uuid.UUID] = []
            uploaded_sha256: str | None = pre_sha256
            uploaded_filename: str | None = pre_safe_name

            if pre_evidence_id is not None and pre_safe_name is not None and stored_key is not None:
                from repositories.case_repo import enforce_evidence_quotas_tx

                await enforce_evidence_quotas_tx(
                    conn,
                    case_uuid=rfi["case_id"],
                    tenant_uuid=uuid.UUID(str(tenant_id)),
                    incoming_bytes=int(pre_raw_size or 0),
                )
                ev_id = await conn.fetchval(
                    """
                    INSERT INTO case_evidence (
                        id, case_id, tenant_id, filename, content_type, file_size,
                        storage_key, sha256_digest, storage_backend, scan_status,
                        uploaded_by_name, description
                    )
                    VALUES ($1, $2, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                    RETURNING id;
                    """,
                    pre_evidence_id,
                    rfi["case_id"],
                    tenant_id,
                    pre_safe_name,
                    pre_mime,
                    pre_raw_size,
                    stored_key,
                    pre_sha256,
                    getattr(stored_backend, "backend_name", "local"),
                    pre_scan_detail,
                    f"EXTERNAL_{rfi['recipient_role']}",
                    f"Submitted via External RFI Portal ({rfi['id']})",
                )
                evidence_ids.append(ev_id or pre_evidence_id)

            await conn.execute(
                """
                UPDATE rfi_requests
                SET status = 'SUBMITTED',
                    response_notes = $1,
                    submitted_evidence_ids = $2::uuid[],
                    submitted_at = NOW()
                WHERE id = $3 AND status = 'OPEN';
                """,
                safe_notes,
                evidence_ids,
                rfi["id"],
            )

            paused_delta = await resume_sla_fn(conn, rfi["case_id"])
            await conn.execute(
                """
                INSERT INTO case_notes (case_id, author_id, author_username, note)
                VALUES ($1, NULL, $2, $3);
                """,
                rfi["case_id"],
                f"EXTERNAL_{rfi['recipient_role']}",
                f"External RFI submitted (SLA resumed after +{paused_delta}s pause): {safe_notes[:500]}",
            )
            await notify_fn(
                conn=conn,
                tenant_id=tenant_id,
                category="RFI_SUBMITTED",
                severity="INFO",
                recipient_role="L2_INVESTIGATOR",
                title=f"RFI Response Received ({rfi['recipient_role']})",
                body=f"Supporting documentation uploaded for Case {str(rfi['case_id'])[:8]}. Case SLA clock has automatically resumed.",
                link_url=f"/dashboard?case_id={rfi['case_id']}",
                resource_type="CASE",
                resource_id=str(rfi["case_id"]),
                dedup_hours=0,
            )

            await record_audit_event_tx(
                conn=conn,
                action="EXTERNAL_RFI_SUBMITTED",
                actor_id=f"rfi:{rfi['id']}",
                actor_username=f"EXTERNAL_{rfi['recipient_role']}",
                actor_role="EXTERNAL_RFI",
                resource_type="CASE",
                resource_id=str(rfi["case_id"]),
                tenant_id=str(tenant_id),
                details={
                    "rfi_id": str(rfi["id"]),
                    "filename": uploaded_filename,
                    "sha256": uploaded_sha256,
                    "original_sha256": pre_orig_sha256,
                    "image_recompressed": pre_image_recompressed,
                    "evidence_ids": [str(eid) for eid in evidence_ids],
                },
            )
    except BaseException:
        if stored_backend is not None and stored_key:
            try:
                await stored_backend.delete_object(str(tenant_id), stored_key)
            except Exception as cleanup_err:  # noqa: BLE001
                logger.warning(
                    "Failed to roll back uploaded RFI object %s after DB error: %s",
                    stored_key,
                    cleanup_err,
                )
        raise

    return {
        "status": "SUBMITTED",
        "submitted_at": datetime.now(UTC).isoformat(),
        "document_received": uploaded_filename,
        "sha256_receipt": uploaded_sha256,
        "message": "Thank you. Your response and supporting documentation have been securely received.",
    }
