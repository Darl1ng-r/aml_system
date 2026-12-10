"""
Immutable Audit Log Vault & Regulatory Auditor Room Router
==========================================================
Thin HTTP controller for WORM audit log inspection, SHA-256 hash-chain
verification, signed Examiner Packet exports, and Auditor Rooms.
All PostgreSQL SQL lives in `repositories/audit_repo.py`.
"""

import csv
import hashlib
import io
import json
import logging
import re
import uuid
from datetime import UTC, datetime
from datetime import timedelta as _timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi import status as _status
from fastapi.responses import StreamingResponse
from pydantic import Field as _Field

from database.postgres import get_async_db_conn, get_async_db_read_conn
from observability.logging import log_audit_event
from observability.sanitizer import sanitize_text
from repositories.audit_repo import (
    build_examiner_packet_repo,
    create_auditor_room_atomic,
    fetch_audit_chain_rows_repo,
    fetch_audit_export_rows_repo,
    fetch_audit_log_detail_repo,
    fetch_auditor_room_cases_repo,
    iter_audit_export_chunks_repo,
    list_audit_logs_repo,
    list_auditor_rooms_repo,
    revoke_auditor_room_atomic,
    validate_and_touch_auditor_room_repo,
)
from schemas.base import StrictBaseModel
from services.auth import RoleChecker, enforce_tenant_data_scope
from services.examiner_packet import (
    build_signed_examiner_packet,
    generate_auditor_room_token,
    parse_auditor_room_token,
)
from services.rate_limiter import RateLimiter

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/audit", tags=["Audit Log Vault"])


def _escape_ilike(val: str) -> str:
    return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sanitize_download_filename(name: str, fallback: str = "export") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(name or "")).strip("._")
    return cleaned[:100] or fallback


def _serialize_audit_row(r: dict) -> dict:
    details = r["details"] if isinstance(r["details"], dict) else json.loads(r["details"] or "{}")
    return {
        "id": str(r["id"]),
        "created_at": r["created_at"].isoformat() if r["created_at"] else "",
        "actor_id": r["actor_id"],
        "actor_username": r["actor_username"] or "SYSTEM",
        "actor_role": r["actor_role"],
        "actor_ip": r["actor_ip"],
        "actor_user_agent": r["actor_user_agent"],
        "session_id": r["session_id"],
        "action": r["action"],
        "resource_type": r["resource_type"],
        "resource_id": r["resource_id"],
        "has_state_diff": bool(r["before_state"] or r["after_state"]),
        "details": details,
    }


@router.get("/logs")
async def list_audit_logs(
    response: Response,
    page: int = Query(default=1, ge=1, le=1000),
    limit: int = Query(default=50, ge=1, le=200),
    cursor: str | None = Query(None, max_length=512, description="Opaque keyset pagination cursor"),
    actor: str | None = Query(None, description="Username or Actor ID filter"),
    action: str | None = Query(None, description="Action filter (e.g. UPDATE_RULE, ACCOUNT_FROZEN)"),
    resource_type: str | None = Query(None, description="Target resource type (e.g. ALERT, CASE, RULE, ACCOUNT)"),
    date_from: str | None = Query(None, description="ISO timestamp start filter"),
    date_to: str | None = Query(None, description="ISO timestamp end filter"),
    tenant_id_filter: str | None = Query(None, alias="tenant_id", description="Target tenant UUID (GLOBAL_AUDITOR / SUPER_ADMIN only)"),
    current_user: dict = Depends(RoleChecker(["AUDITOR", "GLOBAL_AUDITOR", "ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    """Queries paginated audit logs with dynamic filtering within tenant boundaries."""
    from database.pagination import extract_next_cursor

    tenant_id = enforce_tenant_data_scope(current_user, target_tenant_id=tenant_id_filter)
    offset = (page - 1) * limit
    try:
        total_count, rows = await list_audit_logs_repo(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            actor=actor,
            action=action,
            resource_type=resource_type,
            date_from=date_from,
            date_to=date_to,
            cursor=cursor,
            read_conn_factory=get_async_db_read_conn,
        )
        if cursor:
            has_more = len(rows) > limit
            rows = rows[:limit]
        else:
            has_more = (offset + len(rows)) < total_count
        items = [_serialize_audit_row(r) for r in rows]
        next_cursor = extract_next_cursor(items, has_more=has_more, ts_field="created_at", id_field="id")
        if total_count >= 0:
            response.headers["X-Total-Count"] = str(total_count)
        if next_cursor:
            response.headers["X-Next-Cursor"] = next_cursor
        response.headers["X-Has-More"] = "true" if has_more else "false"
        response.headers["Access-Control-Expose-Headers"] = "X-Total-Count, X-Next-Cursor, X-Has-More"
        return {
            "items": items,
            "total": total_count if total_count >= 0 else None,
            "page": page,
            "limit": limit,
            "has_more": has_more,
            "next_cursor": next_cursor,
        }
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to query audit logs")
        raise HTTPException(status_code=500, detail="Audit query failed.")


@router.get("/verify-chain")
async def verify_audit_hash_chain(
    current_user: dict = Depends(RoleChecker(["AUDITOR", "GLOBAL_AUDITOR", "ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=10, window=60)),
):
    """Cryptographically verifies the immutable SHA-256 hash chain across audit records."""
    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        rows = await fetch_audit_chain_rows_repo(
            tenant_id=tenant_id,
            read_conn_factory=get_async_db_read_conn,
        )
        if not rows:
            from observability.prometheus import set_audit_chain_valid

            set_audit_chain_valid(str(tenant_id), True)
            return {
                "status": "VALID",
                "verified_records": 0,
                "hash_versions": {"v1": 0, "v2": 0},
                "genesis_hash": "GENESIS_EMPTY_CHAIN_00000000000000000000000000000000",
                "chain_head": "GENESIS_EMPTY_CHAIN_00000000000000000000000000000000",
                "tampered": False,
                "tampered_record_id": None,
                "verified_at": datetime.now(UTC).isoformat(),
            }

        truncated = len(rows) >= 500_000

        from observability.prometheus import set_audit_chain_valid
        from services.audit import (
            GENESIS_AUDIT_HASH,
            compute_audit_record_hash,
            compute_audit_record_hash_v2,
        )

        prev_hash = GENESIS_AUDIT_HASH
        genesis_hash = prev_hash
        persisted_hash_count = 0
        unhashed_records = 0
        hash_versions = {"v1": 0, "v2": 0}

        for r in rows:
            stored_prev = r.get("prev_hash", None)
            stored_hash = r.get("record_hash", None)

            # `record_audit_event_tx` chains strictly across rows with `record_hash IS NOT NULL`.
            # Pre-migration / unhashed rows must not advance `prev_hash` and corrupt subsequent valid links.
            if stored_prev is None and stored_hash is None:
                unhashed_records += 1
                continue

            raw_details = r["details"]
            if isinstance(raw_details, str):
                try:
                    raw_details = json.loads(raw_details)
                except (json.JSONDecodeError, TypeError, ValueError):
                    logger.debug("Audit record %s details is non-JSON string; hashing raw string", r["id"])
            created_iso = r["created_at"].isoformat() if r["created_at"] else ""
            is_v2 = isinstance(raw_details, dict) and raw_details.get("_hv") == 2
            if is_v2:
                hash_versions["v2"] += 1
                row_tenant = r.get("tenant_id")
                expected_hash = compute_audit_record_hash_v2(
                    prev_hash=prev_hash,
                    created_at_iso=created_iso,
                    tenant_id=str(row_tenant) if row_tenant is not None else str(tenant_id),
                    actor_id=r["actor_id"],
                    actor_role=r.get("actor_role", ""),
                    action=r["action"],
                    resource_type=r["resource_type"],
                    resource_id=r["resource_id"],
                    before_state=r.get("before_state"),
                    after_state=r.get("after_state"),
                    details=raw_details,
                )
            else:
                hash_versions["v1"] += 1
                expected_hash = compute_audit_record_hash(
                    prev_hash=prev_hash,
                    created_at_iso=created_iso,
                    actor_id=r["actor_id"],
                    action=r["action"],
                    resource_type=r["resource_type"],
                    resource_id=r["resource_id"],
                    details=raw_details,
                )

            if stored_prev is not None and stored_prev != prev_hash:
                set_audit_chain_valid(str(tenant_id), False)
                return {
                    "status": "TAMPERED",
                    "verified_records": len(rows),
                    "hash_versions": hash_versions,
                    "genesis_hash": genesis_hash,
                    "chain_head": prev_hash,
                    "tampered": True,
                    "tampered_record_id": str(r["id"]),
                    "reason": "Broken prev_hash link in audit chain",
                    "verified_at": datetime.now(UTC).isoformat(),
                }
            if stored_hash is not None:
                persisted_hash_count += 1
                if stored_hash != expected_hash:
                    set_audit_chain_valid(str(tenant_id), False)
                    return {
                        "status": "TAMPERED",
                        "verified_records": len(rows),
                        "hash_versions": hash_versions,
                        "genesis_hash": genesis_hash,
                        "chain_head": prev_hash,
                        "tampered": True,
                        "tampered_record_id": str(r["id"]),
                        "reason": (
                            "Stored SHA-256 v2 record_hash mismatch"
                            if is_v2
                            else "Stored SHA-256 record_hash mismatch"
                        ),
                        "verified_at": datetime.now(UTC).isoformat(),
                    }
            prev_hash = expected_hash

        set_audit_chain_valid(str(tenant_id), True)
        return {
            "status": "PARTIAL_VALID" if truncated else "VALID",
            "verified_records": len(rows),
            "truncated": truncated,
            "persisted_hashes_verified": persisted_hash_count,
            "unhashed_legacy_records": unhashed_records,
            "hash_versions": hash_versions,
            "genesis_hash": genesis_hash,
            "chain_head": prev_hash,
            "tampered": False,
            "tampered_record_id": None,
            "verified_at": datetime.now(UTC).isoformat(),
        }
    except Exception:
        logger.exception("Audit hash chain verification failed")
        raise HTTPException(status_code=500, detail="Audit chain verification failed.")


@router.get("/logs/export")
async def export_audit_logs(
    format: str = Query(default="csv", pattern=r"^(csv|json|ndjson)$"),
    actor: str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    current_user: dict = Depends(RoleChecker(["AUDITOR", "GLOBAL_AUDITOR", "ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=10, window=60)),
):
    """Exports audit logs using constant-memory keyset streaming for CSV/NDJSON and signed checksums."""
    from services.masking import MASKED_ROLES, mask_ip, mask_pii_data

    tenant_id = enforce_tenant_data_scope(current_user)
    caller_role = str(current_user.get("role") or "")
    must_mask = caller_role in MASKED_ROLES
    timestamp_str = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    fmt = format.lower()

    if fmt == "json":
        rows = await fetch_audit_export_rows_repo(
            tenant_id=tenant_id,
            actor=actor,
            action=action,
            resource_type=resource_type,
            read_conn_factory=get_async_db_read_conn,
        )
        items = [
            {
                "id": str(r["id"]),
                "created_at": r["created_at"].isoformat() if r["created_at"] else "",
                "actor_id": r["actor_id"],
                "actor_username": r["actor_username"],
                "actor_role": r["actor_role"],
                "actor_ip": mask_ip(r["actor_ip"]) if (must_mask and r["actor_ip"]) else r["actor_ip"],
                "action": r["action"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
                "details": mask_pii_data(r["details"], role=caller_role) if (must_mask and r["details"]) else r["details"],
            }
            for r in rows
        ]
        payload_obj: dict[str, Any] = {"tenant_id": str(tenant_id), "exported_at": timestamp_str, "records": items}
        if must_mask:
            payload_obj = mask_pii_data(payload_obj, role=caller_role)
        body = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
        checksum = hashlib.sha256(body.encode("utf-8")).hexdigest()
        resp_headers = {
            "Content-Disposition": f"attachment; filename=audit_export_{timestamp_str}.json",
            "X-Audit-Checksum-SHA256": checksum,
        }
        if must_mask:
            resp_headers["X-PII-Masked"] = "true"
        return Response(
            content=body,
            media_type="application/json",
            headers=resp_headers,
        )

    if fmt == "ndjson":
        async def _ndjson_stream():
            async for chunk in iter_audit_export_chunks_repo(
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                resource_type=resource_type,
                read_conn_factory=get_async_db_read_conn,
            ):
                lines = []
                for r in chunk:
                    rec = {
                        "id": str(r["id"]),
                        "created_at": r["created_at"].isoformat() if r["created_at"] else "",
                        "actor_id": r["actor_id"],
                        "actor_username": r["actor_username"],
                        "actor_role": r["actor_role"],
                        "actor_ip": r["actor_ip"],
                        "action": r["action"],
                        "resource_type": r["resource_type"],
                        "resource_id": r["resource_id"],
                        "details": r["details"],
                    }
                    if must_mask:
                        rec = mask_pii_data(rec, role=caller_role)
                    lines.append(json.dumps(rec, separators=(",", ":"), default=str) + "\n")
                if lines:
                    yield "".join(lines)

        nd_headers = {
            "Content-Disposition": f"attachment; filename=audit_export_{timestamp_str}.ndjson",
            "Cache-Control": "no-store",
            "X-Accel-Buffering": "no",
        }
        if must_mask:
            nd_headers["X-PII-Masked"] = "true"
        return StreamingResponse(
            _ndjson_stream(),
            media_type="application/x-ndjson",
            headers=nd_headers,
        )

    def _csv_safe(val: object) -> str:
        s = "" if val is None else str(val)
        stripped = s.lstrip(" ")
        if (s and s[0] in ("=", "+", "-", "@", "\t", "\r", "\n")) or (
            stripped and stripped[0] in ("=", "+", "-", "@")
        ):
            return f"'{s}"
        return s

    def _render_csv_rows(chunk_rows: list[Any]) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf)
        for r in chunk_rows:
            ts = r["created_at"].isoformat() if r["created_at"] else ""
            raw_ip = r["actor_ip"]
            out_ip = mask_ip(raw_ip) if (must_mask and raw_ip) else raw_ip
            raw_det = r["details"]
            if must_mask and raw_det:
                if isinstance(raw_det, str):
                    try:
                        parsed_det = json.loads(raw_det)
                        raw_det = mask_pii_data(parsed_det, role=caller_role)
                    except (ValueError, TypeError):
                        raw_det = "[REDACTED_AUDIT_DETAILS]"
                else:
                    raw_det = mask_pii_data(raw_det, role=caller_role)
            det = json.dumps(raw_det, default=str) if raw_det else ""
            writer.writerow(
                [
                    _csv_safe(str(r["id"])),
                    _csv_safe(ts),
                    _csv_safe(r["actor_username"] or r["actor_id"]),
                    _csv_safe(r["actor_role"]),
                    _csv_safe(out_ip),
                    _csv_safe(r["action"]),
                    _csv_safe(r["resource_type"]),
                    _csv_safe(r["resource_id"]),
                    _csv_safe(det),
                ]
            )
        return buf.getvalue()

    hdr_buf = io.StringIO()
    csv.writer(hdr_buf).writerow(
        ["ID", "Timestamp", "Actor", "Role", "IP", "Action", "ResourceType", "ResourceID", "Details"]
    )
    header_line = hdr_buf.getvalue()

    # Peek up to 2 chunks so single-chunk exports (<=1000 rows) include deterministic X-Audit-Checksum-SHA256
    # while large multi-chunk exports continue streaming in constant memory.
    chunk_iter = iter_audit_export_chunks_repo(
        tenant_id=tenant_id,
        actor=actor,
        action=action,
        resource_type=resource_type,
        read_conn_factory=get_async_db_read_conn,
    )
    first_chunk = await anext(chunk_iter, None)
    second_chunk = await anext(chunk_iter, None) if first_chunk is not None else None

    csv_headers = {
        "Content-Disposition": f"attachment; filename=audit_export_{timestamp_str}.csv",
        "Cache-Control": "no-store",
        "X-Accel-Buffering": "no",
    }
    if must_mask:
        csv_headers["X-PII-Masked"] = "true"

    if second_chunk is None:
        rendered = header_line + (_render_csv_rows(list(first_chunk)) if first_chunk else "")
        csv_headers["X-Audit-Checksum-SHA256"] = hashlib.sha256(rendered.encode("utf-8")).hexdigest()

        async def _single_chunk_stream():
            yield rendered

        return StreamingResponse(_single_chunk_stream(), media_type="text/csv", headers=csv_headers)

    async def _csv_stream():
        yield header_line
        if first_chunk:
            yield _render_csv_rows(list(first_chunk))
        if second_chunk:
            yield _render_csv_rows(list(second_chunk))
        async for chunk in chunk_iter:
            yield _render_csv_rows(list(chunk))

    csv_headers["X-Audit-Stream-Mode"] = "chunked"
    return StreamingResponse(
        _csv_stream(),
        media_type="text/csv",
        headers=csv_headers,
    )


def _parse_json_field(val: Any) -> Any:
    if isinstance(val, str):
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError, ValueError):
            return val
    return val


@router.get("/logs/{id}")
async def get_audit_log_detail(
    id: str,
    current_user: dict = Depends(RoleChecker(["AUDITOR", "GLOBAL_AUDITOR", "ADMIN", "MLRO"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    """Retrieves single audit record including full before/after state diff JSON."""
    try:
        log_id = int(str(id).strip())
        if log_id <= 0:
            raise ValueError("non-positive id")
    except ValueError:
        raise HTTPException(status_code=404, detail="Audit record not found.")

    tenant_id = enforce_tenant_data_scope(current_user)
    try:
        row = await fetch_audit_log_detail_repo(
            log_id=log_id,
            tenant_id=tenant_id,
            read_conn_factory=get_async_db_read_conn,
        )
        if not row:
            raise HTTPException(status_code=404, detail="Audit record not found.")

        return {
            "id": str(row["id"]),
            "created_at": row["created_at"].isoformat() if row["created_at"] else "",
            "actor_id": row["actor_id"],
            "actor_username": row["actor_username"] or "SYSTEM",
            "actor_role": row["actor_role"],
            "actor_ip": row["actor_ip"],
            "actor_user_agent": row["actor_user_agent"],
            "session_id": row["session_id"],
            "action": row["action"],
            "resource_type": row["resource_type"],
            "resource_id": row["resource_id"],
            "before_state": _parse_json_field(row["before_state"]),
            "after_state": _parse_json_field(row["after_state"]),
            "details": _parse_json_field(row["details"]) or {},
        }
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to fetch audit log detail")
        raise HTTPException(status_code=500, detail="Failed to fetch audit record.")


# ── P2-3: Cryptographically Signed Examiner Packet & Time-Boxed Auditor Rooms ──

class AuditorRoomCreateRequest(StrictBaseModel):
    room_name: str = _Field(..., min_length=3, max_length=180)
    examiner_org: str = _Field(default="Regulatory Examiner", min_length=2, max_length=180)
    allowed_case_ids: list[str] = _Field(..., min_length=1, max_length=50)
    expires_in_hours: int = _Field(default=72, ge=1, le=720)


@router.post("/examiner-packet/{case_id}")
async def export_signed_examiner_packet(
    case_id: str,
    async_mode: bool = Query(default=False),
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN", "AUDITOR", "GLOBAL_AUDITOR", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=15, window=60)),
):
    """Exports a regulator-ready RS256-signed ZIP dossier (or queues asynchronously when async_mode=true)."""
    try:
        case_uuid = uuid.UUID(case_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID.")

    from services.abac import enforce_resource_ethical_wall

    tenant_id = enforce_tenant_data_scope(current_user)
    await enforce_resource_ethical_wall(
        current_user,
        tenant_id=str(tenant_id),
        resource_type="CASE",
        resource_id=str(case_uuid),
        conn_factory=get_async_db_read_conn,
    )
    if async_mode:
        from fastapi.responses import JSONResponse

        from repositories.jobs_repo import enqueue_async_job_atomic
        from services.async_jobs import JOBS_EXPORTS_TOPIC

        job, deduplicated = await enqueue_async_job_atomic(
            tenant_id=str(tenant_id),
            job_type="EXAMINER_PACKET_ZIP",
            payload={"case_id": str(case_uuid)},
            requested_by=str(current_user.get("username") or current_user.get("id") or "mlro"),
            requested_role=str(current_user.get("role") or "MLRO"),
            topic=JOBS_EXPORTS_TOPIC,
            conn_factory=get_async_db_conn,
        )
        return JSONResponse(
            status_code=_status.HTTP_202_ACCEPTED,
            content={
                "job_id": job["job_id"],
                "job_type": job["job_type"],
                "status": job["status"],
                "deduplicated": deduplicated,
                "status_url": f"/api/v1/jobs/{job['job_id']}",
            },
        )
    try:
        zip_bytes, manifest, zip_sha256 = await build_examiner_packet_repo(
            tenant_id=tenant_id,
            case_uuid=case_uuid,
            generated_by=current_user.get("username", "mlro"),
            caller_role=str(current_user.get("role") or ""),
            build_packet_fn=build_signed_examiner_packet,
            read_conn_factory=get_async_db_read_conn,
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found.")

    log_audit_event(
        event_type="EXAMINER_PACKET_EXPORTED",
        actor_id=str(current_user.get("id", "")),
        actor_role=current_user.get("role", "MLRO"),
        action="EXPORT_EXAMINER_PACKET",
        resource_type="CASE",
        resource_id=case_id,
        tenant_id=str(tenant_id),
        details={"zip_sha256": zip_sha256, "case_number": manifest.get("case_number")},
    )

    safe_case_ref = _sanitize_download_filename(manifest.get("case_number") or case_id[:8], fallback=case_id[:8])
    fname = f"examiner_packet_{safe_case_ref}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "X-Packet-SHA256": zip_sha256,
            "X-Packet-Signature-Alg": "RS256",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/rooms", status_code=_status.HTTP_201_CREATED)
async def create_auditor_room(
    payload: AuditorRoomCreateRequest,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=15, window=60)),
):
    """Creates a time-boxed, revocable read-only Regulatory Auditor Room."""
    try:
        case_uuids = [uuid.UUID(cid) for cid in payload.allowed_case_ids]
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid UUID in allowed_case_ids.")

    tenant_id = enforce_tenant_data_scope(current_user)
    raw_token, token_hash = generate_auditor_room_token(tenant_id)
    expires_at = datetime.now(UTC) + _timedelta(hours=payload.expires_in_hours)
    safe_name = sanitize_text(payload.room_name)
    safe_org = sanitize_text(payload.examiner_org)

    room_id = await create_auditor_room_atomic(
        tenant_id=str(tenant_id),
        safe_name=safe_name,
        safe_org=safe_org,
        token_hash=token_hash,
        case_uuids=case_uuids,
        expires_at=expires_at,
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )

    log_audit_event(
        event_type="AUDITOR_ROOM_CREATED",
        actor_id=str(current_user.get("id", "")),
        actor_role=current_user.get("role", "MLRO"),
        action="CREATE_AUDITOR_ROOM",
        resource_type="AUDITOR_ROOM",
        resource_id=str(room_id),
        tenant_id=str(tenant_id),
        details={"room_name": safe_name, "examiner_org": safe_org, "case_count": len(case_uuids)},
    )

    return {
        "room_id": str(room_id),
        "room_name": safe_name,
        "examiner_org": safe_org,
        "allowed_case_ids": [str(c) for c in case_uuids],
        "expires_at": expires_at.isoformat(),
        "access_token": raw_token,
        "view_url": f"/api/v1/audit/rooms/{raw_token}/view",
    }


@router.get("/rooms")
async def list_auditor_rooms(
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN", "AUDITOR", "GLOBAL_AUDITOR", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=60, window=60)),
):
    tenant_id = enforce_tenant_data_scope(current_user)
    rows = await list_auditor_rooms_repo(
        tenant_id=str(tenant_id),
        read_conn_factory=get_async_db_read_conn,
    )
    return [
        {
            "room_id": str(r["id"]),
            "room_name": r["room_name"],
            "examiner_org": r["examiner_org"],
            "allowed_case_ids": [str(c) for c in (r["allowed_case_ids"] or [])],
            "expires_at": r["expires_at"].isoformat() if r["expires_at"] else None,
            "revoked": r["revoked_at"] is not None,
            "access_count": int(r["access_count"] or 0),
            "last_accessed_at": r["last_accessed_at"].isoformat() if r["last_accessed_at"] else None,
            "created_by": r["created_by"],
        }
        for r in rows
    ]


@router.delete("/rooms/{room_id}")
async def revoke_auditor_room(
    room_id: str,
    current_user: dict = Depends(RoleChecker(["MLRO", "ADMIN", "SUPER_ADMIN"])),
    _rate_limit=Depends(RateLimiter(limit=15, window=60)),
):
    try:
        r_uuid = uuid.UUID(room_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid auditor room ID.")
    tenant_id = enforce_tenant_data_scope(current_user)
    await revoke_auditor_room_atomic(
        room_uuid=r_uuid,
        tenant_id=str(tenant_id),
        current_user=current_user,
        conn_factory=get_async_db_conn,
    )
    return {"room_id": room_id, "status": "REVOKED"}


async def _validate_auditor_room_token(token: str):
    tenant_id, token_hash = parse_auditor_room_token(token)
    if not tenant_id:
        raise HTTPException(status_code=403, detail="Invalid auditor room access token.")
    room = await validate_and_touch_auditor_room_repo(
        tenant_id=tenant_id,
        token_hash=token_hash,
        conn_factory=get_async_db_conn,
    )
    return tenant_id, room


@router.get("/rooms/{token}/view")
async def view_auditor_room(
    token: str,
    response: Response,
    _rate_limit=Depends(RateLimiter(limit=30, window=60)),
):
    """Read-only examiner portal returning strictly allowlisted case summaries for this Auditor Room."""
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    tenant_id, room = await _validate_auditor_room_token(token)
    allowed_ids = [uuid.UUID(str(x)) for x in (room.get("allowed_case_ids") or [])]

    cases_rows = await fetch_auditor_room_cases_repo(
        tenant_id=tenant_id,
        allowed_ids=allowed_ids,
        read_conn_factory=get_async_db_read_conn,
    )
    return {
        "room_name": room["room_name"],
        "examiner_org": room["examiner_org"],
        "expires_at": room["expires_at"].isoformat() if room.get("expires_at") else None,
        "read_only": True,
        "cases": [
            {
                "case_id": str(c["id"]),
                "case_number": c["case_number"],
                "title": c["title"],
                "status": c["status"],
                "priority": c["priority"],
                "packet_download_url": f"/api/v1/audit/rooms/{token}/packet/{c['id']}",
            }
            for c in cases_rows
        ],
    }


@router.get("/rooms/{token}/packet/{case_id}")
async def download_auditor_room_packet(
    token: str,
    case_id: str,
    _rate_limit=Depends(RateLimiter(limit=15, window=60)),
):
    """Streams a signed Examiner Packet ZIP if and only if `case_id` is in the Auditor Room allowlist."""
    try:
        case_uuid = uuid.UUID(case_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID.")

    tenant_id, room = await _validate_auditor_room_token(token)
    allowed_strs = {str(x) for x in (room.get("allowed_case_ids") or [])}
    if str(case_uuid) not in allowed_strs:
        raise HTTPException(status_code=403, detail="Case is outside the authorized Auditor Room scope.")

    try:
        zip_bytes, manifest, zip_sha256 = await build_examiner_packet_repo(
            tenant_id=tenant_id,
            case_uuid=case_uuid,
            generated_by=f"EXAMINER:{room['examiner_org']}",
            build_packet_fn=build_signed_examiner_packet,
            read_conn_factory=get_async_db_read_conn,
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found.")

    safe_case_ref = _sanitize_download_filename(manifest.get("case_number") or case_id[:8], fallback=case_id[:8])
    fname = f"examiner_packet_{safe_case_ref}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "X-Packet-SHA256": zip_sha256,
            "X-Packet-Signature-Alg": "RS256",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
        },
    )
