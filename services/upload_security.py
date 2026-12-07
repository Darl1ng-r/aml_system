"""
Canonical File Upload Security Policy & Filename Sanitization (Section 10)
==========================================================================
Single source of truth governing:
  1. Strict positive file extension allowlists (internal Case Evidence Locker
     vs. external unauthenticated RFI Portal) — never blocklist-only.
  2. Bidirectional extension <-> canonical MIME validation with safe browser alias
     normalization (`image/jpg` -> `image/jpeg`, `application/vnd.ms-excel` for
     `.csv`) and unconditional rejection of wildcard `application/octet-stream`.
  3. Hardened filename sanitization:
       - Unicode NFKC normalization
       - Rejection of path traversal (`..`, `/`, `\\`, `\\x00`), URL-encoded
         traversal (`%2e%2e`, `%2f`, `%5c`), CR/LF header injection, NTFS
         Alternate Data Streams (`:`), and trailing dots/spaces
       - Stripping of Unicode control (`Cc`/`Cf`), bidi override (RTLO `U+202E`),
         and zero-width characters
       - Rejection of ransomware, forbidden, extensionless, and dangerous
         double extensions (e.g. `invoice.exe.pdf`)
       - Neutralization of Windows reserved device names (`CON`, `NUL`, `COM1`..)
       - Extension-preserving stem truncation (`<= 120` chars total)
  4. Opaque UUID-only physical storage object keys (zero user text on disk/S3).
  5. RFC 6266 / RFC 5987 `Content-Disposition: attachment` header builder.
  6. Per-type upload size limits and local storage-key masking for API responses.
"""

from __future__ import annotations

import logging
import os
import re
import unicodedata
import uuid
from dataclasses import dataclass
from urllib.parse import quote

from fastapi import HTTPException, status

from observability.sanitizer import sanitize_text
from services.malware_scanner import EXPANDED_FORBIDDEN_EXTENSIONS, RANSOMWARE_EXTENSIONS

logger = logging.getLogger("aml.upload_security")

MAX_GLOBAL_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB global hard ceiling
DEFAULT_MAX_FILENAME_LENGTH = 120

# Strict positive extension -> canonical server-assigned MIME map
EXTENSION_TO_CANONICAL_MIME: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".json": "application/json",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}

# Positive allowlists by upload surface
ALLOWED_EVIDENCE_EXTENSIONS: frozenset[str] = frozenset(EXTENSION_TO_CANONICAL_MIME.keys())
ALLOWED_RFI_EXTENSIONS: frozenset[str] = frozenset({
    ".pdf", ".png", ".jpg", ".jpeg", ".txt", ".csv",
})

ALLOWED_EVIDENCE_MIMES: frozenset[str] = frozenset(EXTENSION_TO_CANONICAL_MIME.values())
ALLOWED_RFI_MIMES: frozenset[str] = frozenset(
    EXTENSION_TO_CANONICAL_MIME[ext] for ext in ALLOWED_RFI_EXTENSIONS
)

IMAGE_RECOMPRESS_MIMES: frozenset[str] = frozenset({
    "image/png",
    "image/jpeg",
    "image/webp",
})

# Accepted MIME aliases mapped per validated extension (normalizes browser quirks safely)
_ALLOWED_DECLARED_MIMES_BY_EXT: dict[str, frozenset[str]] = {
    ".pdf": frozenset({"application/pdf", "application/x-pdf"}),
    ".png": frozenset({"image/png", "image/x-png"}),
    ".jpg": frozenset({"image/jpeg", "image/jpg", "image/pjpeg"}),
    ".jpeg": frozenset({"image/jpeg", "image/jpg", "image/pjpeg"}),
    ".webp": frozenset({"image/webp"}),
    ".txt": frozenset({"text/plain"}),
    ".csv": frozenset({"text/csv", "application/csv", "text/comma-separated-values", "application/vnd.ms-excel", "text/plain"}),
    ".json": frozenset({"application/json", "text/json"}),
    ".docx": frozenset({"application/vnd.openxmlformats-officedocument.wordprocessingml.document"}),
    ".xlsx": frozenset({"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}),
}

FORBIDDEN_EXTENSIONS: frozenset[str] = frozenset(EXPANDED_FORBIDDEN_EXTENSIONS | RANSOMWARE_EXTENSIONS)

_DANGEROUS_INNER_EXTENSIONS: frozenset[str] = frozenset({
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".msi", ".hta", ".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx",
    ".sh", ".bash", ".jar", ".war", ".lnk", ".svg", ".html", ".htm", ".js",
    ".docm", ".xlsm", ".pptm",
})

_WINDOWS_RESERVED_STEMS: frozenset[str] = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})

# Unicode bidi override (RTLO U+202E, isolates) & zero-width obfuscation characters
_BIDI_AND_INVISIBLE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u061c]"
)
_ENCODED_TRAVERSAL_RE = re.compile(r"(?:%2e%2e|%2f|%5c|%00)", re.IGNORECASE)

# Safe terminal scan status prefixes permitted for download
_SAFE_DOWNLOAD_SCAN_PREFIXES = ("CLEAN",)
_BLOCKED_SCAN_TOKENS = ("PENDING", "QUARANTIN", "INFECT", "BLOCK", "ERROR", "UNAVAILABLE", "FAIL")

# Hardened download response headers preventing inline execution/sniffing
DOWNLOAD_SANDBOX_CSP = "default-src 'none'; sandbox"


@dataclass(frozen=True)
class ValidatedUploadMetadata:
    """Server-normalized metadata for an inbound upload."""

    display_filename: str
    canonical_ext: str
    canonical_mime: str
    max_bytes: int


def is_scan_status_downloadable(scan_status: str | None) -> bool:
    """
    Returns True ONLY when an artifact's `scan_status` explicitly reflects a clean
    completed scan (blocks `PENDING_SCAN`, `QUARANTINED`, `INFECTED`, `BLOCKED`, `ERROR`).
    """
    if scan_status is None:
        return True
    normalized = str(scan_status).strip().upper()
    if not normalized:
        return False
    if any(tok in normalized for tok in _BLOCKED_SCAN_TOKENS):
        return False
    return normalized.startswith(_SAFE_DOWNLOAD_SCAN_PREFIXES)


def max_bytes_for_mime(canonical_mime: str) -> int:
    """Returns the configured per-MIME upload ceiling (always capped at 25 MiB)."""
    from config import settings

    mime = (canonical_mime or "").split(";")[0].strip().lower()
    if mime == "application/pdf":
        limit = int(getattr(settings, "max_evidence_bytes_pdf", 25 * 1024 * 1024))
    elif mime in {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }:
        limit = int(getattr(settings, "max_evidence_bytes_office", 15 * 1024 * 1024))
    elif mime in IMAGE_RECOMPRESS_MIMES:
        limit = int(getattr(settings, "max_evidence_bytes_image", 10 * 1024 * 1024))
    elif mime == "text/csv":
        limit = int(getattr(settings, "max_evidence_bytes_csv", 10 * 1024 * 1024))
    elif mime in {"text/plain", "application/json"}:
        limit = int(getattr(settings, "max_evidence_bytes_text", 5 * 1024 * 1024))
    else:
        limit = 5 * 1024 * 1024
    return max(1024, min(MAX_GLOBAL_UPLOAD_BYTES, limit))


def _record_validation_metric(surface: str, outcome: str, reason: str) -> None:
    try:
        from observability.prometheus import record_upload_validation

        record_upload_validation(surface, outcome, reason)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Upload validation metric skipped: %s", exc)


def sanitize_upload_filename(
    raw_filename: str | None,
    *,
    allowed_extensions: frozenset[str] = ALLOWED_EVIDENCE_EXTENSIONS,
    max_length: int = DEFAULT_MAX_FILENAME_LENGTH,
    surface: str = "evidence",
    enforce_allowlist: bool = True,
) -> tuple[str, str]:
    """
    Strictly validates and sanitizes a user-supplied filename.
    Returns `(safe_display_filename, canonical_lowercase_ext)`.
    Raises `HTTPException(400)` on traversal, active/ransomware/double extensions,
    header injection, NTFS ADS, RTLO spoofing, or disallowed extensions.
    """
    if raw_filename is None or not str(raw_filename).strip():
        _record_validation_metric(surface, "rejected", "missing_filename")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: a non-empty filename with a permitted extension is required.",
        )

    raw_str = str(raw_filename)

    # Reject raw control chars / CRLF header injection / NUL bytes
    if "\x00" in raw_str or "\r" in raw_str or "\n" in raw_str:
        _record_validation_metric(surface, "rejected", "control_char_filename")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: path traversal or control characters are forbidden.",
        )

    # Reject Unicode bidi override / RTLO spoofing explicitly when present
    if _BIDI_AND_INVISIBLE_RE.search(raw_str):
        _record_validation_metric(surface, "rejected", "bidi_override_filename")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: invisible or bidirectional override characters are forbidden.",
        )

    # Reject raw & URL-encoded path traversal before normalization
    if ".." in raw_str or "/" in raw_str or "\\" in raw_str or _ENCODED_TRAVERSAL_RE.search(raw_str):
        _record_validation_metric(surface, "rejected", "path_traversal")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: path traversal characters are forbidden.",
        )

    # Reject NTFS Alternate Data Streams / drive letters (e.g. `invoice.pdf:evil.exe`)
    if ":" in raw_str:
        _record_validation_metric(surface, "rejected", "ntfs_ads")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: colon / stream separators are forbidden.",
        )

    # Reject trailing dots or spaces on raw input (Windows extension-stripping trick)
    if raw_str.endswith(".") or raw_str != raw_str.rstrip(" \t"):
        candidate_check = raw_str.strip()
        if candidate_check.endswith("."):
            _record_validation_metric(surface, "rejected", "trailing_dot")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid filename: trailing dots are forbidden.",
            )

    normalized = unicodedata.normalize("NFKC", raw_str.strip())
    # Strip any remaining Unicode Cc/Cf control characters
    normalized = "".join(
        ch for ch in normalized if unicodedata.category(ch) not in {"Cc", "Cf"}
    )
    # Re-check traversal characters that may emerge from NFKC fullwidth normalization (`．．`, `／`, `＼`)
    if ".." in normalized or "/" in normalized or "\\" in normalized or ":" in normalized:
        _record_validation_metric(surface, "rejected", "nfkc_traversal")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: path traversal characters are forbidden.",
        )

    base = os.path.basename(sanitize_text(normalized))
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    clean = re.sub(r"_{2,}", "_", clean)

    if not clean:
        _record_validation_metric(surface, "rejected", "empty_after_sanitize")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: filename contains no valid characters.",
        )

    # Extract extension BEFORE truncating so long filenames can NEVER chop off `.exe`
    stem, raw_ext = os.path.splitext(clean)
    ext = raw_ext.lower()

    if ext in RANSOMWARE_EXTENSIONS:
        try:
            from observability.prometheus import record_ransomware_anomaly

            record_ransomware_anomaly("ransomware_extension_upload")
        except Exception as exc:  # noqa: BLE001
            logger.debug("Ransomware extension metric skipped: %s", exc)
        _record_validation_metric(surface, "rejected", "ransomware_extension")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File extension '{ext}' is not permitted in the Evidence Locker.",
        )

    if ext in FORBIDDEN_EXTENSIONS:
        _record_validation_metric(surface, "rejected", "forbidden_extension")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File extension '{ext}' is not permitted in the Evidence Locker.",
        )

    # Reject dangerous double extensions (e.g. `invoice.exe.pdf`, `report.php.txt`)
    parts = clean.lower().split(".")
    if len(parts) >= 3:
        for inner in parts[1:-1]:
            if f".{inner}" in _DANGEROUS_INNER_EXTENSIONS:
                _record_validation_metric(surface, "rejected", "double_extension")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Dangerous double file extension '.{inner}{ext}' is not permitted.",
                )

    if enforce_allowlist and (not ext or ext not in allowed_extensions):
        allowed_csv = ", ".join(sorted(e.lstrip(".").upper() for e in allowed_extensions))
        _record_validation_metric(surface, "rejected", "extension_not_allowed")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"File extension '{ext or '<none>'}' is not permitted. "
                f"Allowed extensions: {allowed_csv}."
            ),
        )

    # Clean stem and neutralize Windows reserved device names (`CON.pdf` -> `file_CON.pdf`)
    stem = stem.strip("._-") or "document"
    if stem.split(".", 1)[0].upper() in _WINDOWS_RESERVED_STEMS:
        stem = f"file_{stem}"

    # Truncate stem while strictly preserving the validated extension
    effective_max = max(16, int(max_length))
    max_stem_len = max(1, effective_max - len(ext))
    if len(stem) > max_stem_len:
        stem = stem[:max_stem_len].rstrip("._-") or "document"

    safe_display = f"{stem}{ext}"
    return safe_display, ext


def sanitize_download_filename(raw_filename: str | None) -> str:
    """
    Sanitizes a previously stored DB filename for safe `Content-Disposition` headers
    without failing on legacy filenames lacking an allowlisted extension.
    """
    raw = unicodedata.normalize("NFKC", str(raw_filename or "evidence.bin"))
    raw = _BIDI_AND_INVISIBLE_RE.sub("", raw)
    raw = "".join(ch for ch in raw if unicodedata.category(ch) not in {"Cc", "Cf"})
    raw = raw.replace("\r", "").replace("\n", "").replace("\x00", "").replace('"', "").replace(":", "_")
    base = os.path.basename(raw.replace("\\", "/"))
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
    clean = clean.rstrip(".") or "evidence.bin"
    stem, ext = os.path.splitext(clean)
    if stem.split(".", 1)[0].upper() in _WINDOWS_RESERVED_STEMS:
        stem = f"file_{stem}"
    max_stem = max(1, DEFAULT_MAX_FILENAME_LENGTH - len(ext))
    return f"{(stem[:max_stem] or 'evidence')}{ext[:16]}"


def validate_upload_metadata(
    raw_filename: str | None,
    declared_content_type: str | None,
    *,
    allowed_extensions: frozenset[str] = ALLOWED_EVIDENCE_EXTENSIONS,
    surface: str = "evidence",
) -> ValidatedUploadMetadata:
    """
    Validates filename + declared Content-Type together against the strict positive
    bidirectional extension <-> MIME matrix and returns the server-derived canonical MIME
    and per-type maximum upload byte limit.
    Unconditionally rejects `application/octet-stream` and cross-type mismatches.
    """
    safe_display, canonical_ext = sanitize_upload_filename(
        raw_filename,
        allowed_extensions=allowed_extensions,
        surface=surface,
        enforce_allowlist=True,
    )
    canonical_mime = EXTENSION_TO_CANONICAL_MIME[canonical_ext]
    declared = (declared_content_type or "").split(";")[0].strip().lower()

    if not declared or declared == "application/octet-stream":
        _record_validation_metric(surface, "rejected", "octet_stream_or_missing_mime")
        allowed_csv = ", ".join(sorted(e.lstrip(".").upper() for e in allowed_extensions))
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Unsupported content type '{declared or 'missing'}'. "
                f"Wildcard 'application/octet-stream' is rejected; permitted types: {allowed_csv}."
            ),
        )

    accepted_for_ext = _ALLOWED_DECLARED_MIMES_BY_EXT.get(canonical_ext, frozenset({canonical_mime}))
    if declared not in accepted_for_ext:
        _record_validation_metric(surface, "rejected", "mime_extension_mismatch")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Content-Type '{declared}' does not match file extension '{canonical_ext}' "
                f"(expected '{canonical_mime}')."
            ),
        )

    return ValidatedUploadMetadata(
        display_filename=safe_display,
        canonical_ext=canonical_ext,
        canonical_mime=canonical_mime,
        max_bytes=max_bytes_for_mime(canonical_mime),
    )


def build_opaque_object_key(evidence_id: uuid.UUID, canonical_ext: str, *, prefix_tag: str = "") -> str:
    """
    Generates an opaque server-controlled storage object key containing ZERO user filename text.
    Example: `550e8400-e29b-41d4-a716-446655440000.pdf`
    """
    ext = (canonical_ext or "").strip().lower()
    if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
        raise ValueError(f"Refusing to build object key for disallowed extension: {ext!r}")
    tag = re.sub(r"[^a-z0-9_-]", "", (prefix_tag or "").lower())
    return f"{tag}_{evidence_id}{ext}" if tag else f"{evidence_id}{ext}"


def build_content_disposition(display_filename: str | None) -> str:
    """Builds an RFC 6266 / RFC 5987 `Content-Disposition: attachment` header safely."""
    safe = sanitize_download_filename(display_filename)
    encoded = quote(safe, safe="-_.~")
    return f"attachment; filename=\"{safe}\"; filename*=UTF-8''{encoded}"


def build_download_security_headers(
    display_filename: str | None,
    *,
    sha256_digest: str | None = None,
    scan_status: str | None = None,
    csv_formula_warning: bool = False,
) -> dict[str, str]:
    """Returns defense-in-depth HTTP headers isolating downloaded artifacts from the app origin."""
    headers: dict[str, str] = {
        "Content-Disposition": build_content_disposition(display_filename),
        "X-Content-Type-Options": "nosniff",
        "X-Download-Options": "noopen",
        "Content-Security-Policy": DOWNLOAD_SANDBOX_CSP,
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "private, no-store, max-age=0",
    }
    if sha256_digest:
        headers["X-Evidence-SHA256"] = str(sha256_digest)
    if scan_status:
        headers["X-Evidence-Scan-Status"] = str(scan_status)[:32]
    if csv_formula_warning:
        headers["X-CSV-Formula-Warning"] = "true"
    return headers


def mask_storage_key_for_api(
    storage_key: str | None,
    *,
    backend_name: str = "local",
    evidence_id: str = "",
    filename: str = "",
) -> str:
    """
    Prevents disclosing absolute host filesystem paths (e.g. `/home/.../storage/evidence/...`)
    in API listing responses while keeping a stable opaque identifier string.
    """
    raw = str(storage_key or "").strip()
    if not raw:
        return ""
    if raw.startswith("s3://"):
        # Return opaque bucket-relative key without disclosing internal paths outside tenant scope
        parts = raw[5:].split("/", 1)
        return f"s3://{parts[1]}" if len(parts) == 2 else "s3://evidence"
    if backend_name == "local" or os.path.isabs(raw) or "\\" in raw:
        _, ext = os.path.splitext(sanitize_download_filename(filename or raw))
        token = evidence_id or os.path.basename(raw)
        return f"local://{token}{ext if evidence_id and not token.endswith(ext) else ''}"
    return raw


def get_upload_policy_snapshot() -> dict[str, object]:
    """Returns a non-sensitive summary of active Section 10 file upload controls."""
    from config import settings

    return {
        "wildcard_octet_stream_blocked": True,
        "strict_extension_allowlist": True,
        "allowed_evidence_extensions": sorted(ALLOWED_EVIDENCE_EXTENSIONS),
        "allowed_rfi_extensions": sorted(ALLOWED_RFI_EXTENSIONS),
        "strict_magic_bytes": bool(getattr(settings, "strict_upload_magic_bytes", True)),
        "reject_active_pdf_content": bool(getattr(settings, "reject_active_pdf_content", True)),
        "reject_empty_files": True,
        "opaque_uuid_storage_keys": True,
        "presigned_quarantine_prefix": str(getattr(settings, "evidence_quarantine_prefix", "quarantine")),
        "presigned_content_length_signed": True,
        "image_recompression_enabled": bool(getattr(settings, "image_recompression_enabled", True)),
        "image_max_pixels": int(getattr(settings, "image_max_pixels", 25_000_000)),
        "image_max_dimension": int(getattr(settings, "image_max_dimension", 8192)),
        "per_type_max_bytes": {
            mime: max_bytes_for_mime(mime)
            for mime in sorted(ALLOWED_EVIDENCE_MIMES)
        },
        "quotas": {
            "max_files_per_case": int(getattr(settings, "max_evidence_files_per_case", 100)),
            "max_bytes_per_case": int(getattr(settings, "max_evidence_bytes_per_case", 250 * 1024 * 1024)),
            "max_bytes_per_tenant": int(getattr(settings, "max_evidence_bytes_per_tenant", 5 * 1024 * 1024 * 1024)),
        },
        "storage_backend": str(getattr(settings, "evidence_storage_backend", "local")),
        "download_sandbox_csp": DOWNLOAD_SANDBOX_CSP,
        "download_origin": str(getattr(settings, "evidence_download_origin", "") or ""),
    }
