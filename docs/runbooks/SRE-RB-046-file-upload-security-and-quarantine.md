# SRE-RB-046: File Upload Security, Quarantine & Image Recompression

**Owner:** Security Engineering & Platform SRE  
**Severity:** P1 (ClamAV fail-closed outage) / P2 (Validation or quarantine spike)  
**Related Alerts:** `AMLUploadValidationSpike`, `AMLQuarantinePromotionFailure`, `AMLMalwareUploadDetected`

---

## 1. Architecture Summary

All file uploads traverse **8 mandatory defense layers**:

1. **Extension Allowlist & Filename Sanitization (`services/upload_security.py`):** Positive allowlists (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.txt`, `.csv`, `.json`, `.docx`, `.xlsx` internally; `.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`, `.csv` on external RFI). Rejects `application/octet-stream`, traversal, URL-encoded traversal, RTLO bidi (`U+202E`), NTFS ADS (`:`), CRLF, trailing dots, and double extensions. Neutralizes Windows device names (`CON`, `NUL`, etc.).
2. **Bidirectional MIME Validation:** Client `Content-Type` must match the validated extension (with safe browser aliases such as `image/jpg` -> `image/jpeg`). Only the server-derived canonical MIME is stored and served.
3. **Deep Magic-Byte & Structural Checks (`services/malware_scanner.py`):** Verifies PDF `%PDF-1.[0-7]|2.0`, PNG `IHDR`, JPEG `SOI`, WebP `RIFF....WEBP`, OOXML root XML (`word/document.xml` vs `xl/workbook.xml`), streaming actual ZIP inflation (defeating spoofed central-directory sizes), XXE (`<!DOCTYPE`/`<!ENTITY`), external `.rels` template injection, bounded PDF `/FlateDecode` streams, and JSON complexity. Preserves headerless UTF-8 `.txt`, `.csv`, and `.json`.
4. **Virus Scan (`services/evidence_storage.py`):** Streams bytes to multi-replica `aml-clamav-service:3310` (`zINSTREAM`) with periodic 1 MiB `drain()` backpressure. Fails closed in staging/production when disabled or unreachable.
5. **Image Recompression (`services/image_sanitizer.py`):** Decodes PNG/JPEG/WebP off the event loop (`asyncio.to_thread`) via `Pillow` with `25 MP` / `8192×8192` pixel-bomb caps, applies EXIF transpose, copies pixels onto a clean canvas stripping 100% of EXIF/GPS/XMP/IPTC/ICC/comments/trailing bytes, and re-encodes. Records **both** `original_sha256` and `sha256` (stored bytes) in the immutable WORM audit log.
6. **Size Limits & Quotas:** Rejects `0`-byte files (`400`), enforces per-type ceilings (`PDF 25 MiB`, `DOCX/XLSX 15 MiB`, images & `CSV 10 MiB`, `TXT/JSON 5 MiB`), signs `content-length` into pre-signed S3 PUTs, and enforces per-case (`100` files / `250 MiB`) and per-tenant (`5 GiB`) quotas.
7. **S3 Quarantine-Then-Promote:** `POST /api/v1/cases/{case_id}/evidence/presign-upload` writes only to `quarantine/{tenant_id}/{uuid}{ext}`. Callers invoke `POST /api/v1/cases/{case_id}/evidence/confirm-upload` to scan, recompress, promote to `evidence/{tenant_id}/{uuid}{ext}`, and purge `quarantine/`. Orphaned staging objects auto-expire in 24h via S3 lifecycle.
8. **Storage & Download Isolation:** Opaque UUID physical keys, isolated private S3 bucket (`storage_isolation.tf`, Block Public Access, KMS CMK, 5-year Object Lock `COMPLIANCE`), `scan_status=CLEAN*` gate on downloads, `Content-Disposition: attachment` (RFC 5987), `CSP: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff`, and `X-Download-Options: noopen`.

---

## 2. Upload Validation Spike (`#upload-validation-spike`)

1. Inspect Prometheus breakdown:
   ```promql
   sum by (surface, reason) (increase(aml_upload_validations_total{outcome="rejected"}[15m]))
   ```
2. Common causes:
   - `octet_stream_or_missing_mime`: outdated API client omitting `Content-Type` header. Confirm client sends a concrete MIME type matching the file extension.
   - `mime_extension_mismatch` / `double_extension` / `bidi_override_filename`: potential upload spoofing probe; correlate `correlation_id` in structured logs and check IP reputation / blocklist (`GET /api/v1/security/ip-blocklist`).
   - `size_limit_exceeded`: verify file against per-type ceiling (`GET /api/v1/security/posture` → `file_uploads.per_type_max_bytes`).

---

## 3. Quarantine Promotion Triage (`#quarantine-promotion-triage`)

1. Check `aml_quarantine_promotions_total{outcome=~"rejected|error"}` and `aml_malware_scans_total{outcome="error"}`.
2. If ClamAV is returning `SCAN_UNAVAILABLE_FAIL_CLOSED`:
   - Check `kubectl -n aml-system get pods -l app=aml-clamav` and verify `clamdcheck.sh` readiness.
   - Confirm `freshclam` signature DB mounted cleanly inside `emptyDir` (`/var/lib/clamav`).
   - Do **not** disable `CLAMAV_REQUIRED_IN_HARDENED` in production without CISO sign-off.
3. Verify no unscanned objects linger in `quarantine/` past 24h (managed automatically by `expire-orphaned-quarantine-uploads-24h` in `storage_isolation.tf`).

---

## 4. Forensic Dual-Hash Verification (Recompressed Images)

When a regulator requests proof of the customer's original submitted photo/screenshot hash:
1. Query immutable `audit_log` for `action IN ('UPLOAD_EVIDENCE', 'PROMOTE_QUARANTINED_EVIDENCE', 'EXTERNAL_RFI_SUBMITTED')` matching `details->>'evidence_id'`.
2. Both `details->>'original_sha256'` (raw scanned upload) and `details->>'sha256'` (stored metadata-stripped artifact) are cryptographically chained inside the WORM `audit_log` (`v2` hash chain).
3. To disable recompression for a specialized forensic-raw deployment (requires security review), set `IMAGE_RECOMPRESSION_ENABLED=false`.
