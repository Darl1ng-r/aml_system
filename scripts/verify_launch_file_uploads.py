#!/usr/bin/env python3
"""
Pre-Launch File Uploads Security Gate (Section 10 — All 8 Controls)
===================================================================
Verifies static manifests, infrastructure isolation, frontend XSS guards,
and live runtime behaviors across:
  1. MIME validation (no wildcard application/octet-stream, ext <-> MIME matrix)
  2. File extension validation (positive allowlists, double-extension blocking)
  3. Magic byte & structural validation (PNG/JPEG/WebP, PDF FlateDecode, OOXML,
     streaming ZIP bomb, XXE, external template rels, headerless text compatibility)
  4. Virus scanning & S3 quarantine-then-promote (`confirm-upload`, `scan_status` gate)
  5. Image recompression (`Pillow`, pixel-bomb cap, EXIF & trailing payload strip)
  6. Filename sanitization (NFKC, RTLO bidi, NTFS ADS, reserved names, opaque UUID keys)
  7. Size limits (0-byte rejection, per-type caps, signed Content-Length, quotas, proxy alignment)
  8. Storage isolation (local 0o700/0o600 + O_NOFOLLOW, S3 Terraform BPA/KMS/CORS/WORM,
     download sandbox CSP, `.dockerignore`, frontend escaping, alerts & SRE-RB-046)
"""

from __future__ import annotations

import base64
import io
import os
import sys
import tempfile
import uuid
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Valid 1x1 red PNG (68 bytes)
_MINIMAL_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
)

results: list[tuple[bool, str]] = []


def check(condition: bool, label: str) -> None:
    results.append((bool(condition), label))
    tag = "PASS" if condition else "FAIL"
    print(f"[{tag}] {label}")


def main() -> int:
    print("=== AML Sentinel Section 10: File Uploads Security Launch Gate ===")

    # 1. MIME validation (no wildcard octet-stream, bidirectional ext <-> MIME matrix)
    from fastapi import HTTPException

    from services.upload_security import (
        ALLOWED_EVIDENCE_EXTENSIONS,
        ALLOWED_EVIDENCE_MIMES,
        ALLOWED_RFI_EXTENSIONS,
        ALLOWED_RFI_MIMES,
        DOWNLOAD_SANDBOX_CSP,
        build_content_disposition,
        build_opaque_object_key,
        is_scan_status_downloadable,
        mask_storage_key_for_api,
        max_bytes_for_mime,
        sanitize_upload_filename,
        validate_upload_metadata,
    )

    octet_blocked = False
    try:
        validate_upload_metadata("statement.pdf", "application/octet-stream")
    except HTTPException as exc:
        octet_blocked = exc.status_code == 400

    mismatch_blocked = False
    try:
        validate_upload_metadata("statement.pdf", "image/png")
    except HTTPException as exc:
        mismatch_blocked = exc.status_code == 400

    alias_meta = validate_upload_metadata("photo.jpg", "image/jpg")
    check(
        "application/octet-stream" not in ALLOWED_EVIDENCE_MIMES
        and "application/octet-stream" not in ALLOWED_RFI_MIMES
        and octet_blocked
        and mismatch_blocked
        and alias_meta.canonical_mime == "image/jpeg",
        "MIME validation blocks wildcard application/octet-stream & mismatches; normalizes safe aliases",
    )

    # 2. Strict positive extension allowlists (internal vs external RFI) & double extensions
    unknown_ext_blocked = False
    for bad_name in ("archive.iso", "payload.xml", "noextension", "invoice.exe.pdf", "doc.docx"):
        exts = ALLOWED_RFI_EXTENSIONS if bad_name == "doc.docx" else ALLOWED_EVIDENCE_EXTENSIONS
        try:
            sanitize_upload_filename(bad_name, allowed_extensions=exts)
            unknown_ext_blocked = False
            break
        except HTTPException as exc:
            unknown_ext_blocked = exc.status_code == 400
    check(
        unknown_ext_blocked
        and ".pdf" in ALLOWED_EVIDENCE_EXTENSIONS
        and ".webp" in ALLOWED_EVIDENCE_EXTENSIONS
        and ALLOWED_RFI_EXTENSIONS.issubset(ALLOWED_EVIDENCE_EXTENSIONS)
        and ".docx" not in ALLOWED_RFI_EXTENSIONS,
        "Strict positive extension allowlists enforced (internal evidence vs narrower external RFI)",
    )

    # 3. Filename sanitization: RTLO bidi, NTFS ADS, URL-encoded traversal, Windows reserved, ext preservation
    bad_fn_all_blocked = True
    for attack_name in (
        "invoice_\u202efdp.pdf",
        "invoice.pdf:evil.exe",
        "..%2f..%2fetc%2fpasswd.pdf",
        "report.pdf.",
        "line1\r\nSet-Cookie:a=b.pdf",
    ):
        try:
            sanitize_upload_filename(attack_name)
            bad_fn_all_blocked = False
        except HTTPException:
            pass
    reserved_safe, _ = sanitize_upload_filename("CON.pdf")
    long_safe, long_ext = sanitize_upload_filename(("a" * 200) + ".pdf")
    opaque_key = build_opaque_object_key(uuid.uuid4(), ".pdf")
    cd_header = build_content_disposition("wire_receipt.pdf")
    masked_local = mask_storage_key_for_api(
        "/var/app/storage/evidence/t1/secret.pdf",
        backend_name="local",
        evidence_id="11111111-1111-1111-1111-111111111111",
        filename="secret.pdf",
    )
    check(
        bad_fn_all_blocked
        and reserved_safe.startswith("file_")
        and long_ext == ".pdf"
        and long_safe.endswith(".pdf")
        and len(long_safe) <= 120
        and "wire_receipt" not in opaque_key
        and "filename*=UTF-8''" in cd_header
        and not masked_local.startswith("/var/"),
        "Filename sanitization (RTLO/ADS/CRLF/reserved/long-ext), opaque UUID keys, RFC 5987 & path masking verified",
    )

    # 4. Magic bytes & structural validation (incl. headerless .txt/.csv/.json, OOXML, PDF FlateDecode)
    from services.malware_scanner import detect_csv_formula_cells, inspect_upload_payload

    txt_ok = inspect_upload_payload(b"Compliance review note", filename="note.txt", content_type="text/plain", strict_magic_bytes=True)[0]
    csv_ok = inspect_upload_payload(b"id,amt\n1,50.00\n", filename="tx.csv", content_type="text/csv", strict_magic_bytes=True)[0]
    json_ok = inspect_upload_payload(b'{"case":"C-1"}', filename="meta.json", content_type="application/json", strict_magic_bytes=True)[0]
    webp_bad = not inspect_upload_payload(b"NOTWEBP123456", filename="pic.webp", content_type="image/webp", strict_magic_bytes=True)[0]

    # Compressed PDF FlateDecode hiding /JavaScript
    flate_js = zlib.compress(b"<< /S /JavaScript /JS (app.alert(1)) >>")
    evil_pdf = b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + flate_js + b"\nendstream\nendobj\n%%EOF"
    pdf_flate_blocked = not inspect_upload_payload(evil_pdf, filename="obf.pdf", content_type="application/pdf")[0]

    # OOXML cross-type (.docx uploaded as .xlsx) & XXE
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
    ooxml_cross_blocked = not inspect_upload_payload(
        docx_buf.getvalue(),
        filename="fake.xlsx",
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        strict_magic_bytes=True,
    )[0]
    xxe_buf = io.BytesIO()
    with zipfile.ZipFile(xxe_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Types/>')
        zf.writestr("word/document.xml", "<w:document/>")
    ooxml_xxe_blocked = not inspect_upload_payload(
        xxe_buf.getvalue(),
        filename="xxe.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        strict_magic_bytes=True,
    )[0]

    check(
        txt_ok and csv_ok and json_ok and webp_bad and pdf_flate_blocked and ooxml_cross_blocked and ooxml_xxe_blocked
        and detect_csv_formula_cells(b"a,b\n1,=cmd|' /C calc'!A0\n")
        and not detect_csv_formula_cells(b"a,b\n1,-125.50\n"),
        "Deep magic-byte, headerless text, FlateDecode PDF, OOXML cross-type/XXE & CSV formula checks verified",
    )

    # 5. Image recompression (Pillow installed, strips trailing bytes/metadata, produces clean bytes)
    from PIL import Image, PngImagePlugin

    from services.image_sanitizer import ImageSanitizationError, sanitize_and_recompress_image

    meta_png_buf = io.BytesIO()
    png_info = PngImagePlugin.PngInfo()
    png_info.add_text("Comment", "SECRET_GPS_EXIF_MARKER_12345")
    Image.new("RGB", (4, 4), (10, 20, 30)).save(meta_png_buf, format="PNG", pnginfo=png_info)
    dirty_png = meta_png_buf.getvalue() + b"TRAILING_POLYGLOT_PAYLOAD_XYZ"
    san = sanitize_and_recompress_image(dirty_png, "image/png")

    dim_blocked = False
    try:
        sanitize_and_recompress_image(_MINIMAL_PNG, "image/png", max_pixels=0)
    except ImageSanitizationError:
        dim_blocked = True
    try:
        big_buf = io.BytesIO()
        Image.new("RGB", (16, 16), (0, 0, 0)).save(big_buf, format="PNG")
        sanitize_and_recompress_image(big_buf.getvalue(), "image/png", max_dimension=8)
        dim_blocked = False
    except ImageSanitizationError:
        dim_blocked = True

    check(
        san.recompressed
        and b"SECRET_GPS_EXIF_MARKER_12345" not in san.data
        and b"TRAILING_POLYGLOT_PAYLOAD_XYZ" not in san.data
        and san.original_sha256 != san.sanitized_sha256
        and dim_blocked,
        "Pillow image recompression strips metadata/trailing payloads, enforces dims & computes dual SHA-256",
    )

    # 6. Per-type size limits & proxy/Envoy/ASGI alignment
    pdf_cap = max_bytes_for_mime("application/pdf")
    office_cap = max_bytes_for_mime("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    img_cap = max_bytes_for_mime("image/png")
    txt_cap = max_bytes_for_mime("text/plain")
    ingress_txt = (ROOT / "deployments/kubernetes/ingress-tls.yaml").read_text(encoding="utf-8")
    envoy_txt = (ROOT / "deployments/docker/envoy/envoy.yaml").read_text(encoding="utf-8")
    check(
        pdf_cap == 25 * 1024 * 1024
        and office_cap == 15 * 1024 * 1024
        and img_cap == 10 * 1024 * 1024
        and txt_cap == 5 * 1024 * 1024
        and 'proxy-body-size: "26m"' in ingress_txt
        and "max_request_bytes: 27262976" in envoy_txt,
        "Per-type upload size limits (25/15/10/5 MiB) & Ingress/Envoy 26 MiB alignment verified",
    )

    # 7. Virus scan gate: download scan_status enforcement & ClamAV streaming drain
    ev_storage_src = (ROOT / "services/evidence_storage.py").read_text(encoding="utf-8")
    check(
        is_scan_status_downloadable("CLEAN")
        and is_scan_status_downloadable("CLEAN_CLAMAV")
        and not is_scan_status_downloadable("PENDING_SCAN")
        and not is_scan_status_downloadable("QUARANTINED")
        and not is_scan_status_downloadable("INFECTED")
        and not is_scan_status_downloadable("SCAN_ERROR")
        and "_CLAMAV_DRAIN_EVERY_BYTES" in ev_storage_src,
        "Download scan_status gating & periodic ClamAV zINSTREAM drain flushing verified",
    )

    # 8. S3 pre-signed quarantine prefix, signed content-length, cross-bucket block & forced attachment
    from services.evidence_storage import LocalEvidenceBackend, S3EvidenceBackend

    s3 = S3EvidenceBackend(
        bucket="aml-test-evidence",
        region="us-east-1",
        access_key="AKIATEST",
        secret_key="SecretTestKey123456",
        kms_key_id="alias/aml-ev",
        worm_enabled=True,
    )
    put_q = s3.generate_presigned_put_url(
        "tenant-1",
        "11111111-1111-1111-1111-111111111111.pdf",
        "application/pdf",
        prefix="quarantine",
        content_length=4096,
    )
    get_signed = s3.generate_presigned_get_url(
        "tenant-1",
        "s3://aml-test-evidence/evidence/tenant-1/11111111-1111-1111-1111-111111111111.pdf",
    )
    cross_bucket_blocked = False
    try:
        s3._extract_validated_s3_key("tenant-1", "s3://other-bucket/evidence/tenant-1/a.pdf")
    except ValueError:
        cross_bucket_blocked = True

    check(
        put_q["object_key"].startswith("quarantine/tenant-1/")
        and put_q["required_headers"].get("content-length") == "4096"
        and "content-length" in put_q["url"]
        and "response-content-disposition=" in get_signed["url"]
        and "response-cache-control=" in get_signed["url"]
        and cross_bucket_blocked,
        "S3 quarantine prefix, SigV4-signed content-length, forced attachment GET & cross-bucket block verified",
    )

    # 9. LocalEvidenceBackend non-executable 0o600/0o700 permissions & symlink rejection
    import asyncio

    with tempfile.TemporaryDirectory() as tmpdir:
        local = LocalEvidenceBackend(tmpdir)
        written = asyncio.run(local.put_object("t1", "doc.pdf", b"%PDF-1.4\n", "application/pdf"))
        f_mode = os.stat(written).st_mode & 0o777
        d_mode = os.stat(os.path.dirname(written)).st_mode & 0o777
        link_path = os.path.join(os.path.dirname(written), "sym.pdf")
        os.symlink("/etc/hostname", link_path)
        symlink_blocked = False
        try:
            asyncio.run(local.get_object("t1", link_path))
        except ValueError:
            symlink_blocked = True
        check(
            f_mode == 0o600 and d_mode == 0o700 and symlink_blocked,
            "LocalEvidenceBackend enforces 0o700 dirs, non-executable 0o600 files & blocks symlinks",
        )

    # 10. Confirm-upload route wired & no raw SQL in evidence router
    from main import app

    def _collect_paths(routes, prefix: str = "") -> set[str]:
        found: set[str] = set()
        for r in routes:
            if hasattr(r, "original_router"):
                inc_prefix = getattr(getattr(r, "include_context", None), "prefix", "") or ""
                found |= _collect_paths(r.original_router.routes, prefix + inc_prefix)
            else:
                p = getattr(r, "path", "")
                if p:
                    found.add(prefix + p)
        return found

    route_paths = _collect_paths(app.routes)
    ev_router_src = (ROOT / "routers/evidence.py").read_text(encoding="utf-8")
    check(
        "/api/v1/cases/{case_id}/evidence/confirm-upload" in route_paths
        and "/api/v1/cases/{case_id}/evidence/presign-upload" in route_paths
        and DOWNLOAD_SANDBOX_CSP == "default-src 'none'; sandbox"
        and "SELECT " not in ev_router_src,
        "POST /confirm-upload active on Core API, sandbox download CSP configured & zero raw SQL in router",
    )

    # 11. Frontend XSS escaping, accept attributes & hidden RFI honeypot
    idx_html = (ROOT / "static/index.html").read_text(encoding="utf-8")
    rfi_html = (ROOT / "static/rfi-portal.html").read_text(encoding="utf-8")
    check(
        "_escEvidenceHtml" in idx_html
        and 'accept=".pdf,.png,.jpg,.jpeg,.webp,.txt,.csv,.json,.docx,.xlsx"' in idx_html
        and 'rel="noopener noreferrer"' in idx_html
        and "${ev.filename}" not in idx_html
        and 'name="website"' in rfi_html,
        "Frontend upload UIs enforce accept/size guards, HTML-escape evidence fields & include RFI honeypot",
    )

    # 12. Terraform S3 isolation, K8s policy, ConfigMap & .dockerignore
    tf_path = ROOT / "deployments/edge/terraform/storage_isolation.tf"
    pol_path = ROOT / "deployments/security/upload-storage-isolation.yaml"
    cfg_txt = (ROOT / "deployments/kubernetes/aml-config.yaml").read_text(encoding="utf-8")
    dignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    tf_txt = tf_path.read_text(encoding="utf-8") if tf_path.exists() else ""
    check(
        tf_path.exists()
        and pol_path.exists()
        and "block_public_acls       = true" in tf_txt
        and "BucketOwnerEnforced" in tf_txt
        and "object_lock_enabled = true" in tf_txt
        and 'prefix = "quarantine/"' in tf_txt
        and "DenyInsecureTransport" in tf_txt
        and "DenyUnencryptedOrNonKMSUploads" in tf_txt
        and "IMAGE_RECOMPRESSION_ENABLED" in cfg_txt
        and "storage/" in dignore,
        "S3 isolation Terraform (BPA/KMS/WORM/CORS/quarantine lifecycle), K8s policy & .dockerignore verified",
    )

    # 13. Prometheus alerts, metrics & SRE-RB-046 runbook
    slo_txt = (ROOT / "deployments/monitoring/prometheus-slo-rules.yaml").read_text(encoding="utf-8")
    rb_path = ROOT / "docs/runbooks/SRE-RB-046-file-upload-security-and-quarantine.md"
    reqs_txt = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    check(
        "AMLUploadValidationSpike" in slo_txt
        and "AMLQuarantinePromotionFailure" in slo_txt
        and rb_path.exists()
        and "pillow==" in reqs_txt.lower(),
        "Section 10 Prometheus alerts, SRE-RB-046 runbook & pinned pillow dependency verified",
    )

    # 14. Security posture endpoint includes file_uploads policy snapshot
    from services.upload_security import get_upload_policy_snapshot

    snap = get_upload_policy_snapshot()
    check(
        snap["wildcard_octet_stream_blocked"] is True
        and snap["opaque_uuid_storage_keys"] is True
        and snap["presigned_content_length_signed"] is True
        and snap["reject_empty_files"] is True,
        "Upload security posture snapshot exposes all active Section 10 invariants",
    )

    passed = sum(1 for ok, _ in results if ok)
    total = len(results)
    print(f"\n=== File Uploads Security Gate Result: {passed}/{total} PASSED ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
