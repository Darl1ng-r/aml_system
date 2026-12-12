"""
Section 10: File Uploads Security Hardening Test Suite (All 8 Controls)
=======================================================================
Covers:
  1. MIME validation (blocks application/octet-stream & ext<->MIME mismatches;
     normalizes safe browser aliases; persists server-derived canonical MIME).
  2. Positive file extension allowlists (internal Case Evidence vs. narrower
     external unauthenticated RFI Portal; blocks unknown, extensionless & double).
  3. Deep magic-byte & structural validation (PNG/JPEG/WebP, OOXML .docx vs .xlsx,
     streaming ZIP-bomb defeating spoofed headers, XXE, external .rels template
     injection, bounded PDF FlateDecode /JavaScript, JSON depth bomb, headerless
     UTF-8 .txt/.csv/.json preservation, non-mutating CSV formula detection).
  4. Virus scanning & S3 quarantine-then-promote (`POST /confirm-upload` happy path,
     SHA-256 mismatch, infected quarantine purge, download `scan_status` gating).
  5. Image recompression (`Pillow` EXIF/GPS/PNG tEXt & trailing polyglot destruction,
     dimension & pixel-bomb rejection, animated GIF/PNG/WebP rejection, corrupt
     image rejection, dual forensic SHA-256 chain-of-custody WORM logging).
  6. Filename sanitization (NFKC, RTLO U+202E bidi, NTFS ADS `:`, CRLF, URL-encoded
     traversal, trailing dots, Windows reserved names, extension-preserving truncation,
     opaque UUID physical storage keys, RFC 5987 Content-Disposition, masked local paths).
  7. Size limits (0-byte rejection, per-type caps, SigV4-signed `content-length`,
     per-case attachment count/bytes & per-tenant byte quotas).
  8. Storage isolation (`LocalEvidenceBackend` 0o700/0o600 + O_NOFOLLOW symlink block,
     `S3EvidenceBackend` cross-bucket rejection & forced attachment GET, download
     sandbox CSP headers, `file_uploads` posture snapshot, launch gate script).
"""

from __future__ import annotations

import hashlib
import io
import os
import struct
import subprocess
import sys
import tempfile
import uuid
import zipfile
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException
from PIL import Image, PngImagePlugin

from config import settings
from main import app
from services.auth import create_access_token

ROOT = Path(__file__).resolve().parent.parent
TENANT_A = "00000000-0000-0000-0000-000000000001"


def _auth_headers(role: str = "L2_INVESTIGATOR", tenant_id: str = TENANT_A) -> dict[str, str]:
    tok = create_access_token(
        data={
            "sub": str(uuid.uuid4()),
            "username": f"sec10_{role.lower()}",
            "role": role,
            "tenant_id": tenant_id,
        }
    )
    return {"Authorization": f"Bearer {tok}", "X-CSRF-Protection": "1"}


def _make_png(size: tuple[int, int] = (8, 8), comment: str | None = None, trailing: bytes = b"") -> bytes:
    buf = io.BytesIO()
    info = PngImagePlugin.PngInfo()
    if comment:
        info.add_text("Comment", comment)
    Image.new("RGB", size, (34, 102, 170)).save(buf, format="PNG", pnginfo=info if comment else None)
    return buf.getvalue() + trailing


def _make_jpeg_with_exif_and_trailing(trailing: bytes = b"") -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (12, 8), (200, 80, 40))
    exif = img.getexif()
    exif[0x010E] = "SENSITIVE_EXIF_GPS_SECRET_999"  # ImageDescription
    exif[0x0112] = 6  # Orientation: rotate 270 CW (90 CW visual -> transposed to 8x12)
    img.save(buf, format="JPEG", quality=92, exif=exif.tobytes())
    return buf.getvalue() + trailing


def _make_webp(size: tuple[int, int] = (6, 6), animated: bool = False) -> bytes:
    buf = io.BytesIO()
    f1 = Image.new("RGB", size, (10, 200, 50))
    if animated:
        f2 = Image.new("RGB", size, (200, 10, 50))
        f1.save(buf, format="WEBP", save_all=True, append_images=[f2], duration=100)
    else:
        f1.save(buf, format="WEBP", quality=90)
    return buf.getvalue()


# ── 1 & 2. MIME & Positive Extension Allowlists ───────────────────────────────


def test_sec10_mime_blocks_octet_stream_and_mismatches_and_normalizes_aliases():
    from services.upload_security import ALLOWED_RFI_EXTENSIONS, validate_upload_metadata

    # Wildcard octet-stream is unconditionally rejected
    for fn in ("report.pdf", "notes.txt", "shot.png"):
        with pytest.raises(HTTPException) as exc:
            validate_upload_metadata(fn, "application/octet-stream")
        assert exc.value.status_code == 400

    # Extension <-> MIME mismatch rejected
    for fn, bad_mime in (
        ("statement.pdf", "image/png"),
        ("screenshot.png", "application/pdf"),
        ("ledger.csv", "application/json"),
        ("snapshot.json", "text/plain"),
    ):
        with pytest.raises(HTTPException) as exc:
            validate_upload_metadata(fn, bad_mime)
        assert exc.value.status_code == 400

    # Unknown & extensionless & double extensions rejected
    for bad_fn, mime in (
        ("disk.iso", "application/pdf"),
        ("payload.xml", "text/plain"),
        ("noext", "text/plain"),
        ("invoice.exe.pdf", "application/pdf"),
        ("report.php.txt", "text/plain"),
    ):
        with pytest.raises(HTTPException) as exc:
            validate_upload_metadata(bad_fn, mime)
        assert exc.value.status_code == 400

    # Narrower external RFI allowlist rejects docx/xlsx/json/webp
    for rfi_bad, mime in (
        ("contract.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        ("data.json", "application/json"),
        ("photo.webp", "image/webp"),
    ):
        with pytest.raises(HTTPException) as exc:
            validate_upload_metadata(rfi_bad, mime, allowed_extensions=ALLOWED_RFI_EXTENSIONS, surface="rfi")
        assert exc.value.status_code == 400

    # Safe browser aliases normalize to server-derived canonical MIME
    assert validate_upload_metadata("id.JPG", "image/jpg").canonical_mime == "image/jpeg"
    assert validate_upload_metadata("id.jpeg", "image/pjpeg").canonical_mime == "image/jpeg"
    assert validate_upload_metadata("tx.csv", "application/vnd.ms-excel").canonical_mime == "text/csv"
    assert validate_upload_metadata("doc.pdf", "application/x-pdf; charset=binary").canonical_mime == "application/pdf"


# ── 6. Filename Sanitization, Opaque Keys, RFC 5987 & Path Masking ────────────


def test_sec10_filename_sanitization_defeats_rtlo_ads_crlf_traversal_and_reserved_names():
    from services.upload_security import (
        build_content_disposition,
        build_opaque_object_key,
        mask_storage_key_for_api,
        sanitize_upload_filename,
    )

    for attack in (
        "../../etc/passwd.pdf",
        "..\\windows\\win.ini.pdf",
        "..%2f..%2fsecret.pdf",
        "invoice_\u202efdp.pdf",        # Unicode RTLO bidi override
        "zero\u200bwidth.pdf",          # Zero-width obfuscation
        "invoice.pdf:evil.exe",         # NTFS Alternate Data Stream
        "header\r\nInjected: 1.pdf",    # CRLF header injection
        "trailing_dot.pdf.",            # Trailing dot trick
        "null\x00byte.pdf",             # NUL byte
        "\uff0e\uff0e/escape.pdf",      # Fullwidth NFKC traversal
    ):
        with pytest.raises(HTTPException) as exc:
            sanitize_upload_filename(attack)
        assert exc.value.status_code == 400, f"Expected 400 for {attack!r}"

    # Windows reserved device names neutralized
    safe_con, ext_con = sanitize_upload_filename("CON.pdf")
    assert safe_con == "file_CON.pdf"
    assert ext_con == ".pdf"
    safe_nul, _ = sanitize_upload_filename("nul.csv")
    assert safe_nul == "file_nul.csv"

    # Long filename truncates stem WITHOUT chopping off extension (and still blocks .exe!)
    long_safe, long_ext = sanitize_upload_filename(("x" * 240) + ".pdf")
    assert long_ext == ".pdf"
    assert long_safe.endswith(".pdf")
    assert len(long_safe) <= 120
    with pytest.raises(HTTPException):
        sanitize_upload_filename(("x" * 240) + ".exe")

    # Opaque UUID physical key contains ZERO user filename text
    ev_id = uuid.uuid4()
    key = build_opaque_object_key(ev_id, ".pdf")
    assert key == f"{ev_id}.pdf"
    assert build_opaque_object_key(ev_id, ".png", prefix_tag="rfi") == f"rfi_{ev_id}.png"

    # RFC 5987 Content-Disposition & local path masking
    cd = build_content_disposition("bank_wire_2026.pdf")
    assert 'attachment; filename="bank_wire_2026.pdf"' in cd
    assert "filename*=UTF-8''bank_wire_2026.pdf" in cd

    masked = mask_storage_key_for_api(
        "/home/app/storage/evidence/t1/123.pdf",
        backend_name="local",
        evidence_id=str(ev_id),
        filename="wire.pdf",
    )
    assert masked == f"local://{ev_id}.pdf"
    assert "/home/" not in masked


# ── 3. Deep Magic-Byte & Container Inspection ─────────────────────────────────


def test_sec10_deep_container_ooxml_pdf_flate_json_depth_and_headerless_text():
    from services.malware_scanner import detect_csv_formula_cells, inspect_upload_payload

    # Headerless UTF-8 .txt, .csv, .json still pass cleanly (Guardrail 2 preserved!)
    assert inspect_upload_payload(b"MZN source of funds note", filename="sof.txt", content_type="text/plain", strict_magic_bytes=True)[0] is True
    assert inspect_upload_payload(b"acct,amt\nA1,-250.00\n", filename="tx.csv", content_type="text/csv", strict_magic_bytes=True)[0] is True
    assert inspect_upload_payload(b'{"ok": true, "items": [1, 2]}', filename="meta.json", content_type="application/json", strict_magic_bytes=True)[0] is True

    # JSON nesting depth bomb blocked
    deep_json = (b'{"a":' * 25) + b"1" + (b"}" * 25)
    ok_dj, reason_dj = inspect_upload_payload(deep_json, filename="deep.json", content_type="application/json", strict_magic_bytes=True)
    assert ok_dj is False
    assert "ExcessiveJSONComplexity" in reason_dj

    # WebP magic validated
    assert inspect_upload_payload(_make_webp(), filename="id.webp", content_type="image/webp", strict_magic_bytes=True)[0] is True
    assert inspect_upload_payload(b"RIFF\x00\x00\x00\x00WAVE", filename="id.webp", content_type="image/webp", strict_magic_bytes=True)[0] is False

    # OOXML .docx accepted as .docx, rejected when masquerading as .xlsx
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document><w:body/></w:document>")
    assert inspect_upload_payload(
        docx_buf.getvalue(),
        filename="memo.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        strict_magic_bytes=True,
    )[0] is True
    ok_cross, r_cross = inspect_upload_payload(
        docx_buf.getvalue(),
        filename="memo.xlsx",
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        strict_magic_bytes=True,
    )
    assert ok_cross is False
    assert "OOXMLTypeMismatch" in r_cross

    # OOXML XXE declaration blocked
    xxe_buf = io.BytesIO()
    with zipfile.ZipFile(xxe_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", '<!DOCTYPE doc [<!ENTITY x SYSTEM "file:///etc/shadow">]><doc>&x;</doc>')
    ok_xxe, r_xxe = inspect_upload_payload(
        xxe_buf.getvalue(),
        filename="xxe.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert ok_xxe is False
    assert "XXE" in r_xxe

    # OOXML external attachedTemplate relationship injection blocked
    rel_buf = io.BytesIO()
    with zipfile.ZipFile(rel_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr(
            "word/_rels/settings.xml.rels",
            '<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/payload.dotm" TargetMode="External"/></Relationships>',
        )
    ok_rel, r_rel = inspect_upload_payload(
        rel_buf.getvalue(),
        filename="tpl.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert ok_rel is False
    assert "ExternalTemplateInjection" in r_rel

    # Spoofed central-directory + local-header ZIP bomb rejected (caught by header/CRC or streaming inflation)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", b"0" * (2 * 1024 * 1024))
    raw_zip = bomb_buf.getvalue()
    size_bytes = struct.pack("<I", 2 * 1024 * 1024)
    assert raw_zip.count(size_bytes) >= 2
    # Case 1: Declared size spoofed to 16 bytes -> blocked
    ok_spoof_small, r_spoof_small = inspect_upload_payload(
        raw_zip.replace(size_bytes, struct.pack("<I", 16)),
        filename="spoof_bomb.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert ok_spoof_small is False
    assert r_spoof_small in ("BLOCKED:ZipBombRatio", "BLOCKED:MalformedZipContainer")
    # Case 2: Unpatched 2 MiB entry bypassing declared check via patched MIN_RATIO_CHECK or high inflation ratio
    ok_bomb, r_bomb = inspect_upload_payload(
        raw_zip,
        filename="real_bomb.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert ok_bomb is False
    assert "ZipBomb" in r_bomb

    # PDF FlateDecode compressed stream hiding /JavaScript blocked
    compressed_js = zlib.compress(b"1 0 obj << /S /JavaScript /JS (this.exportDataObject()) >> endobj")
    obf_pdf = b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + compressed_js + b"\nendstream\nendobj\n"
    ok_pdf, r_pdf = inspect_upload_payload(obf_pdf, filename="obf.pdf", content_type="application/pdf")
    assert ok_pdf is False
    assert "ActivePDFContent" in r_pdf

    # Bad PDF version header rejected
    ok_bad_ver, _ = inspect_upload_payload(b"%PDF-9.9\nfake", filename="v.pdf", content_type="application/pdf", strict_magic_bytes=True)
    assert ok_bad_ver is False

    # Non-mutating CSV formula detection ignores harmless signed numbers
    assert detect_csv_formula_cells(b"name,formula\nalice,=HYPERLINK(\"http://evil\")\n") is True
    assert detect_csv_formula_cells(b"name,amount\nalice,-1250.50\nbob,+42.00\n") is False


# ── 5. Image Recompression & Metadata Stripping ───────────────────────────────


def test_sec10_image_recompression_strips_exif_gps_trailing_bytes_and_blocks_bombs():
    from services.image_sanitizer import ImageSanitizationError, sanitize_and_recompress_image

    # PNG with tEXt metadata + trailing appended payload
    dirty_png = _make_png(comment="CONFIDENTIAL_DEVICE_ID_ABC", trailing=b"HIDDEN_TRAILING_SHELL_DATA")
    res_png = sanitize_and_recompress_image(dirty_png, "image/png")
    assert res_png.recompressed is True
    assert b"CONFIDENTIAL_DEVICE_ID_ABC" not in res_png.data
    assert b"HIDDEN_TRAILING_SHELL_DATA" not in res_png.data
    assert res_png.original_sha256 == hashlib.sha256(dirty_png).hexdigest()
    assert res_png.sanitized_sha256 == hashlib.sha256(res_png.data).hexdigest()
    assert res_png.original_sha256 != res_png.sanitized_sha256

    # JPEG with EXIF ImageDescription + Orientation=6 (12x8 -> rotated upright 8x12) + trailing data
    dirty_jpg = _make_jpeg_with_exif_and_trailing(trailing=b"EXTRA_AFTER_EOI_MARKER")
    res_jpg = sanitize_and_recompress_image(dirty_jpg, "image/jpeg")
    assert res_jpg.recompressed is True
    assert (res_jpg.width, res_jpg.height) == (8, 12)
    assert b"SENSITIVE_EXIF_GPS_SECRET_999" not in res_jpg.data
    assert b"EXTRA_AFTER_EOI_MARKER" not in res_jpg.data
    with Image.open(io.BytesIO(res_jpg.data)) as reopened:
        assert len(reopened.getexif()) == 0

    # Clean static WebP passes; animated multi-frame WebP rejected
    res_webp = sanitize_and_recompress_image(_make_webp(), "image/webp")
    assert res_webp.recompressed is True
    assert res_webp.width == 6
    with pytest.raises(ImageSanitizationError) as anim_exc:
        sanitize_and_recompress_image(_make_webp(animated=True), "image/webp", reject_animated=True)
    assert anim_exc.value.code == "ANIMATED_IMAGE_REJECTED"

    # Dimension & pixel-bomb limits rejected cleanly
    with pytest.raises(ImageSanitizationError) as dim_exc:
        sanitize_and_recompress_image(_make_png((20, 20)), "image/png", max_dimension=10)
    assert dim_exc.value.code == "IMAGE_DIMENSIONS_EXCEEDED"
    with pytest.raises(ImageSanitizationError) as px_exc:
        sanitize_and_recompress_image(_make_png((20, 20)), "image/png", max_pixels=100)
    assert px_exc.value.code == "IMAGE_PIXEL_BOMB"

    # Corrupt truncated PNG rejected
    with pytest.raises(ImageSanitizationError):
        sanitize_and_recompress_image(b"\x89PNG\r\n\x1a\nnot-a-valid-png-body", "image/png")


# ── 4, 7 & 8. Direct Upload, Size Limits, Quotas, Quarantine & Download Gate ─


@pytest.mark.anyio
async def test_sec10_direct_upload_recompresses_image_logs_dual_hash_and_uses_opaque_key():
    case_id = str(uuid.uuid4())
    dirty_png = _make_png(comment="GPS_LAT_51_LON_0", trailing=b"APPENDED_JUNK")
    expected_orig_sha = hashlib.sha256(dirty_png).hexdigest()

    captured_put: dict[str, object] = {}
    captured_insert: dict[str, object] = {}

    class FakeBackend:
        backend_name = "local"

        async def put_object(self, tenant_id, object_key, data, content_type, *, prefix="evidence"):
            captured_put.update({"tenant_id": tenant_id, "object_key": object_key, "data": data, "content_type": content_type})
            return f"/fake/storage/evidence/{tenant_id}/{object_key}"

        async def delete_object(self, tenant_id, storage_key, *, allowed_prefixes=("evidence",)):
            return None

    async def fake_insert(**kwargs):
        captured_insert.update(kwargs)
        return uuid.UUID(case_id)

    transport = httpx.ASGITransport(app=app)
    with patch("services.evidence_storage.get_evidence_storage_backend", return_value=FakeBackend()), \
         patch("routers.evidence.insert_case_evidence_atomic", side_effect=fake_insert), \
         patch("services.auth._verify_token_version", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            # 0-byte upload rejected with 400
            r_empty = await ac.post(
                f"/api/v1/cases/{case_id}/evidence",
                headers=_auth_headers(),
                files={"file": ("empty.txt", b"", "text/plain")},
            )
            assert r_empty.status_code == 400

            # application/octet-stream rejected with 400
            r_oct = await ac.post(
                f"/api/v1/cases/{case_id}/evidence",
                headers=_auth_headers(),
                files={"file": ("secret.pdf", b"%PDF-1.4\n", "application/octet-stream")},
            )
            assert r_oct.status_code == 400

            # Valid PNG with EXIF/comment & trailing junk -> recompressed, dual hashes logged, opaque key
            r_ok = await ac.post(
                f"/api/v1/cases/{case_id}/evidence",
                headers=_auth_headers(),
                files={"file": ("my_sensitive_passport_scan.png", dirty_png, "image/png")},
            )
            assert r_ok.status_code == 201, r_ok.text
            body = r_ok.json()
            assert body["image_recompressed"] is True
            assert body["original_sha256"] == expected_orig_sha
            assert body["sha256_digest"] != expected_orig_sha
            assert body["filename"] == "my_sensitive_passport_scan.png"

    # Physical storage key contains ZERO user filename text
    assert "passport" not in str(captured_put["object_key"])
    assert str(captured_put["object_key"]).endswith(".png")
    assert b"GPS_LAT_51_LON_0" not in bytes(captured_put["data"])
    assert captured_insert["audit_extra"]["original_sha256"] == expected_orig_sha


@pytest.mark.anyio
async def test_sec10_per_type_size_limit_and_case_tenant_quotas(monkeypatch):
    from repositories.case_repo import enforce_evidence_quotas_tx

    monkeypatch.setattr(settings, "max_evidence_bytes_text", 1024)
    case_id = str(uuid.uuid4())
    transport = httpx.ASGITransport(app=app)
    with patch("services.auth._verify_token_version", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r_big_txt = await ac.post(
                f"/api/v1/cases/{case_id}/evidence",
                headers=_auth_headers(),
                files={"file": ("big.txt", b"a" * 2048, "text/plain")},
            )
            assert r_big_txt.status_code == 413

    # Quota unit check: file count exceeded -> 409; case bytes exceeded -> 413; tenant bytes -> 413
    monkeypatch.setattr(settings, "max_evidence_files_per_case", 5)
    monkeypatch.setattr(settings, "max_evidence_bytes_per_case", 10_000)
    monkeypatch.setattr(settings, "max_evidence_bytes_per_tenant", 20_000)

    conn = MagicMock()
    conn.fetchrow = AsyncMock(return_value={"case_file_count": 5, "case_bytes": 500, "tenant_bytes": 500})
    with pytest.raises(HTTPException) as q_cnt:
        await enforce_evidence_quotas_tx(conn, case_uuid=uuid.uuid4(), tenant_uuid=uuid.uuid4(), incoming_bytes=100)
    assert q_cnt.value.status_code == 409

    conn.fetchrow = AsyncMock(return_value={"case_file_count": 1, "case_bytes": 9500, "tenant_bytes": 9500})
    with pytest.raises(HTTPException) as q_cb:
        await enforce_evidence_quotas_tx(conn, case_uuid=uuid.uuid4(), tenant_uuid=uuid.uuid4(), incoming_bytes=1000)
    assert q_cb.value.status_code == 413

    conn.fetchrow = AsyncMock(return_value={"case_file_count": 1, "case_bytes": 1000, "tenant_bytes": 19500})
    with pytest.raises(HTTPException) as q_tb:
        await enforce_evidence_quotas_tx(conn, case_uuid=uuid.uuid4(), tenant_uuid=uuid.uuid4(), incoming_bytes=1000)
    assert q_tb.value.status_code == 413


@pytest.mark.anyio
async def test_sec10_presign_quarantine_signed_content_length_and_confirm_upload_flow():
    from services.evidence_storage import EICAR_SIGNATURE, S3EvidenceBackend

    case_id = str(uuid.uuid4())
    s3_store: dict[str, bytes] = {}
    deleted_keys: list[str] = []

    backend = S3EvidenceBackend(
        bucket="aml-prod-evidence",
        region="us-east-1",
        access_key="AKIATEST123",
        secret_key="SecretTestKey1234567890",
        kms_key_id="alias/aml-ev",
        worm_enabled=True,
    )

    async def fake_head(tenant_id, storage_key, *, allowed_prefixes=("evidence", "quarantine")):
        _, s3_key = backend._extract_validated_s3_key(tenant_id, storage_key, allowed_prefixes=allowed_prefixes)
        if s3_key not in s3_store:
            raise FileNotFoundError(s3_key)
        return {"content_length": len(s3_store[s3_key]), "content_type": "application/pdf", "etag": "e1"}

    async def fake_get(tenant_id, storage_key, *, allowed_prefixes=("evidence",)):
        _, s3_key = backend._extract_validated_s3_key(tenant_id, storage_key, allowed_prefixes=allowed_prefixes)
        if s3_key not in s3_store:
            raise FileNotFoundError(s3_key)
        return s3_store[s3_key]

    async def fake_put(tenant_id, object_key, data, content_type, *, prefix="evidence"):
        s3_key = f"{prefix}/{tenant_id}/{object_key}"
        s3_store[s3_key] = data
        return f"s3://{backend.bucket}/{s3_key}"

    async def fake_delete(tenant_id, storage_key, *, allowed_prefixes=("evidence",)):
        _, s3_key = backend._extract_validated_s3_key(tenant_id, storage_key, allowed_prefixes=allowed_prefixes)
        deleted_keys.append(s3_key)
        s3_store.pop(s3_key, None)

    backend.head_object = fake_head  # type: ignore[method-assign]
    backend.get_object = fake_get    # type: ignore[method-assign]
    backend.put_object = fake_put    # type: ignore[method-assign]
    backend.delete_object = fake_delete  # type: ignore[method-assign]

    clean_pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF"
    transport = httpx.ASGITransport(app=app)

    with patch("routers.evidence.verify_case_exists_for_evidence_repo", AsyncMock(return_value=uuid.UUID(case_id))), \
         patch("routers.evidence.insert_case_evidence_atomic", AsyncMock(return_value=uuid.UUID(case_id))), \
         patch("services.evidence_storage.get_evidence_storage_backend", return_value=backend), \
         patch("services.auth._verify_token_version", AsyncMock(return_value=None)):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            # 1. Presign stages into quarantine/ with SigV4-signed content-length & opaque key
            r_pre = await ac.post(
                f"/api/v1/cases/{case_id}/evidence/presign-upload",
                headers=_auth_headers("MLRO"),
                json={"filename": "wire_proof.pdf", "content_type": "application/pdf", "file_size": len(clean_pdf)},
            )
            assert r_pre.status_code == 200, r_pre.text
            pre = r_pre.json()
            assert pre["storage_prefix"] == "quarantine"
            assert pre["object_key"].startswith(f"quarantine/{TENANT_A}/")
            assert "wire_proof" not in pre["object_key"]
            assert pre["required_headers"]["content-length"] == str(len(clean_pdf))
            assert "content-length" in pre["upload_url"]
            assert pre["scan_required"] is True

            # Reject oversized image presign (> 10 MiB image ceiling)
            r_over = await ac.post(
                f"/api/v1/cases/{case_id}/evidence/presign-upload",
                headers=_auth_headers("MLRO"),
                json={"filename": "huge.png", "content_type": "image/png", "file_size": 15 * 1024 * 1024},
            )
            assert r_over.status_code == 413

            # Reject double extension on presign
            r_dbl = await ac.post(
                f"/api/v1/cases/{case_id}/evidence/presign-upload",
                headers=_auth_headers("MLRO"),
                json={"filename": "invoice.exe.pdf", "content_type": "application/pdf", "file_size": 256},
            )
            assert r_dbl.status_code == 400

            # 2. Simulate client PUT of clean PDF to quarantine -> confirm-upload promotes & purges quarantine
            s3_store[pre["object_key"]] = clean_pdf
            r_conf = await ac.post(
                f"/api/v1/cases/{case_id}/evidence/confirm-upload",
                headers=_auth_headers("MLRO"),
                json={
                    "evidence_id": pre["evidence_id"],
                    "filename": "wire_proof.pdf",
                    "content_type": "application/pdf",
                    "expected_sha256": hashlib.sha256(clean_pdf).hexdigest(),
                },
            )
            assert r_conf.status_code == 201, r_conf.text
            assert r_conf.json()["status"] == "PROMOTED"
            live_key = f"evidence/{TENANT_A}/{pre['evidence_id']}.pdf"
            assert live_key in s3_store
            assert pre["object_key"] not in s3_store  # quarantined copy purged!

            # 3. Infected EICAR staged in quarantine -> confirm-upload rejects (422) AND purges quarantine!
            bad_id = str(uuid.uuid4())
            bad_q_key = f"quarantine/{TENANT_A}/{bad_id}.txt"
            s3_store[bad_q_key] = EICAR_SIGNATURE
            r_inf = await ac.post(
                f"/api/v1/cases/{case_id}/evidence/confirm-upload",
                headers=_auth_headers("MLRO"),
                json={"evidence_id": bad_id, "filename": "note.txt", "content_type": "text/plain"},
            )
            assert r_inf.status_code == 422
            assert bad_q_key not in s3_store
            assert f"evidence/{TENANT_A}/{bad_id}.txt" not in s3_store


@pytest.mark.anyio
async def test_sec10_download_blocks_unclean_scan_status_and_sets_sandbox_headers():
    from services.evidence_storage import LocalEvidenceBackend

    case_id = str(uuid.uuid4())
    ev_id = str(uuid.uuid4())
    transport = httpx.ASGITransport(app=app)

    # Blocked when scan_status is QUARANTINED / PENDING_SCAN / INFECTED
    for bad_status in ("PENDING_SCAN", "QUARANTINED", "INFECTED", "SCAN_ERROR"):
        row = {
            "storage_key": f"s3://aml-prod/evidence/{TENANT_A}/{ev_id}.pdf",
            "filename": "doc.pdf",
            "content_type": "application/pdf",
            "sha256_digest": "a" * 64,
            "storage_backend": "s3",
            "scan_status": bad_status,
        }
        with patch("routers.evidence.fetch_case_evidence_for_download_repo", AsyncMock(return_value=row)), \
             patch("services.auth._verify_token_version", AsyncMock(return_value=None)):
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                assert (await ac.get(f"/api/v1/cases/{case_id}/evidence/{ev_id}/download", headers=_auth_headers("AUDITOR"))).status_code == 403
                assert (await ac.get(f"/api/v1/cases/{case_id}/evidence/{ev_id}/presign-download", headers=_auth_headers("AUDITOR"))).status_code == 403

    # Clean CSV download emits sandbox CSP, RFC 5987 Content-Disposition, noopen, nosniff, and formula warning
    with tempfile.TemporaryDirectory() as tmpdir:
        local = LocalEvidenceBackend(tmpdir)
        csv_bytes = b"acct,note\nA1,=CMD|'calc'!A0\n"
        stored = await local.put_object(TENANT_A, f"{ev_id}.csv", csv_bytes, "text/csv")
        row_ok = {
            "storage_key": stored,
            "filename": "report.csv",
            "content_type": "text/csv",
            "sha256_digest": hashlib.sha256(csv_bytes).hexdigest(),
            "storage_backend": "local",
            "scan_status": "CLEAN_CLAMAV",
        }
        with patch("routers.evidence.EVIDENCE_STORAGE_DIR", tmpdir), \
             patch("routers.evidence.fetch_case_evidence_for_download_repo", AsyncMock(return_value=row_ok)), \
             patch("services.auth._verify_token_version", AsyncMock(return_value=None)):
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                resp = await ac.get(f"/api/v1/cases/{case_id}/evidence/{ev_id}/download", headers=_auth_headers("AUDITOR"))
                assert resp.status_code == 200
                assert resp.headers.get("X-Content-Type-Options") == "nosniff"
                assert resp.headers.get("X-Download-Options") == "noopen"
                assert "sandbox" in resp.headers.get("Content-Security-Policy", "")
                assert "filename*=UTF-8''report.csv" in resp.headers.get("Content-Disposition", "")
                assert resp.headers.get("X-CSV-Formula-Warning") == "true"


@pytest.mark.anyio
async def test_sec10_local_and_s3_storage_isolation_and_rfi_narrow_allowlist():
    from services.evidence_storage import LocalEvidenceBackend, S3EvidenceBackend
    from services.rfi import generate_rfi_token

    # Local filesystem permissions (0o700 dir, 0o600 non-exec file) & symlink block
    with tempfile.TemporaryDirectory() as tmpdir:
        local = LocalEvidenceBackend(tmpdir)
        path = await local.put_object(TENANT_A, "item.txt", b"safe", "text/plain")
        assert (os.stat(path).st_mode & 0o777) == 0o600
        assert (os.stat(os.path.dirname(path)).st_mode & 0o777) == 0o700
        sym = os.path.join(os.path.dirname(path), "link.txt")
        os.symlink("/etc/hostname", sym)
        with pytest.raises(ValueError, match="symlink"):
            await local.get_object(TENANT_A, sym)
        # Cross-tenant read blocked
        with pytest.raises(ValueError):
            await local.get_object("00000000-0000-0000-0000-000000000002", path)

    # S3 cross-bucket & prefix isolation & forced attachment on GET
    s3 = S3EvidenceBackend(
        bucket="aml-prod",
        region="us-east-1",
        access_key="AKIA1",
        secret_key="Secret12345678",
        worm_enabled=True,
    )
    with pytest.raises(ValueError, match="different bucket"):
        await s3.get_object(TENANT_A, f"s3://attacker-bucket/evidence/{TENANT_A}/doc.pdf")
    with pytest.raises(ValueError, match="namespace"):
        await s3.get_object(TENANT_A, f"s3://aml-prod/quarantine/{TENANT_A}/doc.pdf")
    with pytest.raises(PermissionError, match="WORM"):
        await s3.delete_object(TENANT_A, f"s3://aml-prod/evidence/{TENANT_A}/doc.pdf")

    get_no_name = s3.generate_presigned_get_url(TENANT_A, f"s3://aml-prod/evidence/{TENANT_A}/abc.pdf")
    assert "response-content-disposition=attachment" in get_no_name["url"]

    # External RFI portal rejects DOCX even though internal locker permits DOCX
    raw_token, _ = generate_rfi_token(TENANT_A)
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
    mock_conn = AsyncMock()
    mock_conn.fetchrow = AsyncMock(return_value={
        "id": uuid.uuid4(),
        "case_id": uuid.uuid4(),
        "recipient_role": "CUSTOMER",
        "status": "OPEN",
        "expires_at": datetime.now(UTC) + timedelta(hours=24),
    })
    ctx = AsyncMock()
    ctx.__aenter__.return_value = mock_conn
    ctx.__aexit__.return_value = None

    transport = httpx.ASGITransport(app=app)
    with patch("routers.rfi.get_async_db_conn", return_value=ctx):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r_docx = await ac.post(
                f"/api/v1/rfi/public/{raw_token}/submit",
                headers={"X-CSRF-Protection": "1"},
                data={"response_notes": "Uploading docx"},
                files={
                    "file": (
                        "memo.docx",
                        docx_buf.getvalue(),
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    )
                },
            )
            assert r_docx.status_code == 400


@pytest.mark.anyio
async def test_sec10_security_posture_exposes_file_upload_policy():
    transport = httpx.ASGITransport(app=app)
    with patch("database.redis_db.get_async_redis_client", new_callable=AsyncMock, return_value=None):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r = await ac.get("/api/v1/security/posture", headers=_auth_headers("ADMIN"))
            assert r.status_code == 200
            fu = r.json()["file_uploads"]
            assert fu["wildcard_octet_stream_blocked"] is True
            assert fu["opaque_uuid_storage_keys"] is True
            assert fu["presigned_content_length_signed"] is True
            assert fu["image_recompression_enabled"] is True


def test_sec10_verify_launch_file_uploads_gate_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_launch_file_uploads.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"File uploads gate failed:\n{proc.stdout}\n{proc.stderr}"
