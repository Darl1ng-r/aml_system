"""
Section 9: Defense-in-Depth Security Hardening Test Suite (All 18 Controls)
===========================================================================
Covers browser hardening headers, CSP violation reporting, HSTS minimum floor,
outbound SPKI SHA-256 certificate pinning (primary + backup rotation pins),
secret rotation (dual METRICS_SECRET_PREVIOUS, RS256-3072, symmetric generator),
KMS envelope encryption (`enc:v3:`) + dual blind-index candidates, Vault K8s JWT
& Transit engine, layered malware/virus upload scanning (including Guardrail 2:
`.txt`/`.csv`/`.json` headerless text uploads allowed), ransomware mass-delete
containment, Turnstile hostname/action/replay hardening, DDoS concurrency cap,
IP reputation & admin blocklist, trusted-proxy geo-blocking, offensive scanner
detection, canary API keys, and honeypot auto-ban (including Guardrail 1:
NEVER banning trusted proxy/CDN IPs).
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from config import Settings, settings
from main import app
from services.auth import create_access_token

ROOT = Path(__file__).resolve().parent.parent


def _token_for(role: str, tenant_id: str = "00000000-0000-0000-0000-000000000001") -> str:
    return create_access_token(
        data={
            "sub": f"sec9-{role.lower()}",
            "username": f"sec9_{role.lower()}",
            "role": role,
            "tenant_id": tenant_id,
        }
    )


def _make_self_signed_cert_der() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vault.internal")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.DER),
        cert.public_bytes(serialization.Encoding.PEM),
    )


@pytest.fixture(autouse=True)
def _clean_security_runtime_state():
    from services.cert_pinning import clear_verified_pin_cache
    from services.kms import invalidate_dek_cache
    from services.ransomware_guard import reset_ransomware_guard_state
    from services.threat_protection import reset_threat_protection_state
    from services.turnstile import reset_turnstile_replay_cache

    reset_threat_protection_state()
    reset_ransomware_guard_state()
    reset_turnstile_replay_cache()
    clear_verified_pin_cache()
    invalidate_dek_cache()
    yield
    reset_threat_protection_state()
    reset_ransomware_guard_state()
    reset_turnstile_replay_cache()


# ── 1-5. Security Headers, CSP Reporting, HSTS Floor & Referrer Policy ────────

@pytest.mark.anyio
async def test_sec9_hardened_headers_and_referrer_no_referrer_on_reset_paths():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        r = await ac.get("/health/live")
        assert r.status_code == 200
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Permitted-Cross-Domain-Policies") == "none"
        assert r.headers.get("X-DNS-Prefetch-Control") == "off"
        assert r.headers.get("Origin-Agent-Cluster") == "?1"
        assert r.headers.get("Cross-Origin-Embedder-Policy") == "require-corp"
        assert 'csp-endpoint="/api/v1/security/csp-report"' in r.headers.get("Reporting-Endpoints", "")
        assert "report-uri /api/v1/security/csp-report" in r.headers.get("Content-Security-Policy", "")
        assert "browsing-topics=()" in r.headers.get("Permissions-Policy", "")
        assert "x-powered-by" not in r.headers

        r_reset = await ac.get("/api/v1/auth/password-reset/confirm")
        assert r_reset.headers.get("Referrer-Policy") == "no-referrer"
        assert "no-store" in r_reset.headers.get("Cache-Control", "")


def test_sec9_hsts_floor_rejected_below_one_year_in_production():
    with pytest.raises(ValueError, match="HSTS_MAX_AGE_SECONDS"):
        Settings(
            environment="production",
            postgres_password="SuperStrongUniquePgPassword_2026!",
            redis_password="SuperStrongUniqueRedisPassword_2026!",
            neo4j_password="SuperStrongUniqueNeo4jPassword_2026!",
            elastic_password="SuperStrongUniqueElasticPassword_2026!",
            aml_app_password="SuperStrongUniqueAppPassword_2026!",
            aml_outbox_worker_password="SuperStrongUniqueOutboxPassword_2026!",
            internal_gateway_secret="SuperStrongUniqueGatewaySecret_2026!",
            metrics_secret="SuperStrongUniqueMetricsSecret_2026!",
            allowed_origins="https://aml.acme.com",
            public_base_url="https://aml.acme.com",
            turnstile_secret_key="0x4AAAAAAALiveRealSecretKey_2026!",
            email_transport="smtp",
            smtp_host="smtp.acme.com",
            hsts_max_age_seconds=3600,
        )


@pytest.mark.anyio
async def test_sec9_csp_report_sink_exempt_from_csrf_caps_size_and_counts():
    from observability.prometheus import aml_csp_violations_total

    before = aml_csp_violations_total.labels(violated_directive="script-src-elem")._value.get()
    payload = {
        "csp-report": {
            "document-uri": "https://aml.example.com/login?token=secret123",
            "effective-directive": "script-src-elem",
            "blocked-uri": "https://evil.example/xss.js",
        }
    }
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        # Even with a session cookie and NO X-CSRF-Protection header, browser CSP reports succeed
        r = await ac.post(
            "/api/v1/security/csp-report",
            content=json.dumps(payload),
            headers={"Content-Type": "application/csp-report"},
            cookies={"access_token": "dummy-browser-cookie"},
        )
        assert r.status_code == 204

        # Modern W3C Reporting API `application/reports+json` array format
        r_modern = await ac.post(
            "/api/v1/security/csp-report",
            content=json.dumps([{"type": "csp-violation", "body": {"effectiveDirective": "script-src-elem", "blockedURL": "inline"}}]),
            headers={"Content-Type": "application/reports+json"},
        )
        assert r_modern.status_code == 204

        # Oversized report (> 16 KiB) rejected with 413
        r_big = await ac.post("/api/v1/security/csp-report", content=b"x" * 20000)
        assert r_big.status_code == 413

    after = aml_csp_violations_total.labels(violated_directive="script-src-elem")._value.get()
    assert after >= before + 2.0


# ── 6. Outbound Certificate Pinning (SPKI SHA-256) ────────────────────────────

def test_sec9_spki_certificate_pinning_primary_backup_enforce_and_report_only():
    from services.cert_pinning import (
        CertificatePinMismatchError,
        compute_spki_pin_from_der,
        compute_spki_pin_from_pem,
        parse_pin_config,
        resolve_pins_for_host,
        verify_spki_pin,
    )

    der1, pem1 = _make_self_signed_cert_der()
    der2, _ = _make_self_signed_cert_der()
    der_rogue, _ = _make_self_signed_cert_der()

    pin1 = compute_spki_pin_from_der(der1)
    pin2 = compute_spki_pin_from_der(der2)
    assert pin1 == compute_spki_pin_from_pem(pem1)
    assert pin1.startswith("sha256/")

    # Primary and backup rotation pin both pass
    assert verify_spki_pin(der1, "vault.internal", pins_override=[pin1, pin2], mode="enforce") is True
    assert verify_spki_pin(der2, "vault.internal", pins_override=[pin1, pin2], mode="enforce") is True

    # Rogue cert raises in enforce mode, returns False without raising in report_only
    with pytest.raises(CertificatePinMismatchError):
        verify_spki_pin(der_rogue, "vault.internal", pins_override=[pin1, pin2], mode="enforce", target="vault")
    assert verify_spki_pin(der_rogue, "vault.internal", pins_override=[pin1, pin2], mode="report_only", target="vault") is False
    assert verify_spki_pin(der_rogue, "vault.internal", pins_override=[pin1, pin2], mode="off") is True

    # Wildcard domain pin resolution
    cfg = parse_pin_config(json.dumps({"*.fincen.gov": [pin1, pin2]}))
    assert resolve_pins_for_host("api.fincen.gov", cfg) == (pin1, pin2)


# ── 7-10. Secret Rotation, Key Rotation, KMS Envelope & Vault ─────────────────

def test_sec9_dual_metrics_secret_grace_rotation(monkeypatch):
    from observability.prometheus import verify_metrics_scrape_auth

    monkeypatch.setattr(settings, "metrics_secret", "new_metrics_secret_2026_abcdef")
    monkeypatch.setattr(settings, "metrics_secret_previous", "old_metrics_secret_2026_123456")

    assert verify_metrics_scrape_auth("Bearer new_metrics_secret_2026_abcdef") is True
    assert verify_metrics_scrape_auth("Bearer old_metrics_secret_2026_123456") is True
    assert verify_metrics_scrape_auth("Bearer wrong_secret") is False


def test_sec9_kms_envelope_v3_and_dual_blind_index_rotation(monkeypatch):
    from services.encryption import (
        ENCRYPTION_V3_PREFIX,
        DecryptionError,
        compute_blind_index,
        compute_blind_index_candidates,
        decrypt_pii,
        encrypt_pii,
        encrypt_pii_envelope,
    )
    from services.kms import invalidate_dek_cache

    monkeypatch.setenv("PII_ENCRYPTION_KEY", "old-master-key-material-32bytes!!")
    monkeypatch.delenv("PII_ENCRYPTION_KEY_PREVIOUS", raising=False)
    old_v1 = encrypt_pii("999-11-2222", tenant_id="t1", aad="t1:customers:tax_id")
    old_v3 = encrypt_pii_envelope("999-11-2222", tenant_id="t1", aad="t1:customers:tax_id")
    old_bi = compute_blind_index("999-11-2222", tenant_id="t1", context="tax_id")
    assert old_v3 is not None and old_v3.startswith(ENCRYPTION_V3_PREFIX)

    # Rotate key keeping previous key for grace window
    monkeypatch.setenv("PII_ENCRYPTION_KEY", "new-master-key-material-32bytes!!")
    monkeypatch.setenv("PII_ENCRYPTION_KEY_PREVIOUS", "old-master-key-material-32bytes!!")
    invalidate_dek_cache()

    assert decrypt_pii(old_v1, tenant_id="t1", aad="t1:customers:tax_id") == "999-11-2222"
    assert decrypt_pii(old_v3, tenant_id="t1", aad="t1:customers:tax_id") == "999-11-2222"

    # Wrong AAD fails authentication tag
    with pytest.raises(DecryptionError):
        decrypt_pii(old_v3, tenant_id="t1", aad="t2:customers:tax_id")

    # Dual blind-index candidates match BOTH new and old hashes during rotation
    candidates = compute_blind_index_candidates("999-11-2222", tenant_id="t1", context="tax_id")
    assert len(candidates) == 2
    assert old_bi in candidates


def test_sec9_rotate_secrets_cli_helpers(tmp_path):
    from scripts.rotate_secrets import generate_rsa_keypair_to_file, generate_symmetric_secret_to_file

    rsa_out = tmp_path / "jwt.pem"
    kid = generate_rsa_keypair_to_file(str(rsa_out), key_size=3072)
    assert kid.startswith("aml-rsa-")
    assert (rsa_out.stat().st_mode & 0o777) == 0o600

    sym_out = tmp_path / "sym.key"
    fp = generate_symmetric_secret_to_file(str(sym_out))
    assert len(fp) == 12
    assert (sym_out.stat().st_mode & 0o777) == 0o600
    assert len(sym_out.read_text(encoding="utf-8").strip()) >= 32


@pytest.mark.anyio
async def test_sec9_vault_kubernetes_auth_and_transit_methods(tmp_path):
    from services.vault_client import VaultClient

    jwt_file = tmp_path / "token"
    jwt_file.write_text("eyJ.k8s.sa-jwt", encoding="utf-8")
    client = VaultClient(addr="http://vault.test:8200")
    try:
        with respx.mock:
            respx.post("http://vault.test:8200/v1/auth/kubernetes/login").mock(
                return_value=httpx.Response(200, json={"auth": {"client_token": "s.k8s-tok", "lease_duration": 3600}})
            )
            respx.post("http://vault.test:8200/v1/transit/datakey/plaintext/aml-pii").mock(
                return_value=httpx.Response(200, json={"data": {"plaintext": "AAAA", "ciphertext": "vault:v1:wrap"}})
            )
            respx.post("http://vault.test:8200/v1/transit/decrypt/aml-pii").mock(
                return_value=httpx.Response(200, json={"data": {"plaintext": "AAAA"}})
            )
            respx.post("http://vault.test:8200/v1/transit/keys/aml-pii/rotate").mock(
                return_value=httpx.Response(204)
            )
            await client.authenticate_kubernetes("aml-role", jwt_path=str(jwt_file))
            pt_b64, wrapped = await client.transit_generate_data_key("aml-pii")
            assert pt_b64 == "AAAA" and wrapped == "vault:v1:wrap"
            assert await client.transit_decrypt("aml-pii", wrapped) == "AAAA"
            await client.transit_rotate_key("aml-pii")
    finally:
        await client.aclose()


# ── 11-12. Malware & Virus Scanning (incl. Guardrail 2 text-file support) ─────

def test_sec9_guardrail2_headerless_txt_csv_json_pass_strict_magic_bytes():
    from services.malware_scanner import inspect_upload_payload

    # Plain UTF-8 text (including starting with "MZ" currency code MZN!)
    ok_txt, _ = inspect_upload_payload(
        b"MZN wire transfer investigation summary - no binary header.",
        filename="notes.txt",
        content_type="text/plain",
        strict_magic_bytes=True,
    )
    assert ok_txt is True

    # UTF-8 BOM CSV
    ok_csv, _ = inspect_upload_payload(
        b"\xef\xbb\xbfaccount_id,amount,currency\nACC_001,12500.00,USD\n",
        filename="transactions.csv",
        content_type="text/csv",
        strict_magic_bytes=True,
    )
    assert ok_csv is True

    # Valid JSON
    ok_json, _ = inspect_upload_payload(
        b'{"alert_id": "A-123", "score": 0.91}',
        filename="snapshot.json",
        content_type="application/json",
        strict_magic_bytes=True,
    )
    assert ok_json is True

    # Valid PDF, PNG, JPEG pass
    assert inspect_upload_payload(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n", filename="doc.pdf", content_type="application/pdf", strict_magic_bytes=True)[0] is True
    assert inspect_upload_payload(b"\x89PNG\r\n\x1a\nIHDR", filename="shot.png", content_type="image/png", strict_magic_bytes=True)[0] is True
    assert inspect_upload_payload(b"\xff\xd8\xff\xe0JFIF", filename="id.jpg", content_type="image/jpeg", strict_magic_bytes=True)[0] is True


def test_sec9_malware_scanner_blocks_executables_polyglots_zip_bombs_pdf_js_and_ransomware():
    from services.malware_scanner import EICAR_SIGNATURE, inspect_upload_payload

    # EICAR
    assert inspect_upload_payload(EICAR_SIGNATURE, filename="eicar.txt", content_type="text/plain")[0] is False
    # Fake PDF carrying Windows PE binary
    assert inspect_upload_payload(b"MZ\x90\x00\x03\x00PE\x00\x00", filename="stmt.pdf", content_type="application/pdf")[0] is False
    # ELF binary
    assert inspect_upload_payload(b"\x7fELF\x02\x01\x01\x00", filename="bin.dat", content_type="application/octet-stream")[0] is False
    # HTML/script polyglot inside CSV
    assert inspect_upload_payload(b"col1\n<script>alert(1)</script>\n", filename="bad.csv", content_type="text/csv")[0] is False
    # Magic mismatch (plain text pretending to be PDF)
    ok_mm, reason_mm = inspect_upload_payload(b"not really a pdf", filename="fake.pdf", content_type="application/pdf", strict_magic_bytes=True)
    assert ok_mm is False and "MagicMismatch" in reason_mm
    # Active PDF JavaScript
    ok_pdfjs, reason_pdfjs = inspect_upload_payload(b"%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>", filename="evil.pdf", content_type="application/pdf")
    assert ok_pdfjs is False and "ActivePDFContent" in reason_pdfjs
    # Double extension & ransomware extension
    assert inspect_upload_payload(b"%PDF-1.4\n", filename="invoice.exe.pdf", content_type="application/pdf")[0] is False
    assert inspect_upload_payload(b"hello", filename="files.lockbit", content_type="application/octet-stream")[0] is False

    # ZIP-slip path traversal inside DOCX
    buf_slip = io.BytesIO()
    with zipfile.ZipFile(buf_slip, "w") as zf:
        zf.writestr("../../etc/cron.d/pwn", "bad")
    assert inspect_upload_payload(
        buf_slip.getvalue(),
        filename="doc.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )[0] is False

    # ZIP-bomb compression ratio > 100:1
    buf_bomb = io.BytesIO()
    with zipfile.ZipFile(buf_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", b"A" * (5 * 1024 * 1024))
    ok_bomb, reason_bomb = inspect_upload_payload(
        buf_bomb.getvalue(),
        filename="bomb.docx",
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert ok_bomb is False and "ZipBomb" in reason_bomb


@pytest.mark.anyio
async def test_sec9_clamav_fails_closed_in_hardened_env_when_disabled(monkeypatch):
    from services.evidence_storage import scan_bytes_for_malware

    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "clamav_enabled", False)
    monkeypatch.setattr(settings, "clamav_required_in_hardened", True)
    ok, status_label = await scan_bytes_for_malware(b"clean text", filename="note.txt", content_type="text/plain")
    assert ok is False
    assert status_label == "SCAN_UNAVAILABLE_CLAMAV_DISABLED"


# ── 13. Ransomware Mass-Deletion Tripwire ─────────────────────────────────────

@pytest.mark.anyio
async def test_sec9_ransomware_mass_evidence_deletion_triggers_containment():
    from services.ransomware_guard import RansomwareContainmentError, check_and_record_evidence_deletion

    with patch("database.redis_db.get_async_redis_client", new_callable=AsyncMock, return_value=None):
        assert await check_and_record_evidence_deletion(tenant_id="t1", actor_id="u1", threshold_override=3) == 1
        assert await check_and_record_evidence_deletion(tenant_id="t1", actor_id="u1", threshold_override=3) == 2
        assert await check_and_record_evidence_deletion(tenant_id="t1", actor_id="u1", threshold_override=3) == 3
        with pytest.raises(RansomwareContainmentError):
            await check_and_record_evidence_deletion(tenant_id="t1", actor_id="u1", threshold_override=3)


# ── 14-18. Honeypots (Guardrail 1), Geo-Block, Scanner Bot, IP Rep, Canary ────

def _app_with_peer_ip(asgi_app, peer_ip: str, peer_port: int = 50000):
    """Wraps an ASGI app so `scope['client']` reflects a specific direct TCP peer IP."""
    async def _wrapped(scope, receive, send):
        if scope.get("type") == "http":
            scope = {**scope, "client": (peer_ip, peer_port)}
        await asgi_app(scope, receive, send)

    return _wrapped


@pytest.mark.anyio
async def test_sec9_guardrail1_honeypot_bans_resolved_client_ip_never_trusted_proxy(monkeypatch):
    from services.threat_protection import is_ip_banned

    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.244.0.0/16,127.0.0.1/32")
    monkeypatch.setattr(settings, "threat_autoban_loopback", False)

    with patch("database.redis_db.get_async_redis_client", new_callable=AsyncMock, return_value=None):
        # Case A: Trusted proxy (10.244.0.15) forwarding real remote attacker (198.51.100.77)
        proxy_transport = httpx.ASGITransport(app=_app_with_peer_ip(app, "10.244.0.15", 50000))
        async with httpx.AsyncClient(transport=proxy_transport, base_url="http://test") as client_via_proxy:
            r_trap = await client_via_proxy.get("/.env", headers={"X-Forwarded-For": "198.51.100.77, 10.244.0.15"})
            assert r_trap.status_code == 404  # silent deceptive 404

            # Attacker IP 198.51.100.77 IS banned, proxy IP 10.244.0.15 is NOT banned!
            assert (await is_ip_banned("198.51.100.77"))[0] is True
            assert (await is_ip_banned("10.244.0.15"))[0] is False

            # Subsequent request from attacker is blocked with 403
            r_blocked = await client_via_proxy.get("/api/v1/rules", headers={"X-Forwarded-For": "198.51.100.77"})
            assert r_blocked.status_code == 403

            # Legitimate user (203.0.113.9) behind the SAME trusted proxy is unaffected!
            r_legit = await client_via_proxy.get("/.well-known/jwks.json", headers={"X-Forwarded-For": "203.0.113.9"})
            assert r_legit.status_code == 200

            # Case B: Trusted proxy with NO X-Forwarded-For hits honeypot -> proxy IP STILL NEVER banned!
            r_no_xff = await client_via_proxy.get("/wp-login.php")
            assert r_no_xff.status_code == 404
            assert (await is_ip_banned("10.244.0.15"))[0] is False


@pytest.mark.anyio
async def test_sec9_geo_blocking_requires_trusted_proxy_and_blocks_scanner_ua(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.244.0.0/16")

    with patch("database.redis_db.get_async_redis_client", new_callable=AsyncMock, return_value=None):
        # Untrusted direct peer spoofing CF-IPCountry: KP is IGNORED (no header spoofing!)
        untrusted_transport = httpx.ASGITransport(app=_app_with_peer_ip(app, "203.0.113.50", 44444))
        async with httpx.AsyncClient(transport=untrusted_transport, base_url="http://test") as untrusted:
            r_spoof = await untrusted.get("/.well-known/jwks.json", headers={"CF-IPCountry": "KP"})
            assert r_spoof.status_code == 200

        # Trusted proxy forwarding CF-IPCountry: KP -> HTTP 451 Unavailable For Legal Reasons
        trusted_transport = httpx.ASGITransport(app=_app_with_peer_ip(app, "10.244.0.20", 44444))
        async with httpx.AsyncClient(transport=trusted_transport, base_url="http://test") as trusted:
            r_geo = await trusted.get(
                "/.well-known/jwks.json",
                headers={"X-Forwarded-For": "198.51.100.88", "CF-IPCountry": "KP"},
            )
            assert r_geo.status_code == 451

            # Trusted proxy forwarding high threat score & low bot score
            r_ts = await trusted.get(
                "/.well-known/jwks.json",
                headers={"X-Forwarded-For": "198.51.100.89", "CF-Threat-Score": "80"},
            )
            assert r_ts.status_code == 403
            r_bot = await trusted.get(
                "/.well-known/jwks.json",
                headers={"X-Forwarded-For": "198.51.100.90", "CF-Bot-Score": "5"},
            )
            assert r_bot.status_code == 403

            # Offensive scanner User-Agent blocked with 403
            r_scan = await trusted.get(
                "/.well-known/jwks.json",
                headers={"X-Forwarded-For": "198.51.100.91", "User-Agent": "sqlmap/1.8"},
            )
            assert r_scan.status_code == 403

            # Health probe remains exempt from geo block
            r_live = await trusted.get("/health/live", headers={"CF-IPCountry": "KP"})
            assert r_live.status_code == 200


@pytest.mark.anyio
async def test_sec9_turnstile_hostname_mismatch_and_replay_rejected():
    from services.turnstile import TURNSTILE_SITEVERIFY_URL, verify_turnstile_token

    with respx.mock:
        respx.post(TURNSTILE_SITEVERIFY_URL).mock(
            return_value=httpx.Response(200, json={"success": True, "hostname": "evil.example", "action": "login"})
        )
        ok_bad_host = await verify_turnstile_token(
            "live-tok-hostname-1",
            expected_hostname="aml.example.com",
            expected_action="login",
        )
        assert ok_bad_host is False

        respx.post(TURNSTILE_SITEVERIFY_URL).mock(
            return_value=httpx.Response(200, json={"success": True, "hostname": "aml.example.com", "action": "login"})
        )
        assert await verify_turnstile_token("live-tok-unique-2", expected_hostname="aml.example.com", expected_action="login") is True
        # Replay of identical token MUST be rejected immediately
        assert await verify_turnstile_token("live-tok-unique-2", expected_hostname="aml.example.com", expected_action="login") is False


@pytest.mark.anyio
async def test_sec9_canary_api_key_increments_honeypot_counter():
    from observability.prometheus import aml_honeypot_hits_total
    from services.api_keys import verify_api_key

    before = aml_honeypot_hits_total.labels(trap_path="canary_api_key")._value.get()
    res = await verify_api_key("aml_canary_deadbeef_0123456789abcdef")
    assert res is None
    after = aml_honeypot_hits_total.labels(trap_path="canary_api_key")._value.get()
    assert after == before + 1.0


@pytest.mark.anyio
async def test_sec9_security_posture_and_admin_ip_blocklist_rbac():
    admin_hdr = {"Authorization": f"Bearer {_token_for('ADMIN')}", "X-CSRF-Protection": "1"}
    analyst_hdr = {"Authorization": f"Bearer {_token_for('ANALYST')}", "X-CSRF-Protection": "1"}

    with patch("database.redis_db.get_async_redis_client", new_callable=AsyncMock, return_value=None):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            assert (await ac.get("/api/v1/security/posture")).status_code == 401
            assert (await ac.get("/api/v1/security/posture", headers=analyst_hdr)).status_code == 403
            r_pos = await ac.get("/api/v1/security/posture", headers=admin_hdr)
            assert r_pos.status_code == 200
            assert r_pos.json()["headers"]["x_frame_options"] == "DENY"

            # Tenant ADMIN cannot mutate cluster-wide IP blocklist (HIGH-01)
            r_tenant_denied = await ac.post(
                "/api/v1/security/ip-blocklist",
                json={"ip": "198.51.100.200", "reason": "tenant admin probe", "ttl_seconds": 300},
                headers=admin_hdr,
            )
            assert r_tenant_denied.status_code == 403

            super_hdr = {"Authorization": f"Bearer {_token_for('SUPER_ADMIN')}", "X-CSRF-Protection": "1"}
            # Refuses blocking loopback or trusted proxy IP
            r_loop = await ac.post(
                "/api/v1/security/ip-blocklist",
                json={"ip": "127.0.0.1", "reason": "bad self ban", "ttl_seconds": 300},
                headers=super_hdr,
            )
            assert r_loop.status_code == 400

            # Blocks valid external attacker IP, lists it, then unblocks it (SUPER_ADMIN only)
            r_add = await ac.post(
                "/api/v1/security/ip-blocklist",
                json={"ip": "198.51.100.200", "reason": "credential stuffing incident", "ttl_seconds": 600},
                headers=super_hdr,
            )
            assert r_add.status_code == 201
            r_list = await ac.get("/api/v1/security/ip-blocklist", headers=super_hdr)
            assert any(item["ip"] == "198.51.100.200" for item in r_list.json()["items"])
            r_del = await ac.delete("/api/v1/security/ip-blocklist/198.51.100.200", headers=super_hdr)
            assert r_del.status_code == 200
            assert r_del.json()["status"] == "REMOVED"


def test_sec9_verify_launch_security_defense_gate_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_launch_security_defense.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Defense-in-depth gate failed:\n{proc.stdout}\n{proc.stderr}"
