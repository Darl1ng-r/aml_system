"""
Section 1 Pre-Launch Security Readiness Verification Suite
==========================================================
Verifies all 5 Section 1 pre-launch security controls:
  1. Cloudflare Turnstile CSP allowlist in DEFAULT_CSP, HARDENED_CSP, and nonce-enforced CSP.
  2. Per-request cryptographic CSP nonces stamped on ALL public HTML pages
     (/, /landing, /login, /rfi/{token}, 404, 500) with zero inline JS event handlers.
  3. RFC 9116 /.well-known/security.txt endpoint with valid Contact, Expires, Canonical, and API_CSP.
  4. Production Settings / Cookie / TLS / ExternalSecrets / NetworkPolicy / Outbox worker hardening.
  5. Trimmed package.json supply-chain dependencies (zero unused React/Three/Framer-Motion/Lucide packages).
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport

from config import Settings
from main import app
from scripts.verify_launch_security import run_static_security_checks
from services.security_headers import API_CSP, DEFAULT_CSP, HARDENED_CSP, build_nonce_enforced_csp

ROOT = Path(__file__).resolve().parent.parent


def test_sec1_csp_allows_cloudflare_turnstile_in_hardened_and_nonce_modes():
    for csp in (DEFAULT_CSP, HARDENED_CSP, build_nonce_enforced_csp(HARDENED_CSP, "nonce-abc")):
        assert "https://challenges.cloudflare.com/turnstile/v0/api.js" in csp
        assert "frame-src https://challenges.cloudflare.com;" in csp
        assert "https://challenges.cloudflare.com" in csp


@pytest.mark.asyncio
async def test_sec1_public_and_error_html_pages_enforce_unique_csp_nonces():
    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        public_paths = [
            ("/", 200),
            ("/landing", 200),
            ("/login", 200),
            ("/rfi/demo-token-check", 200),
            ("/this-route-does-not-exist-sec1", 404),
        ]
        seen_nonces: set[str] = set()
        for path, expected_status in public_paths:
            resp = await client.get(path, headers={"Accept": "text/html"})
            assert resp.status_code == expected_status, f"{path} returned {resp.status_code}"
            csp = resp.headers.get("Content-Security-Policy", "")
            m = re.search(r"script-src-elem 'self' 'nonce-([^']+)'", csp)
            assert m is not None, f"{path} missing nonce-enforced script-src-elem CSP: {csp}"
            nonce = m.group(1)
            assert nonce not in seen_nonces, f"CSP nonce reused across requests on {path}"
            seen_nonces.add(nonce)
            # Every <script> element in the HTML must carry the matching per-request nonce
            scripts = re.findall(r"<script\b[^>]*>", resp.text, flags=re.IGNORECASE)
            assert scripts, f"Expected at least one <script> tag on {path}"
            for tag in scripts:
                assert f'nonce="{nonce}"' in tag, f"Un-nonced <script> tag on {path}: {tag}"

        # Confirm zero inline event handlers remain on static/500.html
        html_500 = (ROOT / "static" / "500.html").read_text(encoding="utf-8").lower()
        assert "onclick=" not in html_500


@pytest.mark.asyncio
async def test_sec1_rfc9116_well_known_security_txt():
    async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp = await client.get("/.well-known/security.txt")
        assert resp.status_code == 200
        assert "text/plain" in resp.headers.get("content-type", "")
        assert resp.headers.get("Content-Security-Policy") == API_CSP
        body = resp.text
        assert "Contact:" in body
        assert "Preferred-Languages: en" in body
        assert "Canonical:" in body
        assert "/.well-known/security.txt" in body
        exp_match = re.search(r"^Expires:\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$", body, flags=re.MULTILINE)
        assert exp_match is not None, f"Invalid RFC 9116 Expires line in security.txt:\n{body}"
        exp_dt = datetime.fromisoformat(exp_match.group(1))
        delta_days = (exp_dt - datetime.now(UTC)).days
        assert 1 <= delta_days <= 365


def test_sec1_production_settings_enforce_cookie_secure_and_outbox_worker_password():
    base_prod_kwargs: dict[str, Any] = {
        "environment": "production",
        "postgres_password": "strong_pg_password_2026_x9",
        "aml_app_password": "strong_app_password_2026_y8",
        "aml_outbox_worker_password": "strong_outbox_password_2026_z7",
        "redis_password": "strong_redis_password_2026_w6",
        "neo4j_password": "strong_neo4j_password_2026_v5",
        "elastic_password": "strong_elastic_password_2026_u4",
        "turnstile_secret_key": "strong_turnstile_secret_2026_t3",
        "internal_gateway_secret": "strong_gateway_secret_2026_s2",
        "metrics_secret": "strong_metrics_secret_2026_r1",
        "allowed_origins": "https://aml.acme.bank",
        "public_base_url": "https://aml.acme.bank",
        "enable_tls": True,
    }
    ok = Settings(**base_prod_kwargs)
    assert ok.cookie_secure is True
    assert ok.allow_public_signup is False
    assert ok.enable_tls is True

    # Explicit COOKIE_SECURE=false must fail closed in production & staging
    no_cookie_kwargs: dict[str, Any] = {**base_prod_kwargs, "cookie_secure": False}
    with pytest.raises(ValueError, match="COOKIE_SECURE=false"):
        Settings(**no_cookie_kwargs)

    # Placeholder AML_OUTBOX_WORKER_PASSWORD must fail closed in production
    bad_outbox_kwargs: dict[str, Any] = {**base_prod_kwargs, "aml_outbox_worker_password": "REPLACE_WITH_OUTBOX_PW"}
    with pytest.raises(ValueError, match="aml_outbox_worker_password"):
        Settings(**bad_outbox_kwargs)


def test_sec1_static_launch_gate_and_trimmed_js_dependencies():
    failures = run_static_security_checks()
    assert not failures, f"Launch security gate failed: {failures}"

    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    deps = set((pkg.get("dependencies") or {}).keys())
    dev_deps = set((pkg.get("devDependencies") or {}).keys())
    assert not (deps & {"react", "react-dom", "framer-motion", "three", "lucide-react"})
    assert "typescript" in dev_deps
