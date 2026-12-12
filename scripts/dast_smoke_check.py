#!/usr/bin/env python3
"""
AML Sentinel — Executable DAST Active Security Smoke Probe (Section 12)
=======================================================================
Validates live HTTP security posture against either:
  - A running server: `python scripts/dast_smoke_check.py --base-url http://127.0.0.1:8000`
  - In-process FastAPI ASGI (offline / pytest): `python scripts/dast_smoke_check.py --in-process`

Checks:
  1. Liveness endpoint + mandatory API security headers (CSP, XFO, nosniff, Referrer-Policy,
     Permissions-Policy, zero Server/X-Powered-By leakage).
  2. Strict authentication lockout on protected /api/v1/* endpoints (never 200 without creds).
  3. Untrusted CORS Origin rejection (never echoes attacker Origin or wildcard).
  4. Honeypot trap endpoints (/.env, /wp-login.php) return deceptive 404 with zero secret leakage.
  5. Active SQLi, path-traversal, and reflected XSS probes never trigger 500 or leak tracebacks.
  6. CSRF header enforcement on cookie-authenticated state-changing requests.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


async def run_dast_smoke_checks(client: httpx.AsyncClient) -> list[tuple[bool, str]]:
    """Run all active DAST HTTP probes using the supplied AsyncClient."""
    results: list[tuple[bool, str]] = []

    def record(ok: bool, msg: str) -> None:
        results.append((ok, msg))

    # 1. Liveness & mandatory API security headers
    live = await client.get("/health/live")
    hdrs = {k.lower(): v for k, v in live.headers.items()}
    csp = hdrs.get("content-security-policy", "")
    header_ok = (
        live.status_code == 200
        and "default-src 'none'" in csp
        and hdrs.get("x-content-type-options", "").lower() == "nosniff"
        and hdrs.get("x-frame-options", "").upper() == "DENY"
        and bool(hdrs.get("referrer-policy"))
        and bool(hdrs.get("permissions-policy"))
        and "server" not in hdrs
        and "x-powered-by" not in hdrs
    )
    record(
        header_ok,
        f"1. Security headers & banner suppression: status={live.status_code}, "
        f"xfo={hdrs.get('x-frame-options')}, nosniff={hdrs.get('x-content-type-options')}, "
        f"server_present={'server' in hdrs}",
    )

    # 2. Protected API endpoints must reject unauthenticated callers
    protected_paths = [
        "/api/v1/cases",
        "/api/v1/alerts",
        "/api/v1/audit/logs",
        "/api/v1/security/posture",
    ]
    unauth_statuses: dict[str, int] = {}
    for path in protected_paths:
        resp = await client.get(path)
        unauth_statuses[path] = resp.status_code
    unauth_ok = all(code in (401, 403, 404) for code in unauth_statuses.values())
    record(unauth_ok, f"2. Unauthenticated API lockout: {unauth_statuses}")

    # 3. Untrusted CORS origin must never be reflected or wildcarded
    evil_origin = "https://evil.attacker.invalid"
    cors_resp = await client.options(
        "/api/v1/cases",
        headers={
            "Origin": evil_origin,
            "Access-Control-Request-Method": "POST",
        },
    )
    acao = cors_resp.headers.get("access-control-allow-origin", "")
    cors_ok = acao not in (evil_origin, "*")
    record(cors_ok, f"3. CORS untrusted origin rejection: status={cors_resp.status_code}, ACAO={acao!r}")

    # 4. Honeypot endpoints return deceptive 404 without secret/config disclosure
    hp_env = await client.get("/.env")
    hp_wp = await client.get("/wp-login.php")
    leaked_tokens = ("POSTGRES_PASSWORD", "JWT_SECRET", "VAULT_TOKEN", "BEGIN PRIVATE KEY")
    hp_body = (hp_env.text + "\n" + hp_wp.text).upper()
    hp_ok = (
        hp_env.status_code == 404
        and hp_wp.status_code == 404
        and not any(tok in hp_body for tok in leaked_tokens)
    )
    record(
        hp_ok,
        f"4. Honeypot deception & zero secret disclosure: /.env={hp_env.status_code}, /wp-login.php={hp_wp.status_code}",
    )

    # 5. Active SQLi, path-traversal, and XSS probes must not 500 or leak tracebacks
    import secrets

    probe_invalid_secret = secrets.token_hex(8)
    probe_responses: list[tuple[str, httpx.Response]] = [
        ("sqli_path", await client.get("/api/v1/cases/'%20OR%20'1'='1")),
        ("traversal_path", await client.get("/api/v1/cases/..%2f..%2fetc%2fpasswd")),
        (
            "xss_login_body",
            await client.post(
                "/api/v1/auth/login",
                json={"username": "<script>alert(1)</script>", "password": probe_invalid_secret},
            ),
        ),
    ]
    probe_failures: list[str] = []
    for name, resp in probe_responses:
        body = resp.text
        ctype = resp.headers.get("content-type", "").lower()
        if resp.status_code >= 500:
            probe_failures.append(f"{name}:5xx({resp.status_code})")
        if "Traceback (most recent call last)" in body or "asyncpg." in body:
            probe_failures.append(f"{name}:traceback_leak")
        if "text/html" in ctype and "<script>alert(1)</script>" in body:
            probe_failures.append(f"{name}:reflected_html_xss")
    record(not probe_failures, f"5. Active SQLi/traversal/XSS probe resilience: failures={probe_failures}")

    # 6. CSRF enforcement on cookie-authenticated mutation & Login-CSRF cross-site Origin
    csrf_resp = await client.post(
        "/api/v1/cases",
        headers={"Cookie": "access_token=synthetic.cookie.token"},
        json={"title": "csrf-probe"},
    )
    login_csrf_resp = await client.post(
        "/api/v1/auth/login",
        headers={"Origin": evil_origin, "Sec-Fetch-Site": "cross-site"},
        json={"username": "probe", "password": probe_invalid_secret},
    )
    csrf_ok = csrf_resp.status_code == 403 and login_csrf_resp.status_code == 403
    record(
        csrf_ok,
        f"6. CSRF cookie-mutation & Login-CSRF protection: cookie={csrf_resp.status_code}, login_csrf={login_csrf_resp.status_code}",
    )

    return results


async def _run_cli(args: argparse.Namespace) -> int:
    if args.in_process:
        import os

        os.environ.setdefault("OTEL_TRACING_ENABLED", "false")
        from main import app

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            timeout=10.0,
            follow_redirects=False,
        ) as client:
            results = await run_dast_smoke_checks(client)
    else:
        async with httpx.AsyncClient(
            base_url=args.base_url.rstrip("/"),
            timeout=10.0,
            follow_redirects=False,
        ) as client:
            results = await run_dast_smoke_checks(client)

    print("=== AML Sentinel Section 12: Active DAST Smoke Probe ===")
    passed = 0
    for ok, msg in results:
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {msg}")
        if ok:
            passed += 1
    total = len(results)
    print(f"\n=== DAST Smoke Result: {passed}/{total} PASSED ===")
    return 0 if passed == total else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AML Sentinel Active DAST Smoke Probe")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--base-url", type=str, help="Live HTTP base URL (e.g. http://127.0.0.1:8000)")
    group.add_argument("--in-process", action="store_true", help="Run against in-process FastAPI ASGI app")
    ns: Any = parser.parse_args(argv)
    return asyncio.run(_run_cli(ns))


if __name__ == "__main__":
    raise SystemExit(main())
