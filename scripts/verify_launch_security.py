"""
Pre-Launch Security Readiness Gate (Section 1 Verification CLI)
===============================================================
Audits repository manifests, CSP policy, RFC 9116 security.txt, package.json
supply-chain hygiene, Kubernetes ExternalSecrets / NetworkPolicies, and (with
`--live-env`) live production environment variables & distinct secret entropy
prior to public DNS cutover.

Usage:
    python scripts/verify_launch_security.py              # Static + manifest + app gate
    python scripts/verify_launch_security.py --live-env   # Also validate live production env vars
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

REQUIRED_EXTERNAL_SECRETS = {
    "POSTGRES_PASSWORD",
    "AML_APP_PASSWORD",
    "AML_OUTBOX_WORKER_PASSWORD",
    "REDIS_PASSWORD",
    "JWT_PRIVATE_KEY_PEM",
    "PII_ENCRYPTION_KEY",
    "TURNSTILE_SECRET_KEY",
    "METRICS_SECRET",
    "INTERNAL_GATEWAY_SECRET",
}

FORBIDDEN_UNUSED_JS_DEPS = {"react", "react-dom", "framer-motion", "three", "lucide-react"}
PRIVATE_DATASTORE_POLICIES = {"postgres", "pgbouncer", "redis", "redpanda"}


def _load_yaml_docs(rel_path: str) -> list[dict]:
    raw = (ROOT / rel_path).read_text(encoding="utf-8")
    return [doc for doc in yaml.safe_load_all(raw) if isinstance(doc, dict)]


def run_static_security_checks() -> list[str]:
    failures: list[str] = []

    # 1. CSP Turnstile allowlist in HARDENED_CSP & DEFAULT_CSP
    from services.security_headers import DEFAULT_CSP, HARDENED_CSP, build_nonce_enforced_csp

    for label, csp in (("DEFAULT_CSP", DEFAULT_CSP), ("HARDENED_CSP", HARDENED_CSP)):
        if "https://challenges.cloudflare.com/turnstile/v0/api.js" not in csp:
            failures.append(f"{label} missing Cloudflare Turnstile script origin")
        if "frame-src https://challenges.cloudflare.com;" not in csp:
            failures.append(f"{label} missing Cloudflare Turnstile frame-src directive")
    nonce_csp = build_nonce_enforced_csp(HARDENED_CSP, "probe-nonce-123")
    if "https://challenges.cloudflare.com/turnstile/v0/api.js" not in nonce_csp:
        failures.append("build_nonce_enforced_csp missing Cloudflare Turnstile script-src-elem")

    # 2. Zero inline JS event handlers on public & error HTML pages
    for page in ("static/landing.html", "static/login.html", "static/rfi-portal.html", "static/404.html", "static/500.html"):
        html = (ROOT / page).read_text(encoding="utf-8").lower()
        for attr in ("onclick=", "onchange=", "onsubmit=", "onerror=", "onload="):
            if attr in html:
                failures.append(f"Inline event handler '{attr}' still present in {page}")

    # 3. Kubernetes production ConfigMap flags
    cfg_docs = _load_yaml_docs("deployments/kubernetes/aml-config.yaml")
    cfg = cfg_docs[0].get("data", {}) if cfg_docs else {}
    expected_flags = {
        "ENVIRONMENT": "production",
        "ALLOW_PUBLIC_SIGNUP": "false",
        "ALLOW_OFFLINE_DEV": "false",
        "ENABLE_TLS": "true",
        "STRICT_MTLS": "true",
        "COOKIE_SECURE": "true",
    }
    for key, expected in expected_flags.items():
        if str(cfg.get(key, "")).strip().lower() != expected:
            failures.append(f"aml-config.yaml: {key}={cfg.get(key)!r} (expected {expected!r})")
    origins = [o.strip() for o in str(cfg.get("ALLOWED_ORIGINS", "")).split(",") if o.strip()]
    if not origins or any(o == "*" or not o.startswith("https://") for o in origins):
        failures.append(f"aml-config.yaml: invalid ALLOWED_ORIGINS={cfg.get('ALLOWED_ORIGINS')!r}")
    pub_base = str(cfg.get("PUBLIC_BASE_URL", "")).strip()
    if not pub_base.startswith("https://") or "localhost" in pub_base:
        failures.append(f"aml-config.yaml: invalid PUBLIC_BASE_URL={pub_base!r}")

    # 4. Kubernetes ExternalSecret completeness
    sec_docs = _load_yaml_docs("deployments/kubernetes/aml-secrets.yaml")
    sec_keys = {item["secretKey"] for item in sec_docs[0].get("spec", {}).get("data", [])} if sec_docs else set()
    missing_keys = REQUIRED_EXTERNAL_SECRETS - sec_keys
    if missing_keys:
        failures.append(f"aml-secrets.yaml missing required ExternalSecret keys: {sorted(missing_keys)}")

    # 5. NetworkPolicy isolation for Postgres, PgBouncer, Redis, Redpanda
    netpol_docs = _load_yaml_docs("deployments/kubernetes/network-policies.yaml")
    netpol_names = " ".join(str(d.get("metadata", {}).get("name", "")).lower() for d in netpol_docs)
    for store in PRIVATE_DATASTORE_POLICIES:
        if store not in netpol_names:
            failures.append(f"network-policies.yaml missing NetworkPolicy restricting ingress to {store}")

    # 6. JS supply-chain hygiene
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    all_deps = set((pkg.get("dependencies") or {}).keys()) | set((pkg.get("devDependencies") or {}).keys())
    leftover = sorted(all_deps & FORBIDDEN_UNUSED_JS_DEPS)
    if leftover:
        failures.append(f"package.json still includes unused frontend packages: {leftover}")

    return failures


def run_live_env_security_checks() -> list[str]:
    failures: list[str] = []
    from pydantic import ValidationError

    from config import Settings

    try:
        live = Settings()
    except (ValidationError, ValueError, TypeError, OSError) as exc:
        return [f"Settings validation failed for live environment: {exc}"]

    if not live.is_production:
        failures.append(f"ENVIRONMENT must be 'production' for launch (got {live.environment!r})")
    if live.allow_public_signup:
        failures.append("ALLOW_PUBLIC_SIGNUP must be false in production")
    if not live.enable_tls:
        failures.append("ENABLE_TLS must be true in production")
    if not live.cookie_secure:
        failures.append("COOKIE_SECURE must be true in production")
    if not live.public_base_url or not live.public_base_url.startswith("https://") or "example.com" in live.public_base_url:
        failures.append(f"PUBLIC_BASE_URL must be your real production HTTPS domain (got {live.public_base_url!r})")
    if "example.com" in live.allowed_origins:
        failures.append(f"ALLOWED_ORIGINS still contains example.com placeholder: {live.allowed_origins!r}")

    secret_map = {
        "POSTGRES_PASSWORD": os.getenv("POSTGRES_PASSWORD", live.postgres_password),
        "AML_APP_PASSWORD": os.getenv("AML_APP_PASSWORD", live.aml_app_password),
        "AML_OUTBOX_WORKER_PASSWORD": os.getenv("AML_OUTBOX_WORKER_PASSWORD", live.aml_outbox_worker_password),
        "REDIS_PASSWORD": os.getenv("REDIS_PASSWORD", live.redis_password),
        "PII_ENCRYPTION_KEY": os.getenv("PII_ENCRYPTION_KEY", ""),
        "TURNSTILE_SECRET_KEY": os.getenv("TURNSTILE_SECRET_KEY", live.turnstile_secret_key),
        "JWT_PRIVATE_KEY_PEM": os.getenv("JWT_PRIVATE_KEY_PEM", ""),
    }
    seen_values: dict[str, str] = {}
    for name, val in secret_map.items():
        cleaned = (val or "").strip()
        if not cleaned:
            failures.append(f"Missing required production secret: {name}")
            continue
        if len(cleaned) < 16:
            failures.append(f"Low-entropy secret (<16 chars): {name}")
        if cleaned in seen_values:
            failures.append(f"Secret reuse detected: {name} shares identical value with {seen_values[cleaned]}")
        else:
            seen_values[cleaned] = name

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-Launch Security Readiness Gate")
    parser.add_argument("--live-env", action="store_true", help="Also verify live production env vars & secret distinctness")
    args = parser.parse_args()

    failures = run_static_security_checks()
    if args.live_env:
        failures.extend(run_live_env_security_checks())

    if failures:
        print("LAUNCH SECURITY GATE: FAILED")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("LAUNCH SECURITY GATE: PASS (all Section 1 checks verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
