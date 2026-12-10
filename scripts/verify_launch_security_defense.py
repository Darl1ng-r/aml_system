#!/usr/bin/env python3
"""
Pre-Launch Defense-in-Depth Security Gate (Section 9 — All 18 Controls)
=======================================================================
Validates static manifests, runtime contracts, cryptographic controls, upload
malware scanning, isolated WORM backup posture, edge WAF/Terraform/Ingress
parity, trusted-proxy safety, and honeypot/IP-reputation readiness.

Exit code 0 = all checks passed. Exit code 1 = one or more checks failed.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_CHECKS: list[tuple[bool, str]] = []


def record(passed: bool, message: str) -> None:
    _CHECKS.append((passed, message))
    tag = "PASS" if passed else "FAIL"
    print(f"[{tag}] {message}")


def _load_yaml_docs(rel_path: str) -> list[dict]:
    p = ROOT / rel_path
    if not p.exists():
        return []
    return [d for d in yaml.safe_load_all(p.read_text(encoding="utf-8")) if isinstance(d, dict)]


def main() -> int:
    print("=== AML Sentinel Section 9: Defense-in-Depth Security Launch Gate ===")

    # 1-5. Security Headers, CSP Reporting, HSTS, X-Frame-Options, Referrer Policy
    sec_hdr = importlib.import_module("services.security_headers")
    hdr_src = (ROOT / "services" / "security_headers.py").read_text(encoding="utf-8")
    record(
        "report-uri /api/v1/security/csp-report" in sec_hdr.API_CSP
        and "report-to csp-endpoint" in sec_hdr.HARDENED_CSP
        and "Reporting-Endpoints" in hdr_src,
        "CSP headers include report-uri / report-to and Reporting-Endpoints",
    )
    record(
        "X-Frame-Options" in hdr_src
        and "DENY" in hdr_src
        and "Strict-Transport-Security" in hdr_src
        and "X-Permitted-Cross-Domain-Policies" in hdr_src
        and "X-DNS-Prefetch-Control" in hdr_src
        and "Origin-Agent-Cluster" in hdr_src
        and "Cross-Origin-Embedder-Policy" in hdr_src
        and "/api/v1/auth/password-reset" in hdr_src,
        "HSTS, X-Frame-Options: DENY, expanded Referrer-Policy: no-referrer & extra secure headers enforced",
    )

    csrf_mod = importlib.import_module("services.csrf")
    record(
        "/api/v1/security/csp-report" in csrf_mod.CSRFProtectionMiddleware.TELEMETRY_EXEMPT_PATHS,
        "POST /api/v1/security/csp-report exempted safely in CSRFProtectionMiddleware",
    )

    # 6. Outbound Certificate Pinning
    pin_mod = importlib.import_module("services.cert_pinning")
    hc_src = (ROOT / "services" / "http_client.py").read_text(encoding="utf-8")
    record(
        callable(getattr(pin_mod, "compute_spki_pin_from_der", None))
        and callable(getattr(pin_mod, "verify_spki_pin", None))
        and "verify_tls_peer_pin_for_url" in hc_src,
        "Outbound TLS SPKI SHA-256 certificate pinning wired into services/http_client.py",
    )

    # 7. Secret Rotation (RS256-3072 + IAM rollout + quarterly symmetric + METRICS_SECRET_PREVIOUS)
    rot_src = (ROOT / "deployments" / "kubernetes" / "secret-rotation-job.yaml").read_text(encoding="utf-8")
    rot_cli = (ROOT / "scripts" / "rotate_secrets.py").read_text(encoding="utf-8")
    prom_src = (ROOT / "observability" / "prometheus.py").read_text(encoding="utf-8")
    record(
        "aml-iam-service" in rot_src
        and "3072" in rot_src
        and "aml-symmetric-secret-rotation-cron" in rot_src
        and "--rotate-symmetric" in rot_cli
        and "--compute-spki-pin" in rot_cli
        and "METRICS_SECRET_PREVIOUS" in prom_src,
        "Secret rotation rolls API + IAM (RS256-3072), rotates symmetric/Transit keys & supports dual METRICS_SECRET",
    )

    # 8. Key Rotation (PII re-encryption CLI + dual blind-index candidates)
    enc_mod = importlib.import_module("services.encryption")
    reenc_path = ROOT / "scripts" / "rotate_pii_encryption_key.py"
    record(
        reenc_path.exists()
        and callable(getattr(enc_mod, "compute_blind_index_candidates", None))
        and callable(getattr(enc_mod, "needs_reencryption", None)),
        "Key rotation provides compute_blind_index_candidates() and scripts/rotate_pii_encryption_key.py",
    )

    # 9. KMS Envelope Encryption (`enc:v3:`)
    kms_mod = importlib.import_module("services.kms")
    record(
        all(hasattr(kms_mod, cls) for cls in ("LocalHKDFKMSProvider", "VaultTransitKMSProvider", "AWSKMSProvider"))
        and callable(getattr(enc_mod, "encrypt_pii_envelope", None))
        and callable(getattr(enc_mod, "decrypt_pii_envelope", None)),
        "Pluggable KMS envelope encryption (LocalHKDF / VaultTransit / AWSKMS -> enc:v3:) implemented",
    )

    # 10. Vault Hardening (K8s JWT auth, Transit API, 13-path ExternalSecret parity, policy)
    vc_mod = importlib.import_module("services.vault_client")
    vl_mod = importlib.import_module("services.vault_loader")
    sec_docs = _load_yaml_docs("deployments/kubernetes/aml-secrets.yaml")
    eso_paths = {item["remoteRef"]["key"] for item in sec_docs[0].get("spec", {}).get("data", [])}
    missing_vault_paths = sorted(eso_paths - set(vl_mod.VAULT_SECRET_PATHS))
    hcl_text = (ROOT / "scripts" / "vault_policy.hcl").read_text(encoding="utf-8")
    record(
        not missing_vault_paths
        and hasattr(vc_mod.VaultClient, "authenticate_kubernetes")
        and hasattr(vc_mod.VaultClient, "transit_generate_data_key")
        and hasattr(vc_mod.VaultClient, "transit_rotate_key")
        and "transit/datakey/plaintext/aml-pii" in hcl_text,
        f"Vault K8s JWT auth, Transit engine, HCL policy & VAULT_SECRET_PATHS parity verified (missing: {missing_vault_paths})",
    )

    # 11-12. Malware Scanning & ClamAV Upload Virus Scanning
    mal_mod = importlib.import_module("services.malware_scanner")
    clam_docs = _load_yaml_docs("deployments/kubernetes/clamav.yaml")
    cfg_docs = _load_yaml_docs("deployments/kubernetes/aml-config.yaml")
    cfg = cfg_docs[0].get("data", {}) if cfg_docs else {}
    kustom = (ROOT / "deployments" / "kubernetes" / "overlays" / "prod" / "kustomization.yaml").read_text(encoding="utf-8")
    clam_kinds = {d.get("kind") for d in clam_docs}
    record(
        callable(getattr(mal_mod, "inspect_upload_payload", None))
        and {"Deployment", "Service", "PodDisruptionBudget", "NetworkPolicy"}.issubset(clam_kinds)
        and str(cfg.get("CLAMAV_ENABLED", "")).lower() == "true"
        and "clamav.yaml" in kustom,
        "Layered malware scanner, ClamAV K8s stack (Deployment/Svc/PDB/NetPol) & prod CLAMAV_ENABLED=true verified",
    )
    # Guardrail 2 quick smoke: .txt, .csv, .json accepted with strict_magic_bytes=True
    txt_ok, _ = mal_mod.inspect_upload_payload(b"MZN compliance note", filename="note.txt", content_type="text/plain", strict_magic_bytes=True)
    csv_ok, _ = mal_mod.inspect_upload_payload(b"id,amount\n1,100.00\n", filename="tx.csv", content_type="text/csv", strict_magic_bytes=True)
    json_ok, _ = mal_mod.inspect_upload_payload(b'{"case": "C-1"}', filename="meta.json", content_type="application/json", strict_magic_bytes=True)
    record(
        txt_ok and csv_ok and json_ok,
        "Guardrail 2: headerless .txt, .csv, and .json uploads pass under strict_magic_bytes=True",
    )

    # 13. Ransomware Protection & Isolated Immutable Backups
    rw_mod = importlib.import_module("services.ransomware_guard")
    rw_policy = _load_yaml_docs("deployments/security/ransomware-protection-policy.yaml")
    pitr_text = (ROOT / "deployments" / "kubernetes" / "pitr-backup-cronjob.yaml").read_text(encoding="utf-8")
    record(
        callable(getattr(rw_mod, "check_and_record_evidence_deletion", None))
        and bool(rw_policy)
        and "BACKUP_S3_BUCKET" in pitr_text
        and "BACKUP_S3_ACCESS_KEY" in pitr_text
        and "--object-lock-mode COMPLIANCE" in pitr_text
        and "EVIDENCE_S3_BUCKET" not in pitr_text,
        "Ransomware tripwire, 3-2-1-1-0 policy & isolated Object Lock COMPLIANCE PITR backup bucket verified",
    )

    # 14-17. DDoS, Bot Detection, IP Reputation, Geo Blocking
    edge_doc = _load_yaml_docs("deployments/edge/cloudflare-edge-policy.yaml")[0]
    waf_tf = (ROOT / "deployments" / "edge" / "terraform" / "waf.tf").read_text(encoding="utf-8")
    ing_text = (ROOT / "deployments" / "kubernetes" / "ingress-tls.yaml").read_text(encoding="utf-8")
    record(
        "ddos_protection" in edge_doc.get("spec", {})
        and "geo_blocking" in edge_doc.get("spec", {})
        and "ip_reputation" in edge_doc.get("spec", {})
        and 'phase       = "ddos_l7"' in waf_tf
        and "requests_per_period = 1200" in waf_tf
        and "ip.geoip.country" in waf_tf
        and "cf.threat_score" in waf_tf
        and "cf.bot_management.score" in waf_tf
        and "client-header-timeout" in ing_text
        and "client-body-timeout" in ing_text,
        "Edge policy, Terraform WAF (L7 DDoS, geo, IP rep, bot score, 1200/60s) & Ingress slowloris timeouts verified",
    )

    ts_src = (ROOT / "services" / "turnstile.py").read_text(encoding="utf-8")
    record(
        "expected_hostname" in ts_src and "_mark_token_used_if_fresh" in ts_src,
        "Turnstile verifier validates hostname/action and blocks single-use token replays",
    )

    # 18. Honeypots, Canary Keys & Guardrail 1 (Never Ban Trusted Proxy IP)
    tp_mod = importlib.import_module("services.threat_protection")
    ak_src = (ROOT / "services" / "api_keys.py").read_text(encoding="utf-8")
    proxy_ok, proxy_reason = tp_mod.is_ip_bannable("10.244.0.15", peer_ip="10.244.0.15", proxy_trusted=True)
    remote_ok, _ = tp_mod.is_ip_bannable("198.51.100.42", peer_ip="10.244.0.15", proxy_trusted=True)
    record(
        not proxy_ok
        and remote_ok
        and len(tp_mod.HONEYPOT_EXACT_PATHS) >= 15
        and "aml_canary_" in ak_src,
        f"Honeypots, canary API key trap & Guardrail 1 (trusted proxy refused: {proxy_reason}, remote client allowed)",
    )

    # Pure-ASGI registration on Core API & IAM + Security router routes
    from starlette.middleware.base import BaseHTTPMiddleware

    from main import app as main_app

    iam_app = importlib.import_module("services.iam.app").iam_app
    main_mw_names = [m.cls.__name__ for m in main_app.user_middleware]
    iam_mw_names = [m.cls.__name__ for m in iam_app.user_middleware]
    no_base_mw = not any(issubclass(m.cls, BaseHTTPMiddleware) for m in main_app.user_middleware + iam_app.user_middleware)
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

    main_paths = _collect_paths(main_app.routes)
    record(
        no_base_mw
        and "EdgeThreatProtectionMiddleware" in main_mw_names
        and "EdgeThreatProtectionMiddleware" in iam_mw_names
        and {"/api/v1/security/csp-report", "/api/v1/security/posture", "/api/v1/security/ip-blocklist"}.issubset(main_paths),
        "Pure-ASGI EdgeThreatProtectionMiddleware wired on Core API & IAM + /api/v1/security/* routes active",
    )

    # Alerts & SRE-RB-045 Runbook
    slo_text = (ROOT / "deployments" / "monitoring" / "prometheus-slo-rules.yaml").read_text(encoding="utf-8")
    rb_exists = (ROOT / "docs" / "runbooks" / "SRE-RB-045-defense-in-depth-security.md").exists()
    req_alerts = (
        "AMLHoneypotTriggered",
        "AMLMalwareUploadDetected",
        "AMLRansomwareAnomalyDetected",
        "AMLCertPinMismatch",
        "AMLCSPViolationSpike",
        "AMLVaultRenewalStale",
    )
    record(
        rb_exists and all(a in slo_text for a in req_alerts),
        "All 6 Section 9 Prometheus security alerts & SRE-RB-045 runbook present",
    )

    passed = sum(1 for ok, _ in _CHECKS if ok)
    total = len(_CHECKS)
    print(f"\n=== Defense-in-Depth Security Gate Result: {passed}/{total} PASSED ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
