# SRE-RB-045 — Defense-in-Depth Security Operations & Incident Response

- **Owner:** Security Operations (SecOps) & Platform SRE
- **Last Verified:** 2026-12-06
- **Covers All 18 Section 9 Controls:** CSP (+ violation reporting), HSTS, X-Frame-Options, Referrer-Policy, Secure Headers, Outbound SPKI Certificate Pinning, Secret Rotation, Key Rotation, KMS Envelope Encryption (`enc:v3:`), HashiCorp Vault (K8s JWT + Transit), Malware Scanning, ClamAV Upload Virus Scanning, Ransomware Protection, DDoS Protection, Bot Detection, IP Reputation, Geo-Blocking, and Honeypots.

---

## 1. Honeypot & Canary Token Response {#honeypot-and-canary-response}

Triggered immediately (`for: 0m`) by `AMLHoneypotTriggered` (`aml_honeypot_hits_total`):
- **HTTP Trap Paths:** `/.env`, `/.git/config`, `/wp-login.php`, `/wp-admin/*`, `/phpmyadmin`, `/actuator/env`, `/actuator/heapdump`, `/api/v1/admin/debug-dump`. Responds with a silent deceptive `404` and applies `+100` threat penalty → auto-ban (`HONEYPOT_AUTO_BAN_SECONDS=3600`).
- **Trusted-Proxy Safety Invariant:** `is_ip_bannable()` in `services/threat_protection.py` **ALWAYS** targets the resolved end-client IP from `TrustedProxyMiddleware` and refuses to ban any trusted proxy/CDN/ingress CIDR (`TRUSTED_PROXY_CIDRS`), unspecified sentinel (`0.0.0.0`), allowlisted IP (`IP_ALLOWLIST_CIDRS`), or loopback (`127.0.0.1` / `::1` unless `THREAT_AUTOBAN_LOOPBACK=true`).
- **Canary API Keys (`aml_canary_*`):** If triggered, treat as active credential/repo leak; trace source IP, revoke adjacent secrets, and open a SEV-1 incident.
- **Admin Blocklist API:**
  ```bash
  curl -H "Authorization: Bearer $ADMIN_TOKEN" https://<api>/api/v1/security/ip-blocklist
  curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" -H "X-CSRF-Protection: 1" https://<api>/api/v1/security/ip-blocklist/<ip>
  ```

---

## 2. Malware & Virus Upload Response {#malware-upload-response}

Triggered by `AMLMalwareUploadDetected` (`aml_malware_scans_total{outcome="blocked"}`):
1. Layered defense inspects every Case Evidence and public RFI upload before storage:
   - Static pre-AV gate (`services/malware_scanner.py`): EICAR, executable magic headers (`MZ`/PE, ELF, Mach-O, LNK, OLE2, `#!/`), HTML/PHP/JSP/SVG polyglots, strict magic-byte ↔ MIME verification (supporting headerless UTF-8 `.txt`, `.csv`, and `.json`), ZIP/OOXML bomb ratio (`<= 100:1`, `<= 100 MiB`, `<= 2000` entries), zip-slip, VBA macros, ransomware extensions, and active PDF JS/Launch markers.
   - ClamAV daemon (`aml-clamav-service:3310`, `deployments/kubernetes/clamav.yaml`) via TCP `zINSTREAM` (fails closed in production/staging if disabled or unreachable).
2. Inspect the `SECURITY_ALERT` row in `audit_log` (`MALWARE_UPLOAD_BLOCKED` / `MALWARE_BLOCKED_RFI_UPLOAD`).
3. If submitted by an external RFI token, revoke the RFI link and notify the assigned MLRO; if submitted by an internal account, force session revocation and inspect endpoint security.

---

## 3. Ransomware Containment & Immutable Recovery {#ransomware-containment}

Triggered by `AMLRansomwareAnomalyDetected` (`aml_ransomware_anomaly_total`):
1. `services/ransomware_guard.py` automatically throttles actors exceeding `10` evidence deletions within `5m` (`HTTP 429` containment).
2. Immediately revoke the actor's active sessions/refresh token family (`POST /api/v1/auth/logout-all` or admin disable user).
3. Verify immutable backup isolation per `deployments/security/ransomware-protection-policy.yaml`:
   - PostgreSQL PITR backups write to **isolated `BACKUP_S3_BUCKET`** (`aml-pitr-backups-worm-prod`) with dedicated write-only credentials (`BACKUP_S3_ACCESS_KEY` / `BACKUP_S3_SECRET_KEY`) and **S3 Object Lock `COMPLIANCE` mode** (`35d` PITR, `1825d` `audit_log` archives).
   - Verify all `36` `SQLSTATE 42501` WORM triggers on `audit_log` remain active using `.venv/bin/python scripts/dr_failover_drill.py`.

---

## 4. Outbound TLS SPKI Certificate Pin Rotation {#certificate-pin-rotation}

Triggered by `AMLCertPinMismatch` (`aml_cert_pin_failures_total`):
1. Always maintain **at least 2 pins per host** (`[primary_pin, backup_pin]`) inside `OUTBOUND_CERT_PINS_JSON` to prevent rotation outages.
2. Compute a new SPKI SHA-256 pin before a vendor rotates certificates:
   ```bash
   .venv/bin/python scripts/rotate_secrets.py --compute-spki-pin /path/to/new_cert.pem
   ```
3. During an emergency confirmed vendor cert change (after out-of-band fingerprint verification), temporarily set `OUTBOUND_CERT_PIN_MODE=report_only` while deploying the updated pinset, then restore `enforce`.

---

## 5. CSP Violation Triage {#csp-violation-triage}

Triggered by `AMLCSPViolationSpike` (`aml_csp_violations_total`):
1. Query Loki for `logger="aml.security_router"` and `csp_report.violated_directive`.
2. Distinguish browser extensions from genuine XSS injection attempts or missing `nonce` attributes on newly added templates.
3. Verify `GET /` and `/login` emit unique per-request `script-src-elem 'nonce-...'` headers and `Reporting-Endpoints: csp-endpoint="/api/v1/security/csp-report"`.

---

## 6. Vault, KMS & Zero-Downtime Secret / Key Rotation {#vault-and-kms-rotation}

- **RS256-3072 JWT Rotation:** Monthly CronJob `aml-secret-rotation-cron` retains `previous_public_keys` in JWKS and performs rolling restarts of **both** `aml-fastapi-app` and `aml-iam-service`.
- **Prometheus Scrape Secret Rotation:** Quarterly CronJob `aml-symmetric-secret-rotation-cron` populates `METRICS_SECRET_PREVIOUS` for dual-token zero-downtime rollover.
- **PII Key Re-Encryption & `enc:v3:` KMS Envelope Upgrade:**
  ```bash
  # Dry-run inspection (safe default — zero DB writes)
  .venv/bin/python scripts/rotate_pii_encryption_key.py --batch-size 200

  # Execute re-encryption under active key (or add --target-envelope for enc:v3:)
  .venv/bin/python scripts/rotate_pii_encryption_key.py --execute --batch-size 200 --target-envelope
  ```
- **Pre-Launch Security Defense Gate:**
  ```bash
  .venv/bin/python scripts/verify_launch_security_defense.py
  ```
