# SRE-RB-048: CI/CD Supply-Chain Security & Release Governance

- **Document ID:** `SRE-RB-048`
- **Owner:** Platform SRE & Application Security Engineering
- **Scope:** SAST, DAST, Secret Scanning, Dependency Scanning, Container Scanning, SBOM Generation, Signed Artifacts (Cosign / SLSA), Branch Protection, Required Reviews, Protected Environments, and Four-Eyes Deployment Approvals
- **Last Verified:** 2026-12-07

---

## 1. Pipeline Control Map

| Control | Implementation | Blocking Gate |
| :--- | :--- | :--- |
| **SAST** | CodeQL (`.github/workflows/codeql.yml` — Python + JS/TS), Semgrep (`.semgrep/aml-security.yml` + OWASP Top 10), Bandit (full codebase SARIF), Ruff, `tsc --noEmit` | Fail on error / Medium+High Bandit / Semgrep error |
| **DAST** | `.github/workflows/dast.yml` (OWASP ZAP OpenAPI + Baseline using `.zap/rules.tsv`) + `scripts/dast_smoke_check.py` (CI + in-process ASGI) | Fail on High/Critical ZAP alert or failed smoke probe |
| **Secret Scanning** | Gitleaks (`.gitleaks.toml`), TruffleHog verified scanner, local `.pre-commit-config.yaml`, GitHub Secret Scanning + Push Protection (`github_governance.tf`) | Fail on any unallowlisted secret or verified credential |
| **Dependency Scanning** | `pip-audit` (`requirements.txt` & `requirements-dev.txt`), `npm audit --audit-level=high`, Trivy `fs` (`vuln,secret,license`), PR `actions/dependency-review-action`, `.github/dependabot.yml` (5 ecosystems), 100% 40-char Action SHA pinning | Fail on High/Critical CVE or denied copyleft license (`GPL`/`AGPL`/`LGPL`) |
| **Container Scanning** | Trivy SARIF on Slim, Distroless & Envoy images; Dockle CIS lint; runtime non-root/RO/shell-less smoke tests; daily CVE drift scan (`.github/workflows/security-scheduled.yml`) | Fail on fixable High/Critical CVE or Dockle FATAL |
| **SBOM Generation** | CycloneDX (`*.cdx.json`) & SPDX (`*.spdx.json`) for source repo and all 3 container images (`365d` retention) + OCI `cosign attest` + `actions/attest-sbom` | Fail on missing attestation or SBOM generation failure |
| **Signed Artifacts** | Keyless Sigstore OIDC `cosign sign` on all 3 immutable `@sha256:` digests, `actions/attest-build-provenance` (SLSA), signed `SHA256SUMS.sigstore.json`, pre-deploy `cosign verify` + `cosign verify-attestation`, K8s `ClusterImagePolicy` (`image-signature-policy.yaml`) | Fail-closed before staging & production rollout and at K8s admission |
| **Branch Protection** | `.github/rulesets/main-branch-protection.json` & `deployments/cicd/terraform/github_governance.tf` (active, zero admin bypass, signed commits, linear history, block force-push/deletion, strict status checks) | Enforced by GitHub Rulesets & audited by `scripts/audit_github_governance.py` |
| **Required Reviews** | `.github/CODEOWNERS`, `.github/pull_request_template.md`, `>= 2` approving reviews, dismiss stale reviews, four-eyes `require_last_push_approval`, conversation resolution | Enforced by GitHub Rulesets |
| **Protected Environments** | `.github/environments/environments-policy.yaml` & `github_governance.tf` (`development`, `staging`, `production` with isolated secrets and branch/tag deployment policies) | Production restricted strictly to `main`, `master`, and signed `v*` tags |
| **Deployment Approvals** | Four-eyes `production` approvals (`min_reviewers: 2`, `prevent_self_review: true`), `5m` soak wait timer, `scripts/verify_deploy_gate.py` SLO `DEPLOYMENT_FREEZE` gate, auto-rollback on failed rollout | Fail-closed pre-deploy gate + automatic `kubectl rollout undo` |

---

## 2. Applying GitHub Governance IaC

### Option A: Terraform (Recommended for Production Organizations)
```bash
terraform -chdir=deployments/cicd/terraform init
terraform -chdir=deployments/cicd/terraform plan \
  -var="github_owner=Darl1ng-r" \
  -var="min_approving_review_count=2"
terraform -chdir=deployments/cicd/terraform apply
```

### Option B: GitHub CLI Ruleset Import + Read-Only Drift Audit
```bash
# Import main/master branch protection ruleset directly
gh api --method POST repos/Darl1ng-r/aml_system/rulesets \
  --input .github/rulesets/main-branch-protection.json

# Audit offline + remote drift without mutating state
.venv/bin/python scripts/audit_github_governance.py --live --repo Darl1ng-r/aml_system
```

---

## 3. Verifying Signed Release Artifacts Offline / Pre-Deploy

```bash
IMAGE_URI="ghcr.io/darl1ng-r/aml_system@sha256:<64-hex-digest>"
IDENTITY_RE="^https://github.com/Darl1ng-r/aml_system/.github/workflows/ci.yml@refs/heads/(main|master)$"

# 1. Verify keyless Sigstore Cosign image signature
cosign verify "${IMAGE_URI}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "${IDENTITY_RE}"

# 2. Verify signed CycloneDX SBOM attestation
cosign verify-attestation --type cyclonedx "${IMAGE_URI}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "${IDENTITY_RE}" | jq -r '.payload | @base64d | fromjson'

# 3. Verify signed release SHA256SUMS bundle
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "${IDENTITY_RE}" \
  SHA256SUMS
```

---

## 4. Incident Procedures

### 4.1 Secret Leak Detected (Gitleaks / TruffleHog / Push Protection)
1. **Assume immediate compromise** — rotate the leaked credential within **15 minutes** (follow `SRE-RB-045` and `scripts/rotate_secrets.py`).
2. Revoke exposed API keys (`aml_live_*`) or Vault tokens (`vault token revoke`) and inspect WORM `audit_log` for unauthorized access during the exposure window.
3. Scrub the secret from git history (`git filter-repo`) only **after** rotation is complete and force-push only via documented incident approval.

### 4.2 SLO Error-Budget `DEPLOYMENT_FREEZE` Override (Four-Eyes Break-Glass)
Production deployments automatically halt when `/api/v1/health/slo` reports `DEPLOYMENT_FREEZE`. Only P0 security or availability fixes may override a freeze:
1. Open an approved emergency change ticket (`CHG-YYYY-NNNN` or `SEC-YYYY-NNNN`) signed off by **both** an on-call Platform SRE and a Security/Compliance Officer.
2. Execute the pre-deploy gate with explicit break-glass traceability:
   ```bash
   python3 scripts/verify_deploy_gate.py \
     --environment production \
     --image-uri "${IMAGE_URI}" \
     --git-ref "refs/heads/main" \
     --actor "${GITHUB_ACTOR}" \
     --slo-url "${PROD_SLO_HEALTH_URL}" \
     --break-glass-ticket "SEC-2026-0101"
   ```
3. Archive the emitted JSON audit record in the incident ticket.

### 4.3 Emergency Production Rollback
If post-deploy checks fail, `ci.yml` triggers automatic rollback across `aml-fastapi-app`, `aml-outbox-relay`, `aml-scoring-worker`, and `aml-job-worker`. For manual rollback:
```bash
for dep in aml-fastapi-app aml-outbox-relay aml-scoring-worker aml-job-worker; do
  kubectl rollout undo "deployment/${dep}" -n aml-system
  kubectl rollout status "deployment/${dep}" -n aml-system --timeout=180s
done
```
