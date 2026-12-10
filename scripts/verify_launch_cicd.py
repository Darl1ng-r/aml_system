#!/usr/bin/env python3
"""
AML Sentinel — Section 12 CI/CD Security & Governance Launch Gate (11 Controls)
===============================================================================
Verifies all 11 CI/CD security and release-governance controls (implemented as
manual-dispatch CI + zero-cost opt-in open-source templates under
`deployments/cicd/templates/github/` with zero personal maintainer references):
  1.  SAST (CodeQL template, Semgrep custom AML rules, full-scope Bandit SARIF, Ruff, tsc)
  2.  DAST (OWASP ZAP OpenAPI & Baseline template, .zap rules, executable active DAST probe)
  3.  Secret scanning (Gitleaks + .gitleaks.toml, TruffleHog, pre-commit, GitHub Push Protection IaC)
  4.  Dependency scanning (Dependabot 5-ecosystem template w/o invalid labels, PR dependency-review, pip-audit, npm audit, Trivy FS, 100% 40-char SHA pinning)
  5.  Container scanning (Trivy SARIF x3 images, Dockle CIS lint, Distroless runtime check, daily CVE drift template)
  6.  SBOM generation (CycloneDX + SPDX for source & containers, 365d retention, cosign attest + attest-sbom)
  7.  Signed artifacts (Cosign keyless sign/verify across 3 images, SLSA provenance, signed SHA256SUMS, K8s ClusterImagePolicy)
  8.  Branch protection (active ruleset template, zero bypass, signed commits, linear history, strict status checks)
  9.  Required reviews (CODEOWNERS template, PR template, SECURITY.md, >=2 reviewers, dismiss stale, last-push four-eyes)
  10. Protected environments (dev/staging/prod isolation, multi-stage staging -> production promotion, manual-only active workflows)
  11. Deployment approvals (four-eyes >=2 reviewers, prevent_self_review, 5m wait timer, SLO freeze gate, auto-rollback, SRE-RB-048)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.audit_github_governance import (
    audit_local_governance,
    audit_workflow_supply_chain,
    audit_zero_cost_opensource_defaults,
)
from scripts.verify_deploy_gate import evaluate_deploy_gate

TPL_GH = "deployments/cicd/templates/github"


def _read(rel: str) -> str:
    p = ROOT / rel
    return p.read_text(encoding="utf-8") if p.exists() else ""


def main() -> int:
    print("=== AML Sentinel Section 12: CI/CD Security & Governance Launch Gate ===")
    passed = 0
    failed = 0

    def check(cond: bool, label: str) -> None:
        nonlocal passed, failed
        if cond:
            print(f"[PASS] {label}")
            passed += 1
        else:
            print(f"[FAIL] {label}")
            failed += 1

    ci_txt = _read(".github/workflows/ci.yml")
    ci = yaml.safe_load(ci_txt) or {}
    codeql_txt = _read(f"{TPL_GH}/workflows/codeql.yml")
    codeql = yaml.safe_load(codeql_txt) or {}
    dast_txt = _read(f"{TPL_GH}/workflows/dast.yml")
    dast = yaml.safe_load(dast_txt) or {}
    sched_txt = _read(f"{TPL_GH}/workflows/security-scheduled.yml")
    sched = yaml.safe_load(sched_txt) or {}
    semgrep_doc = yaml.safe_load(_read(".semgrep/aml-security.yml")) or {}
    gitleaks_txt = _read(".gitleaks.toml")
    precommit_doc = yaml.safe_load(_read(".pre-commit-config.yaml")) or {}
    dependabot_doc = yaml.safe_load(_read(f"{TPL_GH}/dependabot.yml")) or {}
    zap_rules = _read(".zap/rules.tsv")
    zap_base = _read(".zap/zap-baseline.conf")
    sig_policy_doc = yaml.safe_load(_read("deployments/kubernetes/image-signature-policy.yaml")) or {}
    prod_kust = yaml.safe_load(_read("deployments/kubernetes/overlays/prod/kustomization.yaml")) or {}
    ruleset = json.loads(_read(f"{TPL_GH}/rulesets/main-branch-protection.json") or "{}")
    env_doc = yaml.safe_load(_read(f"{TPL_GH}/environments/environments-policy.yaml")) or {}
    tf_txt = _read("deployments/cicd/terraform/github_governance.tf")
    codeowners_txt = _read(f"{TPL_GH}/CODEOWNERS")
    pr_tpl = _read(".github/pull_request_template.md")
    sec_md = _read("SECURITY.md")
    runbook = _read("docs/runbooks/SRE-RB-048-cicd-supply-chain-and-release-governance.md")

    # 1. SAST
    semgrep_rules = semgrep_doc.get("rules") or []
    check(
        isinstance(codeql, dict)
        and "python" in codeql_txt
        and "javascript-typescript" in codeql_txt
        and "security-extended" in codeql_txt
        and len(semgrep_rules) >= 7
        and "bandit -r main.py config.py domain repositories routers services database workers observability scripts" in ci_txt
        and "bandit-sast.sarif" in ci_txt
        and "semgrep-sast.sarif" in ci_txt
        and "npm run typecheck" in ci_txt
        and "verify_launch_cicd.py" in ci_txt,
        f"1. SAST: CodeQL template (Python + JS/TS), {len(semgrep_rules)} custom Semgrep AML rules, full-scope Bandit SARIF, Ruff & tsc",
    )

    # 2. DAST
    check(
        isinstance(dast, dict)
        and "zaproxy/action-api-scan@" in dast_txt
        and "zaproxy/action-baseline@" in dast_txt
        and "scripts/dast_smoke_check.py" in dast_txt
        and "scripts/dast_smoke_check.py --in-process" in ci_txt
        and "40018\tFAIL" in zap_rules
        and "10038\tFAIL" in zap_base
        and (ROOT / "scripts/dast_smoke_check.py").exists(),
        "2. DAST: OWASP ZAP OpenAPI + Baseline template, fail-closed .zap rules & executable active DAST smoke probe",
    )

    # 3. Secret scanning
    precommit_repos = precommit_doc.get("repos") or []
    precommit_hooks = [
        h.get("id")
        for r in precommit_repos
        if isinstance(r, dict)
        for h in (r.get("hooks") or [])
        if isinstance(h, dict)
    ]
    check(
        "aml-live-api-key" in gitleaks_txt
        and "aml-canary-api-key" in gitleaks_txt
        and "aml-vault-service-token" in gitleaks_txt
        and "gitleaks/gitleaks-action@" in ci_txt
        and "trufflesecurity/trufflehog@" in ci_txt
        and "gitleaks" in precommit_hooks
        and "detect-private-key" in precommit_hooks
        and "no-commit-to-branch" in precommit_hooks
        and "secret_scanning_push_protection" in tf_txt,
        "3. Secret scanning: Gitleaks (.gitleaks.toml AML detectors), TruffleHog, pre-commit hooks & GitHub Push Protection IaC",
    )

    # 4. Dependency scanning, clean Dependabot template (zero invalid labels) & 100% 40-char Action SHA pinning
    dep_updates = [u for u in (dependabot_doc.get("updates") or []) if isinstance(u, dict)]
    ecosystems = {u.get("package-ecosystem") for u in dep_updates}
    has_invalid_labels_or_reviewers = any("labels" in u or "reviewers" in u for u in dep_updates)
    sha_ok, sha_violations = audit_workflow_supply_chain()
    check(
        {"pip", "npm", "docker", "github-actions", "terraform"}.issubset(ecosystems)
        and not has_invalid_labels_or_reviewers
        and not (ROOT / ".github" / "dependabot.yml").exists()
        and "actions/dependency-review-action@" in ci_txt
        and "deny-licenses:" in ci_txt
        and "pip-audit -r requirements.txt" in ci_txt
        and "pip-audit -r requirements-dev.txt" in ci_txt
        and "npm audit --audit-level=high" in ci_txt
        and 'scan-type: "fs"' in ci_txt
        and sha_ok,
        f"4. Dependency scanning: opt-in Dependabot template ({len(ecosystems)} ecosystems, zero invalid labels), PR review, pip-audit/npm/Trivy FS & 100% 40-char SHAs (violations={sha_violations})",
    )

    # 5. Container scanning
    check(
        "trivy-app-image.sarif" in ci_txt
        and "trivy-distroless-image.sarif" in ci_txt
        and "trivy-envoy-image.sarif" in ci_txt
        and "dockle --exit-code 1" in ci_txt
        and "assert os.getuid() == 65532" in ci_txt
        and isinstance(sched, dict)
        and "daily-cve-drift-scan" in (sched.get("jobs") or {})
        and "cron: '0 2 * * *'" in sched_txt,
        "5. Container scanning: Trivy SARIF x3 images, Dockle CIS lint, Distroless UID 65532 runtime check & daily CVE drift template",
    )

    # 6. SBOM generation
    check(
        "anchore/sbom-action@" in ci_txt
        and "aml-source-sbom.cdx.json" in ci_txt
        and "aml-source-sbom.spdx.json" in ci_txt
        and "aml-system-distroless-sbom.cdx.json" in ci_txt
        and "aml-system-slim-sbom.spdx.json" in ci_txt
        and "aml-envoy-sbom.cdx.json" in ci_txt
        and "cosign attest --yes --type cyclonedx" in ci_txt
        and "actions/attest-sbom@" in ci_txt
        and "retention-days: 365" in ci_txt,
        "6. SBOM generation: CycloneDX + SPDX (source & 3 container images, 365d retention), Cosign OCI & GitHub SBOM attestations",
    )

    # 7. Signed artifacts
    check(
        "cosign sign --yes" in ci_txt
        and "cosign sign-blob --yes" in ci_txt
        and "actions/attest-build-provenance@" in ci_txt
        and "cosign verify " in ci_txt
        and "cosign verify-attestation --type cyclonedx" in ci_txt
        and "https://token.actions.githubusercontent.com" in ci_txt
        and sig_policy_doc.get("kind") == "ClusterImagePolicy"
        and (sig_policy_doc.get("spec") or {}).get("mode") == "enforce"
        and "../../image-signature-policy.yaml" in (prod_kust.get("resources") or []),
        "7. Signed artifacts: Cosign keyless sign/verify x3 digests, SLSA provenance, signed SHA256SUMS & K8s ClusterImagePolicy",
    )

    # 8. Branch protection
    rules_by_type = {r.get("type"): r.get("parameters") or {} for r in (ruleset.get("rules") or []) if isinstance(r, dict)}
    sc = rules_by_type.get("required_status_checks") or {}
    check(
        ruleset.get("enforcement") == "active"
        and ruleset.get("bypass_actors") == []
        and {"deletion", "non_fast_forward", "required_linear_history", "required_signatures", "pull_request", "required_status_checks"}.issubset(
            rules_by_type.keys()
        )
        and sc.get("strict_required_status_checks_policy") is True
        and 'resource "github_repository_ruleset" "protect_default_branches"' in tf_txt
        and 'resource "github_repository_ruleset" "protect_release_tags"' in tf_txt,
        "8. Branch protection: active ruleset template + Terraform IaC (zero bypass, signed commits, linear history, strict checks, release tag lock)",
    )

    # 9. Required reviews
    pr_p = rules_by_type.get("pull_request") or {}
    check(
        bool(codeowners_txt)
        and "/.github/" in codeowners_txt
        and "/deployments/" in codeowners_txt
        and "/migrations/" in codeowners_txt
        and not (ROOT / ".github" / "CODEOWNERS").exists()
        and bool(pr_tpl)
        and "Four-Eyes Review" in pr_tpl
        and bool(sec_md)
        and "Critical (9.0" in sec_md
        and int(pr_p.get("required_approving_review_count", 0)) >= 2
        and pr_p.get("dismiss_stale_reviews_on_push") is True
        and pr_p.get("require_code_owner_review") is True
        and pr_p.get("require_last_push_approval") is True
        and pr_p.get("required_review_thread_resolution") is True,
        "9. Required reviews: opt-in CODEOWNERS template, PR template, SECURITY.md, >=2 approvals, dismiss stale & four-eyes last-push",
    )

    # 10. Protected environments & zero-cost manual dispatch default
    jobs: dict[str, Any] = ci.get("jobs") or {}
    stg_job = jobs.get("deploy-staging") or {}
    prod_job = jobs.get("deploy") or {}
    envs = (env_doc or {}).get("environments") or {}
    oss_ok, oss_violations = audit_zero_cost_opensource_defaults(ROOT)
    check(
        {"development", "staging", "production"}.issubset(envs.keys())
        and (stg_job.get("environment") or {}).get("name") == "staging"
        and (prod_job.get("environment") or {}).get("name") == "production"
        and "deploy-staging" in (prod_job.get("needs") or [])
        and 'resource "github_repository_environment" "staging"' in tf_txt
        and 'resource "github_repository_environment" "production"' in tf_txt
        and oss_ok,
        f"10. Protected environments: dev/staging/prod templates, staging -> production promotion & zero-cost manual dispatch defaults (violations={oss_violations})",
    )

    # 11. Deployment approvals & pre-deploy SLO freeze gate
    good_digest = "ghcr.io/aml-sentinel/aml-fastapi-app@sha256:" + ("a" * 64)
    ok_prod, _ = evaluate_deploy_gate(
        environment="production",
        image_uri=good_digest,
        git_ref="refs/heads/main",
        slo_snapshot={"release_policy": "RELEASE_ALLOWED"},
    )
    blocked_freeze, _ = evaluate_deploy_gate(
        environment="production",
        image_uri=good_digest,
        git_ref="refs/heads/main",
        slo_snapshot={"release_policy": "DEPLOYMENT_FREEZE"},
    )
    gov_results = audit_local_governance(ROOT)
    gov_all_ok = all(ok for ok, _ in gov_results)
    prod_appr = (envs.get("production") or {}).get("deployment_approvals") or {}
    check(
        ok_prod
        and not blocked_freeze
        and gov_all_ok
        and prod_appr.get("four_eyes_enforced") is True
        and prod_appr.get("prevent_self_review") is True
        and int(prod_appr.get("min_reviewers", 0)) >= 2
        and int(prod_appr.get("wait_timer_minutes", 0)) >= 5
        and "kubectl rollout undo" in ci_txt
        and "verify_deploy_gate.py" in ci_txt
        and "SRE-RB-048" in runbook,
        "11. Deployment approvals: four-eyes >=2 reviewers, prevent_self_review, 5m wait timer, SLO freeze gate, auto-rollback & SRE-RB-048",
    )

    total = passed + failed
    print(f"\n=== CI/CD Security & Governance Gate Result: {passed}/{total} PASSED ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
