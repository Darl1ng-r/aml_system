"""
Section 12: CI/CD Security & Governance Hardening Test Suite
============================================================
Verifies all 11 CI/CD controls plus open-source zero-cost defaults:
  1.  Active `.github/` zero-cost defaults (manual `workflow_dispatch` only,
      no `.github/dependabot.yml`, no personal `.github/CODEOWNERS`, zero
      personal maintainer handles) & 100% 40-char Action SHA pinning across
      active + template workflows
  2.  SAST, Secret Scanning, Dependency Scanning (clean Dependabot template
      without missing labels), Container Scanning, Multi-Format SBOM & Cosign
  3.  Live active DAST smoke probe against in-process FastAPI ASGI app (6/6 checks)
  4.  Pre-deployment approval, immutable digest & SLO DEPLOYMENT_FREEZE fail-closed gate
  5.  GitHub governance auditor (templates, branch rulesets, protected environments, Terraform IaC)
  6.  Section 12 pre-launch gate (`scripts/verify_launch_cicd.py` — 11/11 PASSED)
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
import yaml

from main import app
from scripts.audit_github_governance import (
    audit_local_governance,
    audit_workflow_supply_chain,
    audit_zero_cost_opensource_defaults,
)
from scripts.dast_smoke_check import run_dast_smoke_checks
from scripts.verify_deploy_gate import evaluate_deploy_gate

ROOT = Path(__file__).resolve().parent.parent
TPL_GH = ROOT / "deployments" / "cicd" / "templates" / "github"


def test_sec12_all_workflows_valid_yaml_zero_cost_defaults_and_40char_sha_pinned():
    active_wf_dir = ROOT / ".github" / "workflows"
    tpl_wf_dir = TPL_GH / "workflows"
    assert {p.name for p in active_wf_dir.glob("*.yml")} == {"ci.yml", "load-and-chaos.yml"}
    assert {p.name for p in tpl_wf_dir.glob("*.yml")} == {"codeql.yml", "dast.yml", "security-scheduled.yml"}

    ok, violations = audit_workflow_supply_chain([active_wf_dir, tpl_wf_dir])
    assert ok, f"Workflow supply-chain violations found: {violations}"

    oss_ok, oss_violations = audit_zero_cost_opensource_defaults(ROOT)
    assert oss_ok, f"Zero-cost open-source default violations: {oss_violations}"

    # Verify generic open-source org placeholders across templates and Terraform IaC
    codeowners_txt = (TPL_GH / "CODEOWNERS").read_text(encoding="utf-8")
    tf_txt = (ROOT / "deployments/cicd/terraform/github_governance.tf").read_text(encoding="utf-8")
    assert "@your-org/" in codeowners_txt
    assert 'default     = "your-org"' in tf_txt


def test_sec12_sast_secret_dependency_container_sbom_and_cosign_contracts():
    ci_txt = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(ci_txt)
    assert isinstance(ci, dict)
    assert {"lint-and-audit", "test", "container-security", "build-and-sign", "deploy-staging", "deploy"}.issubset(
        ci["jobs"].keys()
    )

    # SAST: Semgrep custom AML rules + full-scope Bandit SARIF
    semgrep = yaml.safe_load((ROOT / ".semgrep/aml-security.yml").read_text(encoding="utf-8"))
    rule_ids = {r["id"] for r in semgrep["rules"]}
    assert {
        "aml-no-raw-sql-in-routers",
        "aml-no-base-http-middleware",
        "aml-no-shell-true-subprocess",
        "aml-no-unsafe-yaml-load",
        "aml-no-tls-verify-false",
        "aml-no-hardcoded-jwt-secret",
    }.issubset(rule_ids)
    assert "domain repositories" in ci_txt
    assert "bandit-sast.sarif" in ci_txt
    assert "semgrep-sast.sarif" in ci_txt

    # Secret scanning & Dependabot 5-ecosystem template (without invalid custom labels)
    gitleaks = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    assert "aml-live-api-key" in gitleaks
    assert "aml-vault-service-token" in gitleaks
    dependabot = yaml.safe_load((TPL_GH / "dependabot.yml").read_text(encoding="utf-8"))
    updates = dependabot["updates"]
    ecosystems = {u["package-ecosystem"] for u in updates}
    assert {"pip", "npm", "docker", "github-actions", "terraform"}.issubset(ecosystems)
    assert all("labels" not in u and "reviewers" not in u for u in updates)

    # Multi-format SBOM, Cosign verify & K8s ClusterImagePolicy
    assert "aml-source-sbom.spdx.json" in ci_txt
    assert "cosign verify " in ci_txt
    assert "cosign verify-attestation --type cyclonedx" in ci_txt
    assert "actions/attest-build-provenance@" in ci_txt
    assert "actions/attest-sbom@" in ci_txt

    sig_policy = yaml.safe_load((ROOT / "deployments/kubernetes/image-signature-policy.yaml").read_text(encoding="utf-8"))
    assert sig_policy["kind"] == "ClusterImagePolicy"
    assert sig_policy["spec"]["mode"] == "enforce"


@pytest.mark.asyncio
async def test_sec12_dast_smoke_probe_passes_against_live_asgi_app():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
        timeout=10.0,
        follow_redirects=False,
    ) as client:
        results = await run_dast_smoke_checks(client)

    assert len(results) == 6
    failures = [msg for ok, msg in results if not ok]
    assert not failures, f"Active DAST smoke probe failures: {failures}"


def test_sec12_deploy_gate_enforces_immutable_digest_refs_and_slo_freeze():
    valid_digest = "ghcr.io/aml-sentinel/aml-fastapi-app@sha256:" + ("f" * 64)

    # 1. Valid production rollout on main with healthy SLO
    ok, rec = evaluate_deploy_gate(
        environment="production",
        image_uri=valid_digest,
        git_ref="refs/heads/main",
        actor="sre-bot",
        slo_snapshot={"release_policy": "RELEASE_ALLOWED"},
    )
    assert ok is True
    assert rec["decision"] == "APPROVED"
    assert rec["slo_policy"] == "RELEASE_ALLOWED"

    # 2. Valid production rollout on signed semver release tag
    ok_tag, _ = evaluate_deploy_gate(
        environment="production",
        image_uri=valid_digest,
        git_ref="refs/tags/v2.4.1",
        slo_snapshot={"error_budget": {"release_policy": "CAUTION"}},
    )
    assert ok_tag is True

    # 3. Mutable tag (:latest or :sha-...) rejected fail-closed
    ok_mut, rec_mut = evaluate_deploy_gate(
        environment="production",
        image_uri="ghcr.io/aml-sentinel/aml-fastapi-app:latest",
        git_ref="refs/heads/main",
    )
    assert ok_mut is False
    assert any("immutable GHCR @sha256" in r for r in rec_mut["reasons"])

    # 4. Unprotected feature branch rejected for staging and production
    ok_branch_stg, _ = evaluate_deploy_gate(
        environment="staging",
        image_uri=valid_digest,
        git_ref="refs/heads/feature/unreviewed",
    )
    ok_branch_prod, _ = evaluate_deploy_gate(
        environment="production",
        image_uri=valid_digest,
        git_ref="refs/heads/feature/unreviewed",
    )
    assert ok_branch_stg is False
    assert ok_branch_prod is False

    # 5. DEPLOYMENT_FREEZE blocks production unless valid break-glass change ticket supplied
    ok_freeze, rec_freeze = evaluate_deploy_gate(
        environment="production",
        image_uri=valid_digest,
        git_ref="refs/heads/main",
        slo_snapshot={"release_policy": "DEPLOYMENT_FREEZE"},
    )
    assert ok_freeze is False
    assert rec_freeze["slo_policy"] == "DEPLOYMENT_FREEZE"

    ok_bad_bg, _ = evaluate_deploy_gate(
        environment="production",
        image_uri=valid_digest,
        git_ref="refs/heads/main",
        slo_snapshot={"release_policy": "DEPLOYMENT_FREEZE"},
        break_glass_ticket="INVALID-TICKET",
    )
    assert ok_bad_bg is False

    ok_good_bg, rec_good_bg = evaluate_deploy_gate(
        environment="production",
        image_uri=valid_digest,
        git_ref="refs/heads/main",
        slo_snapshot={"release_policy": "DEPLOYMENT_FREEZE"},
        break_glass_ticket="SEC-2026-0101",
    )
    assert ok_good_bg is True
    assert rec_good_bg["break_glass_used"] is True
    assert rec_good_bg["break_glass_ticket"] == "SEC-2026-0101"


def test_sec12_governance_auditor_and_rulesets_valid():
    results = audit_local_governance(ROOT)
    assert len(results) == 6
    failures = [msg for ok, msg in results if not ok]
    assert not failures, f"Governance audit failures: {failures}"

    ruleset = json.loads((TPL_GH / "rulesets/main-branch-protection.json").read_text(encoding="utf-8"))
    assert ruleset["bypass_actors"] == []
    assert ruleset["enforcement"] == "active"


def test_sec12_verify_launch_cicd_gate_passes_11_of_11():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_launch_cicd.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CI/CD launch gate failed:\n{proc.stdout}\n{proc.stderr}"
    assert "11/11 PASSED" in proc.stdout
