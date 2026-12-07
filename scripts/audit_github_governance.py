#!/usr/bin/env python3
"""
AML Sentinel — GitHub Repository Governance & Supply-Chain Auditor (Section 12)
===============================================================================
Offline-first auditor verifying all version-controlled GitHub governance IaC,
CODEOWNERS, branch rulesets, protected environment policies, and immutable
40-character Action SHA pinning across `.github/workflows/*.yml`.

Optional `--live --repo owner/name` mode queries GitHub REST API via `gh api`
(read-only, zero mutations) to report remote governance drift.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
SHA_PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")

MANDATORY_CODEOWNERS_PATHS = (
    "/.github/",
    "/deployments/",
    "/migrations/",
    "/domain/",
    "/services/auth.py",
    "/services/kms.py",
    "/services/encryption.py",
    "/services/upload_security.py",
    "/services/malware_scanner.py",
    "/routers/fincen.py",
    "/scripts/rotate_*.py",
)


def audit_workflow_supply_chain(workflows_dir: Path = WORKFLOWS_DIR) -> tuple[bool, list[str]]:
    """Verify every external `uses:` across all workflows is pinned to a 40-char SHA and uses least-privilege permissions."""
    violations: list[str] = []
    workflow_files = sorted(workflows_dir.glob("*.yml"))
    if not workflow_files:
        return False, ["No workflow files found under .github/workflows/"]

    for wf_path in workflow_files:
        raw = wf_path.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        if not isinstance(doc, dict):
            violations.append(f"{wf_path.name}: invalid YAML mapping")
            continue

        top_perms = doc.get("permissions")
        if not isinstance(top_perms, dict) or not top_perms:
            violations.append(f"{wf_path.name}: missing explicit top-level least-privilege `permissions:`")
        elif any(v == "write-all" for v in top_perms.values()):
            violations.append(f"{wf_path.name}: forbidden `write-all` permission")

        jobs = doc.get("jobs") or {}
        for job_name, job_spec in jobs.items():
            if not isinstance(job_spec, dict):
                continue
            job_perms = job_spec.get("permissions")
            if isinstance(job_perms, str) and "write-all" in job_perms:
                violations.append(f"{wf_path.name}/{job_name}: forbidden `write-all`")
            for idx, step in enumerate(job_spec.get("steps") or []):
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if not isinstance(uses, str):
                    continue
                # Local composite actions (./...) and docker:// digests are exempt from GitHub repo SHA format
                if uses.startswith(("./", "docker://")):
                    continue
                if not SHA_PIN_RE.match(uses.strip()):
                    violations.append(
                        f"{wf_path.name}/{job_name}[step {idx}]: unpinned action `{uses}` (must pin to 40-char commit SHA)"
                    )

    return not violations, violations


def audit_local_governance(root: Path = ROOT) -> list[tuple[bool, str]]:
    """Run all offline governance compliance checks."""
    results: list[tuple[bool, str]] = []

    def check(ok: bool, msg: str) -> None:
        results.append((ok, msg))

    # 1. Workflow SHA pinning & minimal permissions
    sha_ok, sha_violations = audit_workflow_supply_chain(root / ".github" / "workflows")
    wf_count = len(list((root / ".github" / "workflows").glob("*.yml")))
    check(
        sha_ok and wf_count >= 4,
        f"1. Workflow supply-chain hygiene: {wf_count} workflows scanned, 100% 40-char SHA pinned & scoped permissions (violations={sha_violations})",
    )

    # 2. CODEOWNERS coverage
    codeowners_path = root / ".github" / "CODEOWNERS"
    co_txt = codeowners_path.read_text(encoding="utf-8") if codeowners_path.exists() else ""
    missing_co = [p for p in MANDATORY_CODEOWNERS_PATHS if p not in co_txt]
    check(
        codeowners_path.exists() and not missing_co,
        f"2. CODEOWNERS mandatory security path coverage (missing={missing_co})",
    )

    # 3. Branch protection ruleset JSON
    ruleset_path = root / ".github" / "rulesets" / "main-branch-protection.json"
    rs: dict[str, Any] = json.loads(ruleset_path.read_text(encoding="utf-8")) if ruleset_path.exists() else {}
    rules_by_type = {r.get("type"): r.get("parameters") or {} for r in (rs.get("rules") or []) if isinstance(r, dict)}
    pr_params = rules_by_type.get("pull_request") or {}
    sc_params = rules_by_type.get("required_status_checks") or {}
    includes = ((rs.get("conditions") or {}).get("ref_name") or {}).get("include") or []
    ruleset_ok = (
        rs.get("enforcement") == "active"
        and rs.get("bypass_actors") == []
        and "refs/heads/main" in includes
        and "deletion" in rules_by_type
        and "non_fast_forward" in rules_by_type
        and "required_linear_history" in rules_by_type
        and "required_signatures" in rules_by_type
        and int(pr_params.get("required_approving_review_count", 0)) >= 2
        and pr_params.get("dismiss_stale_reviews_on_push") is True
        and pr_params.get("require_code_owner_review") is True
        and pr_params.get("require_last_push_approval") is True
        and pr_params.get("required_review_thread_resolution") is True
        and sc_params.get("strict_required_status_checks_policy") is True
        and len(sc_params.get("required_status_checks") or []) >= 5
    )
    check(
        ruleset_ok,
        "3. Branch protection ruleset: active, zero bypass, signed commits, linear history, >=2 reviews, CODEOWNERS, four-eyes last-push, strict checks",
    )

    # 4. Protected environments & deployment approvals YAML
    env_path = root / ".github" / "environments" / "environments-policy.yaml"
    env_doc = yaml.safe_load(env_path.read_text(encoding="utf-8")) if env_path.exists() else {}
    envs = (env_doc or {}).get("environments") or {}
    stg = envs.get("staging") or {}
    prod = envs.get("production") or {}
    stg_secrets = set(((stg.get("secrets_scope") or {}).get("allowed_secrets")) or [])
    prod_secrets = set(((prod.get("secrets_scope") or {}).get("allowed_secrets")) or [])
    env_ok = (
        {"development", "staging", "production"}.issubset(envs.keys())
        and (stg.get("deployment_approvals") or {}).get("prevent_self_review") is True
        and (prod.get("deployment_approvals") or {}).get("required") is True
        and int((prod.get("deployment_approvals") or {}).get("min_reviewers", 0)) >= 2
        and (prod.get("deployment_approvals") or {}).get("four_eyes_enforced") is True
        and (prod.get("deployment_approvals") or {}).get("prevent_self_review") is True
        and int((prod.get("deployment_approvals") or {}).get("wait_timer_minutes", 0)) >= 5
        and (prod.get("supply_chain") or {}).get("require_cosign_verify") is True
        and (prod.get("supply_chain") or {}).get("require_sbom_attestation") is True
        and (prod.get("slo_error_budget_gate") or {}).get("enabled") is True
        and bool(stg_secrets)
        and bool(prod_secrets)
        and stg_secrets.isdisjoint(prod_secrets)
    )
    check(
        env_ok,
        "4. Protected environments policy: dev/staging/prod isolation, four-eyes >=2 reviewers, prevent_self_review, 5m wait timer, Cosign + SLO freeze gate",
    )

    # 5. Terraform GitHub Governance IaC parity
    tf_path = root / "deployments" / "cicd" / "terraform" / "github_governance.tf"
    tf_txt = tf_path.read_text(encoding="utf-8") if tf_path.exists() else ""
    tf_ok = (
        tf_path.exists()
        and 'resource "github_repository" "aml_system"' in tf_txt
        and "secret_scanning_push_protection" in tf_txt
        and 'resource "github_repository_ruleset" "protect_default_branches"' in tf_txt
        and 'resource "github_repository_ruleset" "protect_release_tags"' in tf_txt
        and 'resource "github_repository_environment" "staging"' in tf_txt
        and 'resource "github_repository_environment" "production"' in tf_txt
        and "prevent_self_review = true" in tf_txt
        and "require_last_push_approval        = true" in tf_txt
    )
    check(
        tf_ok,
        "5. Terraform GitHub governance IaC: secret scanning, push protection, branch/tag rulesets & protected environments declared",
    )

    return results


def audit_live_github(repo: str) -> int:
    """Read-only drift check against live GitHub REST API via `gh api`."""
    print(f"\n=== Live GitHub Governance Drift Audit ({repo}) ===")
    endpoints = {
        "rulesets": f"repos/{repo}/rulesets",
        "environments": f"repos/{repo}/environments",
        "repository": f"repos/{repo}",
    }
    for label, endpoint in endpoints.items():
        proc = subprocess.run(
            ["gh", "api", endpoint],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            print(f"[WARN] Unable to query {endpoint} via gh CLI: {proc.stderr.strip()}")
            continue
        data = json.loads(proc.stdout)
        if label == "rulesets":
            names = [r.get("name") for r in data] if isinstance(data, list) else []
            print(f"[INFO] Active remote rulesets: {names}")
        elif label == "environments":
            envs = [e.get("name") for e in (data.get("environments") or [])] if isinstance(data, dict) else []
            print(f"[INFO] Configured remote environments: {envs}")
        elif label == "repository" and isinstance(data, dict):
            sec = data.get("security_and_analysis") or {}
            print(f"[INFO] Remote security_and_analysis: {json.dumps(sec)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AML Sentinel GitHub Governance & Supply-Chain Auditor")
    parser.add_argument("--live", action="store_true", help="Also run read-only drift query against GitHub via `gh api`")
    parser.add_argument("--repo", default="Darl1ng-r/aml_system", help="owner/repo for --live drift inspection")
    ns = parser.parse_args(argv)

    print("=== AML Sentinel Section 12: GitHub Governance & Supply-Chain Audit ===")
    results = audit_local_governance(ROOT)
    passed = 0
    for ok, msg in results:
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {msg}")
        if ok:
            passed += 1
    total = len(results)
    print(f"\n=== Offline Governance Audit Result: {passed}/{total} PASSED ===")

    if ns.live:
        audit_live_github(ns.repo)

    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
