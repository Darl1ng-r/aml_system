#!/usr/bin/env python3
"""
AML Sentinel — Pre-Deployment Approval, Digest & SLO Freeze Gate (Section 12)
=============================================================================
Enforces institutional change control immediately prior to staging/production
Kubernetes rollouts:
  1. Validates target environment (`development` | `staging` | `production`).
  2. Rejects mutable image tags (`:latest`, `:sha-*` without `@sha256:...`) and
     untrusted registries — requires an immutable `ghcr.io/<repo>@sha256:<64-hex>`.
  3. Enforces protected Git ref policy (`main` / `master` for staging; `main` /
     `master` / `refs/tags/v*` for production).
  4. For `production`, evaluates the live `/api/v1/health/slo` error-budget policy
     (if `--slo-url` is configured) and blocks deployment on `DEPLOYMENT_FREEZE`
     unless an explicit four-eyes break-glass ticket (`--break-glass-ticket CHG-...`)
     is supplied and logged.
  5. Emits a canonical JSON deployment-gate audit record to stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from datetime import UTC, datetime
from typing import Any

import httpx

IMMUTABLE_GHCR_RE = re.compile(r"^ghcr\.io/[a-zA-Z0-9._/-]+@sha256:[a-f0-9]{64}$")
RELEASE_TAG_RE = re.compile(r"^refs/tags/v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$")
BREAK_GLASS_RE = re.compile(r"^(?:CHG|INC|SEC)-\d{4,}-\d{2,}$")
VALID_ENVIRONMENTS = frozenset({"development", "staging", "production"})
STAGING_REFS = frozenset({"refs/heads/main", "refs/heads/master"})
PROD_BRANCH_REFS = frozenset({"refs/heads/main", "refs/heads/master"})


def fetch_slo_snapshot(slo_url: str, bearer_token: str = "", timeout_seconds: float = 8.0) -> dict[str, Any]:
    """Fetch live SLO release-policy payload over HTTPS/HTTP."""
    if not slo_url.startswith(("https://", "http://")):
        raise ValueError(f"Unsupported SLO URL scheme: {slo_url!r}")
    headers = {"Accept": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    resp = httpx.get(slo_url, headers=headers, timeout=timeout_seconds)
    resp.raise_for_status()
    payload = resp.json()
    if not isinstance(payload, dict):
        raise TypeError("SLO health endpoint did not return a JSON object.")
    return payload


def _extract_release_policy(slo_snapshot: dict[str, Any]) -> str:
    direct = slo_snapshot.get("release_policy")
    if isinstance(direct, str) and direct.strip():
        return direct.strip().upper()
    budget = slo_snapshot.get("error_budget")
    if isinstance(budget, dict) and isinstance(budget.get("release_policy"), str):
        return budget["release_policy"].strip().upper()
    return "UNKNOWN"


def evaluate_deploy_gate(
    *,
    environment: str,
    image_uri: str,
    git_ref: str,
    actor: str = "ci-bot",
    slo_snapshot: dict[str, Any] | None = None,
    break_glass_ticket: str = "",
) -> tuple[bool, dict[str, Any]]:
    """Pure evaluation of deployment-gate invariants returning `(approved, audit_record)`."""
    reasons: list[str] = []
    env_norm = environment.strip().lower()

    if env_norm not in VALID_ENVIRONMENTS:
        reasons.append(f"Invalid target environment {environment!r}; expected one of {sorted(VALID_ENVIRONMENTS)}.")

    if not IMMUTABLE_GHCR_RE.match(image_uri.strip()):
        reasons.append(
            f"Image URI {image_uri!r} is not an immutable GHCR @sha256 digest (mutable tags are forbidden)."
        )

    ref_clean = git_ref.strip()
    if env_norm == "staging" and ref_clean not in STAGING_REFS:
        reasons.append(f"Staging deployments require protected branch refs/heads/main or master (got {ref_clean!r}).")
    elif env_norm == "production" and not (ref_clean in PROD_BRANCH_REFS or RELEASE_TAG_RE.match(ref_clean)):
        reasons.append(
            f"Production deployments require refs/heads/main, refs/heads/master, or signed release tag refs/tags/vX.Y.Z (got {ref_clean!r})."
        )

    slo_policy = "NOT_CHECKED"
    break_glass_used = False
    if env_norm == "production" and slo_snapshot is not None:
        slo_policy = _extract_release_policy(slo_snapshot)
        if slo_policy == "DEPLOYMENT_FREEZE":
            if break_glass_ticket and BREAK_GLASS_RE.match(break_glass_ticket.strip()):
                break_glass_used = True
            else:
                reasons.append(
                    "Production error-budget policy is DEPLOYMENT_FREEZE; halt rollout or supply valid "
                    "--break-glass-ticket (e.g. CHG-2026-0001) with four-eyes approval per SRE-RB-048."
                )

    approved = not reasons
    record: dict[str, Any] = {
        "event": "DEPLOYMENT_GATE_EVALUATED",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "decision": "APPROVED" if approved else "BLOCKED",
        "environment": env_norm,
        "image_uri": image_uri.strip(),
        "git_ref": ref_clean,
        "actor": actor.strip() or "unknown",
        "slo_policy": slo_policy,
        "break_glass_used": break_glass_used,
        "break_glass_ticket": break_glass_ticket.strip() if break_glass_used else None,
        "reasons": reasons,
    }
    return approved, record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AML Sentinel Pre-Deployment Approval & SLO Gate")
    parser.add_argument("--environment", required=True, help="Target environment (development|staging|production)")
    parser.add_argument("--image-uri", required=True, help="Immutable GHCR image URI with @sha256 digest")
    parser.add_argument("--git-ref", required=True, help="Git ref being deployed (e.g. refs/heads/main)")
    parser.add_argument("--actor", default="ci-bot", help="GitHub actor initiating deployment")
    parser.add_argument("--slo-url", default="", help="Optional live /api/v1/health/slo URL for freeze check")
    parser.add_argument(
        "--break-glass-ticket",
        default="",
        help="Optional emergency change ticket (CHG-YYYY-NNNN) when overriding DEPLOYMENT_FREEZE",
    )
    ns = parser.parse_args(argv)

    slo_snapshot: dict[str, Any] | None = None
    if ns.environment.strip().lower() == "production" and ns.slo_url.strip():
        token = os.environ.get("SLO_BEARER_TOKEN", "")
        try:
            slo_snapshot = fetch_slo_snapshot(ns.slo_url.strip(), bearer_token=token)
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            record = {
                "event": "DEPLOYMENT_GATE_EVALUATED",
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "decision": "BLOCKED",
                "environment": ns.environment.strip().lower(),
                "image_uri": ns.image_uri.strip(),
                "git_ref": ns.git_ref.strip(),
                "actor": ns.actor.strip(),
                "slo_policy": "UNREACHABLE",
                "reasons": [f"Fail-closed: unable to query production SLO gate ({exc})."],
            }
            print(json.dumps(record, indent=2))
            return 1

    approved, record = evaluate_deploy_gate(
        environment=ns.environment,
        image_uri=ns.image_uri,
        git_ref=ns.git_ref,
        actor=ns.actor,
        slo_snapshot=slo_snapshot,
        break_glass_ticket=ns.break_glass_ticket,
    )
    print(json.dumps(record, indent=2))
    return 0 if approved else 1


if __name__ == "__main__":
    raise SystemExit(main())
