# AML Sentinel — Open-Source CI/CD & Governance Templates

This repository ships with **zero automatic CI/CD triggers, zero scheduled workflows, and zero active Dependabot rules** so cloning or hosting the open-source repository incurs **$0 GitHub Actions cost** and generates **zero unsolicited notifications**.

Organizations adopting AML Sentinel for production deployment can opt in to the full enterprise supply-chain security pipeline in minutes:

## Quick Adoption Guide

1. **Enable Security Workflows** (all third-party Actions are pinned to verified 40-character commit SHAs):
   ```bash
   cp deployments/cicd/templates/github/workflows/*.yml .github/workflows/
   ```
   Then uncomment or add `push:` / `pull_request:` triggers in `.github/workflows/ci.yml` and `schedule:` in `.github/workflows/load-and-chaos.yml` if desired.

2. **Enable Automated Dependency Updates (Dependabot):**
   ```bash
   cp deployments/cicd/templates/github/dependabot.yml .github/dependabot.yml
   ```
   > No custom repository labels are required out of the box (eliminating missing-label warnings). Add `labels:` or `reviewers:` only after creating those labels/teams in your GitHub organization.

3. **Configure Required Reviews (`CODEOWNERS`):**
   ```bash
   cp deployments/cicd/templates/github/CODEOWNERS .github/CODEOWNERS
   ```
   Replace `@your-org/aml-*` placeholders with your organization's real GitHub teams.

4. **Apply Branch Protection & Protected Environments:**
   - **Terraform:** `terraform -chdir=deployments/cicd/terraform apply -var="github_owner=<YOUR_ORG>" -var="repository_name=<YOUR_REPO>"`
   - **GitHub CLI:** `gh api --method POST repos/<YOUR_ORG>/<YOUR_REPO>/rulesets --input deployments/cicd/templates/github/rulesets/main-branch-protection.json`

5. **Configure Cluster Image Signature Admission (Optional):**
   Update the registry glob and workflow OIDC `subjectRegExp` in `deployments/kubernetes/image-signature-policy.yaml` to match your organization's `ghcr.io/<your-org>/<your-repo>` path.

See [SRE-RB-048](../../docs/runbooks/SRE-RB-048-cicd-supply-chain-and-release-governance.md) for complete verification and operational procedures.
