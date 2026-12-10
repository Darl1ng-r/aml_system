## Summary

<!-- Describe what changed, why, and link the issue or change ticket (e.g., CHG-2026-XXXX). -->

## Change Classification

- [ ] Application feature / bug fix
- [ ] Security hardening / vulnerability remediation
- [ ] Database migration (`migrations/versions/`)
- [ ] Infrastructure / Kubernetes / CI/CD (`deployments/`, `.github/`)
- [ ] Regulatory / AML domain logic (`domain/`, FinCEN/BSA/SR 11-7)

## Mandatory Security, Compliance & Supply-Chain Checklist

- [ ] **No secrets or credentials** committed (verified locally with `gitleaks` / pre-commit).
- [ ] **Architecture invariants preserved:** zero raw SQL in `routers/`, zero `BaseHTTPMiddleware`, tenant RLS (`FORCE ROW LEVEL SECURITY`) preserved.
- [ ] **Static & dynamic checks pass:** `ruff check .`, `bandit -ll`, `npm run typecheck`, `export_openapi_contract.py --check`, and `pytest`.
- [ ] **Supply chain:** any new GitHub Action is pinned to a 40-char commit SHA; any new dependency is pinned and license-compatible (no GPL/AGPL).
- [ ] **Database migrations** (if applicable) are backward-compatible (expand/contract), tested with `alembic upgrade head`, and preserve WORM audit triggers.
- [ ] **Four-Eyes Review:** commits are signed (`git commit -S`) and reviewed by required CODEOWNERS prior to merge.

## Rollback Plan

<!-- Document how this change is safely reverted if post-deploy SLO or readiness checks degrade. -->
