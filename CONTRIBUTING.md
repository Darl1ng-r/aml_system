# Contributing to AML Sentinel

Thank you for your interest in contributing to **AML Sentinel**.

## Development Setup

1. Copy `.env.example` to `.env` and start local dependencies:
   ```bash
   cp .env.example .env
   docker compose up -d
   ```
2. Create a Python virtual environment and install dependencies:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt -r requirements-dev.txt
   alembic upgrade head
   ```
3. Install Node tooling for frontend bundle builds and TypeScript contract checks:
   ```bash
   npm ci --ignore-scripts
   ```

## Architectural & Security Invariants

Before opening a pull request, ensure your changes respect all project guardrails:

- **Clean Architecture (6 AST rings):** Keep `domain/` pure (zero I/O), keep raw SQL strictly inside `repositories/`, and never import `routers/` from `services/`.
- **Pure-ASGI Middleware:** Do not introduce `BaseHTTPMiddleware`.
- **Multi-Tenant Isolation:** Any new tenant-scoped table must enable `ENABLE` + `FORCE ROW LEVEL SECURITY` and follow zero-downtime migration rules (`CREATE INDEX CONCURRENTLY`, `ADD CONSTRAINT ... CHECK (...) NOT VALID` + `VALIDATE CONSTRAINT`).
- **Strict Input Validation:** All request DTOs must inherit `StrictBaseModel` (`extra="forbid"`).
- **Frontend Assets:** After editing files under `static/`, run `node scripts/build_frontend_assets.mjs` to update hashed bundles.
- **OpenAPI / TypeScript Sync:** After modifying API routes or schemas, run `python scripts/export_openapi_contract.py`.

## Pre-PR Verification Checklist

```bash
ruff check .
bandit -r . -ll -x ./.venv,./tests,./node_modules,./migrations -q
python scripts/export_openapi_contract.py --check
npm run typecheck
for f in scripts/verify_launch_*.py; do python "$f" || exit 1; done
pytest -q
```

## Security Vulnerabilities

Please do **not** open public issues for security vulnerabilities. Follow the responsible disclosure process in [SECURITY.md](SECURITY.md).
