![AML Sentinel Banner](docs/assets/sentinel-banner.jpg)

# AML Sentinel — Enterprise Transaction Monitoring & Compliance Platform

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.165%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15%2B-336791.svg)](https://www.postgresql.org/)
[![Neo4j](https://img.shields.io/badge/Neo4j-5.15%2B-008CC1.svg)](https://neo4j.com/)
[![Redis](https://img.shields.io/badge/Redis-7.x-DC382D.svg)](https://redis.io/)
[![Elasticsearch](https://img.shields.io/badge/Elasticsearch-8.11%2B-005571.svg)](https://www.elastic.co/)
[![Redpanda](https://img.shields.io/badge/Redpanda-Kafka-EE255C.svg)](https://redpanda.com/)
[![Tests](https://img.shields.io/badge/Tests-967%2B%20Passing-success.svg)](https://docs.pytest.org/)
[![Launch Gates](https://img.shields.io/badge/Pre--Launch%20Gates-11%2F11%20Passing-brightgreen.svg)](#testing--quality-assurance)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

An enterprise-grade, open-source Anti-Money Laundering (AML) transaction monitoring, investigation, and regulatory compliance platform. Built for financial institutions and fintechs, AML Sentinel combines real-time deterministic & custom JSON-AST rule evaluation, calibrated **XGBoost + SHAP** and **Isolation Forest** ML risk scoring, PostgreSQL `pg_trgm` sanctions/PEP screening, multi-tenant **PostgreSQL `FORCE ROW LEVEL SECURITY`**, CQRS + WORM Event Sourcing + Durable Sagas, Four-Eyes governance workflows, and official **FinCEN `EFilingBatchXML` (`SARX`/`CTRX`)** & **goAML 5.0** regulatory filing.

> [!TIP]
> **Minimal Local Footprint:** Runs out-of-the-box locally on just **PostgreSQL 15 + Redis 7** (`docker-compose.local.yml`) with native `pg_trgm` fuzzy sanctions screening and SQL graph fallback — Neo4j, Elasticsearch, and Redpanda are optional enterprise scale-out backends.

---

## Platform Preview

### Investigations Workbench & Real-Time Risk Scoring
![AML Sentinel Investigations Workbench](docs/screenshots/dashboard.png)

### Interactive Money-Flow & Mule Network Graph
![AML Sentinel Network Graph Visualizer](docs/screenshots/network.png)

### Compliance Operations Hub (Cases, Rule Snoozes, Triage Inboxes & Custom AST Rules)
![AML Sentinel Compliance Operations Hub](docs/screenshots/compliance_ops.png)

---

## Technical Architecture

AML Sentinel uses a **Modular Monolith Core + Strangler-Fig IAM Microservice + Event-Driven Workers** topology governed by a 6-ring AST Clean Architecture fitness guard (`0` layer violations) and Hexagonal Ports & Adapters.

```mermaid
flowchart TD
    Client([Client / Core Banking]) -->|HTTPS / REST| Ingress[Envoy Gateway / FastAPI Ingestion]

    subgraph Ingestion & Synchronous Scoring
        Ingress --> Auth[RS256 JWKS, MFA, RBAC & ABAC]
        Auth --> RuleEngine[Phase 1: Deterministic Rules Engine]
        RuleEngine --> Profiler[Phase 2: Behavioral Profiler & XGBoost + SHAP]
        Profiler --> Screener[Sanctions & PEP Fuzzy Matcher]
    end

    subgraph Persistence & Multi-Tenant State
        RuleEngine -->|Sliding Windows & Lua Quotas| Redis[(Redis 7 State + Cache)]
        RuleEngine -->|Ledger / Alerts / 99 FORCE RLS Tables| Postgres[(PostgreSQL 15+)]
        Screener -->|OFAC / Watchlists| Elastic[(Elasticsearch 8)]
    end

    subgraph Asynchronous Event Pipeline
        Profiler -->|Transactional Outbox| Redpanda[(Redpanda / Kafka)]
        Redpanda --> SyncWorker[Scoring, Outbox, Job & Sync Workers]
        SyncWorker -->|SCC / Betweenness / Fan-out| Neo4j[(Neo4j Graph DB)]
        SyncWorker -->|WORM SHA-256 Chain| AuditVault[Immutable Audit & Event Store]
    end

    subgraph Investigation & Enterprise Control Plane
        Postgres --> WebUI[Analyst Workspace & Case Cockpit]
        Neo4j --> WebUI
        WebUI --> FourEyes[Four-Eyes MLRO Maker-Checker Review]
        FourEyes --> FinCEN[FinCEN XML v2.0 & goAML E-Filing]
    end
```

### Core Tech Stack

| Component | Technology | Role in System |
| :--- | :--- | :--- |
| **API Engine** | FastAPI `0.165+` (Python `3.11+`, Pydantic v2) | Pure-ASGI async REST gateway, strict DTO validation, OpenAPI contracts |
| **Relational DB** | PostgreSQL `15+` (53 Alembic revisions) | Multi-tenant ledger, `106+` `FORCE RLS` tables, `pg_trgm` sanctions screening, WORM audit & event stores |
| **ML Risk Engine** | XGBoost + SHAP + Isolation Forest (SHA-256 verified) | Calibrated risk scoring with per-feature SHAP attributions, cross-pod anomaly detection & safe fallback |
| **Graph DB** | Neo4j `5.15+` *(optional — SQL fallback built in)* | UBO corporate hierarchy, circular loops (SCC), mule fan-in/fan-out |
| **In-Memory Store** | Redis `7.x` (isolated State & Cache pools) | Sliding-window structuring, atomic Lua API quotas, distributed `423 Locked` edit locks |
| **Search Engine** | PostgreSQL `pg_trgm` + Elasticsearch `8.11+` *(optional)* | Fuzzy matching across OFAC, UN, EU, UK, and PEP watchlists |
| **Message Broker** | Redpanda / Kafka *(optional for local quick start)* | Decoupled event streaming & `SKIP LOCKED` transactional outbox relay |
| **Observability** | OpenTelemetry, Prometheus, Jaeger, Sentry | Distributed tracing, SLO burn-rate metrics, PII-scrubbed JSON logging |
| **Security & IAM** | RS256 JWKS rotation, Argon2id, KMS `enc:v3:` | Standalone IAM microservice, TOTP MFA, RBAC/ABAC, ClamAV upload quarantine |
| **Frontend UI** | Vanilla JS, HTML5, CSS + TypeScript Contracts | WCAG 2.1 AA, Dark Mode, 4 locales (incl. `ar-SA` RTL), hashed bundles (`src/api/schema.d.ts`) |

---

## Key Capabilities

### 1. Real-Time Detection & ML Scoring
* **Deterministic + Custom AST Rule Engine:** Large transaction monitoring, 24-hour sliding-window structuring (smurfing), velocity Z-score anomalies, rapid pass-through movement ($\ge 90\%$ within 10 minutes), dormant account awakening, Travel Rule threshold checks, high-risk corridor / SWIFT BIC screening, plus a **tenant-scoped JSON-AST Custom Rule Builder** with shadow backtesting.
* **XGBoost + SHAP & Isolation Forest:** Platt-calibrated risk scoring with per-feature SHAP attributions, backed by pre-deserialization SHA-256 integrity verification (`models/aml_model.joblib.sha256`), cross-pod JSON Isolation Forest state, and a deterministic logistic regression fallback.
* **Graph Intelligence (Neo4j + SQL Fallback):** Tarjan's Strongly Connected Components (circular fund loops), mule fan-in/fan-out detection, Brandes' Betweenness Centrality, hypernode-capped taint propagation, and corporate UBO ownership tracing.

### 2. Case Management, Governance & Regulatory Filing
* **Strict Domain State Machine & Event Sourcing:** Immutable WORM `domain_events`, `EventSnapshot` O(1)+delta replay, point-in-time `as_of` time-travel replay, and optimistic concurrency (`409 Conflict`).
* **Compliance Governance & Workflow Platform:** Four-Eyes Maker-Checker **Rule Snoozing & Whitelisting**, configurable **Triage Inboxes & Least-Loaded Auto-Routing**, distributed `423 Locked` edit locks, and RFI-aware SLA escalation sweeps.
* **Regulatory E-Filing & Grounded AI Copilot:** Official **FinCEN `EFilingBatchXML` (`SARX`/`CTRX`)** & **goAML 5.0 XML** compilers, PII-tokenized grounded LLM SAR narrative copilot, and tamper-evident examiner packets.

### 3. Enterprise Control Plane & Zero-Trust Security
* **Multi-Tenant Isolation:** **106+** tenant-scoped PostgreSQL tables protected with `ENABLE` + `FORCE ROW LEVEL SECURITY` under least-privilege `aml_app` (`NOSUPERUSER NOBYPASSRLS`).
* **Enterprise Platform Controls:** Feature flags with deterministic rollout bucketing, A/B experiments with two-proportion z-test significance, organization/tenant lifecycle management, Decimal subscription billing & proration, usage/API quotas, dead-letter webhook replay, and a timeout-sandboxed plugin registry.
* **Defense-in-Depth:** Pure-ASGI security headers (`X-Frame-Options: DENY`, `CSP`, HSTS), Login-CSRF & `X-CSRF-Protection` middleware, SSRF validation, XXE-hardened `defusedxml` parsing, ClamAV + magic-byte + Pillow recompression upload pipeline, and WORM SHA-256 hash-chained `audit_log`.

---

## Getting Started

### 1. Prerequisites
* **Docker & Docker Compose** (v2.20+)
* **Python 3.11+**
* **Node.js 20+** *(for frontend bundle builds and TypeScript contract checks)*

### 2. Clone & Configure Environment
```bash
cp .env.example .env
```

> [!NOTE]
> In local development, PostgreSQL binds to `127.0.0.1:5433` (avoiding conflicts with existing local PostgreSQL installs), Redis State to `127.0.0.1:6379`, Redis Cache to `127.0.0.1:6380`, Neo4j to `127.0.0.1:7474`/`7687`, Redpanda to `127.0.0.1:9092`, and Elasticsearch to `127.0.0.1:9200`. Default dev passwords in `.env.example` are automatically rejected if `ENVIRONMENT` is set to `staging` or `production`.

### 3. Start Infrastructure Services

**Minimal Local Stack (Recommended — PostgreSQL 15 + Redis 7, ~300 MB RAM):**
```bash
docker compose -f docker-compose.local.yml up -d
```

**Full Enterprise Stack (adds Read Replica, Neo4j, Elasticsearch, 3-node Redpanda, Jaeger & Prometheus):**
```bash
docker compose up -d
docker compose ps
```

### 4. Set Up Python Environment
**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 5. Run Database Migrations, Bootstrap Admin & Seed Demo Data
Apply all **53 Alembic revisions (`001`–`053`)**, bootstrap an initial `SUPER_ADMIN` + `MLRO` pair (works in both local dev and production), and optionally seed local demo accounts & PostgreSQL `pg_trgm` watchlists (non-destructive):
```bash
alembic upgrade head
ADMIN_BOOTSTRAP_PASSWORD="ChangeMe_LocalAdmin2026!" python scripts/bootstrap_admin.py --create-default-pair
python scripts/init_db.py
```

### 6. Start the API & Generate Sample Live Traffic
Launch the FastAPI application:
```bash
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

In a second terminal, fire 7 realistic AML scenarios (clean retail, structuring, sanctions hold, CTR cash deposit) so dashboards and triage queues populate immediately:
```bash
ADMIN_BOOTSTRAP_PASSWORD="ChangeMe_LocalAdmin2026!" python scripts/demo_traffic.py
```

*(Optional — only needed when running the full Redpanda/Neo4j stack: `python scripts/sync_worker.py`.)*

### 7. Sign In Locally
1. Open `http://localhost:8000/login` and sign in as `admin` (`SUPER_ADMIN`) or `mlro` (`MLRO`) using the password you set in Step 5.
2. In `ENVIRONMENT=development`, self-service registration (`/api/v1/auth/register`) is also enabled for `L1_ANALYST` accounts (automatically disabled fail-closed in `staging` and `production`).

---

## Web Console & Analyst Interfaces

| Interface | URL | Description |
| :--- | :--- | :--- |
| **Institutional Portal** | `http://localhost:8000/` | Platform overview and executive entry point |
| **Analyst Login** | `http://localhost:8000/login` | HttpOnly cookie session auth, TOTP MFA & OIDC SSO |
| **Operations Dashboard** | `http://localhost:8000/dashboard` | Real-time transaction metrics, threat distribution, and alerts |
| **Alert Triage Inbox** | `http://localhost:8000/alerts/triage` | Analyst inbox with live edit locks, optimistic UI & FSM actions |
| **Customer 360** | `http://localhost:8000/customers` | Customer dossiers, risk profiles, pKYC & EDD workflows |
| **Graph Visualizer** | `http://localhost:8000/network` | Interactive Neo4j graph exploring SCC loops & UBO hierarchies |
| **SAR Filing Queue** | `http://localhost:8000/sar/queue` | MLRO regulatory submission queue |
| **FinCEN SAR Editor** | `http://localhost:8000/sar/editor` | FinCEN XML v2.0 draft editor and schema validator |
| **Compliance Operations Hub** | `http://localhost:8000/compliance/ops` | Cases, CTRs, RFIs, Four-Eyes Rule Snoozes, Triage Inboxes & Custom AST Rules |
| **Rule Builder & Tuner** | `http://localhost:8000/admin/rules` | Live rule threshold management & shadow/backtest simulations |
| **User & RBAC Admin** | `http://localhost:8000/admin/users` | Role management, MFA policy, and session revocation |
| **Audit Vault** | `http://localhost:8000/audit` | Cryptographic WORM audit trail & hash-chain verification |
| **Executive Dashboard** | `http://localhost:8000/dashboard/executive` | Compliance KPIs and risk appetite alignment |
| **System Health & Enterprise** | `http://localhost:8000/admin/health` | Infrastructure health, SLOs, and Enterprise Control Plane tabs |
| **Interactive API Docs** | `http://localhost:8000/docs` | Swagger / OpenAPI explorer |

---

## Testing & Quality Assurance

The repository ships with **967+ automated tests** and **11 executable pre-launch verification gates**:

```bash
# Run the complete test suite
pytest -q

# Run fast unit tests
pytest tests/unit/

# Run all 11 pre-launch security, architecture, enterprise, reliability & UX gates
for f in scripts/verify_launch_*.py; do python "$f" || exit 1; done

# Static analysis, OpenAPI contract sync & TypeScript check
ruff check .
bandit -r . -ll -x ./.venv,./tests,./node_modules,./migrations -q
python scripts/export_openapi_contract.py --check
npm run typecheck
```

---

## Deployment & Production Configurations

### Microservices Topology (Envoy Gateway + Isolated IAM)
```bash
docker compose -f docker-compose.microservices.yml up -d
```

### Kubernetes (Production)
Production manifests live in `deployments/kubernetes/` (including `alembic-migration-job.yaml`, `fastapi-app.yaml`, `network-policies.yaml`, `mtls-mesh.yaml`, `ingress-tls.yaml`, `clamav.yaml`, `vault-secret-store.yaml`, and `secret-rotation-job.yaml`). Opt-in zero-cost CI/CD governance templates are located in `deployments/cicd/`.

---

## Security & Contributing

* **Security Policy:** See [SECURITY.md](SECURITY.md) for responsible disclosure and vulnerability reporting.
* **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, coding standards, and verification gates.

---

## Author

Created and maintained by **Rama Mazen** ([@Darl1ng-r](https://github.com/Darl1ng-r)).

---

## License & Compliance Disclaimer

This project is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) for details. It is designed to assist compliance teams in adhering to BSA/AML, FinCEN, FATF, and OFAC workflows. Always validate regulatory filings against official test environments before production submission.
