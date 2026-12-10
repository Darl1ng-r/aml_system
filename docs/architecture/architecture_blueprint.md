# AML Sentinel — Enterprise Architecture Blueprint (Section 16)

This document maps AML Sentinel's production codebase to all 12 core architectural patterns verified by [verify_launch_architecture.py](../../scripts/verify_launch_architecture.py).

## 1. Clean & Hexagonal Concentric Architecture

```mermaid
flowchart LR
  subgraph Driving["Driving Adapters (Inbound)"]
    HTTP["FastAPI Routers (routers/*.py)"]
    Workers["KEDA Workers (workers/*.py)"]
  end

  subgraph App["Application & Architecture Layer"]
    DI["DI Container (architecture/container.py)"]
    CQRS["CommandBus / QueryBus (architecture/cqrs.py)"]
    Saga["SagaOrchestrator (architecture/saga.py)"]
    Bus["DomainEventBus (architecture/event_bus.py)"]
    Ports["Hexagonal Ports (architecture/ports.py)"]
  end

  subgraph Core["Pure Functional Domain Core (Zero I/O)"]
    VO["Money, Rules, Scoring, UBO (domain/*.py)"]
    Agg["ComplianceCaseAggregate & DomainEvents"]
    FSM["Compliance State Machines"]
  end

  subgraph Driven["Driven Adapters (Outbound)"]
    PG["PostgreSQL Repos + WORM Event Store (repositories/*.py)"]
    Outbox["Transactional Outbox (database/outbox.py)"]
    Mem["Zero-I/O InMemory Test Adapters"]
  end

  HTTP --> DI
  Workers --> DI
  DI --> CQRS
  DI --> Saga
  CQRS --> Agg
  Saga --> Agg
  Agg --> FSM
  Agg --> VO
  CQRS --> Ports
  Saga --> Ports
  Bus --> Ports
  Ports -.-> PG
  Ports -.-> Outbox
  Ports -.-> Mem
```

## 2. DDD Bounded Context Map

| Bounded Context | Aggregates & Entities | Anti-Corruption Layer (ACL) | Deployment Unit |
|---|---|---|---|
| **TransactionMonitoringContext** | `Transaction`, `Alert`, `CTRDecision` | `services/iso20022.py`, `services/fx_rates.py` | Core Modular Monolith + `scoring_worker` |
| **ComplianceCaseContext** | `ComplianceCaseAggregate`, `ExternalRFI`, `QAReview` | `services/evidence_storage.py` | Core Modular Monolith |
| **RegulatoryFilingContext** | `SARDraft`, `STRBatch`, `CTRFiling` | `services/fincen_efiling.py`, `services/goaml.py` | Core Modular Monolith + `job_worker` |
| **IdentityAccessContext** | `User`, `RefreshSession`, `APIKey`, `SSOProvider` | `services/sso.py`, `services/iam/client.py` | Extracted IAM Microservice (`services/iam/app.py`) |
| **EnterpriseControlPlaneContext** | `Organization`, `Tenant`, `Subscription`, `BillingInvoice`, `FeatureFlag` | `services/billing.py`, `services/plugins.py` | Core Modular Monolith + `outbox_relay` |

## 3. CQRS, Event Sourcing & Outbox Dataflow

```mermaid
sequenceDiagram
  participant Client
  participant Router as routers/architecture.py
  participant CmdBus as CommandBus
  participant Agg as ComplianceCaseAggregate
  participant Store as PostgresEventStore (WORM)
  participant Outbox as transactional_outbox
  participant Relay as OutboxRelay / Redpanda

  Client->>Router: POST /api/v1/architecture/cases/{id}/events
  Router->>CmdBus: dispatch(RecordCaseEventCommand)
  CmdBus->>Store: load_latest_snapshot + delta events
  CmdBus->>Agg: dispatch_event_command() [FSM + Invariants]
  CmdBus->>Store: append_events(expected_version) [ACID Tx]
  Store->>Outbox: record_outbox_event() [Same Tx]
  Outbox-->>Relay: FOR UPDATE SKIP LOCKED + lease_id
  Client->>Router: GET /api/v1/architecture/cases/{id}/replay?as_of=...
  Router->>Store: QueryBus -> ReplayCaseStateQuery (Read Replica)
```

## 4. Orchestrated Saga Pattern (`HighRiskAccountFreezeSaga`)

```mermaid
flowchart TD
  S1["1. validate_freeze_policy"] --> S2["2. emit_account_frozen_event"]
  S2 --> S3["3. dispatch_core_banking_webhook"]
  S3 --> S4["4. open_regulatory_escalation_case"]
  S4 --> Done["COMPLETED (Persisted in saga_executions)"]

  S3 -- Failure --> C2["Compensate 2: emit ACCOUNT_UNFROZEN"]
  S4 -- Failure --> C3["Compensate 3: webhook unfreeze notice"]
  C3 --> C2
  C2 --> Comp["COMPENSATED (Durable Compensation Trail)"]
```
