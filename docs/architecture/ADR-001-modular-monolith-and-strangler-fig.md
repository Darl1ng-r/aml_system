# ADR-001: Modular Monolith Core with Strangler-Fig IAM Microservice & Event-Driven Workers

- **Status:** Accepted
- **Date:** 2026-12-08
- **Decision Makers:** AML Platform Engineering & Compliance Architecture

## Context

Regulated Anti-Money Laundering (AML) transaction monitoring requires:
1. **Strict ACID atomicity** across transaction scoring, ledger persistence, deduplicated alerts, BSA CTR evaluation, WORM `audit_log` hash-chaining, and `transactional_outbox` publishing — without slow, fragile distributed 2-Phase Commit (2PC).
2. **Low-latency operational simplicity** for self-hosted open-source institutions running on modest clusters as well as horizontally scaled enterprise cells.
3. **Independent scaling & blast-radius isolation** for high-throughput auth/JWKS traffic and heavy asynchronous workloads (Kafka scoring, outbox relay, PDF/ZIP examiner packet generation, Neo4j graph sync).

## Decision

AML Sentinel adopts a **Modular Monolith Core (`main.py`)** organized by DDD Bounded Contexts and enforced by AST Clean Architecture fitness functions (`architecture/fitness.py`), paired with **selective Strangler-Fig extraction** where scaling, security, or runtime boundaries actually justify separate processes:

| Deployment Unit | Style | Why Here |
|---|---|---|
| **Core AML API (`main.py`)** | Bounded-Context Modular Monolith | Single PostgreSQL ACID commit binds transaction scoring, Four-Eyes compliance workflows, WORM `audit_log`, `domain_events`, and `transactional_outbox` with zero network hops or 2PC. |
| **IAM Service (`services/iam/app.py`)** | Extracted Microservice (behind Envoy) | Isolates credential verification, Argon2id hashing, MFA/WebAuthn, and RS256 JWKS key signing into an independently scalable zero-trust security boundary (`docker-compose.microservices.yml`). |
| **Async Event Workers (`workers/*`, `scripts/sync_worker.py`)** | Independently Scaled KEDA Consumers | Absorbs bursty Redpanda scoring, outbound webhook/SIEM outbox fan-out, heavy SAR/examiner export jobs, and Neo4j graph syncing without impacting P99 HTTP latency. |

## Extraction Rubric (When to Extract Another Microservice)

A Bounded Context inside the Modular Monolith MAY only be extracted into an independent microservice when **at least two** of the following measurable triggers are met:
1. **Independent scaling profile** (>5x CPU/memory skew vs. Core API under sustained load).
2. **Distinct security / compliance boundary** (e.g., HSM/KMS key custody or PCI/PII enclave isolation).
3. **Independent release cadence & team ownership** (>2 dedicated squads blocked on shared deployment locks).
4. **Zero synchronous ACID coupling** — all cross-context interactions already flow asynchronously through `domain_events` + `transactional_outbox` or orchestrated Sagas (`architecture/saga.py`).

## Consequences

- **Positive:** Eliminates premature distributed monolith overhead, preserves sub-50ms single-transaction ACID compliance invariants, keeps self-hosted deployment cost minimal, and preserves clean Strangler-Fig seams via Hexagonal Ports (`architecture/ports.py`).
- **Guardrail:** Module coupling is actively prevented via automated AST fitness tests (`architecture/fitness.py` + `scripts/verify_launch_architecture.py`), ensuring `domain/`, `architecture/`, `schemas/`, `services/`, `repositories/`, and `routers/` strictly obey the Clean Architecture Dependency Rule.
