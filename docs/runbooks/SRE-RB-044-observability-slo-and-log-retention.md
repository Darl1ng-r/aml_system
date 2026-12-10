# SRE-RB-044 — Observability, SLO Error Budgets, Audit Integrity & Log Retention

- **Owner:** Platform SRE & Compliance Engineering
- **Last Verified:** 2026-12-06
- **Related Manifests:**
  - `deployments/monitoring/prometheus-recording-rules.yaml`
  - `deployments/monitoring/prometheus-slo-rules.yaml`
  - `deployments/monitoring/prometheus-rules.yaml`
  - `deployments/monitoring/alertmanager.yaml`
  - `deployments/monitoring/prometheus.yaml`
  - `deployments/monitoring/log-retention-policy.yaml`
  - `deployments/monitoring/dashboards/*.json`

---

## 1. SLO Burn-Rate Triage {#slo-burn-rate-triage}

The platform enforces a **99.95% 30-day availability SLO** (`0.05%` error budget = **21.6 minutes / 30 days**):

| Alert | Windows | Burn Rate | Severity | Action |
| :--- | :--- | :---: | :---: | :--- |
| `AMLHighErrorBurnRateFast` | `5m` + `1h` | `14.4x` | `critical` | Page on-call; halt non-emergency deploys immediately (`DEPLOYMENT_FREEZE`) |
| `AMLHighErrorBurnRateMedium` | `30m` + `6h` | `6.0x` | `critical` | Page on-call; verify release rollback & downstream dependencies |
| `AMLHighErrorBurnRateSlow` | `6h` + `3d` | `1.0x` | `warning` | Create P2 reliability ticket; review `CAUTION` error-budget policy |

### Quick Commands
1. Query live runtime SLO and release-freeze posture (requires `ADMIN`, `SUPER_ADMIN`, `MLRO`, or `AUDITOR` JWT):
   ```bash
   curl -sS -H "Authorization: Bearer $TOKEN" https://<api-host>/api/v1/health/slo | jq .
   ```
2. Open Grafana dashboard **`AML SLOs, Error Budgets & Compliance SLAs`** (`uid: aml-slo-error-budgets`).
3. If `release_policy == "DEPLOYMENT_FREEZE"`, pause feature rollouts until `remaining_percent > 25%` or incident postmortem & mitigation PR are approved by Engineering Lead + MLRO.

---

## 2. Latency SLO Investigation {#latency-slo-investigation}

Triggered by `AMLScoreLatencyP99Breach` (`endpoint="/api/v1/transactions/score"` p99 > `500ms` for `5m`):

1. Check `AML Resilience, Storage & Workers Dashboard` (`uid: aml-resilience-storage`):
   - `asyncio_event_loop_lag_seconds` p99 (if > `0.12s`, inspect CPU-bound rules/ML offloading).
   - `db_pool_connections_in_use / db_pool_connections_max` (if > `0.85`, verify PgBouncer & slow queries via `pg_stat_statements_max_exec_seconds`).
   - `redis_cache_hit_ratio` (cache stampede or eviction spike).
   - `aml_outbound_circuit_breaker_state` (slow sanctions/FX external APIs).
2. Inspect `logic_rule_evaluation_duration_seconds` and `logic_ml_inference_duration_seconds`.

---

## 3. Distributed Trace Debugging {#distributed-trace-debugging}

Every HTTP response includes:
- `X-Correlation-ID` (propagated across `http_client.py`, `transactional_outbox`, Redpanda/Kafka, and all 4 workers: `outbox_relay`, `scoring_worker`, `job_worker`, `sync_worker`).
- `X-Trace-ID` (32-hex W3C OpenTelemetry trace ID when tracing is active).

### Tracing a Failed Transaction End-to-End
1. Grab `X-Correlation-ID` or `X-Trace-ID` from the client error response or Sentry event tags (`correlation_id`, `trace_id`, `cell_id`, `region`).
2. Query Loki / ELK across all services:
   ```logql
   {namespace="aml-system"} | json | correlation_id="<cid>"
   ```
3. Search the 32-hex `trace_id` in Jaeger/Tempo to inspect parent HTTP span → `outbox.relay.*` → `scoring_worker.process_message` → `sync_worker.process_message`.

---

## 4. Compliance SLA Escalations {#compliance-sla-escalations}

- **Alert Triage SLA Windows:** `CRITICAL` = `24h`, `HIGH` = `72h`, `MEDIUM` = `168h`.
- **Statutory BSA SAR Deadline:** **30 calendar days** from initial detection (FinCEN 31 CFR § 1020.320).
- When `AMLSARDeadlineImminent` fires (`aml_sar_deadline_days_remaining_min <= 3`):
  1. Immediately notify the designated **MLRO** via `#aml-compliance-mlro` and PagerDuty.
  2. Review pending drafts inside `/sar/editor` and complete four-eyes maker-checker approval prior to filing deadline.
  3. Record any lawful 30-day extension justification (no suspect identified) in the immutable audit trail.

---

## 5. Audit Hash-Chain Tamper Response {#audit-hash-chain-tamper-response}

Triggered immediately (`for: 0m`) by `AMLAuditHashChainTampered` (`aml_audit_chain_valid == 0`):

1. **DO NOT** run `TRUNCATE`, `UPDATE`, `DELETE`, or detach partitions on `audit_log`.
2. Verify all 36 `SQLSTATE 42501` WORM triggers remain active using `scripts/dr_failover_drill.py`.
3. Capture the exact `tampered_record_id`, `reason`, and `hash_versions` from `GET /api/v1/audit/verify-chain`.
4. Note hash version semantics:
   - `v2` rows (`details._hv == 2`) cryptographically bind `prev_hash`, `created_at`, `tenant_id`, `actor_id`, `actor_role`, `action`, `resource_type`, `resource_id`, `before_state`, `after_state`, and `details` into a 64-hex SHA-256 digest (`Audit H10`).
   - Legacy `v1` rows (no `_hv` key) verify against the legacy `v1` formula; `v2` rows **never** fall back to `v1`.
5. Snapshot the PostgreSQL volume and compare against PITR encrypted backups and S3 WORM `audit-archives/` SHA-256 manifests. Escalate to SecOps + CISO + Legal.

---

## 6. Watchdog Silence Response {#watchdog-silence-response}

`Watchdog` fires continuously (`vector(1)` → `watchdog-deadmanssnitch`). If the external dead-man's-switch stops receiving heartbeats for **> 10 minutes**:
1. Check Prometheus pod health and rule evaluation status (`/rules`).
2. Check Alertmanager pod health and cluster gossip (`/api/v2/status`).
3. Verify mounted secret `/etc/alertmanager/secrets/watchdog_webhook_url` and egress firewall rules.

---

## 7. Log Retention & 5-Year BSA Audit Archive Export / Restore

Retention tiers are defined declaratively in `deployments/monitoring/log-retention-policy.yaml`:
- `30d`: HTTP access logs (`aml.access`) & `DEBUG` logs (Loki); hot Prometheus TSDB.
- `90d`: Standard application JSON logs (Loki).
- `365d`: IAM/security logs (Loki) & online hot PostgreSQL `audit_log` partitions.
- `400d`: Long-term downsampled Prometheus metrics (Thanos/object storage).
- `1825d` (**5 years**): `audit_log` monthly partitions archived to S3 with **Object Lock `COMPLIANCE` mode**.

### Running Monthly Archival Safely
```bash
# 1. Dry-run (default — safe inspection only)
.venv/bin/python scripts/export_audit_archive.py --hot-days 365

# 2. Export + SHA-256 manifest + S3 Object Lock COMPLIANCE upload (keeps partition attached)
.venv/bin/python scripts/export_audit_archive.py --execute --output-dir /var/backups/audit --s3-bucket aml-audit-worm-prod

# 3. Only after independent checksum verification, detach partition CONCURRENTLY (never DROP immediately)
.venv/bin/python scripts/export_audit_archive.py --execute --output-dir /var/backups/audit --s3-bucket aml-audit-worm-prod --detach-verified
```

### Validating Pre-Launch Monitoring Gate
```bash
.venv/bin/python scripts/verify_launch_monitoring.py
```
