"""
Prometheus Metrics Registry and Exposition (Official prometheus-client)
======================================================================
Provides standard Prometheus metrics tracking for compliance, SLOs, and alerting:
- http_requests_total{method, endpoint, status}
- http_request_duration_seconds_bucket{endpoint, le}
- audit_events_total{event_type}
- transactions_ingested_total{decision, channel}
- transactions_scored_total{threat_level}
- rules_triggered_total{rule_name}
- outbox_pending_events
- asyncio_event_loop_lag_seconds / asyncio_event_loop_lag_current_seconds
- logic_rule_evaluation_duration_seconds
- logic_ml_inference_duration_seconds{model, status}
- logic_rule_degraded_total{rule_name}
- logic_idempotency_conflicts_total{layer, outcome}
- compute_executor_active_tasks{pool}

Supports shared-memory multi-process mode via PROMETHEUS_MULTIPROC_DIR.
"""

import hmac
import os
import time
from typing import cast

from prometheus_client import (
    REGISTRY,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    multiprocess,
)

DURATION_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
LAG_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0)
FAST_LOGIC_BUCKETS = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)

_is_multiproc = "PROMETHEUS_MULTIPROC_DIR" in os.environ

if _is_multiproc:
    # P0-01: Ensure multiproc dir exists even when K8s mounts fresh emptyDir over /tmp
    _multiproc_dir = os.environ["PROMETHEUS_MULTIPROC_DIR"]
    os.makedirs(_multiproc_dir, exist_ok=True)
    registry = CollectorRegistry()
    multiprocess.MultiProcessCollector(registry)
else:
    registry = REGISTRY


def _get_or_create_counter(
    name: str,
    documentation: str,
    labelnames: list[str] | None = None,
) -> Counter:
    try:
        return Counter(name, documentation, labelnames or [])
    except ValueError:
        return cast(Counter, REGISTRY._names_to_collectors[name])


def _get_or_create_histogram(
    name: str,
    documentation: str,
    labelnames: list[str] | None = None,
    buckets=DURATION_BUCKETS,
) -> Histogram:
    try:
        return Histogram(name, documentation, labelnames or [], buckets=buckets)
    except ValueError:
        return cast(Histogram, REGISTRY._names_to_collectors[name])


def _get_or_create_gauge(
    name: str,
    documentation: str,
    labelnames: list[str] | None = None,
) -> Gauge:
    try:
        return Gauge(name, documentation, labelnames or [])
    except ValueError:
        return cast(Gauge, REGISTRY._names_to_collectors[name])


http_requests_total = _get_or_create_counter(
    "http_requests_total",
    "Total number of HTTP requests processed.",
    ["method", "endpoint", "status"],
)

http_request_duration_seconds = _get_or_create_histogram(
    "http_request_duration_seconds",
    "HTTP request latency histogram in seconds.",
    ["endpoint"],
    buckets=DURATION_BUCKETS,
)

audit_events_total = _get_or_create_counter(
    "audit_events_total",
    "Total security and compliance audit events emitted.",
    ["event_type"],
)

transactions_ingested_total = _get_or_create_counter(
    "transactions_ingested_total",
    "Total financial transactions ingested by decision and channel.",
    ["decision", "channel"],
)

transactions_scored_total = _get_or_create_counter(
    "transactions_scored_total",
    "Total transactions scored by final compliance threat level.",
    ["threat_level"],
)

rules_triggered_total = _get_or_create_counter(
    "rules_triggered_total",
    "Total AML detection rule triggers by rule identifier.",
    ["rule_name"],
)

outbox_pending_events = _get_or_create_gauge(
    "outbox_pending_events",
    "Current count of pending/processing events in the transactional outbox.",
)

# ── Logic Pillar Runtime, Compute & Reliability SLIs ──────────────────────────

asyncio_event_loop_lag_seconds = _get_or_create_histogram(
    "asyncio_event_loop_lag_seconds",
    "Observed asyncio event loop scheduling lag in seconds.",
    buckets=LAG_BUCKETS,
)

asyncio_event_loop_lag_current_seconds = _get_or_create_gauge(
    "asyncio_event_loop_lag_current_seconds",
    "Most recent observed asyncio event loop scheduling lag in seconds.",
)

logic_rule_evaluation_duration_seconds = _get_or_create_histogram(
    "logic_rule_evaluation_duration_seconds",
    "End-to-end AML rules evaluation duration in seconds.",
    buckets=FAST_LOGIC_BUCKETS,
)

logic_ml_inference_duration_seconds = _get_or_create_histogram(
    "logic_ml_inference_duration_seconds",
    "ML risk inference duration in seconds by model and outcome status.",
    ["model", "status"],
    buckets=FAST_LOGIC_BUCKETS,
)

logic_rule_degraded_total = _get_or_create_counter(
    "logic_rule_degraded_total",
    "Total degraded AML rule evaluations caused by downstream dependency failures.",
    ["rule_name"],
)

logic_idempotency_conflicts_total = _get_or_create_counter(
    "logic_idempotency_conflicts_total",
    "Total idempotency cache hits, conflicts, mismatches, and L2 PostgreSQL fallbacks.",
    ["layer", "outcome"],
)

compute_executor_active_tasks = _get_or_create_gauge(
    "compute_executor_active_tasks",
    "Current active tasks executing in bounded bulkhead compute executors.",
    ["pool"],
)

# ── Storage Pillar SLIs (PostgreSQL Pools, Replication, Autovacuum & Redis) ──

db_pool_acquire_duration_seconds = _get_or_create_histogram(
    "db_pool_acquire_duration_seconds",
    "Time spent acquiring a PostgreSQL connection from asyncpg pool.",
    ["pool"],
    buckets=FAST_LOGIC_BUCKETS,
)

db_pool_connections_in_use = _get_or_create_gauge(
    "db_pool_connections_in_use",
    "Active checked-out connections in the asyncpg pool.",
    ["pool"],
)

db_pool_connections_idle = _get_or_create_gauge(
    "db_pool_connections_idle",
    "Idle available connections in the asyncpg pool.",
    ["pool"],
)

db_pool_connections_max = _get_or_create_gauge(
    "db_pool_connections_max",
    "Configured maximum size of the asyncpg connection pool.",
    ["pool"],
)

db_read_routing_total = _get_or_create_counter(
    "db_read_routing_total",
    "Read query routing decisions across replica vs primary stickiness/failover.",
    ["target", "reason"],
)

pg_replication_lag_seconds = _get_or_create_gauge(
    "pg_replication_lag_seconds",
    "Observed PostgreSQL streaming replication replay lag in seconds.",
)

pg_table_dead_tuples = _get_or_create_gauge(
    "pg_table_dead_tuples",
    "Estimated dead tuple count per hot PostgreSQL table (autovacuum health).",
    ["table"],
)

pg_table_live_tuples = _get_or_create_gauge(
    "pg_table_live_tuples",
    "Estimated live tuple count per hot PostgreSQL table.",
    ["table"],
)

pg_table_dead_tuple_ratio = _get_or_create_gauge(
    "pg_table_dead_tuple_ratio",
    "Dead-to-total tuple bloat ratio per hot PostgreSQL table.",
    ["table"],
)

pg_stat_statements_mean_exec_seconds = _get_or_create_gauge(
    "pg_stat_statements_mean_exec_seconds",
    "Mean execution duration in seconds for top slow SQL query groups from pg_stat_statements.",
    ["query_group"],
)

pg_stat_statements_max_exec_seconds = _get_or_create_gauge(
    "pg_stat_statements_max_exec_seconds",
    "Max execution duration in seconds for top slow SQL query groups from pg_stat_statements.",
    ["query_group"],
)

redis_cache_hit_ratio = _get_or_create_gauge(
    "redis_cache_hit_ratio",
    "Redis keyspace hit ratio (hits / (hits + misses)) by role (state vs cache).",
    ["role"],
)

redis_evicted_keys_total = _get_or_create_gauge(
    "redis_evicted_keys_total",
    "Cumulative Redis evicted keys reported by INFO stats by role.",
    ["role"],
)

redis_mem_fragmentation_ratio = _get_or_create_gauge(
    "redis_mem_fragmentation_ratio",
    "Redis memory fragmentation ratio reported by INFO memory by role.",
    ["role"],
)

redis_used_memory_bytes = _get_or_create_gauge(
    "redis_used_memory_bytes",
    "Redis used memory in bytes reported by INFO memory by role.",
    ["role"],
)

storage_cache_operations_total = _get_or_create_counter(
    "storage_cache_operations_total",
    "Cache-aside operation outcomes by namespace (hit, miss, negative_hit, stampede_wait_hit, per_refresh, error_failopen, invalidate).",
    ["namespace", "outcome"],
)

auth_login_failures_total = _get_or_create_counter(
    "auth_login_failures_total",
    "Total authentication failure events by normalized reason.",
    ["reason"],
)

auth_account_lockouts_total = _get_or_create_counter(
    "auth_account_lockouts_total",
    "Total account lockout and password-spray mitigation events by trigger.",
    ["trigger"],
)

db_deadlock_retries_total = _get_or_create_counter(
    "db_deadlock_retries_total",
    "Total PostgreSQL deadlock (40P01) and serialization (40001) retry events by operation and outcome.",
    ["operation", "sqlstate", "outcome"],
)

db_slow_queries_total = _get_or_create_counter(
    "db_slow_queries_total",
    "Total PostgreSQL queries exceeding the application slow-query threshold.",
    ["method"],
)

db_query_duration_seconds = _get_or_create_histogram(
    "db_query_duration_seconds",
    "Application-observed PostgreSQL slow query duration in seconds.",
    ["method"],
    buckets=(0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0),
)

# ── Section 8: Worker, Error Tracking, Compliance SLA, Audit & SLO Metrics ───

aml_worker_messages_processed_total = _get_or_create_counter(
    "aml_worker_messages_processed_total",
    "Total background worker messages/jobs processed by worker and outcome.",
    ["worker", "outcome"],
)

aml_worker_batch_duration_seconds = _get_or_create_histogram(
    "aml_worker_batch_duration_seconds",
    "Background worker batch or message execution duration in seconds.",
    ["worker"],
    buckets=DURATION_BUCKETS,
)

aml_worker_dlq_messages_total = _get_or_create_counter(
    "aml_worker_dlq_messages_total",
    "Total background worker messages routed to dead-letter handling by worker and reason.",
    ["worker", "reason"],
)

aml_worker_last_heartbeat_timestamp_seconds = _get_or_create_gauge(
    "aml_worker_last_heartbeat_timestamp_seconds",
    "Unix epoch timestamp of the most recent background worker heartbeat tick.",
    ["worker"],
)

aml_unhandled_exceptions_total = _get_or_create_counter(
    "aml_unhandled_exceptions_total",
    "Total unhandled exceptions captured across API, IAM, and background workers.",
    ["service", "exception_type"],
)

aml_sla_breaches_total = _get_or_create_counter(
    "aml_sla_breaches_total",
    "Total compliance SLA escalations emitted by category and severity.",
    ["category", "severity"],
)

aml_sla_active_breaches = _get_or_create_gauge(
    "aml_sla_active_breaches",
    "Active unresolved compliance SLA breaches observed on the most recent sweep.",
    ["category"],
)

aml_sar_deadline_days_remaining_min = _get_or_create_gauge(
    "aml_sar_deadline_days_remaining_min",
    "Minimum remaining days until the 30-day BSA SAR filing deadline across active drafts.",
)

aml_audit_chain_valid = _get_or_create_gauge(
    "aml_audit_chain_valid",
    "Cryptographic audit_log SHA-256 hash chain verification result (1=valid, 0=tampered).",
    ["tenant_scope"],
)

aml_slo_error_budget_remaining_ratio = _get_or_create_gauge(
    "aml_slo_error_budget_remaining_ratio",
    "Projected 30-day SLO error budget remaining ratio (1.0=full budget, 0.0=exhausted).",
    ["slo"],
)

aml_slo_burn_rate = _get_or_create_gauge(
    "aml_slo_burn_rate",
    "Current SLO error-budget burn rate multiplier by SLO name and evaluation window.",
    ["slo", "window"],
)

# ── Section 9: Defense-in-Depth Security Metrics ─────────────────────────────

aml_csp_violations_total = _get_or_create_counter(
    "aml_csp_violations_total",
    "Total browser Content-Security-Policy violation reports received by violated directive.",
    ["violated_directive"],
)

aml_cert_pin_failures_total = _get_or_create_counter(
    "aml_cert_pin_failures_total",
    "Total outbound TLS SPKI certificate pin mismatches detected by target.",
    ["target"],
)

aml_vault_last_renewal_timestamp_seconds = _get_or_create_gauge(
    "aml_vault_last_renewal_timestamp_seconds",
    "Unix epoch timestamp of the most recent successful HashiCorp Vault bootstrap or renewal.",
)

aml_malware_scans_total = _get_or_create_counter(
    "aml_malware_scans_total",
    "Total uploaded file malware/virus inspections by outcome and reason.",
    ["outcome", "reason"],
)

aml_upload_validations_total = _get_or_create_counter(
    "aml_upload_validations_total",
    "Total file upload policy validation outcomes by upload surface, outcome, and reason.",
    ["surface", "outcome", "reason"],
)

aml_image_recompressions_total = _get_or_create_counter(
    "aml_image_recompressions_total",
    "Total uploaded image decode/recompression operations by format and outcome.",
    ["format", "outcome"],
)

aml_quarantine_promotions_total = _get_or_create_counter(
    "aml_quarantine_promotions_total",
    "Total pre-signed S3 quarantine upload promotion outcomes.",
    ["outcome"],
)

aml_ransomware_anomaly_total = _get_or_create_counter(
    "aml_ransomware_anomaly_total",
    "Total ransomware anomaly tripwire detections by signal type.",
    ["signal"],
)

aml_edge_blocks_total = _get_or_create_counter(
    "aml_edge_blocks_total",
    "Total inbound HTTP requests blocked by EdgeThreatProtectionMiddleware by reason.",
    ["reason"],
)

aml_honeypot_hits_total = _get_or_create_counter(
    "aml_honeypot_hits_total",
    "Total decoy honeypot path, form-field, or canary token triggers.",
    ["trap_path"],
)

aml_bot_challenges_total = _get_or_create_counter(
    "aml_bot_challenges_total",
    "Total Turnstile / bot challenge verification outcomes.",
    ["outcome"],
)

# Section 15: Enterprise Platform Telemetry
aml_tenant_quota_utilization_ratio = _get_or_create_gauge(
    "aml_tenant_quota_utilization_ratio",
    "Latest evaluated tenant usage quota utilization ratio (0.0-1.0+) by quota dimension.",
    ["metric"],
)

aml_api_quota_rejections_total = _get_or_create_counter(
    "aml_api_quota_rejections_total",
    "Total HTTP 429 API quota rejections enforced by TenantApiQuotaMiddleware.",
    ["plan"],
)

aml_feature_flag_evaluations_total = _get_or_create_counter(
    "aml_feature_flag_evaluations_total",
    "Total enterprise feature flag evaluations by flag key and outcome.",
    ["flag_key", "outcome"],
)

aml_plugin_executions_total = _get_or_create_counter(
    "aml_plugin_executions_total",
    "Total sandboxed enterprise AML plugin hook executions by plugin key, hook, and outcome.",
    ["plugin_key", "hook", "outcome"],
)

# Section 16: Architecture (Event Sourcing & Durable Saga) Telemetry
aml_domain_events_appended_total = _get_or_create_counter(
    "aml_domain_events_appended_total",
    "Total immutable WORM domain events appended by aggregate type and event type.",
    ["aggregate_type", "event_type"],
)

aml_saga_executions_total = _get_or_create_counter(
    "aml_saga_executions_total",
    "Total durable Saga orchestrator terminal executions by saga name and final status.",
    ["saga_name", "status"],
)


def record_http_request(method: str, endpoint: str, status_code: int, duration_seconds: float):
    """Records an incoming HTTP request execution."""
    if http_requests_total:
        http_requests_total.labels(method=method, endpoint=endpoint, status=str(status_code)).inc()
    if http_request_duration_seconds:
        http_request_duration_seconds.labels(endpoint=endpoint).observe(duration_seconds)


def record_audit_event(event_type: str):
    """Records an emitted security / compliance audit event."""
    if audit_events_total:
        audit_events_total.labels(event_type=event_type).inc()


def record_transaction_ingested(decision: str = "APPROVED", channel: str = "Wire"):
    if transactions_ingested_total:
        transactions_ingested_total.labels(decision=str(decision), channel=str(channel or "Unknown")).inc()


def record_transaction_scored(threat_level: str = "NONE"):
    if transactions_scored_total:
        transactions_scored_total.labels(threat_level=str(threat_level or "NONE")).inc()


def record_rule_triggered(rule_name: str):
    if rules_triggered_total:
        rules_triggered_total.labels(rule_name=str(rule_name)).inc()


def set_outbox_pending_events(count: int):
    if outbox_pending_events:
        outbox_pending_events.set(max(0, int(count)))


def record_event_loop_lag(lag_seconds: float):
    val = max(0.0, float(lag_seconds))
    if asyncio_event_loop_lag_seconds:
        asyncio_event_loop_lag_seconds.observe(val)
    if asyncio_event_loop_lag_current_seconds:
        asyncio_event_loop_lag_current_seconds.set(val)


def record_rule_evaluation_duration(duration_seconds: float):
    if logic_rule_evaluation_duration_seconds:
        logic_rule_evaluation_duration_seconds.observe(max(0.0, float(duration_seconds)))


def record_ml_inference_duration(model: str, status: str, duration_seconds: float):
    if logic_ml_inference_duration_seconds:
        logic_ml_inference_duration_seconds.labels(model=str(model), status=str(status)).observe(
            max(0.0, float(duration_seconds))
        )


def record_rule_degraded(rule_name: str):
    if logic_rule_degraded_total:
        logic_rule_degraded_total.labels(rule_name=str(rule_name)).inc()


def record_idempotency_event(layer: str, outcome: str):
    if logic_idempotency_conflicts_total:
        logic_idempotency_conflicts_total.labels(layer=str(layer), outcome=str(outcome)).inc()


def update_executor_active_tasks(pool: str, delta: int):
    if compute_executor_active_tasks:
        gauge = compute_executor_active_tasks.labels(pool=str(pool))
        if delta > 0:
            gauge.inc(delta)
        elif delta < 0:
            gauge.dec(abs(delta))


def record_db_pool_acquire(
    pool_name: str,
    duration_seconds: float,
    *,
    in_use: int | None = None,
    idle: int | None = None,
    max_size: int | None = None,
):
    label = str(pool_name)
    if db_pool_acquire_duration_seconds:
        db_pool_acquire_duration_seconds.labels(pool=label).observe(max(0.0, float(duration_seconds)))
    if in_use is not None and db_pool_connections_in_use:
        db_pool_connections_in_use.labels(pool=label).set(max(0, int(in_use)))
    if idle is not None and db_pool_connections_idle:
        db_pool_connections_idle.labels(pool=label).set(max(0, int(idle)))
    if max_size is not None and db_pool_connections_max:
        db_pool_connections_max.labels(pool=label).set(max(0, int(max_size)))


def record_db_read_routing(target: str, reason: str):
    if db_read_routing_total:
        db_read_routing_total.labels(target=str(target), reason=str(reason)).inc()


def set_pg_replication_lag(lag_seconds: float):
    if pg_replication_lag_seconds:
        pg_replication_lag_seconds.set(max(0.0, float(lag_seconds)))


def set_pg_table_bloat(table: str, live_tuples: int, dead_tuples: int):
    tbl = str(table)
    live = max(0, int(live_tuples))
    dead = max(0, int(dead_tuples))
    total = live + dead
    ratio = (dead / total) if total > 0 else 0.0
    if pg_table_live_tuples:
        pg_table_live_tuples.labels(table=tbl).set(live)
    if pg_table_dead_tuples:
        pg_table_dead_tuples.labels(table=tbl).set(dead)
    if pg_table_dead_tuple_ratio:
        pg_table_dead_tuple_ratio.labels(table=tbl).set(ratio)


def set_pg_stat_statement_latency(query_group: str, mean_seconds: float, max_seconds: float):
    grp = str(query_group)
    if pg_stat_statements_mean_exec_seconds:
        pg_stat_statements_mean_exec_seconds.labels(query_group=grp).set(max(0.0, float(mean_seconds)))
    if pg_stat_statements_max_exec_seconds:
        pg_stat_statements_max_exec_seconds.labels(query_group=grp).set(max(0.0, float(max_seconds)))


def record_db_deadlock_retry(operation: str, sqlstate: str, outcome: str):
    if db_deadlock_retries_total:
        db_deadlock_retries_total.labels(
            operation=str(operation)[:64],
            sqlstate=str(sqlstate),
            outcome=str(outcome),
        ).inc()


def record_db_slow_query(method: str, duration_seconds: float):
    m = str(method)
    if db_slow_queries_total:
        db_slow_queries_total.labels(method=m).inc()
    if db_query_duration_seconds:
        db_query_duration_seconds.labels(method=m).observe(max(0.0, float(duration_seconds)))


def set_redis_storage_stats(
    role: str,
    *,
    hit_ratio: float,
    evicted_keys: int,
    mem_fragmentation_ratio: float,
    used_memory_bytes: int,
):
    r = str(role)
    if redis_cache_hit_ratio:
        redis_cache_hit_ratio.labels(role=r).set(max(0.0, min(1.0, float(hit_ratio))))
    if redis_evicted_keys_total:
        redis_evicted_keys_total.labels(role=r).set(max(0, int(evicted_keys)))
    if redis_mem_fragmentation_ratio:
        redis_mem_fragmentation_ratio.labels(role=r).set(max(0.0, float(mem_fragmentation_ratio)))
    if redis_used_memory_bytes:
        redis_used_memory_bytes.labels(role=r).set(max(0, int(used_memory_bytes)))


def record_cache_operation(namespace: str, outcome: str):
    if storage_cache_operations_total:
        storage_cache_operations_total.labels(namespace=str(namespace), outcome=str(outcome)).inc()


def record_auth_login_failure(reason: str):
    if auth_login_failures_total:
        auth_login_failures_total.labels(reason=str(reason)).inc()


def record_auth_lockout(trigger: str):
    if auth_account_lockouts_total:
        auth_account_lockouts_total.labels(trigger=str(trigger)).inc()


def record_worker_message(worker: str, outcome: str = "success"):
    if aml_worker_messages_processed_total:
        aml_worker_messages_processed_total.labels(
            worker=str(worker)[:48], outcome=str(outcome)[:32]
        ).inc()


def record_worker_batch_duration(worker: str, duration_seconds: float):
    if aml_worker_batch_duration_seconds:
        aml_worker_batch_duration_seconds.labels(worker=str(worker)[:48]).observe(
            max(0.0, float(duration_seconds))
        )


def record_worker_dlq_message(worker: str, reason: str = "unknown"):
    if aml_worker_dlq_messages_total:
        aml_worker_dlq_messages_total.labels(
            worker=str(worker)[:48], reason=str(reason)[:48]
        ).inc()


def set_worker_heartbeat(worker: str, timestamp_seconds: float | None = None):
    if aml_worker_last_heartbeat_timestamp_seconds:
        ts = time.time() if timestamp_seconds is None else float(timestamp_seconds)
        aml_worker_last_heartbeat_timestamp_seconds.labels(worker=str(worker)[:48]).set(max(0.0, ts))


def record_unhandled_exception(service: str, exception_type: str):
    if aml_unhandled_exceptions_total:
        aml_unhandled_exceptions_total.labels(
            service=str(service)[:48], exception_type=str(exception_type)[:64]
        ).inc()


def record_sla_breach(category: str, severity: str, count: int = 1):
    if aml_sla_breaches_total and count > 0:
        aml_sla_breaches_total.labels(
            category=str(category)[:48], severity=str(severity)[:32]
        ).inc(int(count))


def set_sla_active_breaches(category: str, count: int):
    if aml_sla_active_breaches:
        aml_sla_active_breaches.labels(category=str(category)[:48]).set(max(0, int(count)))


def set_sar_deadline_days_remaining_min(days: float):
    if aml_sar_deadline_days_remaining_min:
        aml_sar_deadline_days_remaining_min.set(float(days))


def set_audit_chain_valid(tenant_scope: str, valid: bool):
    if aml_audit_chain_valid:
        aml_audit_chain_valid.labels(tenant_scope=str(tenant_scope)[:64]).set(1.0 if valid else 0.0)


def set_slo_budget_metrics(slo: str, remaining_ratio: float, burn_rates: dict[str, float]):
    slo_label = str(slo)[:48]
    if aml_slo_error_budget_remaining_ratio:
        aml_slo_error_budget_remaining_ratio.labels(slo=slo_label).set(
            max(0.0, min(1.0, float(remaining_ratio)))
        )
    if aml_slo_burn_rate:
        for window, rate_val in burn_rates.items():
            aml_slo_burn_rate.labels(slo=slo_label, window=str(window)[:16]).set(
                max(0.0, float(rate_val))
            )


def record_csp_violation(violated_directive: str):
    if aml_csp_violations_total:
        aml_csp_violations_total.labels(
            violated_directive=str(violated_directive or "unknown")[:48]
        ).inc()


def record_cert_pin_failure(target: str):
    if aml_cert_pin_failures_total:
        aml_cert_pin_failures_total.labels(target=str(target or "unknown")[:64]).inc()


def set_vault_last_renewal_timestamp(timestamp_seconds: float | None = None):
    if aml_vault_last_renewal_timestamp_seconds:
        ts = time.time() if timestamp_seconds is None else float(timestamp_seconds)
        aml_vault_last_renewal_timestamp_seconds.set(max(0.0, ts))


def record_malware_scan(outcome: str, reason: str):
    if aml_malware_scans_total:
        aml_malware_scans_total.labels(
            outcome=str(outcome)[:24], reason=str(reason)[:48]
        ).inc()


def record_upload_validation(surface: str, outcome: str, reason: str):
    if aml_upload_validations_total:
        aml_upload_validations_total.labels(
            surface=str(surface)[:24],
            outcome=str(outcome)[:24],
            reason=str(reason)[:48],
        ).inc()


def record_image_recompression(image_format: str, outcome: str):
    if aml_image_recompressions_total:
        aml_image_recompressions_total.labels(
            format=str(image_format)[:16],
            outcome=str(outcome)[:24],
        ).inc()


def record_quarantine_promotion(outcome: str):
    if aml_quarantine_promotions_total:
        aml_quarantine_promotions_total.labels(outcome=str(outcome)[:24]).inc()


def record_ransomware_anomaly(signal: str):
    if aml_ransomware_anomaly_total:
        aml_ransomware_anomaly_total.labels(signal=str(signal)[:48]).inc()


def record_edge_block(reason: str):
    if aml_edge_blocks_total:
        aml_edge_blocks_total.labels(reason=str(reason)[:48]).inc()


def record_honeypot_hit(trap_path: str):
    if aml_honeypot_hits_total:
        aml_honeypot_hits_total.labels(trap_path=str(trap_path)[:64]).inc()


def record_bot_challenge(outcome: str):
    if aml_bot_challenges_total:
        aml_bot_challenges_total.labels(outcome=str(outcome)[:32]).inc()


def set_tenant_quota_utilization(metric: str, ratio: float):
    if aml_tenant_quota_utilization_ratio:
        aml_tenant_quota_utilization_ratio.labels(metric=str(metric)[:32]).set(max(0.0, float(ratio)))


def record_api_quota_rejection(plan: str = "DEFAULT"):
    if aml_api_quota_rejections_total:
        aml_api_quota_rejections_total.labels(plan=str(plan or "DEFAULT")[:32]).inc()


def record_feature_flag_evaluation(flag_key: str, outcome: str):
    if aml_feature_flag_evaluations_total:
        aml_feature_flag_evaluations_total.labels(
            flag_key=str(flag_key or "unknown")[:48],
            outcome=str(outcome)[:16],
        ).inc()


def record_plugin_execution(plugin_key: str, hook: str, outcome: str):
    if aml_plugin_executions_total:
        aml_plugin_executions_total.labels(
            plugin_key=str(plugin_key or "unknown")[:48],
            hook=str(hook or "unknown")[:32],
            outcome=str(outcome)[:24],
        ).inc()


def record_domain_event_appended(aggregate_type: str, event_type: str):
    if aml_domain_events_appended_total:
        aml_domain_events_appended_total.labels(
            aggregate_type=str(aggregate_type or "UNKNOWN")[:48],
            event_type=str(event_type or "UNKNOWN")[:64],
        ).inc()


def record_saga_execution(saga_name: str, status: str):
    if aml_saga_executions_total:
        aml_saga_executions_total.labels(
            saga_name=str(saga_name or "UNKNOWN")[:64],
            status=str(status or "UNKNOWN")[:24],
        ).inc()


def verify_metrics_scrape_auth(
    authorization: str | None = None,
    x_metrics_token: str | None = None,
) -> bool:
    """
    Fail-closed Prometheus scrape authentication helper shared by Core API, IAM,
    and standalone background worker metrics servers. Supports zero-downtime
    dual-secret rotation via `METRICS_SECRET_PREVIOUS`.
    """
    from config import settings

    metrics_secret = (getattr(settings, "metrics_secret", "") or os.getenv("METRICS_SECRET", "")).strip()
    metrics_secret_prev = (
        getattr(settings, "metrics_secret_previous", "") or os.getenv("METRICS_SECRET_PREVIOUS", "")
    ).strip()
    is_hardened_now = getattr(settings, "is_hardened", settings.is_production)
    if not (is_hardened_now or metrics_secret):
        return True
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
    elif x_metrics_token:
        token = x_metrics_token.strip()
    if not metrics_secret or not token:
        return False
    if hmac.compare_digest(token, metrics_secret):
        return True
    return bool(metrics_secret_prev and hmac.compare_digest(token, metrics_secret_prev))


def generate_metrics_text() -> str:
    """Renders all registered metrics into Prometheus text exposition format."""
    if "PROMETHEUS_MULTIPROC_DIR" in os.environ:
        reg = CollectorRegistry()
        multiprocess.MultiProcessCollector(reg)
        return generate_latest(reg).decode("utf-8")
    return generate_latest(REGISTRY).decode("utf-8")
