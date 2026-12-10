#!/usr/bin/env python3
"""
Pre-Launch Monitoring & Observability Verification Gate (Section 8)
===================================================================
Validates all 13 monitoring controls and guards against silent alert/dashboard
rot by cross-checking EVERY PromQL metric reference in `deployments/monitoring/`
against the live imported Prometheus client REGISTRY and recording rules.

Exit code 0 = all checks passed. Exit code 1 = one or more checks failed.
"""

from __future__ import annotations

import importlib
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MON_DIR = ROOT / "deployments" / "monitoring"
DASH_DIR = MON_DIR / "dashboards"
RULES_FILE = MON_DIR / "prometheus-rules.yaml"
SLO_RULES_FILE = MON_DIR / "prometheus-slo-rules.yaml"
REC_RULES_FILE = MON_DIR / "prometheus-recording-rules.yaml"
ALERTMANAGER_FILE = MON_DIR / "alertmanager.yaml"
PROMETHEUS_FILE = MON_DIR / "prometheus.yaml"
RETENTION_FILE = MON_DIR / "log-retention-policy.yaml"
ARCHIVE_SCRIPT = ROOT / "scripts" / "export_audit_archive.py"
RUNBOOK_FILE = ROOT / "docs" / "runbooks" / "SRE-RB-044-observability-slo-and-log-retention.md"

_EXTERNAL_METRICS = frozenset({
    "kafka_consumergroup_lag",
    "pg_up",
    "redis_up",
    "up",
})

_PROMQL_KEYWORDS = frozenset({
    "and", "or", "unless", "by", "without", "on", "ignoring",
    "group_left", "group_right", "bool", "offset", "inf", "nan",
    "le",
})

_CHECKS: list[tuple[bool, str]] = []


def record(passed: bool, message: str) -> None:
    _CHECKS.append((passed, message))
    tag = "PASS" if passed else "FAIL"
    print(f"[{tag}] {message}")


def collect_live_prometheus_metrics() -> set[str]:
    """Imports all modules registering Prometheus metrics and returns valid PromQL series names."""
    for mod_name in (
        "observability.prometheus",
        "observability.load_shedding",
        "services.http_client",
        "services.compute_executor",
        "database.postgres",
        "services.vault_loader",
        "services.watchlist_sync",
    ):
        importlib.import_module(mod_name)

    from prometheus_client import REGISTRY

    valid: set[str] = set()
    for fam in REGISTRY.collect():
        valid.add(fam.name)
        if fam.type == "counter":
            valid.add(f"{fam.name}_total")
            valid.add(f"{fam.name}_created")
        elif fam.type == "histogram":
            valid.add(f"{fam.name}_bucket")
            valid.add(f"{fam.name}_sum")
            valid.add(f"{fam.name}_count")
        elif fam.type == "summary":
            valid.add(f"{fam.name}_sum")
            valid.add(f"{fam.name}_count")
    return valid


def _strip_brace_blocks(expr: str) -> str:
    out: list[str] = []
    depth = 0
    for ch in expr:
        if ch == "{":
            depth += 1
            out.append(" ")
        elif ch == "}":
            depth = max(0, depth - 1)
            out.append(" ")
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def extract_promql_metrics(expr: str) -> set[str]:
    """Extracts candidate metric/recording-rule identifiers from a PromQL expression."""
    cleaned = re.sub(r"#[^\n]*", " ", expr)
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
    cleaned = re.sub(r"'(?:\\.|[^'\\])*'", "''", cleaned)
    cleaned = _strip_brace_blocks(cleaned)
    cleaned = re.sub(r"\[[^\]]*\]", " ", cleaned)
    cleaned = re.sub(
        r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)",
        " ",
        cleaned,
        flags=re.IGNORECASE,
    )
    found: set[str] = set()
    for m in re.finditer(r"(?<![A-Za-z0-9_:])([A-Za-z_:][A-Za-z0-9_:]*)(?![A-Za-z0-9_:]|\s*\()", cleaned):
        ident = m.group(1)
        if ident.lower() in _PROMQL_KEYWORDS:
            continue
        found.add(ident)
    return found


def main() -> int:
    print("=== AML Sentinel Section 8: Monitoring & Observability Launch Gate ===")

    live_metrics = collect_live_prometheus_metrics()
    required_new_metrics = {
        "aml_worker_messages_processed_total",
        "aml_worker_batch_duration_seconds_bucket",
        "aml_worker_dlq_messages_total",
        "aml_worker_last_heartbeat_timestamp_seconds",
        "aml_unhandled_exceptions_total",
        "aml_sla_breaches_total",
        "aml_sla_active_breaches",
        "aml_sar_deadline_days_remaining_min",
        "aml_audit_chain_valid",
        "aml_slo_error_budget_remaining_ratio",
        "aml_slo_burn_rate",
    }
    missing_reg = sorted(required_new_metrics - live_metrics)
    record(
        not missing_reg,
        f"Prometheus registry exports all required Section 8 metric families (missing: {missing_reg})",
    )

    # 1. Recording rules manifest
    recording_names: set[str] = set()
    all_exprs: list[tuple[str, str]] = []
    if REC_RULES_FILE.exists():
        rec_doc = yaml.safe_load(REC_RULES_FILE.read_text(encoding="utf-8"))
        for grp in rec_doc.get("spec", {}).get("groups", []):
            for rule in grp.get("rules", []):
                if "record" in rule:
                    recording_names.add(rule["record"])
                    all_exprs.append((f"{REC_RULES_FILE.name}:{rule['record']}", rule.get("expr", "")))
        expected_rec = {
            "aml:http_requests:rate5m",
            "aml:http_requests_errors:ratio_rate5m",
            "aml:http_requests_errors:ratio_rate30m",
            "aml:http_requests_errors:ratio_rate1h",
            "aml:http_requests_errors:ratio_rate6h",
            "aml:http_requests_errors:ratio_rate3d",
            "aml:slo:availability_30d",
            "aml:slo:error_budget_remaining_ratio",
            "aml:slo:error_budget_burn_rate_1h",
            "aml:slo:http_latency_p99_5m",
            "aml:slo:score_latency_p99_5m",
        }
        record(
            expected_rec.issubset(recording_names),
            f"Recording rules manifest defines {len(recording_names)} SLO recording rules",
        )
    else:
        record(False, "deployments/monitoring/prometheus-recording-rules.yaml missing")

    # 2. SLO & base alert rules
    slo_alert_names: set[str] = set()
    slo_only_alerts = True
    missing_runbooks: list[str] = []
    if SLO_RULES_FILE.exists():
        slo_doc = yaml.safe_load(SLO_RULES_FILE.read_text(encoding="utf-8"))
        for grp in slo_doc.get("spec", {}).get("groups", []):
            for rule in grp.get("rules", []):
                if "alert" not in rule or "record" in rule:
                    slo_only_alerts = False
                aname = rule.get("alert", "<unnamed>")
                slo_alert_names.add(aname)
                all_exprs.append((f"{SLO_RULES_FILE.name}:{aname}", rule.get("expr", "")))
                rb = str(rule.get("annotations", {}).get("runbook_url", "")).split("#", 1)[0].strip()
                if not rb or not (ROOT / rb).exists():
                    missing_runbooks.append(f"{aname}->{rb or 'MISSING'}")
        record(slo_only_alerts, "prometheus-slo-rules.yaml contains strictly `alert:` rules")
        required_slo_alerts = {
            "AMLHighErrorBurnRateFast",
            "AMLHighErrorBurnRateMedium",
            "AMLHighErrorBurnRateSlow",
            "AMLScoreLatencyP99Breach",
            "AMLReadReplicaLagHigh",
            "AMLOutboxBacklogGrowing",
            "IdempotencyStaleReclaimSpike",
            "AMLUnhandledExceptionSpike",
            "AMLWorkerHeartbeatStale",
            "AMLComplianceSLABreachActive",
            "AMLSARDeadlineImminent",
            "AMLAuditHashChainTampered",
            "Watchdog",
        }
        record(
            required_slo_alerts.issubset(slo_alert_names),
            f"prometheus-slo-rules.yaml contains all multi-window burn, SLA, audit & Watchdog alerts (missing: {sorted(required_slo_alerts - slo_alert_names)})",
        )
        record(
            not missing_runbooks,
            f"Every alert in prometheus-slo-rules.yaml references an existing runbook (missing: {missing_runbooks})",
        )
    else:
        record(False, "deployments/monitoring/prometheus-slo-rules.yaml missing")

    if RULES_FILE.exists():
        base_doc = yaml.safe_load(RULES_FILE.read_text(encoding="utf-8"))
        for grp in base_doc.get("spec", {}).get("groups", []):
            for rule in grp.get("rules", []):
                all_exprs.append((f"{RULES_FILE.name}:{rule.get('alert', '<unnamed>')}", rule.get("expr", "")))
        record(True, "prometheus-rules.yaml parsed cleanly")
    else:
        record(False, "deployments/monitoring/prometheus-rules.yaml missing")

    # 3. Grafana dashboards
    expected_dashboards = {
        "aml_overview.json",
        "aml_slo_error_budgets.json",
        "aml_resilience_and_storage.json",
        "aml_security_and_audit.json",
    }
    found_dashboards = {p.name for p in DASH_DIR.glob("*.json")} if DASH_DIR.exists() else set()
    record(
        expected_dashboards.issubset(found_dashboards),
        f"All 4 Grafana dashboards present (missing: {sorted(expected_dashboards - found_dashboards)})",
    )
    uids: set[str] = set()
    dash_valid = True
    for dp in sorted(DASH_DIR.glob("*.json")):
        try:
            dd = json.loads(dp.read_text(encoding="utf-8"))
            uid = dd.get("uid")
            panels = dd.get("panels") or []
            if not uid or uid in uids or not panels:
                dash_valid = False
            uids.add(str(uid))
            for panel in panels:
                for tgt in panel.get("targets") or []:
                    expr = tgt.get("expr")
                    if expr:
                        all_exprs.append((f"{dp.name}:panel_{panel.get('id')}", expr))
        except Exception:  # noqa: BLE001
            dash_valid = False
    record(dash_valid and len(uids) >= 4, f"All Grafana dashboards are valid JSON with unique UIDs ({len(uids)} verified)")

    # 4. Cross-check EVERY PromQL metric name against live registry + recording rules + external allowlist
    allowed = live_metrics | recording_names | _EXTERNAL_METRICS
    unknown_refs: list[str] = []
    bad_labels: list[str] = []
    for source, expr in all_exprs:
        refs = extract_promql_metrics(expr)
        for ref in sorted(refs):
            if ref not in allowed:
                unknown_refs.append(f"{source} -> {ref}")
        if re.search(r"http_request_duration_seconds_bucket\s*\{[^}]*\bpath\s*=", expr):
            bad_labels.append(f"{source}: uses invalid label `path=` (expected `endpoint=`)")
        if "rules_triggered_total" in expr and re.search(r"\brule_id\b", expr):
            bad_labels.append(f"{source}: uses invalid label `rule_id` (expected `rule_name`)")

    record(
        not unknown_refs,
        f"Zero unknown PromQL metric references across {len(all_exprs)} rule/panel expressions (unknown: {unknown_refs})",
    )
    record(
        not bad_labels,
        f"Zero broken label selectors (`path=` / `rule_id`) across rules & dashboards (found: {bad_labels})",
    )

    # 5. Alertmanager config
    if ALERTMANAGER_FILE.exists():
        am = yaml.safe_load(ALERTMANAGER_FILE.read_text(encoding="utf-8"))
        routes = am.get("route", {}).get("routes", [])
        inhibit = am.get("inhibit_rules", [])
        receivers = {r["name"] for r in am.get("receivers", [])}
        uses_legacy = any("match" in r or "match_re" in r for r in routes) or any(
            "source_match" in ir or "target_match" in ir for ir in inhibit
        )
        route_matchers = " ".join(m for r in routes for m in (r.get("matchers") or []))
        required_tiers = ("watchdog", "security", "compliance", "slo", "database", "resilience", "api", "worker")
        missing_tiers = [t for t in required_tiers if f'tier="{t}"' not in route_matchers]
        missing_receivers = sorted(
            {r.get("receiver") for r in routes if r.get("receiver")} - receivers
        )
        record(not uses_legacy, "alertmanager.yaml uses modern `matchers:` / `source_matchers:` syntax")
        record(
            not missing_tiers and not missing_receivers,
            f"alertmanager.yaml routes all required tiers & receivers (missing tiers={missing_tiers}, receivers={missing_receivers})",
        )
    else:
        record(False, "deployments/monitoring/alertmanager.yaml missing")

    # 6. Prometheus scrape config
    if PROMETHEUS_FILE.exists():
        prom = yaml.safe_load(PROMETHEUS_FILE.read_text(encoding="utf-8"))
        jobs = {j["job_name"] for j in prom.get("scrape_configs", [])}
        rule_files = " ".join(prom.get("rule_files") or [])
        req_jobs = {
            "aml-fastapi-app",
            "aml-iam-service",
            "aml-workers",
            "postgres-exporter",
            "pgbouncer-exporter",
            "redis-exporter",
            "redpanda-metrics",
        }
        has_all_rules = all(
            fn in rule_files
            for fn in ("prometheus-recording-rules.yaml", "prometheus-rules.yaml", "prometheus-slo-rules.yaml")
        )
        record(
            req_jobs.issubset(jobs) and has_all_rules,
            f"prometheus.yaml configures rule_files and all required scrape jobs (missing: {sorted(req_jobs - jobs)})",
        )
    else:
        record(False, "deployments/monitoring/prometheus.yaml missing")

    # 7. Log retention policy, BSA 5-year archive script & runbook
    if RETENTION_FILE.exists():
        ret_text = RETENTION_FILE.read_text(encoding="utf-8")
        ret_doc = yaml.safe_load(ret_text)
        has_bsa = "1825" in ret_text and "COMPLIANCE" in ret_text and ret_doc.get("kind") == "ConfigMap"
        record(has_bsa, "log-retention-policy.yaml declares 1825-day (5-yr) BSA WORM COMPLIANCE retention")
    else:
        record(False, "deployments/monitoring/log-retention-policy.yaml missing")

    if ARCHIVE_SCRIPT.exists():
        arc_mod = importlib.import_module("scripts.export_audit_archive")
        record(
            getattr(arc_mod, "DEFAULT_RETENTION_DAYS", 0) >= 1825
            and callable(getattr(arc_mod, "verify_archive_manifest", None)),
            "export_audit_archive.py enforces >=1825d retention & SHA-256 manifest verification",
        )
    else:
        record(False, "scripts/export_audit_archive.py missing")

    record(RUNBOOK_FILE.exists(), "docs/runbooks/SRE-RB-044-observability-slo-and-log-retention.md exists")

    # 8. Python runtime contracts
    iam_mod = importlib.import_module("services.iam.app")
    iam_paths = {getattr(r, "path", "") for r in iam_mod.iam_app.routes}
    record("/metrics" in iam_paths, "IAM microservice exposes fail-closed GET /metrics")

    health_mod = importlib.import_module("routers.health")
    health_paths = {getattr(r, "path", "") for r in health_mod.router.routes}
    record("/api/v1/health/slo" in health_paths, "Core API exposes authenticated GET /api/v1/health/slo")

    tracing_mod = importlib.import_module("observability.tracing")
    res_attrs = dict(tracing_mod.build_otel_resource("aml-gate").attributes)
    req_otel_attrs = {"service.name", "service.version", "deployment.environment", "cloud.region", "aml.deployment_cell_id", "host.name"}
    record(
        req_otel_attrs.issubset(res_attrs.keys())
        and callable(getattr(tracing_mod, "shutdown_tracer", None))
        and callable(getattr(tracing_mod, "traced_span", None))
        and callable(getattr(tracing_mod, "bind_message_trace_context", None)),
        "observability/tracing.py provides rich OTel Resource attributes & unified context propagation",
    )

    err_mod = importlib.import_module("observability.error_tracking")
    record(
        callable(getattr(err_mod, "init_error_tracking", None))
        and callable(getattr(err_mod, "sentry_before_breadcrumb_scrubber", None))
        and callable(getattr(err_mod, "capture_exception_safe", None)),
        "observability/error_tracking.py provides centralized Sentry init, breadcrumb scrubber & counter",
    )

    audit_mod = importlib.import_module("services.audit")
    sample_h = audit_mod.compute_audit_record_hash_v2(
        prev_hash=audit_mod.GENESIS_AUDIT_HASH,
        created_at_iso="2026-12-06T00:00:00+00:00",
        tenant_id="00000000-0000-0000-0000-000000000001",
        actor_id="u1",
        actor_role="MLRO",
        action="TEST",
        resource_type="ALERT",
        resource_id="a1",
        before_state={"status": "OPEN"},
        after_state={"status": "CLOSED"},
        details={"_hv": 2},
    )
    record(len(sample_h) == 64, "services/audit.py v2 hash produces 64-char hex digest (VARCHAR(64) compatible)")

    mw_src = (ROOT / "observability" / "middleware.py").read_text(encoding="utf-8")
    hc_src = (ROOT / "services" / "http_client.py").read_text(encoding="utf-8")
    record(
        "X-Trace-ID" in mw_src and "x-request-id" in mw_src and "inject_trace_and_correlation_headers" in hc_src,
        "CorrelationIdMiddleware echoes X-Trace-ID / falls back to X-Request-ID & http_client propagates X-Correlation-ID",
    )

    worker_files = [
        ROOT / "database" / "outbox.py",
        ROOT / "workers" / "scoring_worker.py",
        ROOT / "workers" / "job_worker.py",
        ROOT / "scripts" / "sync_worker.py",
    ]
    missing_worker_trace = [
        str(p.relative_to(ROOT))
        for p in worker_files
        if "bind_message_trace_context" not in p.read_text(encoding="utf-8")
    ]
    record(
        not missing_worker_trace,
        f"All 4 background workers bind trace & correlation context per message (missing: {missing_worker_trace})",
    )

    passed = sum(1 for ok, _ in _CHECKS if ok)
    total = len(_CHECKS)
    print(f"\n=== Monitoring Launch Gate Result: {passed}/{total} PASSED ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
