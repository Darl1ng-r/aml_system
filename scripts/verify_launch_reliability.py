"""
AML Sentinel Pre-Launch Reliability Gate (Section 7)
====================================================
Deterministic static & manifest verification enforcing all 13 Reliability controls
across Kubernetes workloads, PodDisruptionBudgets, PITR authenticated backups,
Chaos Mesh experiments, Prometheus reliability alerts, and DR runbooks.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

K8S_DIR = ROOT / "deployments" / "kubernetes"
CHAOS_MANIFEST = ROOT / "deployments" / "chaos" / "chaos-experiments.yaml"
SLO_RULES = ROOT / "deployments" / "monitoring" / "prometheus-slo-rules.yaml"
DR_RUNBOOK = ROOT / "docs" / "runbooks" / "SRE-RB-043-disaster-recovery-and-failover.md"

_REQUIRED_STARTUP_WORKLOADS = {
    "aml-fastapi-app",
    "aml-postgres",
    "aml-postgres-replica",
    "aml-redpanda",
    "aml-elasticsearch",
    "aml-neo4j",
}

_REQUIRED_PDB_MIN_AVAILABLE: dict[str, int | str] = {
    "aml-fastapi-app": "50%",
    "aml-outbox-relay": 1,
    "aml-scoring-worker": 1,
    "aml-job-worker": 1,
    "aml-sync-worker": 1,
    "aml-pgbouncer": 1,
    "aml-redpanda": 2,
    "aml-redis-cache": 1,
    "aml-postgres-replica": 1,
    "aml-redis-sentinel": 2,
    "aml-elasticsearch": 2,
}

_REQUIRED_RELIABILITY_ALERTS = {
    "OutboundCircuitBreakerOpen",
    "BulkheadRejectionSpike",
    "PostgresReplicaFailoverActive",
    "IdempotencyStaleReclaimSpike",
    "OutboundRetryBudgetExhausted",
}


def _load_yaml_docs(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8")
    return [d for d in yaml.safe_load_all(raw) if isinstance(d, dict)]


def run_reliability_gate() -> tuple[bool, list[tuple[bool, str]]]:
    checks: list[tuple[bool, str]] = []

    def record(ok: bool, msg: str) -> None:
        checks.append((ok, msg))

    workloads: dict[str, tuple[str, dict[str, Any]]] = {}
    pdbs_by_app: dict[str, Any] = {}

    for yaml_path in sorted(K8S_DIR.glob("*.yaml")):
        for doc in _load_yaml_docs(yaml_path):
            kind = doc.get("kind")
            name = str(doc.get("metadata", {}).get("name") or "")
            if kind in {"Deployment", "StatefulSet"} and name:
                workloads[name] = (yaml_path.name, doc)
            elif kind == "PodDisruptionBudget":
                sel = doc.get("spec", {}).get("selector", {}).get("matchLabels", {})
                app_label = sel.get("app")
                if app_label:
                    pdbs_by_app[str(app_label)] = doc.get("spec", {}).get("minAvailable")

    record(len(workloads) >= 14, f"Discovered K8s Deployment/StatefulSet workloads >= 14 ({len(workloads)})")

    # 1. Liveness, readiness, terminationGracePeriodSeconds & startupProbe coverage
    missing_live: list[str] = []
    missing_ready: list[str] = []
    missing_tgp: list[str] = []
    missing_startup: list[str] = []

    for name, (_fname, doc) in sorted(workloads.items()):
        pspec = doc.get("spec", {}).get("template", {}).get("spec", {})
        ctrs = pspec.get("containers", [])
        c0 = ctrs[0] if ctrs else {}
        if not c0.get("livenessProbe"):
            missing_live.append(name)
        if not c0.get("readinessProbe"):
            missing_ready.append(name)
        if not pspec.get("terminationGracePeriodSeconds"):
            missing_tgp.append(name)
        if name in _REQUIRED_STARTUP_WORKLOADS and not c0.get("startupProbe"):
            missing_startup.append(name)

    record(not missing_live, f"All K8s workloads define livenessProbe (missing: {missing_live})")
    record(not missing_ready, f"All K8s workloads define readinessProbe (missing: {missing_ready})")
    record(not missing_tgp, f"All K8s workloads define terminationGracePeriodSeconds (missing: {missing_tgp})")
    record(not missing_startup, f"Slow-boot stateful/API workloads define startupProbe (missing: {missing_startup})")

    # 2. PodDisruptionBudget coverage
    pdb_gaps: list[str] = []
    for app_name, expected_min in _REQUIRED_PDB_MIN_AVAILABLE.items():
        actual = pdbs_by_app.get(app_name)
        if isinstance(expected_min, int):
            if not isinstance(actual, int) or actual < expected_min:
                pdb_gaps.append(f"{app_name}(expected>={expected_min},got={actual})")
        elif actual != expected_min:
            pdb_gaps.append(f"{app_name}(expected={expected_min},got={actual})")
    record(not pdb_gaps, f"All HA workloads protected by PodDisruptionBudgets (gaps: {pdb_gaps})")

    # 3. Elasticsearch multi-AZ HA, KMS PVC & mandatory TLS secret
    es_entry = workloads.get("aml-elasticsearch")
    if es_entry:
        es_doc = es_entry[1]
        es_pspec = es_doc["spec"]["template"]["spec"]
        record(bool(es_pspec.get("topologySpreadConstraints")), "Elasticsearch defines multi-AZ topologySpreadConstraints")
        record(
            bool(es_pspec.get("affinity", {}).get("podAntiAffinity")),
            "Elasticsearch defines podAntiAffinity across hosts",
        )
        vcts = es_doc["spec"].get("volumeClaimTemplates", [])
        kms_ok = bool(vcts and vcts[0].get("spec", {}).get("storageClassName") == "aml-kms-encrypted-gp3")
        record(kms_ok, "Elasticsearch PVC enforces KMS storageClassName aml-kms-encrypted-gp3")
        vols = {v.get("name"): v for v in es_pspec.get("volumes", [])}
        tls_opt = vols.get("tls-certs", {}).get("secret", {}).get("optional")
        record(tls_opt is False, f"Elasticsearch tls-certs secret is mandatory (optional={tls_opt})")
    else:
        record(False, "Elasticsearch StatefulSet missing")

    # 4. Authenticated Encrypt-then-MAC PITR backup (Audit M-13)
    pitr_text = (K8S_DIR / "pitr-backup-cronjob.yaml").read_text(encoding="utf-8")
    record(
        "pg_verifybackup" in pitr_text
        and "-mac HMAC" in pitr_text
        and "basebackup.tar.gz.enc.hmac" in pitr_text
        and ("--sse aws:kms" in pitr_text or "--server-side-encryption aws:kms" in pitr_text),
        "PITR backup CronJob verifies backup_manifest and uses Encrypt-then-MAC (HMAC-SHA256) + SSE-KMS",
    )

    # 5. Chaos Mesh game-day suite safety (bounded duration + non-prod namespace)
    if CHAOS_MANIFEST.exists():
        chaos_docs = _load_yaml_docs(CHAOS_MANIFEST)
        record(len(chaos_docs) >= 5, f"Chaos Mesh game-day suite defines >= 5 experiments ({len(chaos_docs)})")
        unsafe_chaos = [
            d.get("metadata", {}).get("name")
            for d in chaos_docs
            if d.get("metadata", {}).get("namespace") == "aml-system" or not d.get("spec", {}).get("duration")
        ]
        record(not unsafe_chaos, f"All Chaos Mesh experiments are non-prod & time-bounded (unsafe: {unsafe_chaos})")
    else:
        record(False, "deployments/chaos/chaos-experiments.yaml missing")

    # 6. Chaos seam production kill-switch verification
    chaos_src = (ROOT / "services" / "chaos.py").read_text(encoding="utf-8")
    record(
        "if settings.is_production:" in chaos_src and "return False" in chaos_src,
        "services/chaos.py enforces hard production kill-switch",
    )

    # 7. Prometheus reliability alerts
    if SLO_RULES.exists():
        slo_doc = yaml.safe_load(SLO_RULES.read_text(encoding="utf-8")) or {}
        groups = slo_doc.get("spec", {}).get("groups") or slo_doc.get("groups") or []
        found_alerts = {
            r.get("alert")
            for g in groups
            for r in g.get("rules", [])
            if isinstance(r, dict) and r.get("alert")
        }
        missing_alerts = sorted(_REQUIRED_RELIABILITY_ALERTS - found_alerts)
        record(not missing_alerts, f"Prometheus SLO rules include reliability alerts (missing: {missing_alerts})")
    else:
        record(False, "deployments/monitoring/prometheus-slo-rules.yaml missing")

    # 8. DR Runbook SRE-RB-043 completeness
    if DR_RUNBOOK.exists():
        rb = DR_RUNBOOK.read_text(encoding="utf-8")
        sections_ok = all(
            marker in rb
            for marker in (
                "pg_ctl promote",
                "basebackup.tar.gz.enc.hmac",
                "SENTINEL failover",
                "replay_dlq.py",
                "neo4j_synced = FALSE",
                "/health/region",
            )
        )
        record(sections_ok, "SRE-RB-043 runbook covers all 6 recovery procedures (PG/PITR/Redis/Redpanda/Graph/Multi-Region)")
    else:
        record(False, "docs/runbooks/SRE-RB-043-disaster-recovery-and-failover.md missing")

    # 9. Graceful shutdown audit drain wired in main.py & services/iam/app.py (Audit H10)
    main_src = (ROOT / "main.py").read_text(encoding="utf-8")
    iam_src = (ROOT / "services" / "iam" / "app.py").read_text(encoding="utf-8")
    record(
        "drain_pending_audit_events" in main_src and "wait_for_in_flight_drain" in main_src and "close_all_connections" in main_src,
        "main.py lifespan wires WS 1001 close, HTTP in-flight drain, and detached audit drain",
    )
    record(
        "drain_pending_audit_events" in iam_src and "_iam_draining" in iam_src,
        "services/iam/app.py wires draining readiness gate and detached audit drain",
    )

    all_passed = all(ok for ok, _ in checks)
    return all_passed, checks


def main() -> None:
    os.chdir(ROOT)
    print("═══ AML Sentinel Pre-Launch Reliability Gate (Section 7) ═══")
    all_passed, checks = run_reliability_gate()
    for ok, msg in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {msg}")
    print("════════════════════════════════════════════════════════════")
    if all_passed:
        print("ALL PRE-LAUNCH RELIABILITY CHECKS PASSED.")
        sys.exit(0)
    print("PRE-LAUNCH RELIABILITY GATE FAILED.")
    sys.exit(1)


if __name__ == "__main__":
    main()
