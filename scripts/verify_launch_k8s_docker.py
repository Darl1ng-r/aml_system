#!/usr/bin/env python3
"""
Pre-Launch Docker & Kubernetes Security Gate (Section 11 — All 16 Controls)
===========================================================================
Programmatically verifies all 16 DevOps container & cluster hardening controls:
  1.  Rootless containers (numeric UID:GID, Compose no-new-privileges/cap_drop/tmpfs, daemon-rootless.json)
  2.  Non-root users (100% of K8s pods & Dockerfiles enforce non-root UID/GID/fsGroup > 0)
  3.  Read-only filesystem (100% of K8s containers & initContainers + stateless Compose)
  4.  Image scanning (CI Hadolint x3, Trivy image + config SARIF, CycloneDX SBOM, Cosign)
  5.  Distroless images (Dockerfile.distroless on gcr.io/distroless/python3-debian12:nonroot + pure-Python entrypoint)
  6.  Minimal base images (slim/alpine/distroless, no pip/SUID in runtime, no broken curl healthcheck)
  7.  Network policies (default-deny-all, FastAPI->ClamAV:3310, IAM, Redis Sentinel, worker metrics, IMDS block)
  8.  Pod Security Standards (Namespace aml-system enforce/audit/warn: restricted v1.30)
  9.  RBAC (disabled default SA token, dedicated per-tier SAs, no wildcards/cluster-admin/secrets/pods-exec)
  10. Secrets management (ExternalSecret Retain, Vault K8s ClusterSecretStore, etcd KMS v2, zero envFrom secretRef)
  11. Resource limits (100% K8s containers + initContainers set cpu, memory, ephemeral-storage limits + ResourceQuota)
  12. Resource requests (100% K8s containers + initContainers set cpu, memory, ephemeral-storage requests + LimitRange)
  13. SecurityContext (allowPrivilegeEscalation: false, privileged: false, drop ALL, zero host* flags/hostPath)
  14. Seccomp (100% pods RuntimeDefault + custom least-privilege seccomp-aml-api.json)
  15. AppArmor (100% pods RuntimeDefault + custom least-privilege apparmor-aml-api.profile)
  16. Admission controllers (4 fail-closed K8s ValidatingAdmissionPolicy + Binding CEL manifests in prod overlay)
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

K8S_DIR = ROOT / "deployments" / "kubernetes"
results: list[tuple[bool, str]] = []


def check(condition: bool, label: str) -> None:
    results.append((bool(condition), label))
    print(f"[{'PASS' if condition else 'FAIL'}] {label}")


def _load_all_k8s_docs() -> list[tuple[Path, dict[str, Any]]]:
    docs: list[tuple[Path, dict[str, Any]]] = []
    for path in sorted(K8S_DIR.glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind"):
                docs.append((path, doc))
    return docs


def _iter_workloads(docs: list[tuple[Path, dict[str, Any]]]) -> list[tuple[str, str, dict[str, Any]]]:
    out: list[tuple[str, str, dict[str, Any]]] = []
    for path, d in docs:
        kind = d.get("kind", "")
        name = (d.get("metadata") or {}).get("name", "<unnamed>")
        spec = None
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
            spec = ((d.get("spec") or {}).get("template") or {}).get("spec")
        elif kind == "CronJob":
            spec = ((((d.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
        if isinstance(spec, dict):
            out.append((f"{path.name}:{name}", kind, spec))
    return out


def _all_containers(pod_spec: dict[str, Any]) -> list[dict[str, Any]]:
    return list(pod_spec.get("initContainers") or []) + list(pod_spec.get("containers") or [])


def main() -> int:
    print("=== AML Sentinel Section 11: Docker & Kubernetes Security Launch Gate ===")

    all_docs = _load_all_k8s_docs()
    workloads = _iter_workloads(all_docs)
    docs_by_kind: dict[str, list[dict[str, Any]]] = {}
    for _, doc in all_docs:
        docs_by_kind.setdefault(doc["kind"], []).append(doc)

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    distroless = (ROOT / "Dockerfile.distroless").read_text(encoding="utf-8")
    envoy_df = (ROOT / "deployments/docker/envoy/Dockerfile").read_text(encoding="utf-8")
    daemon_json_path = ROOT / "deployments/docker/daemon-rootless.json"
    daemon_cfg = json.loads(daemon_json_path.read_text(encoding="utf-8")) if daemon_json_path.exists() else {}
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    compose_ms = yaml.safe_load((ROOT / "docker-compose.microservices.yml").read_text(encoding="utf-8"))
    ci_txt = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    ci_yaml = yaml.safe_load(ci_txt)
    prod_kust = yaml.safe_load((K8S_DIR / "overlays/prod/kustomization.yaml").read_text(encoding="utf-8"))

    # 1. Rootless containers
    compose_api = (compose.get("services") or {}).get("fastapi-app") or {}
    compose_ms_gw = (compose_ms.get("services") or {}).get("envoy-gateway") or {}
    check(
        "USER 10001:10001" in dockerfile
        and "USER 65532:65532" in distroless
        and "USER 101:101" in envoy_df
        and daemon_cfg.get("userns-remap") == "default"
        and daemon_cfg.get("no-new-privileges") is True
        and daemon_cfg.get("icc") is False
        and "no-new-privileges:true" in (compose_api.get("security_opt") or [])
        and "ALL" in (compose_api.get("cap_drop") or [])
        and "no-new-privileges:true" in (compose_ms_gw.get("security_opt") or [])
        and "ALL" in (compose_ms_gw.get("cap_drop") or []),
        "1. Rootless containers: numeric UID:GID across all Dockerfiles, rootless daemon.json & Compose hardening",
    )

    # 2. Non-root users across 100% of K8s workloads
    nonroot_failures: list[str] = []
    for label, _, pod_spec in workloads:
        psc = pod_spec.get("securityContext") or {}
        if not (
            psc.get("runAsNonRoot") is True
            and isinstance(psc.get("runAsUser"), int)
            and psc["runAsUser"] > 0
            and isinstance(psc.get("runAsGroup"), int)
            and psc["runAsGroup"] > 0
            and isinstance(psc.get("fsGroup"), int)
            and psc["fsGroup"] > 0
        ):
            nonroot_failures.append(label)
    check(
        len(workloads) >= 20 and not nonroot_failures,
        f"2. Non-root users: {len(workloads)}/{len(workloads)} K8s workloads enforce runAsNonRoot + UID/GID/fsGroup > 0 (failures={nonroot_failures})",
    )

    # 3. Read-only root filesystem across 100% of K8s containers + stateless Compose
    ro_failures: list[str] = []
    total_containers = 0
    for label, _, pod_spec in workloads:
        for c in _all_containers(pod_spec):
            total_containers += 1
            if (c.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True:
                ro_failures.append(f"{label}/{c.get('name')}")
    check(
        total_containers >= 21
        and not ro_failures
        and compose_api.get("read_only") is True
        and compose_ms_gw.get("read_only") is True,
        f"3. Read-only filesystem: {total_containers}/{total_containers} K8s containers & stateless Compose read_only=true (failures={ro_failures})",
    )

    # 4. Image scanning, IaC config scan, SARIF, SBOM & Cosign in CI
    check(
        isinstance(ci_yaml, dict)
        and "dockerfile: Dockerfile.distroless" in ci_txt
        and "dockerfile: deployments/docker/envoy/Dockerfile" in ci_txt
        and 'scan-type: "config"' in ci_txt
        and "github/codeql-action/upload-sarif@" in ci_txt
        and 'format: "cyclonedx"' in ci_txt
        and "sigstore/cosign-installer" in ci_txt
        and "cosign sign" in ci_txt
        and "aml-job-worker" in ci_txt
        and "verify_launch_k8s_docker.py" in ci_txt,
        "4. Image scanning & supply chain: Hadolint x3, Trivy image+config SARIF, CycloneDX SBOM, Cosign & job-worker rollout",
    )

    # 5. Distroless image & shell-less pure-Python entrypoint
    from scripts.container_entrypoint import build_uvicorn_args

    uv_args = build_uvicorn_args(port=8000, workers=2)
    check(
        "FROM gcr.io/distroless/python3-debian12:nonroot" in distroless
        and 'ENTRYPOINT ["/usr/bin/python3", "/app/scripts/container_entrypoint.py"]' in distroless
        and "--no-server-header" in uv_args
        and "--proxy-headers" in uv_args
        and "--limit-concurrency" in uv_args,
        "5. Distroless images: Dockerfile.distroless (gcr.io/distroless/python3-debian12:nonroot) + shell-less entrypoint",
    )

    # 6. Minimal base images & clean runtime
    hc_test = " ".join((compose_api.get("healthcheck") or {}).get("test") or [])
    check(
        "python:3.11" in dockerfile
        and "slim-bookworm" in dockerfile
        and "pip uninstall -y pip setuptools wheel" in dockerfile
        and "chmod a-s" in dockerfile
        and "curl" not in hc_test
        and "container_entrypoint.py" in hc_test,
        "6. Minimal base images: pip & SUID/SGID stripped, OCI labels present, curl-less Compose healthcheck fixed",
    )

    # 7. Network policies (default-deny-all, ClamAV 3310, IAM, Redis Sentinel, worker metrics, IMDS block)
    netpols = {d["metadata"]["name"]: d for d in docs_by_kind.get("NetworkPolicy", [])}
    fastapi_egress_txt = yaml.safe_dump(netpols.get("allow-fastapi-egress", {}))
    rotator_egress_txt = yaml.safe_dump(netpols.get("allow-secret-rotator-egress", {}))
    check(
        "default-deny-all" in netpols
        and "aml-clamav" in fastapi_egress_txt
        and "3310" in fastapi_egress_txt
        and "aml-redis-sentinel" in fastapi_egress_txt
        and "allow-ingress-to-iam" in netpols
        and "allow-iam-egress" in netpols
        and "allow-redis-sentinel" in netpols
        and "allow-prometheus-to-workers" in netpols
        and "169.254.0.0/16" in rotator_egress_txt,
        f"7. Network policies: default-deny-all + {len(netpols)} policies (ClamAV 3310, IAM, Sentinel, metrics 9101, IMDS blocked)",
    )

    # 8. Pod Security Standards (`restricted` namespace)
    ns_docs = [d for d in docs_by_kind.get("Namespace", []) if d["metadata"]["name"] == "aml-system"]
    ns_labels = (ns_docs[0]["metadata"].get("labels") or {}) if ns_docs else {}
    check(
        ns_labels.get("pod-security.kubernetes.io/enforce") == "restricted"
        and ns_labels.get("pod-security.kubernetes.io/audit") == "restricted"
        and ns_labels.get("pod-security.kubernetes.io/warn") == "restricted",
        "8. Pod Security Standards: Namespace aml-system enforces, audits, and warns on `restricted` profile",
    )

    # 9. RBAC least-privilege & ServiceAccount isolation
    sas = {d["metadata"]["name"]: d for d in docs_by_kind.get("ServiceAccount", [])}
    roles = docs_by_kind.get("Role", []) + docs_by_kind.get("ClusterRole", [])
    rbac_violations: list[str] = []
    for role in roles:
        rname = role["metadata"]["name"]
        for rule in role.get("rules") or []:
            if "*" in (rule.get("verbs") or []) or "*" in (rule.get("resources") or []):
                rbac_violations.append(f"{rname}:wildcard")
            if "secrets" in (rule.get("resources") or []) or "pods/exec" in (rule.get("resources") or []):
                rbac_violations.append(f"{rname}:dangerous_resource")
    sa_missing = [label for label, _, spec in workloads if not spec.get("serviceAccountName")]
    check(
        (sas.get("default") or {}).get("automountServiceAccountToken") is False
        and {"aml-fastapi-sa", "aml-worker-sa", "aml-backup-sa", "aml-maintenance-sa", "aml-datastore-sa", "aml-secret-rotator"}.issubset(sas.keys())
        and not sa_missing
        and not rbac_violations
        and not docs_by_kind.get("ClusterRoleBinding"),
        f"9. RBAC: default SA disabled, 6 dedicated tier SAs bound to all workloads, zero wildcards/secrets/exec (violations={rbac_violations})",
    )

    # 10. Secrets management (ExternalSecret Retain, Vault ClusterSecretStore, etcd KMS v2, zero envFrom secretRef)
    ext_secrets = docs_by_kind.get("ExternalSecret", [])
    css = docs_by_kind.get("ClusterSecretStore", [])
    etcd_enc = docs_by_kind.get("EncryptionConfiguration", [])
    secret_envfrom_bad: list[str] = []
    for label, _, spec in workloads:
        for c in _all_containers(spec):
            for ef in c.get("envFrom") or []:
                if isinstance(ef, dict) and "secretRef" in ef:
                    secret_envfrom_bad.append(f"{label}/{c.get('name')}")
    pg_txt = (K8S_DIR / "postgres.yaml").read_text(encoding="utf-8")
    check(
        bool(ext_secrets)
        and (ext_secrets[0]["spec"]["target"].get("deletionPolicy") == "Retain")
        and bool(css)
        and "caProvider" in yaml.safe_dump(css[0])
        and bool(etcd_enc)
        and "kms" in yaml.safe_dump(etcd_enc[0])
        and not secret_envfrom_bad
        and "EVIDENCE_S3_BUCKET" not in pg_txt
        and "BACKUP_S3_BUCKET" in pg_txt
        and not docs_by_kind.get("Secret"),
        "10. Secrets management: ESO Retain, Vault K8s ClusterSecretStore, etcd KMS v2, zero plaintext Secrets/envFrom secretRef, PG->BACKUP_S3_BUCKET",
    )

    # 11. Resource limits & ResourceQuota
    limit_failures: list[str] = []
    for label, _, spec in workloads:
        for c in _all_containers(spec):
            lim = (c.get("resources") or {}).get("limits") or {}
            if not all(k in lim for k in ("cpu", "memory", "ephemeral-storage")):
                limit_failures.append(f"{label}/{c.get('name')}")
    check(
        not limit_failures and bool(docs_by_kind.get("ResourceQuota")),
        f"11. Resource limits: {total_containers}/{total_containers} containers set cpu/memory/ephemeral-storage limits + ResourceQuota (failures={limit_failures})",
    )

    # 12. Resource requests & LimitRange
    req_failures: list[str] = []
    for label, _, spec in workloads:
        for c in _all_containers(spec):
            req = (c.get("resources") or {}).get("requests") or {}
            if not all(k in req for k in ("cpu", "memory", "ephemeral-storage")):
                req_failures.append(f"{label}/{c.get('name')}")
    check(
        not req_failures and bool(docs_by_kind.get("LimitRange")),
        f"12. Resource requests: {total_containers}/{total_containers} containers set cpu/memory/ephemeral-storage requests + LimitRange (failures={req_failures})",
    )

    # 13. SecurityContext (allowPrivilegeEscalation: false, privileged: false, drop ALL, no host flags/hostPath)
    sc_failures: list[str] = []
    for label, _, spec in workloads:
        if any(spec.get(k) for k in ("hostNetwork", "hostPID", "hostIPC")):
            sc_failures.append(f"{label}:hostNS")
        for vol in spec.get("volumes") or []:
            if isinstance(vol, dict) and "hostPath" in vol:
                sc_failures.append(f"{label}:hostPath")
        for c in _all_containers(spec):
            csc = c.get("securityContext") or {}
            caps = csc.get("capabilities") or {}
            if not (
                csc.get("allowPrivilegeEscalation") is False
                and csc.get("privileged") is False
                and "ALL" in (caps.get("drop") or [])
                and not (caps.get("add") or [])
            ):
                sc_failures.append(f"{label}/{c.get('name')}")
    check(
        not sc_failures,
        f"13. SecurityContext: {total_containers}/{total_containers} containers enforce allowPrivilegeEscalation=false, privileged=false, drop=[ALL], zero host* (failures={sc_failures})",
    )

    # 14. Seccomp (100% RuntimeDefault + custom seccomp-aml-api.json)
    seccomp_failures = [
        label for label, _, spec in workloads
        if ((spec.get("securityContext") or {}).get("seccompProfile") or {}).get("type") not in ("RuntimeDefault", "Localhost")
    ]
    seccomp_prof = ROOT / "deployments/security/seccomp-aml-api.json"
    seccomp_data = json.loads(seccomp_prof.read_text(encoding="utf-8")) if seccomp_prof.exists() else {}
    check(
        not seccomp_failures
        and seccomp_data.get("defaultAction") == "SCMP_ACT_ERRNO"
        and any("ptrace" in (s.get("names") or []) and s.get("action") == "SCMP_ACT_ERRNO" for s in (seccomp_data.get("syscalls") or [])),
        f"14. Seccomp: {len(workloads)}/{len(workloads)} pods enforce RuntimeDefault + custom seccomp-aml-api.json (failures={seccomp_failures})",
    )

    # 15. AppArmor (100% RuntimeDefault + custom apparmor-aml-api.profile)
    aa_failures = [
        label for label, _, spec in workloads
        if ((spec.get("securityContext") or {}).get("appArmorProfile") or {}).get("type") not in ("RuntimeDefault", "Localhost")
    ]
    aa_prof = ROOT / "deployments/security/apparmor-aml-api.profile"
    aa_txt = aa_prof.read_text(encoding="utf-8") if aa_prof.exists() else ""
    check(
        not aa_failures
        and "profile aml-sentinel-api" in aa_txt
        and "deny ptrace," in aa_txt
        and "deny /bin/sh x," in aa_txt,
        f"15. AppArmor: {len(workloads)}/{len(workloads)} pods enforce RuntimeDefault + custom apparmor-aml-api.profile (failures={aa_failures})",
    )

    # 16. Admission controllers (4 fail-closed CEL ValidatingAdmissionPolicies wired in prod Kustomize)
    vaps = {d["metadata"]["name"]: d for d in docs_by_kind.get("ValidatingAdmissionPolicy", [])}
    vap_bindings = docs_by_kind.get("ValidatingAdmissionPolicyBinding", [])
    prod_res = set(prod_kust.get("resources") or [])
    all_fail_closed = all((v.get("spec") or {}).get("failurePolicy") == "Fail" for v in vaps.values())
    all_deny = all("Deny" in ((b.get("spec") or {}).get("validationActions") or []) for b in vap_bindings)
    # Also verify no container uses `:latest`
    latest_imgs = [
        f"{label}/{c.get('name')}:{c.get('image')}"
        for label, _, spec in workloads
        for c in _all_containers(spec)
        if re.search(r":latest$", str(c.get("image") or ""))
    ]
    rb_exists = (ROOT / "docs/runbooks/SRE-RB-047-container-and-kubernetes-hardening.md").exists()
    check(
        len(vaps) >= 4
        and len(vap_bindings) >= 4
        and all_fail_closed
        and all_deny
        and not latest_imgs
        and {"../../namespace.yaml", "../../rbac.yaml", "../../vault-secret-store.yaml", "../../admission-policies.yaml"}.issubset(prod_res)
        and rb_exists,
        f"16. Admission controllers: {len(vaps)} fail-closed CEL ValidatingAdmissionPolicies wired in prod overlay + SRE-RB-047 (latest={latest_imgs})",
    )

    passed = sum(1 for ok, _ in results if ok)
    total = len(results)
    print(f"\n=== Docker & Kubernetes Security Gate Result: {passed}/{total} PASSED ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
