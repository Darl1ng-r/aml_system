"""
Section 11: Docker & Kubernetes Hardening Test Suite (All 16 Controls)
======================================================================
Verifies rootless containers, non-root users, read-only root filesystems,
image scanning + SBOM + Cosign CI pipeline, Distroless & minimal images,
NetworkPolicies (ClamAV 3310, IAM, Redis Sentinel, worker metrics, IMDS block),
restricted Pod Security Standards, least-privilege RBAC & ServiceAccount
isolation, Vault/ESO/etcd KMS secrets management, complete resource requests
and limits (+ ResourceQuota & LimitRange), SecurityContext, Seccomp, AppArmor,
fail-closed native Kubernetes ValidatingAdmissionPolicy CEL rules, and
`scripts/container_entrypoint.py`.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml

ROOT = Path(__file__).resolve().parent.parent
K8S_DIR = ROOT / "deployments" / "kubernetes"


def _all_k8s_docs() -> list[dict]:
    docs: list[dict] = []
    for path in sorted(K8S_DIR.glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind"):
                docs.append(doc)
    return docs


def _all_k8s_pod_specs() -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    for doc in _all_k8s_docs():
        kind = doc["kind"]
        name = (doc.get("metadata") or {}).get("name", "<unnamed>")
        spec = None
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
            spec = ((doc.get("spec") or {}).get("template") or {}).get("spec")
        elif kind == "CronJob":
            spec = ((((doc.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
        if isinstance(spec, dict):
            out.append((f"{kind}/{name}", spec))
    return out


# ── 1, 5 & 6. Shell-Less Entrypoint, Distroless, Minimal & Rootless Docker ───


def test_sec11_container_entrypoint_args_multiproc_dir_and_healthcheck(monkeypatch):
    from scripts.container_entrypoint import (
        build_uvicorn_args,
        prepare_multiproc_dir,
        run_healthcheck,
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        mp = prepare_multiproc_dir(f"{tmpdir}/prom_mp")
        assert Path(mp).is_dir()

    monkeypatch.setenv("PORT", "8001")
    monkeypatch.setenv("WEB_CONCURRENCY", "4")
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.244.0.0/16")
    args = build_uvicorn_args(app_target="services.iam.app:app")
    assert args[0] == "services.iam.app:app"
    assert "--port" in args
    assert args[args.index("--port") + 1] == "8001"
    assert "--workers" in args
    assert args[args.index("--workers") + 1] == "4"
    assert "--no-server-header" in args
    assert "--proxy-headers" in args
    assert "--forwarded-allow-ips" in args
    assert args[args.index("--forwarded-allow-ips") + 1] == "10.244.0.0/16"

    # Healthcheck succeeds on 200 and fails cleanly on error
    fake_resp = MagicMock()
    fake_resp.status = 200
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.__exit__.return_value = None
    with patch("urllib.request.urlopen", return_value=fake_resp) as mock_open:
        assert run_healthcheck(port=8000, path="/health/live") == 0
        req_arg = mock_open.call_args[0][0]
        assert req_arg.full_url == "http://127.0.0.1:8000/health/live"

    with patch("urllib.request.urlopen", side_effect=OSError("refused")):
        assert run_healthcheck(port=8000) == 1


def test_sec11_dockerfiles_rootless_distroless_and_compose_hardening():
    df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    df_dl = (ROOT / "Dockerfile.distroless").read_text(encoding="utf-8")
    df_envoy = (ROOT / "deployments/docker/envoy/Dockerfile").read_text(encoding="utf-8")
    daemon = json.loads((ROOT / "deployments/docker/daemon-rootless.json").read_text(encoding="utf-8"))

    # Numeric UID:GID & hardened minimal/distroless images
    assert "USER 10001:10001" in df
    assert "pip uninstall -y pip setuptools wheel" in df
    assert "chmod a-s" in df
    assert "FROM gcr.io/distroless/python3-debian12:nonroot" in df_dl
    assert "USER 65532:65532" in df_dl
    assert "USER 101:101" in df_envoy
    assert daemon["userns-remap"] == "default"
    assert daemon["no-new-privileges"] is True
    assert daemon["icc"] is False

    # Docker Compose services enforce read_only, cap_drop, no-new-privileges, numeric user, non-curl healthcheck
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for svc_name in ("fastapi-app", "sync-worker", "redis", "redis-cache"):
        svc = compose["services"][svc_name]
        assert svc.get("read_only") is True, f"{svc_name} missing read_only"
        assert "no-new-privileges:true" in (svc.get("security_opt") or [])
        assert "ALL" in (svc.get("cap_drop") or [])
        assert svc.get("pids_limit", 0) > 0
    assert "curl" not in " ".join(compose["services"]["fastapi-app"]["healthcheck"]["test"])

    compose_ms = yaml.safe_load((ROOT / "docker-compose.microservices.yml").read_text(encoding="utf-8"))
    for svc_name in ("envoy-gateway", "iam-service", "fastapi-app", "redis"):
        svc = compose_ms["services"][svc_name]
        assert svc.get("read_only") is True
        assert "no-new-privileges:true" in (svc.get("security_opt") or [])
        assert "ALL" in (svc.get("cap_drop") or [])


# ── 2, 3, 11, 12, 13, 14, 15. 100% K8s Workload PSS, SecContext, Seccomp, AppArmor, Resources


def test_sec11_all_k8s_workloads_enforce_restricted_pss_ro_fs_seccomp_apparmor_and_resources():
    workloads = _all_k8s_pod_specs()
    assert len(workloads) >= 20

    for label, pod_spec in workloads:
        # No host namespace escape or hostPath volumes
        assert not pod_spec.get("hostNetwork"), f"{label} uses hostNetwork"
        assert not pod_spec.get("hostPID"), f"{label} uses hostPID"
        assert not pod_spec.get("hostIPC"), f"{label} uses hostIPC"
        for vol in pod_spec.get("volumes") or []:
            assert "hostPath" not in vol, f"{label} mounts hostPath"

        # Dedicated ServiceAccount
        assert pod_spec.get("serviceAccountName"), f"{label} missing serviceAccountName"
        assert pod_spec.get("serviceAccountName") != "default", f"{label} uses default SA"

        # Pod SecurityContext: non-root UID/GID/fsGroup + Seccomp + AppArmor
        psc = pod_spec.get("securityContext") or {}
        assert psc.get("runAsNonRoot") is True, f"{label} missing runAsNonRoot"
        assert isinstance(psc.get("runAsUser"), int), f"{label} bad runAsUser"
        assert psc["runAsUser"] > 0, f"{label} bad runAsUser"
        assert isinstance(psc.get("runAsGroup"), int), f"{label} bad runAsGroup"
        assert psc["runAsGroup"] > 0, f"{label} bad runAsGroup"
        assert isinstance(psc.get("fsGroup"), int), f"{label} bad fsGroup"
        assert psc["fsGroup"] > 0, f"{label} bad fsGroup"
        assert (psc.get("seccompProfile") or {}).get("type") in ("RuntimeDefault", "Localhost"), f"{label} missing seccomp"
        assert (psc.get("appArmorProfile") or {}).get("type") in ("RuntimeDefault", "Localhost"), f"{label} missing appArmor"

        containers = list(pod_spec.get("initContainers") or []) + list(pod_spec.get("containers") or [])
        assert containers
        for c in containers:
            cname = f"{label}/{c.get('name')}"
            csc = c.get("securityContext") or {}
            assert csc.get("allowPrivilegeEscalation") is False, f"{cname} allowPrivilegeEscalation"
            assert csc.get("privileged") is False, f"{cname} privileged"
            assert csc.get("readOnlyRootFilesystem") is True, f"{cname} readOnlyRootFilesystem"
            caps = csc.get("capabilities") or {}
            assert "ALL" in (caps.get("drop") or []), f"{cname} missing drop ALL"
            assert not caps.get("add"), f"{cname} adds Linux capabilities"

            res = c.get("resources") or {}
            for section in ("requests", "limits"):
                for key in ("cpu", "memory", "ephemeral-storage"):
                    assert key in (res.get(section) or {}), f"{cname} missing resources.{section}.{key}"

            # Zero bulk envFrom secretRef; zero `:latest` image tags
            for ef in c.get("envFrom") or []:
                assert "secretRef" not in ef, f"{cname} uses bulk envFrom.secretRef"
            assert not str(c.get("image") or "").endswith(":latest"), f"{cname} uses :latest"


# ── 7, 8, 9, 10 & 16. NetPols, PSS Namespace, RBAC, Secrets & Admission Policies


def test_sec11_network_policies_pss_rbac_secrets_and_admission_controllers():
    docs = _all_k8s_docs()
    by_kind: dict[str, list[dict]] = {}
    for d in docs:
        by_kind.setdefault(d["kind"], []).append(d)

    # Namespace PSS `restricted` + ResourceQuota + LimitRange
    ns = next(d for d in by_kind["Namespace"] if d["metadata"]["name"] == "aml-system")
    for mode in ("enforce", "audit", "warn"):
        assert ns["metadata"]["labels"][f"pod-security.kubernetes.io/{mode}"] == "restricted"
    assert len(by_kind["ResourceQuota"]) >= 1
    assert len(by_kind["LimitRange"]) >= 1

    # NetworkPolicies: ClamAV egress fixed, IAM, Sentinel, worker metrics, IMDS blocked
    netpols = {d["metadata"]["name"]: d for d in by_kind["NetworkPolicy"]}
    assert "default-deny-all" in netpols
    fastapi_eg = yaml.safe_dump(netpols["allow-fastapi-egress"])
    assert "aml-clamav" in fastapi_eg
    assert "3310" in fastapi_eg
    assert "allow-ingress-to-iam" in netpols
    assert "allow-iam-egress" in netpols
    assert "allow-redis-sentinel" in netpols
    assert "allow-prometheus-to-workers" in netpols
    assert "169.254.0.0/16" in yaml.safe_dump(netpols["allow-secret-rotator-egress"])

    # RBAC: disabled default SA, dedicated tier SAs, no wildcards/secrets/exec/ClusterRoleBinding
    sas = {d["metadata"]["name"]: d for d in by_kind["ServiceAccount"]}
    assert sas["default"]["automountServiceAccountToken"] is False
    for expected_sa in ("aml-fastapi-sa", "aml-worker-sa", "aml-backup-sa", "aml-maintenance-sa", "aml-datastore-sa", "aml-secret-rotator"):
        assert expected_sa in sas
    assert not by_kind.get("ClusterRoleBinding")
    for role in by_kind.get("Role", []):
        for rule in role.get("rules") or []:
            assert "*" not in (rule.get("verbs") or [])
            assert "*" not in (rule.get("resources") or [])
            assert "secrets" not in (rule.get("resources") or [])
            assert "pods/exec" not in (rule.get("resources") or [])

    # Secrets management: ESO Retain, Vault ClusterSecretStore with CA, etcd KMS v2, zero plaintext Secrets
    assert not by_kind.get("Secret")
    assert by_kind["ExternalSecret"][0]["spec"]["target"]["deletionPolicy"] == "Retain"
    assert "caProvider" in yaml.safe_dump(by_kind["ClusterSecretStore"][0])
    assert "kms" in yaml.safe_dump(by_kind["EncryptionConfiguration"][0])

    # Admission controllers: 4 fail-closed CEL ValidatingAdmissionPolicies + Bindings
    vaps = {d["metadata"]["name"]: d for d in by_kind["ValidatingAdmissionPolicy"]}
    assert {
        "aml-enforce-container-hardening",
        "aml-enforce-trusted-registries-and-immutable-tags",
        "aml-enforce-resources-and-no-secret-envfrom",
        "aml-enforce-no-default-sa-token",
    }.issubset(vaps.keys())
    for vap in vaps.values():
        assert vap["spec"]["failurePolicy"] == "Fail"
    for binding in by_kind["ValidatingAdmissionPolicyBinding"]:
        assert "Deny" in binding["spec"]["validationActions"]

    # Custom seccomp & AppArmor profiles exist and deny container-escape vectors
    seccomp = json.loads((ROOT / "deployments/security/seccomp-aml-api.json").read_text(encoding="utf-8"))
    assert seccomp["defaultAction"] == "SCMP_ACT_ERRNO"
    apparmor = (ROOT / "deployments/security/apparmor-aml-api.profile").read_text(encoding="utf-8")
    assert "deny ptrace," in apparmor
    assert "deny mount," in apparmor
    assert "deny /bin/sh x," in apparmor


# ── 4 & Launch Gate ───────────────────────────────────────────────────────────


def test_sec11_ci_pipeline_and_verify_launch_k8s_docker_gate():
    ci_txt = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    ci = yaml.safe_load(ci_txt)
    assert isinstance(ci, dict)
    assert {"lint-and-audit", "test", "container-security", "deploy"}.issubset(ci["jobs"].keys())
    assert "Dockerfile.distroless" in ci_txt
    assert "deployments/docker/envoy/Dockerfile" in ci_txt
    assert "trivy-k8s-config.sarif" in ci_txt
    assert "cyclonedx" in ci_txt
    assert "cosign sign" in ci_txt
    assert "aml-job-worker" in ci_txt

    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_launch_k8s_docker.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Docker/K8s launch gate failed:\n{proc.stdout}\n{proc.stderr}"
