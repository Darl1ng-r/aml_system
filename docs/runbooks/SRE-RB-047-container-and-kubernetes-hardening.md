# SRE-RB-047: Container Runtime, Kubernetes PSS & Admission Policy Operations

**Owner:** Platform SRE & Cloud Security Engineering  
**Severity:** P1 (Admission controller or NetworkPolicy deployment block) / P2 (Trivy CVE or SBOM gate failure)  
**Scope:** Dockerfiles (`Dockerfile`, `Dockerfile.distroless`, `envoy/Dockerfile`), Kubernetes `aml-system` namespace, PSS `restricted`, RBAC, `ValidatingAdmissionPolicy`, Seccomp/AppArmor, and CI image signing.

---

## 1. Security Baseline Overview

- **Container Runtime:** Numeric non-root UID/GID (`10001:10001` slim, `65532:65532` Distroless, `101:101` Envoy), read-only rootfs (`readOnlyRootFilesystem: true`), zero capabilities (`capabilities.drop: [ALL]`), `allowPrivilegeEscalation: false`, `privileged: false`, SUID/SGID stripped, no `pip`/`curl`/shell in Distroless runtime.
- **Namespace Enforcement:** `deployments/kubernetes/namespace.yaml` enforces `pod-security.kubernetes.io/{enforce,audit,warn}: restricted` (`v1.30`), `ResourceQuota: aml-system-quota`, and `LimitRange: aml-system-limitrange`.
- **Fail-Closed Admission Controllers:** `deployments/kubernetes/admission-policies.yaml` enforces 4 native Kubernetes v1.30+ CEL `ValidatingAdmissionPolicy` rules (`failurePolicy: Fail`, `validationActions: [Deny, Audit]`).
- **RBAC Separation:** Tier-isolated ServiceAccounts (`aml-fastapi-sa`, `aml-worker-sa`, `aml-backup-sa`, `aml-maintenance-sa`, `aml-datastore-sa`, `aml-secret-rotator`); `default` SA has `automountServiceAccountToken: false`.
- **Network Isolation:** `default-deny-all` Ingress+Egress with explicit least-privilege policies covering FastAPI, IAM, ClamAV (`3310`), Redis Sentinel (`26379`), worker metrics (`9101`), and cloud IMDS (`169.254.0.0/16`) blocks.

---

## 2. Debugging Shell-Less Distroless Pods

Because `Dockerfile.distroless` contains zero `/bin/sh` or coreutils, `kubectl exec ... -- sh` will intentionally fail. Use Kubernetes ephemeral debug containers (requires break-glass RBAC, not `aml-ops-viewer-role`):

```bash
kubectl debug -n aml-system -it pod/<pod-name> \
  --image=cgr.dev/chainguard/wolfi-base:latest \
  --target=fastapi-app \
  --profile=restricted
```

For read-only diagnostics (`aml-ops-viewer-role`), use `kubectl logs`, `kubectl describe pod`, and Prometheus/Grafana dashboards (`GET /metrics`).

---

## 3. Resolving Admission Controller or PSS `restricted` Denials

1. Check the exact rejection message from `ValidatingAdmissionPolicy` or PodSecurity admission:
   ```bash
   kubectl get events -n aml-system --field-selector type=Warning --sort-by='.lastTimestamp'
   ```
2. Common causes & fixes:
   - **Missing `appArmorProfile` / `seccompProfile`:** Ensure pod `securityContext` sets `seccompProfile.type: RuntimeDefault` and `appArmorProfile.type: RuntimeDefault` (or `Localhost` referencing deployed profiles).
   - **Mutable `:latest` tag or untrusted registry:** Pin an immutable tag or `@sha256:...` digest from an approved registry in `aml-enforce-trusted-registries-and-immutable-tags`.
   - **Missing `ephemeral-storage` requests/limits:** Declare `cpu`, `memory`, AND `ephemeral-storage` under both `requests` and `limits`.
   - **Bulk `envFrom[].secretRef`:** Replace with explicit least-privilege `env[].valueFrom.secretKeyRef`.
   - Never relax `failurePolicy: Fail` or downgrade `pod-security.kubernetes.io/enforce: restricted`.

---

## 4. Deploying Custom Localhost Seccomp & AppArmor Profiles

1. Distribute `deployments/security/seccomp-aml-api.json` to `/var/lib/kubelet/seccomp/profiles/aml-sentinel-api.json` on worker nodes (e.g. via Kubernetes Security Profiles Operator).
2. Load `deployments/security/apparmor-aml-api.profile` via `apparmor_parser -r -W` on Ubuntu/Debian worker nodes.
3. Switch `aml-fastapi-app` pod `securityContext` from `RuntimeDefault` to `Localhost` (`localhostProfile: profiles/aml-sentinel-api.json` and `localhostProfile: aml-sentinel-api`).

---

## 5. Verifying Signed GHCR Images (Cosign) & Triaging Trivy CVEs

1. Verify keyless Sigstore signature before emergency manual deploys:
   ```bash
   cosign verify \
     --certificate-identity-regexp='https://github.com/.*/.github/workflows/ci.yml@refs/heads/main' \
     --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
     ghcr.io/aml-sentinel/aml-fastapi-app@sha256:<digest>
   ```
2. On a Trivy `HIGH`/`CRITICAL` CI block:
   - Inspect the uploaded SARIF report in GitHub Security (`trivy-app-image` or `trivy-k8s-config`).
   - Bump affected OS base image digest or pinned dependency in `requirements.txt` and verify locally via `python scripts/verify_launch_k8s_docker.py`.
