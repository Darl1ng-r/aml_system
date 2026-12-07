# Security Policy — AML Sentinel

## Supported Versions

Only the latest release on `main` (deployed via signed immutable `@sha256:` OCI digests) receives active security patches.

| Version / Branch | Supported |
| :--- | :--- |
| `main` (current signed release) | Yes |
| Historical tags / feature branches | No |

## Reporting a Vulnerability

**Do not open public GitHub issues for suspected security vulnerabilities.**

Report vulnerabilities privately via **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability`) or by contacting the Security Engineering team directly with:

1. Affected component, endpoint, or container image digest (`@sha256:...`).
2. Step-by-step reproduction steps or proof-of-concept.
3. Assessment of impact on tenant isolation (RLS), PII confidentiality, WORM audit integrity, or regulatory compliance.

## Remediation & Response SLAs

| Severity (CVSS v3.1) | Initial Acknowledgement | Triage & Mitigation Plan | Target Patch Release |
| :--- | :--- | :--- | :--- |
| **Critical (9.0 – 10.0)** | <= 4 hours | <= 12 hours | <= 24 hours |
| **High (7.0 – 8.9)** | <= 24 hours | <= 48 hours | <= 7 days |
| **Medium (4.0 – 6.9)** | <= 2 business days | <= 5 business days | <= 30 days |
| **Low (0.1 – 3.9)** | <= 5 business days | <= 10 business days | <= 90 days |

## Supply-Chain & Artifact Verification

All production releases are cryptographically signed with keyless Sigstore Cosign OIDC, attested with CycloneDX SBOMs and SLSA Build Provenance, and verified prior to staging and production deployment (see [SRE-RB-048](docs/runbooks/SRE-RB-048-cicd-supply-chain-and-release-governance.md)).
