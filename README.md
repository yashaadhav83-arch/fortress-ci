# Fortress CI

Zero-trust DevSecOps CI/CD and Kubernetes runtime admission control pipeline built on Kind + Cilium CNI, Conftest (OPA/Rego), `actionlint`, `zizmor`, Trivy, Syft, Cosign, and native Kubernetes CEL `ValidatingAdmissionPolicy`.

## Architecture & Security Gates

1. **Workflow Static & Policy Gates (`.github/workflows/ci-baseline.yml`)**
   - `actionlint` and `zizmor` static analysis on GitHub Actions workflows.
   - `conftest` + Rego (`policies/github-actions.rego`) requiring 40-character SHA-pinned actions and forbidding `pull_request_target`.
   - Schema/manifest validation for Kubernetes `ValidatingAdmissionPolicy` and `ValidatingAdmissionPolicyBinding` resources.
2. **Artifact Integrity & Risk Gate (`scripts/risk_gate.py`)**
   - Builds sample container images as a non-root user (`USER 1000:1000`), generates Trivy vulnerability reports and CycloneDX SBOMs via Syft, signs artifacts with Cosign, and evaluates thresholds in `risk_gate.py`.
3. **Kubernetes Runtime Admission Enforcement (`policies/vap-*.yaml`)**
   - Native `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`) running CEL expressions inside `kube-apiserver`.
   - Bound via `ValidatingAdmissionPolicyBinding` to the `fortress-runners` namespace (`Deny`), blocking `:latest`/untagged images and enforcing `runAsNonRoot: true`.

## Local Verification

```bash
./scripts/verify-fortress.sh
