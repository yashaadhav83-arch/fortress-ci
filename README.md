# Fortress CI

Zero-trust CI/CD and Kubernetes runtime admission enforcement baseline.

## What It Enforces

- **Workflow Security (`actionlint`, `zizmor`, Conftest/Rego):** Validates GitHub Actions syntax, security hygiene, and policy rules.
- **Artifact RiskGate (`scripts/risk_gate.py`):** Evaluates Trivy scan results, CycloneDX/SPDX SBOM component counts, and Sigstore signature bundles.
- **Runtime Admission (`ValidatingAdmissionPolicy` + Binding):** Enforces non-root execution, blocks privileged containers, and forbids `:latest` image tags in `fortress-runners` on Kind + Cilium.

## Repository Layout

- `.github/workflows/ci-baseline.yml` — Workflow security gates, RiskGate unit tests, and container lint/scan/SBOM/signing/RiskGate verification.
- `policies/github-actions.rego` — OPA/Conftest policy rules for workflows.
- `policies/vap-fortress-disallow-latest-and-root.yaml` — Kubernetes `ValidatingAdmissionPolicy` rules.
- `policies/vapb-fortress-disallow-latest-and-root-binding.yaml` — Policy binding for `fortress-runners`.
- `scripts/risk_gate.py` — Artifact risk evaluation and policy gate.
- `scripts/check-policies.sh` — Local Conftest, admission manifest, RiskGate unit test, and `hadolint` runner.
- `scripts/install-hooks.sh` — Installs the Git `pre-commit` hook.
- `scripts/verify-fortress.sh` — End-to-end verification of workflow policies and cluster admission gates.
- `scripts/audit-fortress.sh` — Read-only git sync, local lab hygiene, and policy/unit check runner.
- `scripts/teardown-fortress.sh` — Idempotent Kind cluster deletion and `/tmp/fortress-ci-run` cleanup.
- `tests/test_risk_gate.py` — Unit tests for `scripts/risk_gate.py`.

## Common Commands

```bash
./scripts/audit-fortress.sh
./scripts/check-policies.sh
python3 -m unittest discover -s tests -v
./scripts/verify-fortress.sh
./scripts/teardown-fortress.sh
