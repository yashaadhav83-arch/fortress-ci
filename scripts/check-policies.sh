#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Running Conftest policy check on GitHub Actions workflow..."
conftest test --policy policies/github-actions.rego .github/workflows/ci-baseline.yml

echo "[2/4] Validating Kubernetes ValidatingAdmissionPolicy YAML manifests..."
python3 -c '
import yaml, pathlib
for p in ["policies/vap-fortress-disallow-latest-and-root.yaml", "policies/vapb-fortress-disallow-latest-and-root-binding.yaml"]:
    doc = yaml.safe_load(pathlib.Path(p).read_text())
    assert doc["apiVersion"] == "admissionregistration.k8s.io/v1", f"Invalid apiVersion in {p}"
    assert doc["metadata"]["name"], f"Missing metadata.name in {p}"
print("All policy manifests valid.")
'

echo "[3/4] Running RiskGate unit tests..."
python3 -m unittest discover -s tests -q
echo "All RiskGate unit tests passed."

echo "[4/4] Checking Dockerfile linting readiness..."
if command -v hadolint >/dev/null 2>&1; then
  find . -maxdepth 3 -name "Dockerfile*" -print0 | xargs -0 -r hadolint
  echo "Hadolint checks passed."
else
  echo "hadolint not installed locally; skipping local Dockerfile lint (enforced in CI)."
fi
