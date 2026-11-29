#!/usr/bin/env bash
set -euo pipefail

echo "[1/3] Running Conftest policy check on GitHub Actions workflow..."
conftest test --policy policies/github-actions.rego .github/workflows/ci-baseline.yml

echo "[2/3] Validating Kubernetes ValidatingAdmissionPolicy YAML manifests..."
python3 -c '
import yaml, pathlib
for p in ["policies/vap-fortress-disallow-latest-and-root.yaml", "policies/vapb-fortress-disallow-latest-and-root-binding.yaml"]:
    doc = yaml.safe_load(pathlib.Path(p).read_text())
    assert doc["apiVersion"] == "admissionregistration.k8s.io/v1", f"Invalid apiVersion in {p}"
    assert doc["metadata"]["name"], f"Missing metadata.name in {p}"
print("All policy manifests valid.")
'

echo "[3/3] Running RiskGate unit tests..."
python3 -m unittest discover -s tests -q
echo "All RiskGate unit tests passed."
