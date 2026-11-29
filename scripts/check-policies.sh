#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[1/2] Running Conftest policy check on GitHub Actions workflow..."
conftest test --policy policies/github-actions.rego .github/workflows/ci-baseline.yml

echo "[2/2] Validating Kubernetes ValidatingAdmissionPolicy YAML manifests..."
python3 -c '
import pathlib, yaml

files = [
    "policies/vap-fortress-disallow-latest-and-root.yaml",
    "policies/vapb-fortress-disallow-latest-and-root-binding.yaml",
]
for f in files:
    doc = yaml.safe_load(pathlib.Path(f).read_text())
    assert isinstance(doc, dict), f"Empty or invalid YAML in {f}"
    assert doc.get("apiVersion") == "admissionregistration.k8s.io/v1", f"Unexpected apiVersion in {f}"
    assert doc.get("metadata", {}).get("name"), f"Missing metadata.name in {f}"
print("All policy manifests valid.")
'
