#!/usr/bin/env bash
set -euo pipefail

echo "[1/4] Running Conftest policy check on GitHub Actions workflow..."

python3 -c '
import pathlib, yaml
for wf in sorted(pathlib.Path(".github/workflows").glob("*.yml")):
    doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
    assert isinstance(doc, dict) and doc.get("jobs"), f"Invalid workflow structure in {wf}"
print("GitHub Actions workflow YAML valid.")
'
conftest test --policy policies/github-actions.rego .github/workflows/ci-baseline.yml
if command -v opa >/dev/null 2>&1; then
  opa test policies/ -q
fi


echo "[2/4] Validating Kubernetes ValidatingAdmissionPolicy YAML manifests..."
python3 -c '
import yaml, pathlib
for p in ["policies/vap-fortress-disallow-latest-and-root.yaml", "policies/vapb-fortress-disallow-latest-and-root-binding.yaml"]:
    doc = yaml.safe_load(pathlib.Path(p).read_text())
    assert doc["apiVersion"] == "admissionregistration.k8s.io/v1", f"Invalid apiVersion in {p}"
    assert doc["metadata"]["name"], f"Missing metadata.name in {p}"
print("All policy manifests valid.")
'
python3 -c '
import yaml, pathlib
for p in sorted(pathlib.Path("k8s").glob("*.yaml")):
    doc = yaml.safe_load(p.read_text(encoding="utf-8"))
    assert doc.get("kind") == "NetworkPolicy", f"Expected NetworkPolicy in {p}"
    assert doc.get("metadata", {}).get("name"), f"Missing metadata.name in {p}"
    assert "Egress" in doc.get("spec", {}).get("policyTypes", []), f"Missing Egress policyType in {p}"
print("All Kubernetes NetworkPolicy manifests valid.")
''

'
python3 scripts/validate_policies.py
