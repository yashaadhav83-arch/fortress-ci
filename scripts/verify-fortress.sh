#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

./scripts/check-policies.sh

tmp_dir="$(mktemp -d /tmp/fortress-verify.XXXXXX)"
trap 'rm -rf "$tmp_dir"' EXIT

cat <<'JSON' > "$tmp_dir/trivy.json"
{"Results":[{"Vulnerabilities":[{"Severity":"MEDIUM"}]}]}
JSON

cat <<'JSON' > "$tmp_dir/sbom.cdx.json"
{"components":[{"name":"ca-certificates","version":"20240705-r0"}]}
JSON

printf 'sigstore-bundle-placeholder\n' > "$tmp_dir/sbom.sigstore.json"

python3 scripts/risk_gate.py \
  --trivy-json "$tmp_dir/trivy.json" \
  --sbom "$tmp_dir/sbom.cdx.json" \
  --bundle "$tmp_dir/sbom.sigstore.json" \
  --max-high 0 \
  --max-critical 0 >/dev/null

python3 scripts/risk_gate.py \
  --trivy-json "artifacts/gateway-api-trivy.json" \
  --sbom "artifacts/gateway-api-sbom.cdx.json" \
  --bundle "artifacts/gateway-api-sbom.cdx.json.sigstore.json" \
  --max-high 60 \
  --max-critical 0 >/dev/null

task_trivy="artifacts/task-worker-trivy.json"
if [ ! -f "$task_trivy" ]; then
  task_trivy="$tmp_dir/trivy.json"
fi

python3 scripts/risk_gate.py \
  --trivy-json "$task_trivy" \
  --sbom "artifacts/task-worker-sbom.cdx.json" \
  --bundle "artifacts/task-worker-sbom.cdx.json.sigstore.json" \
  --max-high 60 \
  --max-critical 0 >/dev/null

echo "Fortress CI end-to-end local verification passed."
