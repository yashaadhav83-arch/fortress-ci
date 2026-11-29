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

echo "Fortress CI end-to-end local verification passed."
