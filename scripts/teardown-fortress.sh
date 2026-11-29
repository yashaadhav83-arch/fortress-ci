#!/usr/bin/env bash
set -euo pipefail

if command -v kind >/dev/null 2>&1; then
  if kind get clusters 2>/dev/null | grep -qx "fortress-lab"; then
    kind delete cluster --name fortress-lab
  fi
fi

rm -rf /tmp/fortress-ci-run /tmp/fortress-verify.*

echo "Fortress CI local teardown complete."
