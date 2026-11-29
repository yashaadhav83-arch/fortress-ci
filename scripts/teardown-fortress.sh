#!/usr/bin/env bash
set -euo pipefail

CLUSTER_NAME="${1:-fortress-lab}"

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  echo "Deleting Kind cluster '$CLUSTER_NAME'..."
  kind delete cluster --name "$CLUSTER_NAME"
else
  echo "Kind cluster '$CLUSTER_NAME' not present; skipping delete."
fi

rm -rf /tmp/fortress-ci-run
echo "Cleaned /tmp/fortress-ci-run."
kind get clusters || true
