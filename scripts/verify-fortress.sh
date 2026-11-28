#!/usr/bin/env bash
set -euo pipefail

cd /root/fortress-ci

echo "[1/4] Checking GitHub Actions workflow policy with Conftest..."
conftest test .github/workflows/ci-baseline.yml -p policies/github-actions.rego

echo "[2/4] Checking native ValidatingAdmissionPolicy and Binding..."
kubectl get validatingadmissionpolicy fortress-disallow-latest-and-root >/dev/null
kubectl get validatingadmissionpolicybinding fortress-disallow-latest-and-root-binding >/dev/null
echo "Policy and binding present."

echo "[3/4] Testing blocked pod (busybox:latest) in fortress-runners..."
if kubectl run verify-blocked-pod -n fortress-runners \
  --image=busybox:latest \
  --dry-run=server \
  -- sh -c 'echo blocked' >/dev/null 2>&1; then
  echo "FAIL: Expected busybox:latest pod in fortress-runners to be denied"
  exit 1
fi
echo "PASS: Blocked pod in fortress-runners denied as expected."

echo "[4/4] Testing compliant pod in fortress-runners and out-of-scope pod in default..."
kubectl run verify-compliant-pod -n fortress-runners \
  --image=busybox:1.36.1 \
  --dry-run=server \
  --overrides='{
    "spec": {
      "securityContext": {"runAsNonRoot": true, "runAsUser": 1000},
      "containers": [{
        "name": "verify-compliant-pod",
        "image": "busybox:1.36.1",
        "command": ["sh", "-c", "echo compliant"],
        "securityContext": {"runAsNonRoot": true, "runAsUser": 1000, "allowPrivilegeEscalation": false}
      }]
    }
  }' >/dev/null

kubectl run verify-default-ns-pod -n default \
  --image=busybox:latest \
  --dry-run=server \
  -- sh -c 'echo outside-scope' >/dev/null

echo "ALL CHECKS PASSED"
