#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "[1/6] Validating GitHub Actions workflows with Conftest (OPA/Rego)..."
conftest test .github/workflows/ci-baseline.yml -p policies/github-actions.rego

echo "[2/6] Applying and verifying native ValidatingAdmissionPolicy & Binding..."
kubectl apply -f policies/vap-fortress-disallow-latest-and-root.yaml >/dev/null
kubectl apply -f policies/vapb-fortress-disallow-latest-and-root-binding.yaml >/dev/null
kubectl get validatingadmissionpolicy fortress-disallow-latest-and-root >/dev/null
kubectl get validatingadmissionpolicybinding fortress-disallow-latest-and-root-binding >/dev/null
echo "PASS: Policy and binding active."

echo "[3/6] Testing Gate A: Block :latest image in fortress-runners..."
if kubectl run verify-blocked-latest -n fortress-runners \
  --image=busybox:latest \
  --dry-run=server \
  --overrides='{
    "spec": {
      "securityContext": {"runAsNonRoot": true, "runAsUser": 1000},
      "containers": [{
        "name": "verify-blocked-latest",
        "image": "busybox:latest",
        "command": ["sh", "-c", "echo blocked"],
        "securityContext": {"runAsNonRoot": true, "runAsUser": 1000}
      }]
    }
  }' >/dev/null 2>&1; then
  echo "FAIL: Expected :latest image in fortress-runners to be denied"
  exit 1
fi
echo "PASS: :latest image blocked."

echo "[4/6] Testing Gate B: Block runAsNonRoot=false in fortress-runners..."
if kubectl run verify-blocked-root -n fortress-runners \
  --image=busybox:1.36.1 \
  --dry-run=server \
  --overrides='{
    "spec": {
      "securityContext": {"runAsNonRoot": false},
      "containers": [{
        "name": "verify-blocked-root",
        "image": "busybox:1.36.1",
        "command": ["sh", "-c", "echo blocked"],
        "securityContext": {"runAsNonRoot": false}
      }]
    }
  }' >/dev/null 2>&1; then
  echo "FAIL: Expected runAsNonRoot=false pod in fortress-runners to be denied"
  exit 1
fi
echo "PASS: Root/non-compliant securityContext blocked."

echo "[5/6] Testing Gate C: Block privileged container in fortress-runners..."
if kubectl run verify-blocked-privileged -n fortress-runners \
  --image=busybox:1.36.1 \
  --dry-run=server \
  --overrides='{
    "spec": {
      "securityContext": {"runAsNonRoot": true, "runAsUser": 1000},
      "containers": [{
        "name": "verify-blocked-privileged",
        "image": "busybox:1.36.1",
        "command": ["sh", "-c", "echo blocked"],
        "securityContext": {"runAsNonRoot": true, "runAsUser": 1000, "privileged": true}
      }]
    }
  }' >/dev/null 2>&1; then
  echo "FAIL: Expected privileged container in fortress-runners to be denied"
  exit 1
fi
echo "PASS: Privileged container blocked."

echo "[6/6] Testing Gate D: Allow compliant pod in fortress-runners & default namespace isolation..."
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

echo "ALL 6 ZERO-TRUST GATES PASSED"
