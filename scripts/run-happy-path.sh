#!/usr/bin/env bash
set -euo pipefail

cd /root/fortress-ci
HAPPY_DIR="$(mktemp -d /tmp/fortress-happy.XXXXXX)"
IMG_TAG="fortress-demo:0.1.0-happy"
POD_NAME="gateway-api-happy"

cleanup_happy() {
  kubectl --context kind-fortress-egress delete pod "${POD_NAME}" -n fortress-runners --ignore-not-found >/dev/null 2>&1 || true
  docker rmi -f "${IMG_TAG}" >/dev/null 2>&1 || true
  rm -rf "${HAPPY_DIR}"
}
trap cleanup_happy EXIT

echo "=== [1/4] Clean CI Workflow Policy Check (Conftest) ==="
conftest test --policy policies/github-actions.rego .github/workflows/ci-baseline.yml

echo ""
echo "=== [2/4] Build gateway-api Image (Non-Root UID 10001) ==="
docker build -t "${IMG_TAG}" app/gateway-api

echo ""
echo "=== [3/4] Scan, SBOM, Sign, RiskGate, Triage & Metrics ==="
trivy image --quiet --severity HIGH,CRITICAL --format json -o "${HAPPY_DIR}/trivy.json" "${IMG_TAG}"
syft "${IMG_TAG}" -o cyclonedx-json > "${HAPPY_DIR}/sbom.cdx.json"

COSIGN_PASSWORD="fortress-ephemeral-pass" cosign generate-key-pair --output-key-prefix "${HAPPY_DIR}/cosign" >/dev/null 2>&1
COSIGN_PASSWORD="fortress-ephemeral-pass" cosign sign-blob \
  --key "${HAPPY_DIR}/cosign.key" \
  --bundle "${HAPPY_DIR}/sbom.cdx.json.sigstore.json" \
  --yes \
  "${HAPPY_DIR}/sbom.cdx.json" >/dev/null 2>&1

python3 scripts/risk_gate.py \
  --trivy-json "${HAPPY_DIR}/trivy.json" \
  --sbom "${HAPPY_DIR}/sbom.cdx.json" \
  --bundle "${HAPPY_DIR}/sbom.cdx.json.sigstore.json" \
  --max-high 60 \
  --max-critical 0 > "${HAPPY_DIR}/risk-gate.json"
cat "${HAPPY_DIR}/risk-gate.json"

python3 scripts/ai_triage.py \
  --trivy-json "${HAPPY_DIR}/trivy.json" \
  --risk-gate-json "${HAPPY_DIR}/risk-gate.json"

python3 scripts/record_metrics.py \
  --trivy-json "${HAPPY_DIR}/trivy.json" \
  --risk-gate-json "${HAPPY_DIR}/risk-gate.json"

echo ""
echo "=== [4/4] Deploy Compliant Pod in Kind & Verify /health ==="
kind load docker-image "${IMG_TAG}" --name fortress-egress

kubectl --context kind-fortress-egress apply -f - <<K8SEOF
apiVersion: v1
kind: Pod
metadata:
  name: ${POD_NAME}
  namespace: fortress-runners
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
  containers:
    - name: gateway-api
      image: ${IMG_TAG}
      imagePullPolicy: Never
      ports:
        - containerPort: 8000
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        allowPrivilegeEscalation: false
        privileged: false
K8SEOF

kubectl --context kind-fortress-egress wait --for=condition=Ready "pod/${POD_NAME}" -n fortress-runners --timeout=60s
sleep 2
kubectl --context kind-fortress-egress get pod "${POD_NAME}" -n fortress-runners -o wide
kubectl --context kind-fortress-egress exec -n fortress-runners "${POD_NAME}" -- \
  python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health').read().decode())"
