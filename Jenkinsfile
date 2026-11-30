pipeline {
  agent any

  options {
    timeout(time: 15, unit: 'MINUTES')
    disableConcurrentBuilds()
  }

  environment {
    DOCKERHUB_REPO = 'yashadhav28/fortress-sample'
    IMAGE_TAG      = "0.1.${env.BUILD_NUMBER}"
    WORK_DIR       = "/tmp/fortress-docker-${env.BUILD_NUMBER}"
  }

  stages {
    stage('Validate Scripts') {
      steps {
        sh '''
          set -euo pipefail
          bash -n scripts/check-policies.sh scripts/verify-fortress.sh scripts/audit-fortress.sh
          python3 -m py_compile scripts/record_metrics.py
        '''
      }
    }

    stage('Fortress Verification & Audit') {
      steps {
        sh '''
          set -euo pipefail
          ./scripts/verify-fortress.sh
          ./scripts/audit-fortress.sh
        '''
      }
    }

    stage('Build, Scan, Sign & Push to Docker Hub') {
      steps {
        withCredentials([usernamePassword(
          credentialsId: 'dockerhub-creds',
          usernameVariable: 'DH_USER',
          passwordVariable: 'DH_PASS'
        )]) {
          sh '''
            set -euo pipefail
            mkdir -p "${WORK_DIR}"
            trap 'rm -rf "${WORK_DIR}"' EXIT

            cat <<'DOCKERFILE' > "${WORK_DIR}/Dockerfile"
FROM alpine:3.20
RUN adduser -D -u 1000 fortress
USER 1000:1000
CMD ["echo", "fortress-ci-image-verified"]
DOCKERFILE

            docker build -t "${DOCKERHUB_REPO}:${IMAGE_TAG}" "${WORK_DIR}"

            trivy image --quiet --severity HIGH,CRITICAL --format json \
              -o "${WORK_DIR}/image-trivy.json" "${DOCKERHUB_REPO}:${IMAGE_TAG}"
            syft "${DOCKERHUB_REPO}:${IMAGE_TAG}" -o cyclonedx-json \
              > "${WORK_DIR}/image-sbom.cdx.json"

            COSIGN_PASSWORD="fortress-ephemeral-pass" cosign generate-key-pair \
              --output-key-prefix "${WORK_DIR}/cosign"
            COSIGN_PASSWORD="fortress-ephemeral-pass" cosign sign-blob \
              --key "${WORK_DIR}/cosign.key" \
              --bundle "${WORK_DIR}/image-sbom.cdx.json.sigstore.json" \
              --yes \
              "${WORK_DIR}/image-sbom.cdx.json"

            set +e
            python3 scripts/risk_gate.py \
              --trivy-json "${WORK_DIR}/image-trivy.json" \
              --sbom "${WORK_DIR}/image-sbom.cdx.json" \
              --bundle "${WORK_DIR}/image-sbom.cdx.json.sigstore.json" \
              --max-high 50 \
              --max-critical 0 > "${WORK_DIR}/risk-gate.json"
            GATE_RC=$?
            set -e

            python3 scripts/record_metrics.py \
              --trivy-json "${WORK_DIR}/image-trivy.json" \
              --risk-gate-json "${WORK_DIR}/risk-gate.json"

            python3 scripts/ai_triage.py \
              --trivy-json "${WORK_DIR}/image-trivy.json" \
              --risk-gate-json "${WORK_DIR}/risk-gate.json"

            cat "${WORK_DIR}/risk-gate.json"
            test "${GATE_RC}" -eq 0

            echo "$DH_PASS" | docker login -u "$DH_USER" --password-stdin
            docker push "${DOCKERHUB_REPO}:${IMAGE_TAG}"
            docker logout
          '''
        }
      }
    }
  }

  post {
    always {
      sh '''
        rm -rf /tmp/fortress-docker-* || true
        docker rmi -f "${DOCKERHUB_REPO}:${IMAGE_TAG}" >/dev/null 2>&1 || true
      '''
    }
  }
}
