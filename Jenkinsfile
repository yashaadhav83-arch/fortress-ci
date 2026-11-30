pipeline {
  agent any

  options {
    disableConcurrentBuilds()
    timestamps()
  }

  stages {
    stage('Validate Scripts') {
      steps {
        sh '''
          set -euo pipefail
          bash -n scripts/check-policies.sh scripts/verify-fortress.sh scripts/audit-fortress.sh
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
  }
}
