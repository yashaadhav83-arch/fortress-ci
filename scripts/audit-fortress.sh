#!/usr/bin/env bash
set -euo pipefail

echo "[Git Sync]"
git fetch origin main --quiet
git status -sb
echo "HEAD: $(git rev-parse --short HEAD) | origin/main: $(git rev-parse --short origin/main)"

echo "[Local Lab Hygiene]"
kind get clusters || true
if [ -d /tmp/fortress-ci-run ]; then
  echo "WARNING: /tmp/fortress-ci-run still exists."
else
  echo "Clean: /tmp/fortress-ci-run not present."
fi

echo "[Policy & Unit Gates]"
./scripts/check-policies.sh
