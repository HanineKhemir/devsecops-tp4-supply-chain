#!/usr/bin/env bash
# T4 - Full pipeline on clean, compliant code: deploy allowed, SBOM generated, pod running.
set -euo pipefail
cd "$(dirname "$0")/../.."
# Start from scratch so the pod in the evidence is a fresh admission.
kubectl -n tp-app delete deploy tp-app --ignore-not-found --wait=true
./scripts/ci-local.sh
P="$(kubectl -n tp-app get pod -l app=tp-app -o name | head -1)"
echo; echo "### Kyverno verdict recorded on the pod"
kubectl -n tp-app get "$P" -o jsonpath='{.metadata.annotations.kyverno\.io/verify-images}{"\n"}'
echo "### SBOM"
ls -l reports/sbom.cdx.json reports/sbom.spdx.json
cosign tree --allow-http-registry "localhost:5001/tp-app@$(cat reports/deployed-digest.txt)" 2>/dev/null || true
echo "### application"
kubectl -n tp-app port-forward deploy/tp-app 18080:8080 >/dev/null 2>&1 & PF=$!
sleep 2; curl -fsS localhost:18080/api/health; echo; kill $PF
echo; echo "T4 PASSED"
