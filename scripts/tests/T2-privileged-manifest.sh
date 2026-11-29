#!/usr/bin/env bash
# T2 - Set privileged: true in the manifest and run the pipeline: the IaC stage must
# fail before any image is built.
set -uo pipefail
cd "$(dirname "$0")/../.."

cp k8s/deployment.yaml /tmp/tp-deployment.yaml.orig
trap 'cp /tmp/tp-deployment.yaml.orig k8s/deployment.yaml' EXIT
sed -i.bak 's/privileged: false/privileged: true/' k8s/deployment.yaml && rm k8s/deployment.yaml.bak
echo "### diff applied to the manifest"; git --no-pager diff k8s/deployment.yaml

echo; echo "### pipeline run"
./scripts/ci-local.sh 2>&1 | tee /tmp/tp-t2.log
if grep -q "5/9 build image" /tmp/tp-t2.log; then
  echo "T2 FAILED: the pipeline reached the build stage"; exit 1
fi
echo; echo "T2 PASSED: pipeline stopped at the IaC stage, no image built"
