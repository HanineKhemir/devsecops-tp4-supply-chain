#!/usr/bin/env bash
# Local replay of .github/workflows/devsecops.yml, stage by stage, with the same
# blocking gates. Any failing gate stops the pipeline (set -e).
#
#   ./scripts/ci-local.sh           full pipeline: scans, build, SBOM, sign, deploy
#   ./scripts/ci-local.sh --no-sign skip signing (used to show Kyverno blocking)
set -euo pipefail
cd "$(dirname "$0")/.."

SIGN=true
[ "${1:-}" = "--no-sign" ] && SIGN=false

PUSH_REPO="localhost:5001/tp-app"        # seen from the host
CLUSTER_REPO="kind-registry:5000/tp-app" # seen from the cluster (same registry)
TAG="$(git rev-parse --short HEAD)"
REPORTS="reports"
mkdir -p "$REPORTS"
export SOPS_AGE_KEY_FILE="${SOPS_AGE_KEY_FILE:-$HOME/.config/sops/age/tp-supplychain.key}"

stage() { printf '\n\033[1;34m==> [%s] %s\033[0m\n' "$(date +%H:%M:%S)" "$*"; }
kcli() { docker run --rm -v "$PWD:/w" -w /w ghcr.io/kyverno/kyverno-cli:v1.19.2 "$@"; }

# Python tools for SAST/SCA, in an isolated venv outside the source tree.
VENV="$REPORTS/.venv"
[ -x "$VENV/bin/bandit" ] || { python3 -m venv "$VENV" && "$VENV/bin/pip" -q install bandit pip-audit; }

stage "1/9 secret-scan: gitleaks on the full git history + working tree"
gitleaks git . --config .gitleaks.toml --redact --verbose \
  --report-format json --report-path "$REPORTS/gitleaks.json"
# Uncommitted changes to tracked files (ignored local keys in .keys/ are out of scope)
gitleaks git . --pre-commit --config .gitleaks.toml --redact

stage "2/9 iac-scan: trivy config + checkov (fail on HIGH/CRITICAL)"
trivy config --severity HIGH,CRITICAL --exit-code 1 k8s/
trivy config --severity HIGH,CRITICAL --exit-code 1 Dockerfile
trivy config --format json --output "$REPORTS/trivy-config.json" k8s/
checkov -d k8s --framework kubernetes --compact --quiet \
  -o cli -o json --output-file-path console,"$REPORTS/checkov.json"
kcli apply policies/kyverno/pod-hardening.yaml --resource k8s/deployment.yaml

stage "3/9 sast: bandit"
"$VENV/bin/bandit" -r app -ll -f json -o "$REPORTS/bandit.json" || { cat "$REPORTS/bandit.json"; exit 1; }
"$VENV/bin/bandit" -r app -ll -q

stage "4/9 sca: pip-audit + trivy fs"
"$VENV/bin/pip-audit" -r app/requirements.txt --strict -f json -o "$REPORTS/pip-audit.json"
"$VENV/bin/pip-audit" -r app/requirements.txt --strict
trivy fs --scanners vuln --severity HIGH,CRITICAL --exit-code 1 app/

stage "5/9 build image"
docker build -t "$PUSH_REPO:$TAG" .

stage "6/9 image-scan: trivy image (fail on fixable HIGH/CRITICAL)"
trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$PUSH_REPO:$TAG"
trivy image --format json --output "$REPORTS/trivy-image.json" "$PUSH_REPO:$TAG"

stage "7/9 push + SBOM (syft, CycloneDX)"
DIGEST="$(docker push "$PUSH_REPO:$TAG" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -1)"
[ -n "$DIGEST" ] || { echo "could not read pushed digest"; exit 1; }
echo "digest: $DIGEST"
syft "$PUSH_REPO@$DIGEST" -o cyclonedx-json="$REPORTS/sbom.cdx.json" -o spdx-json="$REPORTS/sbom.spdx.json"
echo "SBOM components: $(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["components"]))' "$REPORTS/sbom.cdx.json")"

if $SIGN; then
  stage "8/9 sign image + attach SBOM attestation (cosign)"
  # Legacy .sig format + no public transparency log: offline lab, Kyverno 1.19 compatible.
  export COSIGN_PASSWORD="${COSIGN_PASSWORD:-$(cat .keys/cosign.password)}"
  COSIGN_KEY="${COSIGN_KEY:-.keys/cosign.key}"
  cosign sign --yes --key "$COSIGN_KEY" --use-signing-config=false --new-bundle-format=false --tlog-upload=false --allow-http-registry "$PUSH_REPO@$DIGEST"
  cosign attest --yes --key "$COSIGN_KEY" --use-signing-config=false --new-bundle-format=false --tlog-upload=false --allow-http-registry \
    --type cyclonedx --predicate "$REPORTS/sbom.cdx.json" "$PUSH_REPO@$DIGEST"
  cosign verify --key cosign.pub --insecure-ignore-tlog --allow-http-registry "$PUSH_REPO@$DIGEST" >/dev/null \
    && echo "local verify: OK"
else
  stage "8/9 sign: SKIPPED (--no-sign)"
fi

stage "9/9 deploy to kind (Kyverno admission decides)"
sed -i.bak -E "s#image: .*/tp-app@sha256:[0-9a-f]{64}#image: $CLUSTER_REPO@$DIGEST#" k8s/deployment.yaml && rm k8s/deployment.yaml.bak
kubectl apply -f k8s/namespace.yaml
sops decrypt secrets/tp-app-secret.enc.yaml | kubectl apply -f -
kubectl apply -k k8s/
kubectl -n tp-app rollout status deploy/tp-app --timeout=180s
kubectl -n tp-app get pods -o wide
echo "$DIGEST" > "$REPORTS/deployed-digest.txt"
