#!/usr/bin/env bash
# T3 - Build an image on a workstation, push it to the registry WITHOUT going through
# the CI (so no Cosign signature), then kubectl apply: Kyverno must block it.
set -uo pipefail
cd "$(dirname "$0")/../.."
rc=0

echo "### local build + push (bypassing CI)"
# The CI build is reproducible: an identical local build gets the CI digest (already
# signed). A workstation build always differs in practice; the label simulates that.
docker build -q --label "built-on=$(hostname)-$(date +%s)" -t localhost:5001/tp-app:dev-unsigned . >/dev/null
DIGEST="$(docker push localhost:5001/tp-app:dev-unsigned | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -1)"
echo "pushed localhost:5001/tp-app@$DIGEST (no signature)"
[ "$DIGEST" != "$(cat reports/deployed-digest.txt)" ] || { echo "same digest as the signed CI image, aborting"; exit 1; }
docker tag localhost:5001/tp-app:dev-unsigned localhost:5001/tp-app:latest
docker push -q localhost:5001/tp-app:latest >/dev/null  # so 3b hits a real, unsigned :latest
cosign verify --key cosign.pub --insecure-ignore-tlog --allow-http-registry "localhost:5001/tp-app@$DIGEST" >/dev/null 2>&1 \
  && echo "unexpected: image is signed" || echo "cosign verify: no valid signature (as expected)"

echo; echo "### 3a. kubectl apply of the hardened Deployment pointing at the unsigned digest"
sed -E "s#image: .*/tp-app@sha256:[0-9a-f]{64}#image: kind-registry:5000/tp-app@$DIGEST#" k8s/deployment.yaml \
  | sed 's/name: tp-app$/name: tp-app-unsigned/' \
  | kubectl apply -f - && { echo "T3 FAILED: Deployment admitted"; rc=1; } || echo "=> rejected by the admission controller"

echo; echo "### 3b. kubectl run with a mutable tag (unsigned + :latest)"
kubectl -n tp-app run rogue --image=kind-registry:5000/tp-app:latest --restart=Never \
  && { echo "T3 FAILED: Pod admitted"; rc=1; kubectl -n tp-app delete pod rogue; } || echo "=> rejected by the admission controller"

SIGNED="$(cat reports/deployed-digest.txt)"
signed_pod() {  # $1=name  $2=readOnlyRootFilesystem  $3=extra securityContext line  $4=allowPrivilegeEscalation
cat <<POD
apiVersion: v1
kind: Pod
metadata:
  name: $1
  namespace: tp-app
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: app
      image: kind-registry:5000/tp-app@$SIGNED
      securityContext:
        allowPrivilegeEscalation: ${4:-false}
        readOnlyRootFilesystem: $2
        capabilities: {drop: ["ALL"]}
        $3
POD
}

echo; echo "### 3c. signed image, PSA-compliant, but writable root filesystem (Kyverno pod-hardening)"
signed_pod rogue-rw false "" | kubectl apply -f - \
  && { echo "T3 FAILED: Pod admitted"; rc=1; kubectl -n tp-app delete pod rogue-rw; } || echo "=> rejected by the admission controller"

echo; echo "### 3d. signed image, privileged container (blocked by PSA restricted first, Kyverno second)"
signed_pod rogue-priv true "privileged: true" true | kubectl apply -f - \
  && { echo "T3 FAILED: Pod admitted"; rc=1; kubectl -n tp-app delete pod rogue-priv; } || echo "=> rejected by the admission controller"

echo; echo "### control: same signed, hardened Pod is admitted (dry-run)"
signed_pod control-ok true "" | kubectl apply --dry-run=server -f - \
  && echo "=> admitted (expected)" || { echo "T3 FAILED: compliant Pod rejected"; rc=1; }

[ $rc -eq 0 ] && echo && echo "T3 PASSED: every bypass attempt was blocked by the Kubernetes API"
exit $rc
