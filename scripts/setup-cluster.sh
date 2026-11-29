#!/usr/bin/env bash
# Creates a local Kind cluster wired to a local OCI registry, then installs Kyverno.
#   host side    : localhost:5001        (docker push, cosign sign)
#   cluster side : kind-registry:5000    (containerd pulls, Kyverno verifies)
set -euo pipefail

CLUSTER="${CLUSTER:-tp-supplychain}"
REG_NAME="kind-registry"
REG_PORT="5001"
KYVERNO_CHART_VERSION="${KYVERNO_CHART_VERSION:-3.9.2}"

# 1. Local registry
if [ "$(docker inspect -f '{{.State.Running}}' "$REG_NAME" 2>/dev/null || true)" != "true" ]; then
  docker run -d --restart=always -p "127.0.0.1:${REG_PORT}:5000" --network bridge --name "$REG_NAME" registry:2
fi

# 2. Kind cluster (containerd reads per-registry config from /etc/containerd/certs.d)
if ! kind get clusters | grep -qx "$CLUSTER"; then
  cat <<KIND | kind create cluster --name "$CLUSTER" --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.cri.v1.images".registry]
      config_path = "/etc/containerd/certs.d"
KIND
fi

# 3. Tell every node how to reach the registry (plain HTTP, local lab only)
for node in $(kind get nodes --name "$CLUSTER"); do
  for host in "kind-registry:5000" "localhost:${REG_PORT}"; do
    dir="/etc/containerd/certs.d/${host}"
    docker exec "$node" mkdir -p "$dir"
    printf '[host."http://%s:5000"]\n' "$REG_NAME" | docker exec -i "$node" cp /dev/stdin "$dir/hosts.toml"
  done
done
docker network connect kind "$REG_NAME" 2>/dev/null || true

# 4. Kyverno 1.19 (last release that still executes kyverno.io/v1 ClusterPolicy;
#    1.20 removed them). allowInsecureRegistry: the lab registry is HTTP only.
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm repo update kyverno >/dev/null
helm upgrade --install kyverno kyverno/kyverno \
  --namespace kyverno --create-namespace \
  --version "$KYVERNO_CHART_VERSION" \
  --set 'admissionController.container.extraArgs.allowInsecureRegistry=true' \
  --wait --timeout 5m

# 5. Policies
kubectl apply -f policies/kyverno/
kubectl wait --for=condition=Ready clusterpolicy --all --timeout=120s
kubectl get clusterpolicy
