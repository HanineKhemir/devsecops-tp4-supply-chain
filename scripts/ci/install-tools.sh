#!/usr/bin/env bash
# Installs pinned versions of the CI security tools on a Linux x86_64 runner.
# Every download is checked against the checksum file published with the release.
# Usage: install-tools.sh gitleaks trivy syft sops kind
set -euo pipefail

GITLEAKS_VERSION=8.30.1
TRIVY_VERSION=0.76.2
SYFT_VERSION=1.57.2
SOPS_VERSION=3.13.3
KIND_VERSION=0.32.0

BIN="${BIN_DIR:-$HOME/.local/bin}"
mkdir -p "$BIN"
[ -n "${GITHUB_PATH:-}" ] && echo "$BIN" >> "$GITHUB_PATH"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

fetch() {  # fetch <url> <checksums-url> <asset-name>
  curl -fsSL -o "$TMP/$3" "$1"
  curl -fsSL -o "$TMP/sums" "$2"
  (cd "$TMP" && grep " \*\?$3\$" sums | sha256sum -c -)
}

gh_rel() { echo "https://github.com/$1/releases/download/$2/$3"; }

for tool in "$@"; do
  case "$tool" in
    gitleaks)
      a="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
      fetch "$(gh_rel gitleaks/gitleaks v$GITLEAKS_VERSION $a)" \
            "$(gh_rel gitleaks/gitleaks v$GITLEAKS_VERSION gitleaks_${GITLEAKS_VERSION}_checksums.txt)" "$a"
      tar -xzf "$TMP/$a" -C "$BIN" gitleaks ;;
    trivy)
      a="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
      fetch "$(gh_rel aquasecurity/trivy v$TRIVY_VERSION $a)" \
            "$(gh_rel aquasecurity/trivy v$TRIVY_VERSION trivy_${TRIVY_VERSION}_checksums.txt)" "$a"
      tar -xzf "$TMP/$a" -C "$BIN" trivy ;;
    syft)
      a="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
      fetch "$(gh_rel anchore/syft v$SYFT_VERSION $a)" \
            "$(gh_rel anchore/syft v$SYFT_VERSION syft_${SYFT_VERSION}_checksums.txt)" "$a"
      tar -xzf "$TMP/$a" -C "$BIN" syft ;;
    sops)
      a="sops-v${SOPS_VERSION}.linux.amd64"
      fetch "$(gh_rel getsops/sops v$SOPS_VERSION $a)" \
            "$(gh_rel getsops/sops v$SOPS_VERSION sops-v${SOPS_VERSION}.checksums.txt)" "$a"
      install -m 0755 "$TMP/$a" "$BIN/sops" ;;
    kind)
      a="kind-linux-amd64"
      fetch "$(gh_rel kubernetes-sigs/kind v$KIND_VERSION $a)" \
            "$(gh_rel kubernetes-sigs/kind v$KIND_VERSION $a.sha256sum)" "$a"
      install -m 0755 "$TMP/$a" "$BIN/kind" ;;
    *) echo "unknown tool: $tool" >&2; exit 1 ;;
  esac
  echo "installed $tool"
done
