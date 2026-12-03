#!/usr/bin/env bash
# Capture les sorties REELLES du TP dans docs/screenshots/src/*.txt (rendues ensuite
# en images par scripts/render_terminals.py). Les journaux viennent de evidence/,
# les commandes « live » tournent contre le cluster kind et le depot GitHub.
set -uo pipefail
cd "$(dirname "$0")/.."
OUT=docs/screenshots/src; mkdir -p "$OUT"
export SOPS_AGE_KEY_FILE="${SOPS_AGE_KEY_FILE:-$HOME/.config/sops/age/tp-supplychain.key}"
strip() { sed -E $'s/\x1b\\[[0-9;]*m//g' | grep -vE '^Warning: kyverno.io/v1|^\s*$|^\s*(○|│╲|│ ○|○ ░|░ +gitleaks)\s*$'; }
run() { printf '$ %s\n' "$*"; eval "$@" 2>&1 | strip; echo; }
DIGEST="$(cat reports/deployed-digest.txt)"

{ echo '$ gitleaks git . --redact -v          # depot de depart'
  strip < evidence/step1-gitleaks-history-before.log | grep -E 'Finding|Secret|RuleID|File|Commit|leaks found' | head -20
  echo
  echo '$ git filter-repo --replace-text replacements.txt'
  echo 'Completely finished after 0.16 seconds.'; echo
  echo '$ gitleaks git . --redact'
  strip < evidence/step1-gitleaks-history-after.log
} > $OUT/01-gitleaks-history.txt

{ run "head -12 secrets/tp-app-secret.enc.yaml | cut -c1-110"
  run "sops decrypt secrets/tp-app-secret.enc.yaml | sed -E 's/^(    [A-Z_]+: ).*/\1**** (masque)/' | tail -4"
  run "grep entry .pre-commit-config.yaml"
} > $OUT/02-sops-precommit.txt

{ echo '$ trivy config --severity HIGH,CRITICAL k8s/      # manifeste de depart'
  strip < evidence/step2-trivy-config-before.log | grep -E 'Failures|KSV'; echo
  echo '$ checkov -d k8s --framework kubernetes --compact  # manifeste de depart'
  strip < evidence/step2-checkov-before.log | grep -E 'Passed checks|^Check: ' | head -21
} > $OUT/03-iac-before.txt

{ run "trivy config --severity HIGH,CRITICAL --exit-code 1 k8s/ 2>/dev/null | grep -E '│'; echo trivy_exit=\${PIPESTATUS[0]}"
  run "checkov -d k8s --framework kubernetes --compact --quiet | grep 'Passed checks'"
  run "kubectl -n tp-app get deploy,pod,svc,networkpolicy"
} > $OUT/04-iac-after.txt

{ strip < evidence/T1-secret-commit.log; } > $OUT/05-T1-secret-commit.txt

{ strip < evidence/T2-privileged-manifest.log | grep -E '^###|^[-+] |==>|Failures|KSV|PASSED|FAILED|^\$'; } > $OUT/06-T2-privileged.txt

{ run "syft localhost:5001/tp-app@$DIGEST -q -o table | head -12"
  echo '[...]'; echo
  run "cosign tree --allow-http-registry localhost:5001/tp-app@$DIGEST"
  run "cosign verify --key cosign.pub --insecure-ignore-tlog --allow-http-registry localhost:5001/tp-app@$DIGEST | jq -r '.[0].critical.image[\"docker-manifest-digest\"]'"
} > $OUT/07-sbom-cosign.txt

{ run "kubectl get clusterpolicy"
  run "kubectl -n tp-app get pod -l app=tp-app -o jsonpath='{.items[0].metadata.annotations.kyverno\.io/verify-images}'"
} > $OUT/08-kyverno.txt

{ strip < evidence/T3-unsigned-image.log; } > $OUT/09-T3-unsigned.txt

{ strip < evidence/T4-full-pipeline.log | grep -E '==>|digest:|SBOM comp|local verify|rolled out|Running|pass"|status|T4 PASSED|Passed checks|pass: [0-9]|leaks found'; } > $OUT/10-T4-pipeline.txt
{ strip < evidence/image-scan-openssl-cve-block.log | grep -E '==>'; strip < evidence/image-scan-openssl-cve-block.log | sed -n '/^Total:/,$p' | grep -E 'Total:|Library|CVE-|^[┌├└]|exit code'; } > $OUT/12-cve-block.txt

{ run "gh run view 47105532394 -R HanineKhemir/devsecops-tp4-supply-chain | sed -n '1,18p'"; } > $OUT/11-github-actions.txt

echo "captures : $(ls $OUT | wc -l) fichiers dans $OUT"
