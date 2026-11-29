#!/usr/bin/env bash
# Bonus - Sends every JSON report to DefectDojo (/api/v2/import-scan/) for central
# triage and de-duplication. Missing or empty reports are skipped.
#
#   DEFECTDOJO_URL=http://localhost:8080 DEFECTDOJO_TOKEN=... DEFECTDOJO_ENGAGEMENT_ID=1 \
#     ./scripts/defectdojo-import.sh reports
set -euo pipefail
DIR="${1:-reports}"
: "${DEFECTDOJO_URL:?}" "${DEFECTDOJO_TOKEN:?}" "${DEFECTDOJO_ENGAGEMENT_ID:?}"

# report file            DefectDojo parser
REPORTS=(
  "gitleaks.json|Gitleaks Scan"
  "trivy-config.json|Trivy Scan"
  "checkov.json|Checkov Scan"
  "bandit.json|Bandit Scan"
  "pip-audit.json|pip-audit Scan"
  "trivy-image.json|Trivy Scan"
)

for entry in "${REPORTS[@]}"; do
  file="$DIR/${entry%%|*}"; scan_type="${entry#*|}"
  [ -s "$file" ] || { echo "skip  $file (missing)"; continue; }
  code="$(curl -sS -o /tmp/dd-response.json -w '%{http_code}' \
    -H "Authorization: Token $DEFECTDOJO_TOKEN" \
    -F "file=@$file" \
    --form-string "scan_type=$scan_type" \
    --form-string "engagement=$DEFECTDOJO_ENGAGEMENT_ID" \
    --form-string "test_title=$(basename "$file" .json)" \
    --form-string "close_old_findings=true" \
    --form-string "deduplication_on_engagement=true" \
    --form-string "minimum_severity=Info" \
    "$DEFECTDOJO_URL/api/v2/import-scan/")"
  if [ "$code" = "201" ]; then
    echo "ok    $file -> $scan_type (test $(python3 -c 'import json;print(json.load(open("/tmp/dd-response.json")).get("test"))'))"
  else
    echo "FAIL  $file -> HTTP $code: $(head -c 300 /tmp/dd-response.json)"; exit 1
  fi
done
