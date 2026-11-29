#!/usr/bin/env bash
# T1 - Commit a fake cloud access key: the gitleaks pre-commit hook must reject it,
# and the CI secret-scan stage must fail on the same content.
set -uo pipefail
cd "$(dirname "$0")/../.."

FAKE_FILE="app/aws_creds.py"
# Fake key built at runtime so this script itself never contains a full key.
KEY_ID="AKIA$(LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 16)"
SECRET="$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 40)"
printf 'AWS_ACCESS_KEY_ID = "%s"\nAWS_SECRET_ACCESS_KEY = "%s"\n' "$KEY_ID" "$SECRET" > "$FAKE_FILE"
git add "$FAKE_FILE"

echo "### git commit (pre-commit hook active)"
if git commit -m "T1: add cloud credentials"; then
  echo "T1 FAILED: commit was accepted"; git reset -q --soft HEAD~1; rc=1
else
  echo "T1 PASSED: commit rejected by the gitleaks pre-commit hook"; rc=0
fi

echo; echo "### CI view: same content scanned by the secret-scan stage (hook bypassed)"
gitleaks git . --pre-commit --staged --redact --config .gitleaks.toml \
  && { echo "CI secret-scan did NOT fail"; rc=1; } \
  || echo "CI secret-scan stage: FAILED as expected (pipeline stops here)"

git reset -q "$FAKE_FILE"; rm -f "$FAKE_FILE"
exit $rc
