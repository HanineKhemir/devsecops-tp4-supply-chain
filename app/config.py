"""Runtime configuration.

Secrets are never hardcoded. In Kubernetes they are mounted as files from the
`tp-app-secrets` Secret (decrypted from secrets/tp-app-secret.enc.yaml with
SOPS + Age at deploy time). Environment variables are accepted as a fallback for
local development only.
"""

import os
from pathlib import Path

SECRETS_DIR = Path(os.environ.get("SECRETS_DIR", "/etc/tp-app/secrets"))


def _secret(name: str) -> str:
    path = SECRETS_DIR / name
    if path.is_file():
        return path.read_text().strip()
    return os.environ.get(name, "")


PAYMENT_API_URL = os.environ.get("PAYMENT_API_URL", "https://api.payments.example.com/v1")
PAYMENT_API_KEY = _secret("PAYMENT_API_KEY")
AWS_ACCESS_KEY_ID = _secret("AWS_ACCESS_KEY_ID")
AWS_SECRET_ACCESS_KEY = _secret("AWS_SECRET_ACCESS_KEY")
