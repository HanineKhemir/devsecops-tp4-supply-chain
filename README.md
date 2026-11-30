# TP DevSecOps : Supply Chain logicielle et Policy-as-Code

Application web (API REST Flask + front statique) livrée par une chaîne Zero-Trust :
aucun artefact ne s'exécute sur le cluster s'il n'a pas été produit, analysé et signé
par le pipeline.

Le compte rendu (vulnérabilités corrigées, chaîne cryptographique, scénarios T1 à T4)
est dans [`RAPPORT.md`](RAPPORT.md) et [`RAPPORT.pdf`](RAPPORT.pdf). Les preuves
d'exécution sont dans [`evidence/`](evidence/).

## Arborescence

| Chemin | Rôle |
|---|---|
| `app/` | Application (API `/api/health`, `/api/items`, page `/`) |
| `Dockerfile` | Image durcie : multi-stage, base Chainguard épinglée par digest, non-root, sans shell |
| `.pre-commit-config.yaml`, `.gitleaks.toml` | Hook Gitleaks local (étape 1) |
| `.sops.yaml`, `secrets/tp-app-secret.enc.yaml` | Secret Kubernetes chiffré SOPS + Age (étape 1) |
| `k8s/` | Manifestes durcis + NetworkPolicy (étape 2) |
| `cosign.pub` | Clé publique Cosign du pipeline (la clé privée n'est jamais commitée) |
| `policies/kyverno/` | 2 ClusterPolicy en mode Enforce (étape 4) |
| `.github/workflows/devsecops.yml` | Pipeline CI GitHub Actions |
| `scripts/setup-cluster.sh` | Cluster Kind + registre local + Kyverno + politiques |
| `scripts/ci-local.sh` | Rejeu local du pipeline, avec les mêmes gates bloquantes |
| `scripts/tests/T1..T4-*.sh` | Scénarios de validation |
| `scripts/defectdojo-import.sh` | Bonus : import des rapports dans DefectDojo |
| `scripts/capture-terminals.sh`, `scripts/render_terminals.py`, `scripts/build_pdf.py` | Figures et rendu PDF du rapport |

## Prérequis (macOS ou Linux)

Docker, `kind`, `kubectl`, `helm`, `gitleaks`, `pre-commit`, `sops`, `age`, `trivy`,
`checkov`, `syft`, `cosign`, `python3`.

```bash
brew install kind helm gitleaks pre-commit sops age trivy checkov syft cosign
```

## Mise en route

```bash
pre-commit install                      # hook Gitleaks
# Clés (une seule fois, hors dépôt) :
age-keygen -o ~/.config/sops/age/tp-supplychain.key
mkdir -p .keys && openssl rand -base64 24 > .keys/cosign.password
COSIGN_PASSWORD="$(cat .keys/cosign.password)" cosign generate-key-pair --output-key-prefix .keys/cosign
mv .keys/cosign.pub cosign.pub          # puis mettre à jour policies/kyverno/verify-image-signature.yaml

./scripts/setup-cluster.sh              # Kind + registre + Kyverno 1.19 + ClusterPolicies
./scripts/ci-local.sh                   # pipeline complet : scans, build, SBOM, signature, déploiement
```

## Scénarios de validation

```bash
./scripts/tests/T1-secret-commit.sh      # fausse clé AWS : commit rejeté
./scripts/tests/T2-privileged-manifest.sh # privileged: true : pipeline stoppé avant le build
./scripts/tests/T3-unsigned-image.sh     # image non signée : bloquée par Kyverno
./scripts/tests/T4-full-pipeline.sh      # code sain : déploiement autorisé, SBOM, pod actif
```

## Secrets à créer dans GitHub (environnement `production`, protégé)

| Secret | Contenu |
|---|---|
| `COSIGN_PRIVATE_KEY` | contenu de `.keys/cosign.key` (chiffré par le mot de passe) |
| `COSIGN_PASSWORD` | mot de passe de la clé Cosign |
| `SOPS_AGE_KEY` | contenu de la clé privée Age |

```bash
gh secret set COSIGN_PRIVATE_KEY --env production < .keys/cosign.key
gh secret set COSIGN_PASSWORD   --env production < .keys/cosign.password
gh secret set SOPS_AGE_KEY      --env production < ~/.config/sops/age/tp-supplychain.key
```

Bonus DefectDojo : définir la variable `DEFECTDOJO_ENABLED=true` et les secrets
`DEFECTDOJO_URL`, `DEFECTDOJO_TOKEN`, `DEFECTDOJO_ENGAGEMENT_ID`.
