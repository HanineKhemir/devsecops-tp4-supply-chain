<p align="center">
  <img src="docs/assets/header-insat.png" alt="République Tunisienne — Ministère de l'Enseignement Supérieur et de la Recherche Scientifique — Université de Carthage — INSAT" width="100%">
</p>

<h1 align="center">TP 4 : Sécurisation de la Supply Chain Logicielle et Gouvernance « Policy-as-Code »</h1>
<h3 align="center">Compte rendu — Gitleaks & SOPS, IaC avec Trivy & Checkov, SBOM Syft, signature Cosign et admission Kyverno</h3>

<p align="center">
  <b>Réalisé par :</b><br>
  Youssef Khalifa<br>
  Hanine Khemir<br>
  Oussema Said<br>
  Ahmed Amine Bououd
</p>

<p align="center">
  <b>Classe :</b> GL4 — Groupe 1
</p>

<div class="pagebreak"></div>

---

**Dépôt :** https://github.com/HanineKhemir/devsecops-tp4-supply-chain
 · **TP3 :** https://github.com/HanineKhemir/devsecops-tp3-container-security
 · **TP2 :** https://github.com/HanineKhemir/devsecops-tp2-cicd
 · **TP1 :** https://github.com/HanineKhemir/devsecops-tp1-sast-sca

**Application :** API REST Flask (`/api/health`, `/api/items`) et front statique, fournies avec une clé API exposée et des manifestes Kubernetes non sécurisés (commit de départ `081d8de`).

**Outils :** Gitleaks 8.30.1, pre-commit, SOPS 3.13.3 + Age, Trivy 0.76.2, Checkov 3.4.11, Syft 1.57.2, Cosign 3.1.6, kind 0.32.0, Helm, Kyverno 1.19.2, GitHub Actions

**Preuves :** toutes les sorties citées dans ce rapport sont dans le dossier [`evidence/`](evidence/). Elles ont été produites par les scripts des dossiers [`scripts/`](scripts/) et [`scripts/tests/`](scripts/tests/), et par le pipeline GitHub Actions.

**Figures :** les captures « terminal » sont les sorties réelles des commandes, enregistrées par [`scripts/capture-terminals.sh`](scripts/capture-terminals.sh) puis mises en forme par [`scripts/render_terminals.py`](scripts/render_terminals.py) (couleurs ajoutées, texte inchangé ; `[...]` marque une coupure ; les valeurs de secrets déchiffrées sont masquées).

---

## 1. Le problème

Aux TP1 à TP3, nous avons sécurisé le code, les dépendances, le pipeline et l'image. Un audit révèle pourtant deux failles critiques :

| Faille | Conséquence |
|---|---|
| Un développeur peut déployer à la main une image non vérifiée sur le cluster de production | Tous les contrôles du pipeline (SAST, SCA, scan d'image) peuvent être contournés |
| L'infrastructure expose des configurations trop permissives et des secrets en clair | Une compromission de l'application ou du dépôt donne accès au nœud et aux comptes cloud |

L'objectif est une chaîne de livraison **Zero-Trust** : il doit être cryptographiquement garanti qu'aucun artefact ne s'exécute sur le cluster s'il n'a pas été **produit, analysé et signé** par le pipeline CI/CD.

| Domaine | Outils | Partie du TP |
|---|---|---|
| Gestion des secrets | Gitleaks, SOPS + Age | 2. Verrouillage des secrets |
| Sécurité IaC | Trivy config, Checkov | 3. Sécurisation de l'IaC |
| Supply chain et SBOM | Syft, Cosign | 4. SBOM et signature |
| Policy-as-Code | kind, Kyverno | 5. Gouvernance au déploiement |
| Gouvernance (bonus) | DefectDojo | 8. Agrégation des vulnérabilités |

## 2. Étape 1 : verrouillage des secrets

### 2.1 Détection dans l'historique

Le dépôt de départ contient trois identifiants en clair dans `app/config.py` : une clé de l'API de paiement, une clé d'accès AWS et son secret. Gitleaks analyse **tout l'historique Git**, pas seulement les fichiers actuels :

```
gitleaks git . --redact -v
```

Trois fuites sont trouvées : `generic-api-key`, `aws-access-token` et `stripe-access-token`.

### 2.2 Purge de l'historique et révocation

Supprimer le fichier dans un nouveau commit ne suffit pas : le secret resterait lisible dans les commits précédents. L'historique a donc été réécrit avec `git filter-repo --replace-text`, qui remplace chaque valeur par `***REMOVED***` dans tous les commits. Après la purge, Gitleaks ne trouve plus rien.

<p align="center"><img src="docs/screenshots/01-gitleaks-history.png" width="62%"><br><em>Figure 1 — Gitleaks sur l'historique : 3 fuites dans le dépôt de départ, 0 après la purge</em></p>

Purger l'historique ne rend pas un secret à nouveau sûr. Une clé qui a été poussée doit être considérée comme **compromise** : elle est révoquée chez le fournisseur et remplacée. De nouvelles valeurs ont été générées (rotation).

### 2.3 Externalisation avec SOPS et Age

Le code ne contient plus aucun secret. `app/config.py` lit les valeurs dans des fichiers montés par Kubernetes (`/etc/tp-app/secrets`), et accepte des variables d'environnement pour le développement local seulement.

Les secrets sont versionnés **chiffrés** dans `secrets/tp-app-secret.enc.yaml` :

| Élément | Rôle |
|---|---|
| `.sops.yaml` | Règle : tout fichier `secrets/*.enc.yaml` est chiffré pour la clé publique Age du projet |
| `encrypted_regex: ^(data\|stringData)$` | Seules les valeurs sont chiffrées (AES-256-GCM) ; les noms et métadonnées restent lisibles pour la revue de code |
| Clé privée Age | Hors du dépôt (`~/.config/sops/age/`) et, en CI, dans le secret `SOPS_AGE_KEY` |
| Déploiement | `sops decrypt secrets/tp-app-secret.enc.yaml \| kubectl apply -f -` : le clair n'est jamais écrit sur disque |

<p align="center"><img src="docs/screenshots/02-sops-precommit.png" width="100%"><br><em>Figure 2 — Le secret Kubernetes chiffré par SOPS dans le dépôt, son déchiffrement (valeurs masquées) et le hook pre-commit</em></p>

### 2.4 Prévention : hook pre-commit et étape CI bloquante

| Contrôle | Mise en œuvre |
|---|---|
| Local, avant le commit | `.pre-commit-config.yaml` lance `gitleaks git --pre-commit --staged` : un commit contenant un secret est refusé |
| CI, première étape | Job `secret-scan` avec `fetch-depth: 0` : Gitleaks analyse **tout l'historique**. Le hook local peut être contourné (`--no-verify`), la CI non |
| Configuration | `.gitleaks.toml` reprend les règles par défaut et n'ignore que les fichiers SOPS chiffrés et les journaux de preuves (déjà masqués) |

Les clés privées (Age, Cosign) ne sont jamais commitées : `.keys/` est dans `.gitignore`.

## 3. Étape 2 : sécurisation de l'Infrastructure as Code

### 3.1 Scan des manifestes de départ

```
trivy config --severity HIGH,CRITICAL k8s/
checkov -d k8s --framework kubernetes
```

Trivy trouve **3 problèmes HIGH** et Checkov **20 contrôles en échec** (sur 89).

<p align="center"><img src="docs/screenshots/03-iac-before.png" width="100%"><br><em>Figure 3 — Trivy et Checkov sur le manifeste de départ : root, privilégié, :latest, aucune limite</em></p>

### 3.2 Failles corrigées

| Faille de départ | Risque | Correction |
|---|---|---|
| `privileged: true` (KSV-0017, CKV_K8S_16) | Accès complet au noyau et aux périphériques de l'hôte : évasion du conteneur triviale | `privileged: false` |
| `runAsUser: 0` (KSV-0118, CKV_K8S_23) | Un processus compromis est root dans le conteneur | `runAsNonRoot: true`, UID/GID 65532 (CKV_K8S_40), `USER 65532` dans l'image |
| Escalade de privilèges possible (CKV_K8S_20) | `setuid` permet de redevenir root | `allowPrivilegeEscalation: false` |
| Système de fichiers en écriture (KSV-0014, CKV_K8S_22) | Dépôt d'outils ou de webshell, persistance | `readOnlyRootFilesystem: true`, `/tmp` en `emptyDir` mémoire de 16 Mi |
| Capabilities Linux par défaut (CKV_K8S_28/37) | `NET_RAW` (usurpation ARP/ICMP), `CHOWN`… | `capabilities.drop: ["ALL"]` |
| Pas de profil seccomp (CKV_K8S_31) | Tous les appels système disponibles | `seccompProfile: RuntimeDefault` |
| Tag mutable `:latest` (CKV_K8S_14/43) | L'image exécutée peut changer sans revue | Référence par **digest SHA-256**, écrite par le pipeline |
| Pas de limites (CKV_K8S_10 à 13) | Déni de service du nœud | requests 50m / 64Mi, limits 250m / 128Mi |
| Jeton de ServiceAccount monté (CKV_K8S_38) | Accès à l'API Kubernetes en cas de compromission | `automountServiceAccountToken: false` |
| Namespace `default` (CKV_K8S_21) | Aucune isolation | Namespace `tp-app` avec Pod Security Admission `restricted` |
| Pas de probes (CKV_K8S_8/9) | Pods défaillants qui reçoivent du trafic | readiness et liveness sur `/api/health` |
| Pas de NetworkPolicy (relevé par l'audit) | Mouvement latéral, exfiltration | `default-deny-all` en entrée et en sortie, puis entrée TCP 8080 depuis les pods `access=tp-app` ou `ingress-nginx`, sortie DNS uniquement |

### 3.3 Le Dockerfile sécurisé

| # | Changement | Pourquoi |
|---|---|---|
| 1 | Base Chainguard (Wolfi) au lieu de `python:latest` | Image minimale : ni shell, ni gestionnaire de paquets |
| 2 | Bases épinglées par digest (`@sha256:…`), multi-architecture | Build reproductible ; l'image de base ne change pas sans modification visible |
| 3 | Build multi-étapes | Les dépendances sont installées dans un venv à l'étape `build` ; seul le venv est copié |
| 4 | `pip uninstall -y pip` dans le venv | Le premier scan d'image a bloqué le build : Trivy signalait setuptools 70.3.0 (CVE-2025-47273, HIGH) dans la couche du venv. Retirer `pip`, seul outil d'installation restant, a fait disparaître l'alerte |
| 5 | `USER 65532:65532` | Le conteneur ne tourne jamais en root |
| 6 | `.dockerignore` en liste blanche (`app/` uniquement) | Ni `.git`, ni `.keys/`, ni rapports dans le contexte de build |

### 3.4 Résultat

L'étape IaC du pipeline fait échouer le build en cas de problème HIGH ou CRITICAL (`--exit-code 1`), et Checkov échoue au moindre contrôle raté. Après durcissement : **0 HIGH/CRITICAL** pour Trivy, **89/89** contrôles Checkov réussis.

<p align="center"><img src="docs/screenshots/04-iac-after.png" width="100%"><br><em>Figure 4 — Manifestes durcis : Trivy et Checkov propres, application déployée dans le namespace tp-app avec ses NetworkPolicies</em></p>

## 4. Étape 3 : chaîne de confiance, SBOM et signature

Après les contrôles SAST, SCA et le scan d'image, l'artefact validé est rendu **traçable** et **infalsifiable** :

| Étape | Commande | Résultat |
|---|---|---|
| SBOM | `syft <image>@<digest> -o cyclonedx-json -o spdx-json` | Inventaire de 38 bibliothèques (paquets Wolfi et Python), conservé comme artefact de build |
| Paire de clés | `cosign generate-key-pair` | `cosign.key` chiffrée par mot de passe, dans les secrets protégés de la CI ; `cosign.pub` commitée |
| Signature | `cosign sign --key … <image>@<digest>` | Signature du **digest**, poussée dans le registre (`.sig`) |
| Attestation | `cosign attest --type cyclonedx --predicate sbom.cdx.json` | Le SBOM est signé et attaché à l'image (`.att`) |

<p align="center"><img src="docs/screenshots/07-sbom-cosign.png" width="100%"><br><em>Figure 5 — SBOM Syft de l'image, signature et attestation SBOM attachées (cosign tree), vérification avec la clé publique</em></p>

La signature porte sur le **digest**, pas sur le tag : changer un seul octet de l'image change le digest, et la signature ne correspond plus.

## 5. Étape 4 : gouvernance au déploiement avec Kyverno

### 5.1 Le cluster

`scripts/setup-cluster.sh` crée un cluster **kind** relié à un registre OCI local, puis installe Kyverno avec Helm et applique les politiques.

Kyverno **1.19.2** a été choisi volontairement : la version 1.20 n'exécute plus les `ClusterPolicy` `kyverno.io/v1` demandées par l'énoncé et les remplace par les politiques CEL (`ImageValidatingPolicy`, `ValidatingPolicy`).

### 5.2 Les deux ClusterPolicy (mode Enforce)

| Politique | Règles |
|---|---|
| `verify-image-signature` | Toute image d'un Pod du namespace `tp-app` doit porter une signature valide pour `cosign.pub` (`required: true`). `mutateDigest` et `verifyDigest` remplacent le tag par le digest vérifié : l'image vérifiée est bien celle qui s'exécute |
| `pod-hardening` | Rejette tout Pod root, privilégié, avec escalade de privilèges, capabilities non supprimées, système de fichiers en écriture, tag `:latest` ou image sans digest |

Grâce à l'**autogen** de Kyverno, les mêmes règles s'appliquent aussi aux Deployment, StatefulSet, Job et CronJob.

<p align="center"><img src="docs/screenshots/08-kyverno.png" width="78%"><br><em>Figure 6 — Les deux ClusterPolicy prêtes, et le verdict « pass » de Kyverno enregistré sur le pod de l'application</em></p>

### 5.3 Pourquoi la CI ne peut plus être contournée

1. **Seule la CI peut signer.** La clé privée Cosign et son mot de passe sont des secrets de l'environnement GitHub protégé `production`. Seul le job final les lit, et il ne s'exécute que si toutes les gates ont réussi.
2. **La signature est liée au contenu.** Une image construite sur un poste n'a pas de signature valide, et re-pousser un tag vers une autre image ne transfère pas la signature.
3. **Le cluster ne fait confiance qu'à la clé du pipeline.** L'API Kubernetes refuse toute ressource dont l'image n'est pas signée : elle n'est jamais créée.
4. **Même une image signée doit être durcie.** `pod-hardening` et le Pod Security Admission `restricted` bloquent les configurations dangereuses.

Pour contourner la chaîne, un attaquant devrait voler la clé de signature ou obtenir les droits d'administration du cluster pour retirer les politiques.

## 6. Le pipeline CI/CD

Fichier : [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml). Chaque job est une gate bloquante :

| Job | Contrôles | Bloque si |
|---|---|---|
| 1. secret-scan | Gitleaks sur tout l'historique | une fuite est trouvée |
| 2. iac-scan | Trivy config, Checkov, CLI Kyverno sur les manifestes | un problème HIGH/CRITICAL, un contrôle Checkov ou une règle Kyverno échoue |
| 3. sast | Bandit | une alerte de sévérité moyenne ou plus |
| 4. sca | pip-audit, Trivy fs | une dépendance vulnérable |
| 5. build-sign-deploy | build, Trivy image, Syft, Cosign, déploiement kind + Kyverno, contrôle négatif | une CVE HIGH/CRITICAL corrigeable, un échec de signature ou de déploiement, ou une image non signée admise |
| 6. defectdojo (bonus) | import des rapports | désactivé par défaut |

Mesures de sécurité du pipeline lui-même :

- les actions tierces sont épinglées par **SHA de commit** (un tag peut être déplacé) ;
- les binaires sont téléchargés en version fixe et vérifiés par checksum (`scripts/ci/install-tools.sh`) ;
- `permissions: contents: read` par défaut, `packages: write` pour le seul job de publication ;
- l'image signée est publiée sur `ghcr.io/haninekhemir/tp-app` depuis `main`.

`scripts/ci-local.sh` rejoue les mêmes étapes en local contre le cluster kind.

<p align="center"><img src="docs/screenshots/11-github-actions.png" width="72%"><br><em>Figure 7 — Exécution réelle sur GitHub Actions : les 5 jobs du pipeline réussis, rapports et SBOM attachés</em></p>

## 7. Scénarios de validation

| Test | Action | Contrôle | Résultat attendu | Résultat obtenu |
|---|---|---|---|---|
| T1 | Commit d'une fausse clé AWS | Hook pre-commit / stage CI Gitleaks | Rejet du commit ou échec de la CI | ✅ Commit refusé (`aws-access-token`), et le stage CI échoue sur le même contenu |
| T2 | `privileged: true` dans le manifeste | Stage CI IaC | Échec avant toute construction d'image | ✅ Arrêt au stage 2 (KSV-0017 HIGH) ; le build n'est jamais atteint |
| T3 | Image construite et poussée en local, puis `kubectl apply` | Kyverno | Blocage par l'API Kubernetes | ✅ `no signatures found` pour le Deployment et le Pod `:latest` |
| T4 | Pipeline complet sur du code sain | CI + Cosign + Kyverno | Déploiement autorisé, SBOM, pod actif | ✅ Toutes les gates passent, verdict Kyverno `pass`, pod `Running` |

### 7.1 T1 : fausse clé d'accès cloud

`scripts/tests/T1-secret-commit.sh` génère une fausse clé AWS au moment du test (le script ne contient aucune clé complète), l'ajoute et tente le commit.

<p align="center"><img src="docs/screenshots/05-T1-secret-commit.png" width="72%"><br><em>Figure 8 — T1 : le hook Gitleaks refuse le commit ; le même contenu fait échouer l'étape secret-scan</em></p>

### 7.2 T2 : manifeste privilégié

<p align="center"><img src="docs/screenshots/06-T2-privileged.png" width="100%"><br><em>Figure 9 — T2 : privileged: true est détecté par Trivy (KSV-0017) et le pipeline s'arrête avant le build</em></p>

### 7.3 T3 : image non signée

Le build étant **reproductible**, reconstruire en local exactement le même code redonne le digest déjà signé par la CI (c'est le même artefact, bit pour bit). Le test simule donc une image de poste de travail, différente (label de build), qui n'a jamais traversé la CI.

<p align="center"><img src="docs/screenshots/09-T3-unsigned.png" width="100%"><br><em>Figure 10 — T3 : image non signée refusée par Kyverno ; image signée mais en écriture refusée par pod-hardening, privilégiée refusée par PSA ; un Pod signé et durci reste admis</em></p>

Dans le cluster, le Pod Security Admission `restricted` intervient avant le webhook Kyverno et bloque root et privilégié en premier. Les 5 règles de `pod-hardening` sont donc aussi prouvées avec le CLI Kyverno : 5 échecs sur le manifeste de départ, 5 succès sur le manifeste durci ([`evidence/kyverno-cli-pod-hardening.log`](evidence/kyverno-cli-pod-hardening.log)).

### 7.4 T4 : pipeline complet

<p align="center"><img src="docs/screenshots/10-T4-pipeline.png" width="100%"><br><em>Figure 11 — T4 : les 9 étapes passent, l'image signée est admise par Kyverno et l'application répond</em></p>

## 8. Bonus : agrégation dans DefectDojo

`scripts/defectdojo-import.sh` envoie les rapports JSON vers l'API `POST /api/v2/import-scan/` :

| Rapport | Parseur DefectDojo |
|---|---|
| `gitleaks.json` | Gitleaks Scan |
| `trivy-config.json`, `trivy-image.json` | Trivy Scan |
| `checkov.json` | Checkov Scan |
| `bandit.json` | Bandit Scan |
| `pip-audit.json` | pip-audit Scan |

Les options `close_old_findings` et `deduplication_on_engagement` ferment les vulnérabilités corrigées et dédupliquent les alertes entre outils. Le job CI s'active avec la variable `DEFECTDOJO_ENABLED=true` et les secrets `DEFECTDOJO_URL`, `DEFECTDOJO_TOKEN`, `DEFECTDOJO_ENGAGEMENT_ID`. Faute d'instance DefectDojo disponible, ce bonus n'a pas été exécuté.

## 9. Bilan

| Couche | Avant | Après |
|---|---|---|
| Secrets | 3 identifiants en clair dans le code et l'historique | Historique purgé, clés révoquées, secret chiffré SOPS/Age, hook et gate CI Gitleaks |
| IaC | root, privilégié, `:latest`, aucune limite, aucune NetworkPolicy (3 HIGH, 20 échecs Checkov) | 0 HIGH/CRITICAL, 89/89 Checkov, digest SHA-256, default-deny réseau |
| Supply chain | aucune traçabilité de l'image | SBOM CycloneDX + SPDX, image signée et SBOM attesté par Cosign |
| Déploiement | `kubectl apply` de n'importe quelle image | Kyverno Enforce : seules les images signées par la CI et durcies sont admises |

Les couches se complètent : les **gates** du pipeline empêchent un artefact non conforme d'être signé, la **signature** relie l'artefact au pipeline, et **Kyverno** fait respecter ce lien au seul endroit qui compte, l'API Kubernetes.

**Pistes d'amélioration :**

- signature *keyless* (OIDC du workflow GitHub) avec journal de transparence Rekor, au lieu d'une clé et d'une signature hors ligne ;
- migration vers les politiques CEL de Kyverno 1.20 (`ImageValidatingPolicy`) ;
- registre TLS authentifié (le registre du TP est en HTTP local) ;
- vérification de l'attestation SBOM et d'une attestation de provenance SLSA par Kyverno ;
- instance DefectDojo pour exécuter le bonus.

---

## Annexe : reproduire le TP

```bash
brew install kind helm gitleaks pre-commit sops age trivy checkov syft cosign
pre-commit install

# Cles (hors depot)
age-keygen -o ~/.config/sops/age/tp-supplychain.key
mkdir -p .keys && openssl rand -base64 24 > .keys/cosign.password
COSIGN_PASSWORD="$(cat .keys/cosign.password)" cosign generate-key-pair --output-key-prefix .keys/cosign

# Cluster kind + registre local + Kyverno 1.19 + ClusterPolicies
./scripts/setup-cluster.sh

# Pipeline local : scans, build, SBOM, signature, deploiement
./scripts/ci-local.sh

# Scenarios de validation
./scripts/tests/T1-secret-commit.sh
./scripts/tests/T2-privileged-manifest.sh
./scripts/tests/T3-unsigned-image.sh
./scripts/tests/T4-full-pipeline.sh

# Rapport PDF
./scripts/capture-terminals.sh && python scripts/render_terminals.py
python scripts/build_pdf.py RAPPORT.md RAPPORT.pdf
```
