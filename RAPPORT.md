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

**Outils :** Gitleaks, SOPS + Age, Trivy, Checkov, Syft, Cosign, kind, Kyverno 1.19.2, GitHub Actions.

**Figures :** toutes les captures sont de vraies sorties de commandes (texte inchangé, couleurs ajoutées). Les journaux complets sont dans le dossier [`evidence/`](evidence/).

---

## 1. Le problème

Deux trous restent après les TP1 à TP3 :

1. **On peut contourner le pipeline** : un développeur fait `kubectl apply` avec une image de son PC, jamais scannée.
2. **L'infrastructure est mal configurée** : secrets en clair dans Git, pods en root et privilégiés.

**Objectif :** rien ne tourne sur le cluster si le pipeline ne l'a pas **construit, scanné et signé**. Le cluster vérifie lui-même la signature.

<p align="center"><img src="docs/assets/schema-chaine.svg" width="100%"><br><em>La chaîne complète. Une étape échoue ⇒ pas de signature ⇒ Kyverno refuse l'image.</em></p>

## 2. Étape 1 : les secrets (Gitleaks, SOPS + Age)

- **Gitleaks** a trouvé 3 secrets en clair dans l'historique Git (clé API de paiement, clé AWS).
- On a **nettoyé l'historique** (`git filter-repo`) et **changé les clés** : une clé publiée est considérée comme volée.
- **SOPS + Age** chiffre le fichier de secrets : il reste dans Git, mais illisible sans la clé Age.
- Un **hook pre-commit** et la **CI** bloquent tout nouveau secret.

<p align="center"><img src="docs/screenshots/01-gitleaks-history.png" width="50%"><br><em>Figure 1 — Avant : 3 secrets trouvés. Après nettoyage : « no leaks found ».</em></p>

**Ce qu'on voit :**

- `gitleaks git .` : scan de tout l'historique Git. Il trouve **3 secrets** dans `app/config.py` : `AWS_SECRET_ACCESS_KEY`, `AWS_ACCESS_KEY_ID` et `PAYMENT_API_KEY`. `REDACTED` veut dire que Gitleaks cache la valeur, et `Commit` donne le commit qui contient le secret.
- `git filter-repo --replace-text` : réécrit tous les commits et remplace les secrets.
- Le même scan dit ensuite **`no leaks found`** : l'historique est propre.

## 3. Étape 2 : l'infrastructure (Trivy, Checkov)

Trivy et Checkov lisent les fichiers Kubernetes et listent les erreurs de sécurité. Au départ : **3 problèmes HIGH** et **20 contrôles ratés** sur 89.

<p align="center"><img src="docs/screenshots/03-iac-before.png" width="75%"><br><em>Figure 2a — AVANT, sur le manifeste de départ : Trivy trouve 3 problèmes HIGH, Checkov 20 contrôles ratés.</em></p>

**Ce qu'on voit :** `trivy config` affiche `Failures: 3 (HIGH: 3)` avec les règles KSV-0014, KSV-0017 et KSV-0118. `checkov` affiche `Passed checks: 69, Failed checks: 20` et la liste des contrôles ratés (`CKV_K8S_...`).

Le tableau liste **tous** les problèmes trouvés (règle Trivy `KSV` ou Checkov `CKV`) et leur correction :

| Problème trouvé | Règles | Correction |
|---|---|---|
| Conteneur **privilégié** | KSV-0017 **(HIGH)**, CKV_K8S_16 | `privileged: false` |
| Tourne en **root** | KSV-0118 **(HIGH)**, CKV_K8S_23, CKV_K8S_29, CKV_K8S_40 | `runAsNonRoot: true`, utilisateur 65532 |
| Disque en **écriture** | KSV-0014 **(HIGH)**, CKV_K8S_22 | `readOnlyRootFilesystem: true` |
| Escalade de privilèges possible | CKV_K8S_20 | `allowPrivilegeEscalation: false` |
| Capabilities Linux en trop | CKV_K8S_28, CKV_K8S_37 | `capabilities.drop: ["ALL"]` |
| Pas de profil seccomp | CKV_K8S_31 | `seccompProfile: RuntimeDefault` |
| Image `:latest`, sans digest | CKV_K8S_14, CKV_K8S_43 | Image fixée par digest SHA-256 |
| Pas de limites CPU/RAM | CKV_K8S_10 à 13 | requests et limits CPU/mémoire |
| Pas de probes (santé) | CKV_K8S_8, CKV_K8S_9 | liveness et readiness sur `/api/health` |
| Jeton Kubernetes monté | CKV_K8S_38 | `automountServiceAccountToken: false` |
| Namespace `default` | CKV_K8S_21 | Namespace `tp-app` (PSA `restricted`) |
| Aucune règle réseau | (audit) | NetworkPolicy : tout bloqué sauf le port 8080 et le DNS |

<p align="center"><img src="docs/screenshots/04-iac-after.png" width="75%"><br><em>Figure 2b — APRÈS les corrections : 0 problème HIGH, Checkov 89/89, l'application tourne.</em></p>

**Ce qu'on voit :**

- `trivy config` : **0** mauvaise configuration dans les 4 fichiers Kubernetes, et `trivy_exit=0` (le scan réussit).
- `checkov` : **89 contrôles réussis, 0 échec**.
- `kubectl get` : le Deployment est prêt (`1/1`), le pod est **`Running`**, le Service existe et les 2 NetworkPolicy sont en place (`default-deny-all` bloque tout, `tp-app` ouvre seulement le nécessaire).

## 4. Étape 3 : SBOM et signature (Syft, Cosign)

- **SBOM (Syft)** : la liste de tout ce qu'il y a dans l'image. Si une faille sort, on sait tout de suite si on est touché.
- **Signature (Cosign)** : la CI signe l'image avec une clé privée que **seule la CI possède**. Le SBOM est signé aussi.
- On signe le **digest** (l'empreinte du contenu), pas le tag : si un octet change, la signature ne marche plus.

<p align="center"><img src="docs/screenshots/07-sbom-cosign.png" width="75%"><br><em>Figure 3 — SBOM, signature (.sig) et SBOM signé (.att) attachés à l'image, puis vérification.</em></p>

**Ce qu'on voit :**

- `syft` : le **SBOM**, la liste des paquets de l'image avec leur version et leur type (`python` pour les bibliothèques Python, `apk` pour les paquets système). On ne montre que le début de la liste.
- `cosign tree` : ce qui est attaché à l'image dans le registre. **`.sig`** est la signature, **`.att`** est le SBOM signé (l'attestation).
- `cosign verify --key cosign.pub` : on vérifie avec la clé publique. *« The signatures were verified against the specified public key »* : la signature est valide pour ce digest. Le `WARNING` vient du journal public Rekor, désactivé car notre registre est local.

## 5. Étape 4 : Kyverno, le gardien du cluster

Avant de créer un pod, Kubernetes demande l'accord de Kyverno. En mode **Enforce**, Kyverno refuse :

- `verify-image-signature` : toute image **non signée** par la CI ;
- `pod-hardening` : tout pod root, privilégié, en écriture, en `:latest` ou sans digest.

On utilise Kyverno **1.19.2**, car la 1.20 ne lance plus les `ClusterPolicy` demandées par l'énoncé.

<p align="center"><img src="docs/screenshots/08-kyverno.png" width="70%"><br><em>Figure 4 — Les 2 politiques sont actives et Kyverno valide notre image (« pass »).</em></p>

**Ce qu'on voit :**

- `kubectl get clusterpolicy` : les 2 politiques sont **`Ready`**. `ADMISSION true` veut dire qu'elles contrôlent chaque création de pod.
- L'annotation du pod : Kyverno a vérifié la signature de l'image (identifiée par son digest `sha256:d0e6...`) et a écrit **`"pass"`**.

## 6. Le pipeline CI (GitHub Actions)

5 jobs bloquants : **secrets** (Gitleaks), **IaC** (Trivy, Checkov), **code** (Bandit), **dépendances** (pip-audit), puis **build, scan, SBOM, signature et déploiement**. Les actions sont fixées par SHA de commit.

**Exemple réel :** pendant la préparation, Trivy a trouvé 2 nouvelles failles OpenSSL. Le pipeline s'est arrêté seul : image ni signée ni déployée. On a mis à jour l'image de base et tout est repassé au vert.

<p align="center"><img src="docs/screenshots/12-cve-block.png" width="90%"><br><em>Figure 5 — Trivy trouve 4 vulnérabilités HIGH : le pipeline s'arrête.</em></p>

**Ce qu'on voit :**

- Étape 6 du pipeline : scan de l'image par Trivy. **`Total: 4 (HIGH: 4)`**.
- Les 2 failles (CVE-2026-107494 et CVE-2026-124709) touchent 2 bibliothèques OpenSSL en version `4.0.3-r8`. Une version corrigée existe (`4.0.4-r0`), donc le pipeline refuse de continuer.
- **`exit code: 1`** : le pipeline s'arrête, l'image n'est ni signée ni déployée.

## 7. Les tests T1 à T4

| Test | Action | Résultat |
|---|---|---|
| T1 | Commit d'une fausse clé AWS | ✅ Commit refusé par Gitleaks |
| T2 | `privileged: true` dans le manifeste | ✅ Pipeline arrêté avant le build |
| T3 | Image du PC + `kubectl apply` | ✅ Refusée par Kyverno : `no signatures found` |
| T4 | Pipeline complet, code propre | ✅ Image signée, pod `Running`, application OK |

<p align="center"><img src="docs/screenshots/05-T1-secret-commit.png" width="48%"> <img src="docs/screenshots/06-T2-privileged.png" width="50%"><br><em>Figure 6 — T1 : commit refusé. T2 : pipeline arrêté à l'étape IaC.</em></p>

**Ce qu'on voit :**

- **T1 (à gauche)** : `git commit` d'un fichier `app/aws_creds.py` qui contient une fausse clé AWS. Le hook Gitleaks affiche **`Failed`** et `leaks found: 2`, donc le commit est refusé. En bas, la même vérification dans la CI échoue aussi (`FAILED as expected`).
- **T2 (à droite)** : on change `privileged: false` en `privileged: true` (lignes `-` et `+`). Le pipeline s'arrête à l'étape 2/9 : Trivy trouve **`KSV-0017 (HIGH)`**. L'étape « build » n'est jamais atteinte.

<p align="center"><img src="docs/screenshots/09-T3-unsigned.png" width="80%"><br><em>Figure 7 — T3 : l'image non signée est refusée. Seul le pod signé et durci est accepté.</em></p>

**Ce qu'on voit :**

- On construit une image sur le PC et on la pousse dans le registre **sans signature** (`cosign verify: no valid signature`).
- **3a** : un Deployment avec cette image est refusé par `verify-image-signature`.
- **3b** : un pod avec l'image `:latest` est refusé : **`no signatures found`**.
- **3c** : image signée, mais disque en écriture : refusé par `pod-hardening`.
- **3d** : image signée, mais conteneur privilégié : refusé par le Pod Security Admission (`restricted`).
- **Contrôle** : le même pod, signé et durci, est accepté (`created`). Kyverno ne bloque donc que ce qui est dangereux.
- `Error from server ... denied the request` veut dire que c'est **l'API Kubernetes** qui refuse : la ressource n'est jamais créée.

<p align="center"><img src="docs/screenshots/10-T4-pipeline.png" width="70%"><br><em>Figure 8 — T4 : les 9 étapes passent, Kyverno accepte l'image, l'application répond.</em></p>

**Ce qu'on voit :**

- Les **9 étapes** du pipeline s'enchaînent sans erreur : `no leaks found`, Checkov `89` réussis, Kyverno CLI `pass: 5`…
- `digest: sha256:d0e6...` : l'empreinte de l'image construite. `SBOM components` : le nombre d'éléments listés par Syft.
- `local verify: OK` : la signature Cosign est valide.
- `successfully rolled out` et **`Running`** : le pod tourne. `"pass"` : Kyverno a accepté l'image signée.
- **`{"status":"ok"}`** : l'application répond.

**Bonus DefectDojo :** script et job CI prêts, mais **non exécutés** (pas d'instance DefectDojo).

## 8. Bilan

| | Avant | Après |
|---|---|---|
| Secrets | En clair dans Git | Supprimés, changés, chiffrés, bloqués |
| Infrastructure | Root, privilégié, `:latest` | 0 problème HIGH, Checkov 89/89 |
| Image | Origine inconnue | SBOM + signature |
| Déploiement | N'importe quoi passe | Seules les images signées et durcies passent |

**En une phrase :** le pipeline vérifie, la signature prouve que l'image vient du pipeline, et Kyverno fait respecter cette preuve.

**Pour aller plus loin :** signature sans clé (keyless) avec Rekor, politiques Kyverno 1.20, registre HTTPS, DefectDojo.
