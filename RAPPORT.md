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

## 3. Étape 2 : l'infrastructure (Trivy, Checkov)

Trivy et Checkov lisent les fichiers Kubernetes et listent les erreurs de sécurité. Au départ : **3 problèmes HIGH** et **20 contrôles ratés** sur 89.

| Avant | Après |
|---|---|
| `privileged: true`, root | Non privilégié, utilisateur 65532 |
| Disque en écriture, toutes les capabilities | Lecture seule, `drop: ["ALL"]` |
| Image `:latest`, pas de limites | Image fixée par digest, limites CPU/RAM |
| Aucune règle réseau | NetworkPolicy : tout bloqué sauf le port 8080 et le DNS |

<p align="center"><img src="docs/screenshots/04-iac-after.png" width="75%"><br><em>Figure 2 — Après : 0 problème HIGH, Checkov 89/89, l'application tourne.</em></p>

## 4. Étape 3 : SBOM et signature (Syft, Cosign)

- **SBOM (Syft)** : la liste de tout ce qu'il y a dans l'image. Si une faille sort, on sait tout de suite si on est touché.
- **Signature (Cosign)** : la CI signe l'image avec une clé privée que **seule la CI possède**. Le SBOM est signé aussi.
- On signe le **digest** (l'empreinte du contenu), pas le tag : si un octet change, la signature ne marche plus.

<p align="center"><img src="docs/screenshots/07-sbom-cosign.png" width="75%"><br><em>Figure 3 — SBOM, signature (.sig) et SBOM signé (.att) attachés à l'image, puis vérification.</em></p>

## 5. Étape 4 : Kyverno, le gardien du cluster

Avant de créer un pod, Kubernetes demande l'accord de Kyverno. En mode **Enforce**, Kyverno refuse :

- `verify-image-signature` : toute image **non signée** par la CI ;
- `pod-hardening` : tout pod root, privilégié, en écriture, en `:latest` ou sans digest.

On utilise Kyverno **1.19.2**, car la 1.20 ne lance plus les `ClusterPolicy` demandées par l'énoncé.

<p align="center"><img src="docs/screenshots/08-kyverno.png" width="70%"><br><em>Figure 4 — Les 2 politiques sont actives et Kyverno valide notre image (« pass »).</em></p>

## 6. Le pipeline CI (GitHub Actions)

5 jobs bloquants : **secrets** (Gitleaks), **IaC** (Trivy, Checkov), **code** (Bandit), **dépendances** (pip-audit), puis **build, scan, SBOM, signature et déploiement**. Les actions sont fixées par SHA de commit.

**Exemple réel :** pendant la préparation, Trivy a trouvé 2 nouvelles failles OpenSSL. Le pipeline s'est arrêté seul : image ni signée ni déployée. On a mis à jour l'image de base et tout est repassé au vert.

<p align="center"><img src="docs/screenshots/12-cve-block.png" width="90%"><br><em>Figure 5 — Trivy trouve 4 vulnérabilités HIGH : le pipeline s'arrête.</em></p>

## 7. Les tests T1 à T4

| Test | Action | Résultat |
|---|---|---|
| T1 | Commit d'une fausse clé AWS | ✅ Commit refusé par Gitleaks |
| T2 | `privileged: true` dans le manifeste | ✅ Pipeline arrêté avant le build |
| T3 | Image du PC + `kubectl apply` | ✅ Refusée par Kyverno : `no signatures found` |
| T4 | Pipeline complet, code propre | ✅ Image signée, pod `Running`, application OK |

<p align="center"><img src="docs/screenshots/05-T1-secret-commit.png" width="48%"> <img src="docs/screenshots/06-T2-privileged.png" width="50%"><br><em>Figure 6 — T1 : commit refusé. T2 : pipeline arrêté à l'étape IaC.</em></p>

<p align="center"><img src="docs/screenshots/09-T3-unsigned.png" width="80%"><br><em>Figure 7 — T3 : l'image non signée est refusée. Seul le pod signé et durci est accepté.</em></p>

<p align="center"><img src="docs/screenshots/10-T4-pipeline.png" width="70%"><br><em>Figure 8 — T4 : les 9 étapes passent, Kyverno accepte l'image, l'application répond.</em></p>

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
