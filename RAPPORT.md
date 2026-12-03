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

Aux TP1 à TP3, on a sécurisé le code, les dépendances, le pipeline et l'image. Il reste deux trous :

1. **On peut contourner le pipeline.** Un développeur peut faire `kubectl apply` avec une image construite sur son PC. Aucun scan n'a été fait sur cette image.
2. **L'infrastructure est mal configurée.** Des secrets sont en clair dans Git, et les pods tournent en root et en mode privilégié.

**Notre objectif :** rien ne tourne sur le cluster si le pipeline ne l'a pas **construit, scanné et signé**. Et c'est le cluster lui-même qui vérifie la signature.

## 2. La solution en un schéma

```
 développeur ─► commit ─► pipeline CI ──────────────────► cluster Kubernetes
                 │        1. secrets      Gitleaks          │
         hook Gitleaks    2. IaC          Trivy, Checkov    Kyverno vérifie :
         bloque les       3. code         Bandit            - image signée ?
         secrets          4. dépendances  pip-audit         - pod durci ?
                          5. image        build + Trivy     │
                          6. SBOM         Syft              OUI ► pod créé
                          7. signature    Cosign            NON ► refusé
```

Chaque étape du pipeline est **bloquante** : si un contrôle échoue, on s'arrête, et l'image n'est jamais signée. Sans signature, Kyverno refuse l'image.

| Étape du TP | Outils | Idée |
|---|---|---|
| 1. Secrets | Gitleaks, SOPS + Age | Trouver, supprimer et chiffrer les secrets |
| 2. IaC | Trivy, Checkov | Corriger les manifestes Kubernetes |
| 3. Supply chain | Syft, Cosign | Lister le contenu de l'image et la signer |
| 4. Gouvernance | kind, Kyverno | Le cluster refuse ce qui n'est pas signé ou durci |

## 3. Étape 1 : les secrets

**Ce qu'on a trouvé :** Gitleaks a scanné tout l'historique Git et a trouvé 3 secrets en clair (une clé API de paiement et une clé AWS).

**Ce qu'on a fait :**

- **Nettoyer l'historique** avec `git filter-repo`. Supprimer le fichier dans un nouveau commit ne suffit pas : les anciens commits gardent le secret.
- **Changer les clés** (rotation). Une clé poussée sur Git est considérée comme volée, même après le nettoyage.
- **Chiffrer le secret** avec SOPS + Age. Le fichier est dans Git, mais seules les valeurs sont chiffrées. La clé Age n'est jamais dans Git.
- **Bloquer les prochaines fuites** : un hook pre-commit Gitleaks sur le poste, et une étape Gitleaks bloquante dans la CI.

<p align="center"><img src="docs/screenshots/01-gitleaks-history.png" width="55%"><br><em>Figure 1 — Avant : Gitleaks trouve les secrets. Après le nettoyage : « no leaks found ».</em></p>

<p align="center"><img src="docs/screenshots/02-sops-precommit.png" width="80%"><br><em>Figure 2 — Le secret est chiffré dans Git (ENC[...]). Déchiffré seulement avec la clé Age (valeurs masquées ici).</em></p>

## 4. Étape 2 : l'infrastructure (IaC)

**Ce qu'on a trouvé :** sur le manifeste de départ, Trivy trouve **3 problèmes HIGH** et Checkov **20 contrôles en échec** sur 89.

<p align="center"><img src="docs/screenshots/03-iac-before.png" width="80%"><br><em>Figure 3 — Avant : pod root, privilégié, image :latest, aucune limite.</em></p>

**Ce qu'on a corrigé :**

| Problème | Danger | Correction |
|---|---|---|
| `privileged: true` | Le conteneur contrôle toute la machine | `privileged: false` |
| Root (UID 0) | Un attaquant est root | Utilisateur 65532, `runAsNonRoot: true` |
| Disque en écriture | L'attaquant peut déposer des outils | Disque en lecture seule |
| Capabilities Linux | Droits système en trop | `drop: ["ALL"]` |
| Image `:latest` | L'image peut changer sans contrôle | Image fixée par **digest** (empreinte SHA-256) |
| Pas de limites CPU/RAM | Un pod peut bloquer le nœud | Limites CPU et mémoire |
| Pas de NetworkPolicy | Le pod peut parler à tout le réseau | Tout bloqué par défaut, puis seulement le port 8080 et le DNS |

On a aussi un namespace `tp-app` avec **Pod Security Admission `restricted`**, et un Dockerfile durci : image de base Chainguard minimale, sans shell, utilisateur non root.

<p align="center"><img src="docs/screenshots/04-iac-after.png" width="80%"><br><em>Figure 4 — Après : 0 problème HIGH/CRITICAL, Checkov 89/89, l'application tourne.</em></p>

## 5. Étape 3 : SBOM et signature

Une fois l'image validée par tous les scans, on fait deux choses :

1. **Le SBOM** (Syft) : c'est la liste de tout ce qu'il y a dans l'image (paquets système et bibliothèques Python). Si une nouvelle faille sort demain, on sait tout de suite si on est touché.
2. **La signature** (Cosign) : la CI signe l'image avec une **clé privée**. La clé publique `cosign.pub` est dans le dépôt. On signe aussi le SBOM (attestation).

**Pourquoi signer le digest et pas le tag ?** Un tag (comme `v1`) peut pointer vers une autre image demain. Le digest est l'empreinte du contenu : si un seul octet change, la signature n'est plus valide.

**Qui a la clé privée ?** Seulement la CI, dans les secrets protégés de GitHub (environnement `production`). Un développeur ne peut donc pas signer une image lui-même.

<p align="center"><img src="docs/screenshots/07-sbom-cosign.png" width="85%"><br><em>Figure 5 — Le SBOM, la signature (.sig) et l'attestation SBOM (.att) attachées à l'image, puis la vérification avec la clé publique.</em></p>

## 6. Étape 4 : Kyverno, le gardien du cluster

Kyverno est un **contrôleur d'admission** : avant de créer un pod, Kubernetes lui demande « est-ce que j'ai le droit ? ». En mode **Enforce**, Kyverno peut dire non.

On a créé **2 politiques** :

| Politique | Ce qu'elle refuse |
|---|---|
| `verify-image-signature` | Toute image **non signée** par la clé de la CI |
| `pod-hardening` | Pod root, privilégié, disque en écriture, capabilities non supprimées, image `:latest` ou sans digest |

Ces règles s'appliquent aussi aux Deployment, Job et CronJob.

**Pourquoi Kyverno 1.19.2 ?** La version 1.20 ne lance plus les `ClusterPolicy` demandées par l'énoncé.

<p align="center"><img src="docs/screenshots/08-kyverno.png" width="80%"><br><em>Figure 6 — Les 2 politiques sont actives, et Kyverno a validé la signature de notre image (« pass »).</em></p>

**Résultat :** pour contourner la chaîne, il faudrait voler la clé privée de la CI ou être administrateur du cluster.

## 7. Le pipeline CI/CD (GitHub Actions)

| Job | Ce qu'il vérifie | Il bloque si… |
|---|---|---|
| 1. secret-scan | Gitleaks sur tout l'historique | un secret est trouvé |
| 2. iac-scan | Trivy, Checkov, Kyverno CLI | un manifeste est dangereux |
| 3. sast | Bandit (code Python) | une faille dans le code |
| 4. sca | pip-audit, Trivy | une dépendance vulnérable |
| 5. build-sign-deploy | build, scan de l'image, SBOM, signature, déploiement | une CVE HIGH/CRITICAL, ou une image non signée est acceptée |

Le pipeline lui-même est protégé : les actions GitHub sont fixées par **SHA de commit**, et les outils sont vérifiés par **checksum**.

<p align="center"><img src="docs/screenshots/11-github-actions.png" width="65%"><br><em>Figure 7 — Une vraie exécution sur GitHub Actions : tous les jobs réussis.</em></p>

### Exemple réel : le pipeline a bloqué une nouvelle faille

Pendant la préparation, Trivy a trouvé **2 nouvelles CVE HIGH dans OpenSSL**, publiées après notre premier build. Le pipeline s'est arrêté seul : l'image n'a pas été signée ni déployée. On a mis à jour l'image de base, et le pipeline est repassé au vert.

<p align="center"><img src="docs/screenshots/12-cve-block.png" width="100%"><br><em>Figure 8 — Trivy trouve 4 vulnérabilités HIGH dans OpenSSL : le pipeline s'arrête à l'étape 6.</em></p>

## 8. Les tests T1 à T4

| Test | Ce qu'on fait | Ce qu'on attend | Résultat |
|---|---|---|---|
| T1 | Commit d'une fausse clé AWS | Commit refusé | ✅ Refusé par le hook Gitleaks (et par la CI) |
| T2 | `privileged: true` dans le manifeste | Pipeline arrêté avant le build | ✅ Arrêté à l'étape IaC |
| T3 | Image construite sur le PC, puis `kubectl apply` | Refus par Kubernetes | ✅ Refusé par Kyverno : `no signatures found` |
| T4 | Pipeline complet sur du code propre | Déploiement accepté | ✅ Image signée, pod `Running`, application OK |

### T1 : fausse clé AWS

<p align="center"><img src="docs/screenshots/05-T1-secret-commit.png" width="55%"><br><em>Figure 9 — Le hook Gitleaks refuse le commit. La CI échoue aussi sur le même contenu.</em></p>

### T2 : manifeste privilégié

<p align="center"><img src="docs/screenshots/06-T2-privileged.png" width="85%"><br><em>Figure 10 — Trivy détecte privileged: true (KSV-0017). Le pipeline s'arrête : aucune image n'est construite.</em></p>

### T3 : image non signée

On construit une image sur le PC, sans passer par la CI, et on essaie de la déployer.

<p align="center"><img src="docs/screenshots/09-T3-unsigned.png" width="85%"><br><em>Figure 11 — L'image non signée est refusée par Kyverno. Un pod signé mais mal configuré est aussi refusé. Seul le pod signé et durci est accepté.</em></p>

### T4 : pipeline complet

<p align="center"><img src="docs/screenshots/10-T4-pipeline.png" width="80%"><br><em>Figure 12 — Les 9 étapes passent, Kyverno accepte l'image signée (« pass »), le pod tourne et l'application répond {"status":"ok"}.</em></p>

## 9. Bonus : DefectDojo

Un script ([`scripts/defectdojo-import.sh`](scripts/defectdojo-import.sh)) et un job CI envoient tous les rapports (Gitleaks, Trivy, Checkov, Bandit, pip-audit) vers DefectDojo, pour les voir au même endroit. **Il n'a pas été exécuté**, car nous n'avions pas d'instance DefectDojo.

## 10. Bilan

| | Avant | Après |
|---|---|---|
| Secrets | 3 secrets en clair dans Git | Historique nettoyé, clés changées, secret chiffré, Gitleaks bloque les fuites |
| Infrastructure | Root, privilégié, `:latest`, pas de limites | 0 problème HIGH, Checkov 89/89, réseau bloqué par défaut |
| Image | On ne sait pas d'où elle vient | SBOM + signature Cosign |
| Déploiement | N'importe qui déploie n'importe quoi | Kyverno accepte seulement les images signées par la CI et durcies |

**En une phrase :** le pipeline vérifie, la signature prouve que l'image vient du pipeline, et Kyverno fait respecter cette preuve dans le cluster.

**Améliorations possibles :**

- signature *keyless* (sans clé à garder) avec l'identité GitHub et le journal public Rekor ;
- passer aux nouvelles politiques de Kyverno 1.20 ;
- un registre d'images avec HTTPS et authentification ;
- lancer DefectDojo pour le bonus.

---

## Annexe : lancer le TP

Docker Desktop doit être lancé.

```bash
./scripts/setup-cluster.sh               # cluster kind + registre + Kyverno + politiques
./scripts/ci-local.sh                    # pipeline complet en local
./scripts/tests/T1-secret-commit.sh      # fausse clé AWS -> commit refusé
./scripts/tests/T2-privileged-manifest.sh # privileged: true -> pipeline arrêté
./scripts/tests/T3-unsigned-image.sh     # image non signée -> refusée par Kyverno
./scripts/tests/T4-full-pipeline.sh      # code propre -> image signée, pod Running
```
