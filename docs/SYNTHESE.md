# Synthèse technique

## 1. Contexte et constats de l'audit

L'audit initial relevait deux failles critiques :

1. Un développeur pouvait déployer à la main une image non vérifiée sur le cluster de production.
2. L'infrastructure exposait des configurations trop permissives et des secrets en clair.

Le dépôt de départ (commit initial) contenait les problèmes suivants :

- une clé API de paiement, une clé d'accès AWS et son secret en clair dans `app/config.py` ;
- un manifeste Kubernetes exécuté en root, en mode privilégié, avec le tag `:latest` ;
- aucune limite de ressources et aucune NetworkPolicy ;
- un `Dockerfile` basé sur `python:latest`, exécuté en root.

## 2. Étape 1 : secrets

| Mesure | Mise en œuvre |
|---|---|
| Détection | `gitleaks git` sur tout l'historique : 3 fuites trouvées (`generic-api-key`, `aws-access-token`, `stripe-access-token`). Voir `evidence/step1-gitleaks-history-before.log`. |
| Purge de l'historique | `git filter-repo --replace-text` : les valeurs sont remplacées par `***REMOVED***` dans tous les commits. Après purge, plus aucune fuite (`evidence/step1-gitleaks-history-after.log`). |
| Révocation | Les clés exposées sont considérées comme compromises et révoquées. De nouvelles valeurs (rotation) ont été générées. Purger l'historique ne suffit pas : une clé qui a été poussée doit toujours être révoquée chez le fournisseur. |
| Externalisation | Les secrets sont dans `secrets/tp-app-secret.enc.yaml`, chiffré avec SOPS pour une clé Age (`.sops.yaml`). Seuls `data`/`stringData` sont chiffrés (AES-256-GCM). Le déploiement fait `sops decrypt \| kubectl apply`. L'application lit les secrets dans des fichiers montés (`/etc/tp-app/secrets`), pas dans des variables d'environnement. |
| Prévention locale | Hook `pre-commit` qui lance `gitleaks git --pre-commit --staged` (T1). |
| Prévention CI | Premier job `secret-scan`, bloquant, avec `fetch-depth: 0` pour analyser tout l'historique. |

Les clés privées (Age, Cosign) ne sont jamais commitées : `.keys/` est dans
`.gitignore`, la clé Age est dans `~/.config/sops/age/`. Dans GitHub Actions, elles
sont des secrets de l'environnement protégé `production`, lisibles par le seul job de
signature et de déploiement.

## 3. Étape 2 : vulnérabilités IaC corrigées

Avant durcissement, Trivy trouvait 3 problèmes HIGH et Checkov 20 contrôles en échec.
Après durcissement : 0 HIGH/CRITICAL pour Trivy, 89/89 contrôles réussis pour Checkov
(`evidence/step2-*.log`).

| Vulnérabilité initiale | Risque | Correction |
|---|---|---|
| `privileged: true` (KSV-0017, CKV_K8S_16) | Accès complet au noyau et aux périphériques de l'hôte : évasion de conteneur triviale | `privileged: false` |
| `runAsUser: 0` (KSV-0118, CKV_K8S_23) | Un processus compromis est root dans le conteneur | `runAsNonRoot: true`, UID/GID 65532 (CKV_K8S_40), `USER 65532` dans l'image |
| Escalade de privilèges possible (CKV_K8S_20) | `setuid` / `sudo` permettent de redevenir root | `allowPrivilegeEscalation: false` |
| Système de fichiers en écriture (KSV-0014, CKV_K8S_22) | Dépôt d'outils ou de webshell, persistance | `readOnlyRootFilesystem: true`, `/tmp` en `emptyDir` mémoire (16 Mi) |
| Capabilities Linux par défaut (CKV_K8S_28/37) | `NET_RAW` (spoofing ARP/ICMP), `CHOWN`, etc. | `capabilities.drop: ["ALL"]` |
| Pas de profil seccomp (CKV_K8S_31) | Tous les appels système disponibles | `seccompProfile: RuntimeDefault` |
| Tag mutable `:latest` (CKV_K8S_14/43) | L'image exécutée peut changer sans revue | Référence par digest SHA-256, mise à jour par le pipeline |
| Pas de limites CPU/mémoire (CKV_K8S_10-13) | Déni de service du nœud | requests 50m/64Mi, limits 250m/128Mi |
| Jeton de ServiceAccount monté (CKV_K8S_38) | Accès à l'API Kubernetes en cas de compromission | `automountServiceAccountToken: false` |
| Namespace `default` (CKV_K8S_21) | Pas d'isolation | Namespace `tp-app` avec Pod Security Admission `restricted` |
| Pas de probes (CKV_K8S_8/9) | Pods défaillants qui reçoivent du trafic | readiness et liveness sur `/api/health` |
| Pas de NetworkPolicy (relevé par l'audit, aucun contrôle Checkov ne l'a signalé) | Mouvement latéral, exfiltration | `default-deny-all` (entrée et sortie), puis entrée TCP 8080 depuis les pods `access=tp-app` ou le namespace `ingress-nginx`, sortie DNS uniquement |

Image Docker :

- build multi-stage ;
- base Chainguard (Wolfi) épinglée par digest, sans shell ni gestionnaire de paquets ;
- `pip` retiré de l'image finale.

Le scan d'image du pipeline a d'ailleurs bloqué une première version. Trivy signalait
setuptools 70.3.0 (CVE-2025-47273, HIGH) dans la couche du virtualenv, sans chemin de
fichier précis. La seule autre dépendance de cette couche, hors application, était
`pip`. Retirer `pip` de l'image finale a fait disparaître l'alerte et réduit la surface
d'attaque.

Les mêmes règles sont vérifiées trois fois :

- dans le pipeline, en statique : Trivy, Checkov et le CLI Kyverno ;
- à l'admission dans le cluster : Kyverno et Pod Security Admission.

## 4. Étapes 3 et 4 : comment la chaîne cryptographique empêche le contournement de la CI

```
code ─▶ [secret-scan] ─▶ [IaC] ─▶ [SAST] ─▶ [SCA] ─▶ build ─▶ [scan image] ─▶ push
                                                                               │
          SBOM Syft (CycloneDX + SPDX) ◀──────────────────────────────────────┤
          cosign sign  (clé privée : secret CI protégé) ◀──────────────────────┤
          cosign attest --type cyclonedx (SBOM signé, attaché à l'image) ◀─────┘
                                                                               │
kubectl apply ─▶ API server ─▶ webhook Kyverno verifyImages ─▶ signature valide avec cosign.pub ?
                                                    ├─ oui : digest épinglé, pod admis
                                                    └─ non : requête refusée
```

1. **Seule la CI peut signer.** La clé privée Cosign est chiffrée par un mot de passe.
   Clé et mot de passe sont des secrets de l'environnement GitHub `production`, lus
   par le seul job `build-sign-deploy`. Ce job ne s'exécute que si les quatre gates
   (secrets, IaC, SAST, SCA) et le scan d'image ont réussi. Un poste de développeur
   n'a pas la clé et ne peut donc pas produire de signature valide.
2. **La signature porte sur le digest, pas sur le tag.** Cosign signe le hash SHA-256
   du manifeste de l'image. Modifier un seul octet de l'image change le digest, et la
   signature ne correspond plus. Re-pousser un tag (`:latest`, `:v1`) vers une autre
   image ne transfère pas la signature.
3. **Le cluster ne fait confiance qu'à la clé publique du pipeline.** La ClusterPolicy
   `verify-image-signature` (Enforce, `required: true`) contient `cosign.pub`. Kyverno
   intercepte chaque Pod, et chaque Deployment/StatefulSet/Job grâce à l'autogen, du
   namespace `tp-app`. Il télécharge la signature depuis le registre et la vérifie.
   Sans signature valide, l'API Kubernetes refuse la requête : la ressource n'est
   jamais créée.
4. **Le digest vérifié est celui qui s'exécute.** Avec `mutateDigest: true` et
   `verifyDigest: true`, la référence est réécrite en `@sha256:...`. On évite ainsi
   une attaque TOCTOU où le tag serait déplacé entre la vérification et le pull.
5. **Durcissement à l'admission.** La ClusterPolicy `pod-hardening` (Enforce) rejette
   tout Pod qui est root, privilégié, avec escalade de privilèges, capabilities non
   supprimées, système de fichiers en écriture, tag `:latest` ou image sans digest.
   Même une image signée ne peut pas être lancée avec une configuration dangereuse.
   Dans le cluster, le Pod Security Admission `restricted` du namespace intervient
   avant le webhook Kyverno : il bloque root et privilégié en premier, et la politique
   de signature bloque `:latest` en premier. Les 5 règles de `pod-hardening` sont donc
   prouvées hors cluster, avec le CLI Kyverno sur le manifeste de départ : 5 échecs
   sur le manifeste initial, 5 succès sur le manifeste durci
   (`evidence/kyverno-cli-pod-hardening.log`). En cluster, la règle système de
   fichiers en écriture a été observée en direct (T3c).
6. **Traçabilité.** Le SBOM est conservé comme artefact de build. Il est aussi attaché
   à l'image sous forme d'attestation signée : on sait exactement quels composants
   tournent en production, et une nouvelle CVE peut être recherchée sans re-scanner.

Contourner la CI demanderait de voler la clé privée de signature, ou d'obtenir les
droits d'administration du cluster pour modifier ou supprimer les politiques Kyverno.
Ces droits sont réservés aux administrateurs, pas aux développeurs.

## 5. Résultats des scénarios de validation

| Test | Action | Résultat obtenu | Preuve |
|---|---|---|---|
| T1 | Commit d'une fausse clé AWS | Commit rejeté par le hook pre-commit (règle `aws-access-token`) ; le stage CI `secret-scan` échoue sur le même contenu | `evidence/T1-secret-commit.log` |
| T2 | `privileged: true` dans le manifeste | Pipeline arrêté au stage 2 (KSV-0017 HIGH) ; le stage `build` n'est jamais atteint | `evidence/T2-privileged-manifest.log` |
| T3 | Image construite et poussée en local, puis `kubectl apply` | 3a Deployment et 3b Pod `:latest` : refus par Kyverno `verify-image-signature` (`no signatures found`). 3c image signée mais système de fichiers en écriture : refus par Kyverno `pod-hardening`. 3d image signée mais privilégiée : refus par PSA `restricted`. Contrôle : un Pod signé et durci est admis | `evidence/T3-unsigned-image.log`, `evidence/kyverno-cli-pod-hardening.log` |
| T4 | Pipeline complet sur du code sain | Toutes les gates passent ; SBOM de 38 bibliothèques ; image signée et attestée ; Kyverno annote `verify-images: pass` ; pod `Running`, `/api/health` répond `ok` | `evidence/T4-full-pipeline.log` |

Remarque sur T3 : le build est reproductible. Reconstruire en local exactement le même
code donne le même digest que l'image signée par la CI, et cette image est donc admise
légitimement : c'est le même artefact, bit pour bit. Le test simule une image de poste
de travail, différente (label de build), qui n'a jamais traversé la CI.

## 6. Choix et limites

- **Kyverno 1.19.2.** La version 1.20 n'exécute plus les `kyverno.io/v1 ClusterPolicy`
  demandées par le TP. Elle les remplace par `ImageValidatingPolicy` et
  `ValidatingPolicy` (CEL). La migration est l'étape suivante naturelle.
- **Signature hors ligne.** On utilise `--tlog-upload=false` et le format `.sig`
  classique, pour un TP local sans publier dans le journal de transparence public
  Rekor. En production, on recommande :
  - l'upload Rekor, ou la signature keyless OIDC avec l'identité du workflow GitHub ;
  - une clé dans un KMS ;
  - dans la politique, une vérification de l'émetteur et du sujet du certificat.
- **Registre local en HTTP.** Le registre de TP est en HTTP (`allowInsecureRegistry`),
  ce qui n'est pas acceptable en production. Il faut un registre TLS avec
  authentification.
- **Actions épinglées.** Les actions GitHub tierces sont épinglées par SHA de commit.
  Les binaires sont téléchargés en version fixe et vérifiés par checksum.
- **Bonus DefectDojo.** `scripts/defectdojo-import.sh` envoie les rapports Gitleaks,
  Trivy (config et image), Checkov, Bandit et pip-audit vers `/api/v2/import-scan/`,
  avec `close_old_findings` et la déduplication par engagement. Le script est prêt mais
  n'a pas été exécuté, faute d'instance DefectDojo.
