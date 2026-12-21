# Kubernetes Security Platform

Plateforme d'audit **hors-ligne** de la sécurité Kubernetes : importez
vos manifestes YAML/JSON (ou les données DEMO), obtenez des findings
RBAC, pod security, network policies, secrets et images, avec un
score de sécurité 0–100. **Aucune connexion à un cluster**, aucun
kubectl, aucun code réseau.

> ⚠️ **Avertissement légal — usage défensif uniquement.** Auditez
> uniquement des clusters/manifestes que vous possédez ou que vous
> êtes explicitement autorisé à évaluer (lab, PFE, votre propre
> infrastructure). Les valeurs de secrets présentes dans les
> manifestes importés sont **redacted avant stockage** et ne sont
> jamais affichées dans les rapports.

![KADIM Mohamed signature](static/signature.svg)

By **KADIM Mohamed**.

## Problématique

Les mauvaises configurations Kubernetes (conteneurs privilégiés,
`cluster-admin` distribué trop largement, secrets en clair dans Git,
absence de NetworkPolicy…) sont une cause majeure d'incidents cloud.
Les outils d'audit classiques exigent souvent un accès au cluster en
production, ce qui est impossible en lab/PFE et risqué en entreprise.
Comment auditer la posture d'un cluster **à partir des seuls
manifestes**, de façon reproductible et sans toucher au cluster ?

## Besoin / Scope

- Import multi-documents YAML ou JSON (fichier, coller, CLI, stdin),
  y compris les objets `List`.
- ~30 règles de contrôle en 7 catégories : **RBAC** (cluster-admin,
  wildcards, accès aux Secrets, verbes bind/escalate/impersonate,
  groupes système larges, service account par défaut), **pod
  security** (privileged, root, hostNetwork/PID/IPC, hostPath,
  capabilities, allowPrivilegeEscalation, seccomp, rootfs lecture
  seule, labels Pod Security Standards), **network** (namespace sans
  NetworkPolicy, ingress/egress ouverts à 0.0.0.0/0), **secrets**
  (env en clair, Secret commité, clés sensibles en ConfigMap —
  valeurs toujours redacted), **images** (tag `latest`/absent, digest
  non épinglé), **workload** (limits/requests, probes, namespace
  default), **exposure** (NodePort, LoadBalancer, Ingress sans TLS).
- Score pondéré par sévérité (critical −8, high −4, medium −2,
  low −0.75, info −0.25), note A–F, scores par catégorie.
- Historique des scans en SQLite, **comparaison de deux scans**
  (findings introduits / corrigés / persistants, delta de score).
- Rapports Markdown + exports CSV (findings, resources).
- Interface web Flask (port **3131**) et CLI complète.

Hors scope : connexion à un cluster réel, admission control,
scan d'images, runtime security.

## Architecture

```
YAML/JSON (paste/upload/CLI)
        │
        ▼
manifest.py ── parsing multi-doc, redaction des secrets
        │
        ▼
checks.py ──── ~30 règles pures (dicts → findings, aucun réseau)
        │
        ▼
scoring.py ─── score 0–100, grade A–F, scores par catégorie
        │
        ▼
scans.py ───── persistance SQLite (scans/resources/findings redacted)
        │
        ├── app.py   interface web Flask :3131
        ├── cli.py   interface ligne de commande
        └── reports.py  rapport Markdown + CSV
```

Chaque règle est une fonction pure testable unitairement ; les
findings ne contiennent jamais de valeur de secret. Le texte brut
importé n'est pas conservé : seules les ressources **redacted**
sont stockées en SQLite (`k8s_sec.db`, surchargeable par `K8S_SEC_DB`
ou `--db`).

## Preuve / Démo (5 minutes)

```bash
pip install -r requirements.txt
python3 app.py            # http://127.0.0.1:3131 — DEMO préchargée
```

1. **Dashboard** : score DEMO **17.2/100 (F)**, 13 ressources,
   28 findings (3 critical, 9 high…), barres par catégorie.
2. **Scans → DEMO cluster manifests** : le Deployment `web` durci
   (prod) n'a qu'un finding *info* (digest), tandis que `api`
   (staging) cumule privileged, root, hostNetwork, hostPath,
   `SYS_ADMIN`, mot de passe en clair (redacted), image `latest`…
   Filtrez par sévérité/catégorie, téléchargez le rapport Markdown.
3. **Import** : collez vos propres manifestes (ou un fichier) et
   relancez l'audit ; **Compare** montre les findings corrigés
   entre deux scans.
4. CLI équivalente :

```bash
python3 cli.py demo
python3 cli.py dashboard
python3 cli.py import "prod audit" manifests.yaml
python3 cli.py findings --severity critical
python3 cli.py compare 1 2
python3 cli.py report > report.md
python3 cli.py export findings > findings.csv
```

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests/ -q     # 135 tests
```

Couverture : parsing YAML/JSON/List et erreurs, redaction des
secrets, chaque règle de contrôle (cas positif et négatif), scoring
et grades, persistance/filtres/comparaison de scans, rapports/CSV,
routes Flask et CLI.

## Project layout

```
app.py          Flask web UI (port 3131)
cli.py          command-line interface
db.py           SQLite schema + audit log
manifest.py     YAML/JSON parsing, secret redaction
checks.py       ~30 security rules (RBAC/pod/network/secrets/images…)
scoring.py      severity-weighted score, grades, category scores
scans.py        scan lifecycle, comparison, dashboard metrics
reports.py      Markdown report + CSV exports
demo_data.py    fictional DEMO manifests
templates/      Jinja templates
static/         style.css + signature.svg
tests/          pytest suite (135 tests)
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 KADIM Mohamed.
