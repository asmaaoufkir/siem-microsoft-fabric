# SOC sur Microsoft Fabric

Un SIEM de bout en bout sur **Real-Time Intelligence** et **Power BI** : ingestion de logs bruts, médaillon dans l'Eventhouse,
12 détections as code, incidents corrélés, risk-based alerting, tableaux de bord générés par code. Données simulées.

| Dossier | Contenu |
|---|---|
| `kql/` | tables, références, parsers, détections, couche gold |
| `generator/` | simulateur de 4 sources avec vérité terrain |
| `dashboard/` | Real-Time Dashboard as code |
| `powerbi/` | modèle sémantique (TMDL) et rapport (PBIR) |
| `deploy/` | déploiement Fabric et fabrication des notebooks |
| `dist/` | **notebooks à importer dans Fabric** |
| `tests/` | tests de bout en bout sur l'émulateur Kusto |
| `docs/` | [documentation](docs/DOCUMENTATION.md) · [choix et équivalents ELK](docs/FAIT_POURQUOI_ET_EQUIVALENT_ELK.md) |

## Démarrage

Dans Fabric : importer `dist/nb_soc_deploy.ipynb` dans un workspace sur capacité d'essai, puis « Tout exécuter ».
Détail : [documentation §9](docs/DOCUMENTATION.md#9-déploiement-pas-à-pas).

Après une modification du code :

```powershell
python powerbi/build_powerbi.py; python dashboard/build_dashboard.py; python deploy/build_notebooks.py
```

## Démos locales

Sur l'émulateur Kusto (`make emulateur`, puis `make donnees`), des commandes courtes envoient de vraies requêtes KQL : `make help` les liste
(alertes, qualité, chronologie, incidents, risque, MITRE, santé, anomalies, politiques d'ingestion, parsing, rejets, threat intel, exceptions, triage, délais).
`make garde-fous` rejoue le code de déploiement avec une API Fabric simulée qui applique les règles rencontrées au premier déploiement.

## État de validation

- Vérifié sur l'émulateur Kusto : KQL, détections, requêtes des tableaux de bord, colonnes du modèle, logique du notebook (API Fabric simulée).
- Vérifié dans un workspace Fabric d'essai (17/12/2026) : Eventhouse, base KQL, Real-Time Dashboard, modèle et rapport Power BI, attaque en direct (`nb_soc_attack`). Erreurs rencontrées et corrections : `videos/journal_erreurs_et_solutions.md`.
- Pas encore vérifié dans Fabric : pipeline planifié des détections, alerte Activator.
