# SOC sur Microsoft Fabric

[![CI](https://github.com/asmaaoufkir/siem-microsoft-fabric/actions/workflows/ci.yml/badge.svg)](https://github.com/asmaaoufkir/siem-microsoft-fabric/actions/workflows/ci.yml)

Un SIEM de bout en bout sur **Real-Time Intelligence**, **Activator** et **Power BI**, écrit et déployé comme du code.
Les données sont simulées, avec une vérité terrain : la qualité des détections est donc **mesurée**, pas supposée.

| | |
|---|---|
| **6 sources** | SSH, Nginx, Windows Security, PAN-OS, Entra ID, passerelle IA |
| **21 détections** en KQL | de la force brute au phishing par code d'appareil et à l'agent IA détourné |
| **Graphe d'attaque** | de l'adresse externe à la cible, en une requête `graph-match` |
| **2 niveaux de tableaux de bord** | Real-Time Dashboard (6 pages, 45 tuiles) et Power BI (7 pages) |
| **18 cas délicats du SIEM** | logs en retard, doublons, horloge fausse, format changé, log falsifié… |
| **17 pannes de Fabric provoquées** | capacité bridée, update policy muette, sécurité par ligne trop large, table supprimée, dérive avec Git… |
| **CI / CD** | chaque pull request recrée une base, rejoue les attaques, exige 95 % de précision et 80 % de rappel, et refuse une règle moins bonne que sur `main` |

## Documentation

- [Documentation](docs/DOCUMENTATION.md) : architecture, règles, déploiement, limites
- [Cas délicats du SIEM](docs/CAS_DELICATS.md) : ce qui casse la détection, et la réponse apportée
- [Cas délicats de Fabric](docs/CAS_DELICATS_FABRIC.md) : ce qui casse la plateforme, prouvé dans l'essai
- [CI/CD de production](docs/CICD.md) : ruleset, paquet signé, approbation, connexion Entra ID sans mot de passe
- [Playbooks](docs/PLAYBOOKS.md) : triage, objectifs de service, réponse à incident
- [Choix et équivalents ELK](docs/FAIT_POURQUOI_ET_EQUIVALENT_ELK.md)
- [Guide d'entretien](docs/GUIDE_ENTRETIEN.md)
- [Rapport du 25/12/2026](docs/RAPPORT_2026-12-25.md)

## Organisation

| Dossier | Contenu |
|---|---|
| `kql/` | tables, références, parsers, détections, gold, chasse, santé, plateforme |
| `generator/` | simulateur : 6 sources, attaques reproductibles à l'identique |
| `dashboard/`, `powerbi/` | tableaux de bord générés par code (JSON, TMDL, PBIR) |
| `fabric/` | éléments au format Git de Fabric, pour fabric-cicd |
| `deploy/`, `dist/` | déploiement, exploitation (rattraper, réparer, restaurer), et **notebooks à importer dans Fabric** |
| `tests/` | règles, 35 cas délicats, livrables, sur l'émulateur Kusto |
| `apercu/`, `scripts/` | aperçu local des tableaux de bord et commandes de démo |

## Démarrage

**Dans Fabric** : importer `dist/nb_soc_deploy.ipynb` dans un espace sur capacité d'essai, puis « Tout exécuter ». Détail : [documentation, section 7](docs/DOCUMENTATION.md#7-déploiement-par-notebook-essai-fabric).

**En local**, avec Docker et Python :

```powershell
make emulateur
```
```powershell
make donnees
```
```powershell
make apercu
```

`make help` liste toutes les démos. Après une modification du code, régénérer les livrables :

```powershell
python dashboard/build_dashboard.py; python powerbi/build_powerbi.py; python deploy/build_fabric_git.py; python deploy/build_notebooks.py
```

## État de validation

| Élément | Émulateur et CI | Fabric (essai) |
|---|---|---|
| Eventhouse, base, 12 premières règles, tableau de bord et rapport v1 | oui | oui, 17/12/2026 |
| Attaque en direct | oui | oui, 17/12/2026 |
| Pipeline planifié toutes les 5 minutes, écriture idempotente | oui | oui, 25/12/2026 : 13 passages sur 13 réussis |
| Alerte e-mail Activator | requête seulement | oui, 25/12/2026 : règle déclenchée (réception de l'e-mail à confirmer) |
| Version 2 : 6 sources, 21 règles, 6 pages temps réel, 7 pages Power BI | oui | oui, 25/12/2026 : installée en 1 min 31 s ; relancée 2 fois, aucun doublon |
| 17 pannes de la plateforme, provoquées puis réparées | oui | oui, 25/12/2026 : 17 sur 17, base temporaire supprimée ensuite |
| Rattrapage après une vraie coupure de 30 minutes | oui | oui, 25/12/2026 : un défaut trouvé puis corrigé ; 12 créneaux rejoués, 6 alertes retrouvées |
| CD avec fabric-cicd | paramètres vérifiés | pas encore : identité Entra à créer |
