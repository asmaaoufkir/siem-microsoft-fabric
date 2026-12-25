# Ce qui a été fait, pourquoi, et l'équivalent ELK (v2)

Point de départ : le **SIEM Security Pack** (Elastic Stack 9.x, Docker) : 3 tableaux de bord, 8 règles, 4 sources.

## 1. Vocabulaire

| Elastic | Microsoft Fabric |
|---|---|
| Cluster | Eventhouse |
| Data stream / index | Table KQL |
| ES\|QL | KQL |
| Logstash / ingest pipeline | Update policy (dans la base) ; Eventstream (avant la base) |
| Transform | Vue matérialisée |
| Lookup index + `LOOKUP JOIN` | Table de référence + `lookup` |
| ILM (hot / delete) | Politiques de cache et de rétention |
| Kibana Lens (temps réel) | Real-Time Dashboard |
| Kibana (pilotage) | Power BI |
| Règles de détection | Fonctions KQL + pipeline planifié |
| Connecteurs d'alerte / Watcher | Activator |
| Saved objects `.ndjson` | TMDL, PBIR, JSON du tableau de bord |
| Docker Compose | Notebook de déploiement, ou Git + fabric-cicd |

## 2. Parité : tout ce que faisait le pack ELK

### Tableaux de bord

| Tableau de bord ELK | Panneaux principaux | Dans Fabric |
|---|---|---|
| **Vue d'ensemble SIEM** | échecs de connexion, attaques web, IP hostiles, carte, top IP et pays, techniques ATT&CK, volume par source | pages **SOC temps réel** et **Chasse** ; Power BI **Posture** et **MITRE ATT&CK** |
| **Chaîne d'attaque & Threat Hunting** | tactiques dans le temps, chemin d'attaque par poste, acteurs multi-sources, beaconing, volume par pays, pivot d'authentification, rejeu des kill chains | pages **Chaîne d'attaque** et **Chasse** ; Power BI **Attaquants et rejeu** |
| **Santé du SIEM & Detection Engineering** | fraîcheur et silences, retard p50/p95, échecs de parsing, complétude des champs, couverture par étape, faux positifs potentiels | page **Santé du SIEM**, dans les deux outils |

### Règles et procédures

| ELK | Fabric |
|---|---|
| R1 force brute | R01 |
| R2 succès après échecs | R02 |
| R3 identifiants explicites puis privilèges | R03 |
| R4 beaconing C2 | R04 |
| R5 chemin d'attaque, 3 tactiques | R05 |
| R6 à R8 Log4Shell, Spring4Shell, Shellshock | R06 à R08, avec désobfuscation |
| SOP : 4 playbooks, SLA, RACI | 7 playbooks, objectifs calculés dans la base, escalade ([PLAYBOOKS.md](PLAYBOOKS.md)) |

### Ce qui est nouveau par rapport au pack

| Ajout | Tendance suivie |
|---|---|
| Source **Entra ID**, règles R13 à R16 | Attaques d'identité : phishing par code d'appareil, vol de jeton |
| Source **passerelle IA**, règles R17 et R18 | Sécurité des agents IA (MITRE ATLAS) |
| R19, R20 | L'attaquant qui aveugle le SIEM |
| R09 à R12, R21 | Exfiltration, persistance, threat intel, voyage inhabituel, balayage |
| Graphe d'attaque en KQL | Enquête par relations plutôt que par listes |
| Dossier d'enquête JSON, textes hostiles signalés | « Agentic SOC » avec un humain qui décide |
| Score de risque par entité, incidents | Risk-based alerting |
| MTTD, MTTA, MTTR par priorité | Pilotage du SOC |
| Pseudonymisation | RGPD, loi 09-08 |
| CI qui rejoue les attaques, format Git de Fabric, fabric-cicd | Detection-as-code |
| 18 cas délicats testés | Fiabilité ([CAS_DELICATS.md](CAS_DELICATS.md)) |

## 3. Étape par étape

| # | Ce qui a été fait | Pourquoi | Équivalent dans le pack ELK |
|---|---|---|---|
| 1 | Générateur de logs **bruts**, 6 sources, attaques reproductibles à l'identique | Tester le parsing comme avec de vraies sources, comparer deux versions | `generator/src/` (surtout de l'ECS déjà structuré) |
| 2 | Table `bronze_raw` | Garder l'original pour rejouer | Pas d'équivalent : seul le résultat était indexé |
| 3 | 6 parsers KQL + update policy transactionnelle | Parsing versionné avec la base, sans serveur à maintenir | `logstash/pipeline/10` à `40` |
| 4 | Table `parse_errors`, rejets groupés par forme, rejeu | Voir ce qui n'est pas compris, puis le récupérer | Tag `_grokparsefailure`, `error.type` |
| 5 | Schéma ASIM + `class_uid` OCSF | Une règle marche pour toutes les sources | ECS |
| 6 | GeoIP et ATT&CK à l'ingestion | Contexte immédiat | Filtre `geoip`, blocs `threat.*` |
| 7 | 21 détections en fonctions KQL, lues par heure d'arrivée | Testables, et robustes aux retards | `detections/rules.py` (8 règles ES\|QL) |
| 8 | Suppression des doublons, écriture idempotente | Relancer sans créer d'alerte en double | `STATS ... BY entité` |
| 9 | Incidents, graphe, score de risque | L'analyste traite une histoire, pas 50 alertes | Panneau de classement des IP |
| 10 | Vue matérialisée horaire | Rapports rapides sur l'historique | Transform (non utilisé) |
| 11 | Real-Time Dashboard et rapport Power BI générés par code | Revue et historique des changements | `kibana/dashboards/src/*.py` |
| 12 | Pipeline planifié + alerte Activator | Détection sans personne devant l'écran | Règles Kibana + connecteur |
| 13 | Notebook de déploiement autonome | Reproductible en un clic, sans secret | `make up` |
| 14 | Format Git de Fabric, CI, CD | Aucune règle modifiée à la main en production | `make rules-test`, `make dashboards-check` |

## 4. Les mêmes idées, en code

**Échecs par adresse**

```esql
FROM logs-* | WHERE event.outcome == "failure" | STATS failures = COUNT(*) BY source.ip | WHERE failures >= 20
```
```kusto
SecurityEvents | where EventResult == "Failure" | summarize failures = count_distinct(EventId) by SrcIpAddr | where failures >= 20
```

**Parsing d'une ligne SSH**

| Logstash | KQL |
|---|---|
| `grok { match => { "message" => "... Failed password for %{USERNAME:[user][name]} from %{IP:[source][ip]} ..." } }` | `extract_all(@"... (Failed\|Accepted) password for (.*) from (\S+) port ...$", Raw)` : le nom est lu jusqu'au dernier `from` |

**Agrégat continu**

| Elastic | Fabric |
|---|---|
| `PUT _transform/events_hourly` | `.create materialized-view mv_events_hourly on table SecurityEvents { ... }` |

## 5. Résultats mesurés (données simulées, émulateur Kusto)

| Mesure | v1 (17/12/2026) | v2 (25/12/2026) |
|---|---|---|
| Lignes brutes = normalisées + rejetées | 5 146 = 5 106 + 40 | 6 657 = 6 512 + 145 |
| Sources | 4 | 6 |
| Règles déclenchées | 12 sur 12 | 21 sur 21 |
| Alertes → incidents | 32 → 8 | 52 → 20 |
| Cas délicats testés | 0 | 18 sur 18 |
| Pages du tableau de bord temps réel | 3 | 6 |
| Pages Power BI | 4 | 7 |

La CI exige une précision d'au moins 95 % et un rappel d'au moins 80 % sur trois tirages différents. Ces chiffres valident la logique sur des attaques connues, pas la performance sur un trafic réel.

## 6. Ce qu'ELK fait mieux

- Recherche plein texte libre et analyzers : Elasticsearch reste plus riche.
- Des centaines de règles et d'intégrations prêtes à l'emploi dans Elastic Security ; ici tout est à écrire.
- Fonctionne hors cloud ; Fabric non.

En environnement Microsoft, le SIEM prêt à l'emploi est **Microsoft Sentinel**, qui utilise aussi KQL. Ce projet ne le remplace pas : il montre le **data engineering** derrière un SIEM.
