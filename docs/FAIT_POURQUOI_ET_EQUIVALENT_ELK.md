# Ce qui a été fait, pourquoi, et l'équivalent ELK

Point de départ : le **SIEM Security Pack** (Elastic Stack 9.x, Docker). Ce document suit l'ordre de construction.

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
| Docker Compose | Notebook de déploiement (API REST Fabric) |

## 2. Étape par étape

| # | Ce qui a été fait | Pourquoi | Équivalent dans votre pack ELK |
|---|---|---|---|
| 1 | Générateur de logs **bruts** (`generator/siem_gen.py`) avec vérité terrain | Tester le parsing comme avec de vraies sources et mesurer les détections | `generator/src/` (envoyait surtout de l'ECS déjà structuré) |
| 2 | Table `bronze_raw` | Conserver l'original pour rejouer après correction d'un parser | Pas d'équivalent : Logstash n'indexait que le résultat |
| 3 | 4 parsers KQL + update policy transactionnelle | Parsing versionné avec la base, sans serveur à maintenir | `logstash/pipeline/10` à `40` |
| 4 | Table `parse_errors` | Voir ce qui n'est pas compris | Tags `_grokparsefailure` et `error.type` |
| 5 | Schéma ASIM + `class_uid` OCSF | Une règle marche pour toutes les sources | ECS |
| 6 | GeoIP, étiquettes ATT&CK à l'ingestion | Contexte immédiat | Filtre `geoip`, blocs `threat.*` |
| 7 | Tables Actifs, CTI, MITRE, exceptions | Prioriser et réduire le bruit | `threat-intel/load_ioc.py` (CTI) ; le reste est nouveau |
| 8 | 12 détections en fonctions KQL | Detection-as-code testable | `detections/rules.py` (8 règles ES\|QL) |
| 9 | Suppression des doublons par règle et entité | Éviter l'avalanche d'alertes | Agrégation `STATS ... BY entité` (la suppression native demande une licence Platinum) |
| 10 | Incidents corrélés et score de risque pondéré | L'analyste traite un incident, pas 30 alertes | Nouveau (le panneau de classement des IP s'en approchait) |
| 11 | Détection d'anomalies sans seuil | Repérer l'inhabituel | Nouveau (ML Elastic : licence payante) |
| 12 | Vue matérialisée horaire | Rapports rapides sur l'historique | Transform (non utilisé dans le pack) |
| 13 | Real-Time Dashboard généré par code | Suivi en direct | `kibana/dashboards/src/*.py` |
| 14 | Modèle sémantique TMDL + rapport PBIR générés par code | Pilotage, DAX, partage avec la direction | Dashboard « Vue d'ensemble » |
| 15 | Notebook de déploiement autonome | Reproductible en un clic, sans secret | `make up` |
| 16 | Tests sur l'émulateur Kusto | Prouver avant de publier | `make rules-test`, `make dashboards-check` |

## 3. Les mêmes idées, en code

**Échecs par IP**

```esql
FROM logs-* | WHERE event.outcome == "failure" | STATS failures = COUNT(*) BY source.ip | WHERE failures >= 20
```
```kusto
SecurityEvents | where EventResult == "Failure" | summarize failures = count() by SrcIpAddr | where failures >= 20
```

**Parsing d'une ligne SSH**

| Logstash | KQL |
|---|---|
| `grok { match => { "message" => "... Failed password for %{USERNAME:[user][name]} from %{IP:[source][ip]} ..." } }` | `extract_all(@"... (Failed\|Accepted) password for (\S+) from (\S+) ...", Raw)` |

**Agrégat continu**

| Elastic | Fabric |
|---|---|
| `PUT _transform/events_hourly` | `.create materialized-view mv_events_hourly on table SecurityEvents { ... }` |

## 4. Résultats mesurés (données simulées, émulateur Kusto, 17/12/2026)

| Mesure | Valeur |
|---|---|
| Lignes brutes / normalisées / rejetées | 5 146 / 5 106 / 40 |
| Règles déclenchées | 12 sur 12 |
| Précision par règle | 100 % |
| Étapes de la kill chain détectées | 10 sur 10 |
| Escalade de privilèges : signaux seuls → avec règles | 50 % → 100 % des événements |
| Command & control : signaux seuls → avec règles | 0 % → 77 % des événements |
| Alertes regroupées | 11 incidents |

La précision de 100 % vient de données dont les attaques sont connues : elle valide la logique, pas la performance sur un trafic réel.

Pendant les tests, deux défauts ont été trouvés et corrigés : R03 alertait sur un privilège sans rapport (précision 80 %), et la vue matérialisée était lue avant d'être matérialisée (0 ligne).

## 5. Ce qu'ELK fait mieux

- Recherche plein texte libre et analyzers : Elasticsearch reste plus riche.
- Des centaines de règles et d'intégrations prêtes à l'emploi dans Elastic Security ; ici tout est à écrire.
- Fonctionne hors cloud ; Fabric non.

En environnement Microsoft, le SIEM prêt à l'emploi est **Microsoft Sentinel**, qui utilise aussi KQL. Ce projet ne le remplace pas : il montre la maîtrise du **data engineering** derrière un SIEM.

## 6. Questions probables en entretien

| Question | Réponse courte |
|---|---|
| Pourquoi pas Sentinel ? | Le but est de démontrer l'ingénierie de la donnée sur Fabric ; les requêtes KQL se transposent. |
| Que se passe-t-il si un parser casse ? | La ligne reste dans `bronze_raw` et apparaît dans `parse_errors` ; on corrige puis on rejoue. |
| Et les données en retard ? | Les fenêtres ont une minute de marge ; au-delà, rejouer la détection sur la période. La santé mesure la latence p95. |
| Comment passer à l'échelle ? | Eventstream en amont, cache chaud réduit, vues matérialisées, capacité dimensionnée avec Capacity Metrics. |
| Comment évitez-vous les faux positifs ? | Seuils testés, exceptions datées, suppression par entité, suivi analyste. |
