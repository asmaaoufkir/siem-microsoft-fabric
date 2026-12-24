# SOC sur Microsoft Fabric — Documentation

SIEM construit avec Real-Time Intelligence (Eventhouse, KQL), Activator, Data Factory et Power BI.
Les données sont **simulées**, avec une vérité terrain qui permet de mesurer les détections.

## 1. Objectifs

| Question du SOC | Réponse du projet |
|---|---|
| Que se passe-t-il maintenant ? | Real-Time Dashboard, rafraîchi toutes les 30 s |
| Sommes-nous attaqués, et où ? | 12 détections, incidents corrélés, score de risque par entité |
| Quelle est notre posture ? | Rapport Power BI (4 pages) |
| Peut-on faire confiance à ce que montre le SIEM ? | Santé des sources, rejets de parsing, précision et couverture mesurées |

## 2. Architecture

```mermaid
flowchart LR
  subgraph Sources
    A[SSH] & B[Nginx] & C[Windows Security] & D[PAN-OS]
  end
  Sources -->|logs bruts| BR[(bronze_raw)]
  BR -->|update policy : parse_events| SE[(SecurityEvents - silver)]
  BR -->|update policy : parse_failures| PE[(parse_errors)]
  REF[(Actifs, CTI, MITRE, exceptions)] --> SE
  SE --> MV[(mv_events_hourly - gold)]
  SE -->|pipeline planifié : new_alerts| AL[(Alerts)]
  AL --> INC[incidents / entity_risk]
  AL --> ACT[Activator : Teams, e-mail]
  SE & AL --> RTD[Real-Time Dashboard]
  MV & INC --> SM[Modèle sémantique DirectQuery] --> PBI[Rapport Power BI]
```

### Choix d'architecture

| Choix | Pourquoi | Alternative écartée |
|---|---|---|
| Eventhouse | Moteur conçu pour les logs : KQL, indexation du texte, rétention et cache réglables | Lakehouse + Spark : latence et coût de session trop élevés pour la détection |
| Médaillon bronze / silver / gold dans l'Eventhouse | Le brut reste rejouable ; un parser corrigé peut être réappliqué | Parser avant stockage : la donnée d'origine est perdue |
| Update policy transactionnelle | Aucune ligne ne disparaît : silver + rejets = bronze | Transformation dans le collecteur : non versionnée avec la base |
| Noms de champs ASIM + `class_uid` OCSF | ASIM est le modèle de Microsoft Sentinel ; OCSF est le standard inter-éditeurs | Schéma propre à chaque source : une règle par source |
| Détections en fonctions KQL | Versionnées, testables, rejouables sur l'historique | Règles saisies à la main dans une interface |
| DirectQuery pour Power BI | Les alertes sont visibles sans actualisation planifiée | Import : données périmées. Direct Lake : possible avec OneLake availability (voir §11) |

L'alignement ASIM / OCSF porte sur les **noms et les classes** ; le schéma n'est pas certifié conforme.

## 3. Modèle de données

| Table | Niveau | Contenu | Rétention / cache chaud |
|---|---|---|---|
| `bronze_raw` | bronze | ligne d'origine, source, heure de collecte | 30 j / 3 j |
| `SecurityEvents` | silver | événement normalisé, GeoIP, technique ATT&CK | 90 j / 30 j |
| `parse_errors` | rejets | lignes non reconnues | défaut de la base |
| `mv_events_hourly` | gold | volumes par heure, source, résultat, pays | hérite |
| `Alerts` | gold | une ligne par alerte, avec les `EventIds` en preuve | 365 j |
| `AlertTriage` | gold | suivi analyste en ajout seul | défaut |
| `Assets`, `ThreatIntel`, `MitreTechniques`, `DetectionRules`, `Allowlist` | référence | contexte et configuration | défaut |

La colonne `Labels` porte la vérité terrain des données simulées. **Aucune règle ne la lit** ; elle ne sert qu'à `detection_quality()` et `kill_chain_coverage()`.

## 4. Ingestion

**Dans ce projet** : le notebook envoie les lignes brutes par ingestion « inline ». C'est adapté à une simulation, pas à la production.

**En production** :

| Source | Chemin recommandé |
|---|---|
| Syslog (Linux, pare-feu) | agent ou collecteur → Eventstream (point de terminaison compatible Event Hubs) → `bronze_raw` |
| Windows Security | Azure Monitor Agent ou Winlogbeat → Event Hubs → Eventstream |
| Logs Azure / Microsoft 365 | paramètres de diagnostic → Event Hubs → Eventstream |
| Fichiers en lot | pipeline Data Factory, ou événements OneLake → Eventhouse |

## 5. Parsing et enrichissement (`kql/03_parsers.kql`)

- Un parser par source, réunis par `parse_events()`, exécuté à chaque ingestion.
- GeoIP avec `geo_info_from_ip_address()`, intégré à KQL.
- Étiquetage ATT&CK à l'ingestion (un événement à la fois) : c'est un **signal**, pas une alerte.
- `EventId` = empreinte SHA-256 de l'événement, pour relier chaque alerte à ses preuves.
- Lignes non reconnues : table `parse_errors`.

Ajouter une source : écrire `parse_<source>()`, l'ajouter à l'union de `parse_events()` et au `case` de `parse_failures()`, puis ajouter des lignes d'exemple au générateur.

## 6. Détections (`kql/04_detections.kql`)

| Règle | Détecte | Fenêtre | ATT&CK |
|---|---|---|---|
| R01 | 20 échecs d'authentification ou plus depuis une IP | 16 min | T1110 |
| R02 | Succès après 10 échecs ou plus | 61 min | T1078 |
| R03 | Identifiants explicites puis privilèges pour le même compte | 31 min | T1078 |
| R04 | Beaconing C2 (8 sessions ou plus, régulières) | 61 min | T1071.001 |
| R05 | Poste cumulant 3 tactiques ou plus | 2 h | multi |
| R06–R08 | Log4Shell, Spring4Shell, Shellshock, y compris camouflés | 16 min | T1190 |
| R09 | Envoi de plus de 50 Mo vers Internet | 31 min | T1041 |
| R10 | Compte créé après un accès distant externe | 2 h | T1136.001 |
| R11 | Trafic avec un indicateur de menace connu | 16 min | T1071.001 |
| R12 | Connexion depuis un pays jamais vu pour l'utilisateur | 61 min (référence 14 j) | T1133 |

**Cycle d'une règle** : écrire `det_Rxx(s, e)` avec les colonnes communes → l'ajouter à `detect_all` et à `DetectionRules` → ajouter l'attaque au générateur → `python tests/test_siem.py` → revue Git → déploiement.

**Faux positifs** : ajouter une exception datée et justifiée.

```kusto
.set-or-append Allowlist <| print RuleId="R01", Entity="203.0.113.10", Reason="Scanner interne autorisé", ExpiresAt=datetime(2027-03-31)
```

## 7. Incidents et risque (`kql/05_gold.kql`)

- `incidents()` regroupe les alertes par poste victime (sinon par IP) et par jour.
- `entity_risk()` additionne le score de chaque règle déclenchée, multiplié par la criticité de l'actif.
- `entity_timeline("ws-hr-03", 1d)` donne la chronologie d'une entité.
- `auth_failure_anomalies()` repère les pics sans seuil fixe (`series_decompose_anomalies`).

## 8. Tableaux de bord

| Outil | Public | Pages |
|---|---|---|
| Real-Time Dashboard | analystes SOC | SOC temps réel · Investigation · Santé du SIEM |
| Rapport Power BI | responsable SOC, RSSI | Posture · Incidents et risque · MITRE ATT&CK · Santé du SIEM |

**Peut-on faire du Power BI avec l'essai Fabric ?** D'après Microsoft Learn (page de l'essai, consultée le 17/12/2026), démarrer l'essai Fabric ajoute un essai individuel Power BI si l'on n'a pas déjà une licence payante, ce qui permet de publier des rapports dans un workspace. La licence Fabric (Free) seule ne le permet pas. Vérifiez dans le gestionnaire de compte (icône de profil) que l'essai Power BI apparaît. L'essai n'inclut pas Copilot ni les agents de données.

## 9. Déploiement pas à pas

**Prérequis** : essai Fabric actif, un workspace neuf (par exemple `soc-dev`) sur la capacité d'essai, rôle Admin ou Membre.

1. Dans le workspace : **Importer > Notebook** → `dist/nb_soc_deploy.ipynb`.
2. Ouvrir le notebook → **Tout exécuter**. Il crée l'Eventhouse, la base, le tableau de bord, le modèle sémantique et le rapport.
3. Modèle sémantique `SOC` → **Paramètres > Informations d'identification de la source** → OAuth2 avec votre compte. Puis **Actualiser** une fois (table de calendrier).
4. Ouvrir le rapport `SOC`.
5. **Pipeline de détection** (à créer à la main) : nouveau pipeline `pl_soc_detections` → activité **KQL** → base `kqldb_soc` → commande :
   ```kusto
   .set-or-append Alerts <| new_alerts(now())
   ```
   Planifier toutes les 5 minutes.
6. **Activator** : dans un KQL queryset, exécuter la requête ci-dessous puis **Définir une alerte** → message Teams ou e-mail.
   ```kusto
   Alerts
   | where AlertTime > ago(5m) and Severity in ("High", "Critical")
   | project AlertTime, Severity, RuleName, Entity
   ```
7. **Démo** : importer `dist/nb_soc_attack.ipynb`, l'exécuter, regarder le tableau de bord.

Après la démo, suspendre la planification du pipeline pour ne pas consommer la capacité.

> **Validé dans un vrai workspace Fabric (essai, 17/12/2026).** Le notebook crée l'Eventhouse, la base, le tableau de bord temps réel (3 pages), le modèle et le rapport Power BI (4 pages), avec les mêmes chiffres qu'en local (5 145 lignes brutes, 31 alertes). Trois corrections ont été nécessaires : base KQL créée par `creationPayload` (Fabric refuse une partie de définition vide) ; streaming désactivé sur `bronze_raw` (une update policy qui lit une autre table est interdite en streaming, or l'Eventhouse active le streaming par défaut) ; `clusterUri` renseigné dans le tableau de bord. Détail : `videos/journal_erreurs_et_solutions.md`.
>
> **Reste à valider dans Fabric :** le pipeline planifié des détections et l'alerte Activator (création manuelle, §9).

## 10. Exploitation SOC

| Sévérité | Prise en charge visée | Exemple |
|---|---|---|
| Critique | 15 min | chemin d'attaque, compte créé après intrusion |
| Haute | 1 h | succès après échecs, beaconing, exfiltration |
| Moyenne | 8 h ouvrées | force brute sans succès, tentative CVE |

**Qualifier une alerte** (le dernier état fait foi) :

```kusto
.set-or-append AlertTriage <| print AlertId="<id>", UpdatedAt=now(), Status="Closed", Analyst="a.analyste", Verdict="TruePositive", Comment="Poste isolé, compte désactivé"
```

**Playbook « intrusion confirmée »** : isoler le poste → bloquer l'IP C2 en sortie → désactiver les comptes utilisés ou créés → mesurer le volume exfiltré (`entity_timeline`) → notifier → retour d'expérience.

**Cadre légal au Maroc** : les journaux contiennent des données personnelles (loi 09-08, CNDP). Les organisations soumises à la loi 05-20 sur la cybersécurité ont des obligations de déclaration d'incident auprès de la DGSSI. Pour une entreprise soumise au droit européen : NIS2 et RGPD. Faire valider les durées et les délais par le juridique.

## 11. Sécurité, CI/CD, capacité

- **Accès** : workspace en moindre privilège (analystes en Viewer) ; rôles de base KQL `viewers` et `ingestors` ; aucun secret dans le code (jeton de session du notebook).
- **CI/CD** : ce dépôt est la source de vérité ; `tests/test_siem.py` et `tests/test_artifacts.py` sur l'émulateur avant fusion ; workspaces `dev` puis `prod` avec le même notebook de déploiement. L'intégration Git de Fabric peut compléter pour les éléments modifiés dans le portail.
- **Capacité** : suivre la consommation avec l'application Capacity Metrics. L'essai dure 60 jours ; exporter le code et les captures avant sa fin.

## 12. Tests et résultats

```powershell
docker compose -f tests/docker-compose.yml up -d
```
```powershell
python tests/test_siem.py
```
```powershell
python tests/test_artifacts.py
```

Les derniers résultats sont dans `tests/last_results.json`. Ils prouvent la **logique** des règles sur des données simulées : ils ne disent rien du taux de faux positifs sur un trafic réel. Avant une mise en production, faire tourner les règles sans notification pendant quelques jours et régler les seuils.

## 13. Limites et suites possibles

- Données simulées uniquement ; CTI simulée (à remplacer par un vrai flux, par exemple abuse.ch ou MISP).
- Format PAN-OS réduit à 14 colonnes, pas le format complet du constructeur.
- Pas d'enrichissement ASN.
- Réponse automatisée limitée à la notification ; un SOAR complet reste à construire.
- R04 rattache les premiers balisages à l'alerte, pas tous les suivants (suppression des doublons).
- Suites : Eventstream, règles Sigma converties en KQL, OneLake availability + Direct Lake pour l'historique long, agent d'investigation (indisponible sur la capacité d'essai).
