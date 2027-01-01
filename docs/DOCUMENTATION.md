# SOC sur Microsoft Fabric — Documentation (v2)

SIEM construit avec Real-Time Intelligence (Eventhouse, KQL), Data Factory, Activator et Power BI, versionné dans Git.
Les données sont **simulées**, avec une vérité terrain qui permet de mesurer les détections.

Autres documents : [cas délicats](CAS_DELICATS.md) · [playbooks](PLAYBOOKS.md) · [choix et équivalents ELK](FAIT_POURQUOI_ET_EQUIVALENT_ELK.md) · [guide d'entretien](GUIDE_ENTRETIEN.md) · [rapport du 25/12/2026](RAPPORT_2026-12-25.md)

## 1. Objectifs

| Question du SOC | Réponse du projet |
|---|---|
| Que se passe-t-il maintenant ? | Real-Time Dashboard, 6 pages, 43 tuiles |
| Sommes-nous attaqués, et par où ? | 21 détections, incidents corrélés, graphe d'attaque en KQL |
| Nos comptes cloud et nos agents IA sont-ils visés ? | Règles R13 à R18, page « Identité et IA » |
| L'équipe tient-elle ses objectifs ? | Délais de détection, de prise en charge et de résolution par priorité |
| Peut-on faire confiance au SIEM ? | Précision et rappel mesurés, sources muettes et rejets surveillés |

## 2. Architecture

```mermaid
flowchart LR
  subgraph Sources
    A[SSH] & B[Nginx] & C[Windows Security] & D[PAN-OS] & E[Entra ID] & F[Passerelle IA]
  end
  Sources -->|logs bruts| BR[(bronze_raw)]
  BR -->|update policy : parse_events| SE[(SecurityEvents - silver)]
  BR -->|update policy : parse_failures| PE[(parse_errors)]
  PE -->|parser corrigé : reparse_rejects| SE
  REF[(Actifs, CTI, MITRE, exceptions)] --> SE
  SE --> MV[(mv_events_hourly - gold)]
  SE -->|pipeline toutes les 5 min : new_alerts| AL[(Alerts)]
  AL --> INC[incidents · graphe · risque]
  AL --> ACT[Activator : e-mail ou Teams]
  SE & AL --> RTD[Real-Time Dashboard]
  MV & INC --> SM[Modèle sémantique DirectQuery] --> PBI[Rapport Power BI]
  GIT[Git + CI] -->|fabric-cicd ou notebook| BR
```

| Choix | Pourquoi | Alternative écartée |
|---|---|---|
| Eventhouse | Conçu pour les logs : KQL, indexation du texte, rétention et cache réglables | Lakehouse + Spark : latence et coût de session trop élevés pour détecter |
| Médaillon dans l'Eventhouse | Le brut reste rejouable après correction d'un parser | Parser avant stockage : l'original est perdu |
| Update policy transactionnelle | Aucune ligne ne disparaît : silver + rejets = bronze | Transformation dans le collecteur, non versionnée avec la base |
| Règles lues par **heure d'arrivée** | Un log en retard est quand même examiné | Heure de l'événement : attaque invisible si le serveur était coupé |
| Champs ASIM + `class_uid` OCSF | ASIM vient de Microsoft Sentinel, OCSF est le standard entre éditeurs | Un schéma par source, donc une règle par source |
| Détections en fonctions KQL | Versionnées, testables, rejouables sur l'historique | Règles saisies à la main dans un portail |
| DirectQuery pour Power BI | Alertes visibles sans actualisation planifiée | Import : données périmées |

L'alignement ASIM / OCSF porte sur les **noms et les classes** ; le schéma n'est pas certifié conforme.

## 3. Données

| Table | Niveau | Contenu | Rétention / cache chaud |
|---|---|---|---|
| `bronze_raw` | bronze | ligne d'origine, source, heure d'arrivée | 90 j / 3 j |
| `SecurityEvents` | silver | événement normalisé, GeoIP, technique ATT&CK | 90 j / 30 j |
| `parse_errors` | rejets | lignes illisibles, gardées pour rejeu | 30 j / 7 j |
| `mv_events_hourly` | gold | volumes par heure | hérite |
| `Alerts` | gold | une ligne par alerte, avec ses preuves (`EventIds`) | 365 j / 90 j |
| `AlertTriage` | gold | décisions des analystes, en ajout seul | 365 j / 90 j |
| `Assets`, `ThreatIntel`, `MitreTechniques`, `DetectionRules`, `SlaTargets`, `Allowlist`, `SimTargets` | référence | contexte et configuration | défaut |

La colonne `Labels` porte la vérité terrain simulée. **Aucune règle ne la lit** : elle ne sert qu'à mesurer la qualité.

**Ingestion** : ici, un notebook envoie les lignes brutes, ce qui suffit pour une simulation. En production :

| Source | Chemin recommandé |
|---|---|
| Syslog (Linux, pare-feu) | collecteur → Eventstream → `bronze_raw` |
| Windows Security | Azure Monitor Agent ou Winlogbeat → Event Hubs → Eventstream |
| Entra ID, Azure, Microsoft 365 | paramètres de diagnostic → Event Hubs → Eventstream |
| Passerelle IA | journal de la passerelle (appels d'outils, filtres) → Event Hubs → Eventstream |

**Ajouter une source** : écrire `parse_<source>()`, l'ajouter à `normalize_lines()`, ajouter des lignes au générateur, lancer les tests.

## 4. Les 21 détections

| Règle | Détecte | Gravité | Fenêtre | ATT&CK / ATLAS | Playbook |
|---|---|---|---|---|---|
| R01 | 20 échecs ou plus depuis une adresse | Medium | 16 min | T1110 | PB-01 |
| R02 | Succès après une série d'échecs | High | 61 min | T1078 | PB-01 |
| R03 | Identifiants explicites puis privilèges administrateur | High | 31 min | T1078 | PB-02 |
| R04 | Sessions régulières vers Internet (C2) | High | 61 min | T1071.001 | PB-04 |
| R05 | Poste cumulant 3 tactiques ou plus | Critical | 2 h | plusieurs | PB-02 |
| R06–R08 | Log4Shell, Spring4Shell, Shellshock, même camouflés | Medium | 16 min | T1190 | PB-03 |
| R09 | Plus de 50 Mo envoyés vers Internet | High | 31 min | T1041 | PB-04 |
| R10 | Compte créé après un accès distant externe | Critical | 2 h | T1136.001 | PB-02 |
| R11 | Échange avec un indicateur de menace connu | Medium | 16 min | T1071.001 | PB-04 |
| R12 | Pays jamais vu pour ce compte (référence 14 j) | Medium | 61 min | T1133 | PB-05 |
| **R13** | Bombardement MFA puis connexion acceptée | High | 61 min | T1621 | PB-05 |
| **R14** | Phishing par code d'appareil | High | 31 min | T1528 | PB-05 |
| **R15** | Même session vue depuis deux pays (jeton volé) | High | 2 h | T1550.004 | PB-05 |
| **R16** | Consentement OAuth à une application à risque | High | 31 min | T1528 | PB-05 |
| **R17** | Injections de prompt répétées contre un agent IA | Medium | 31 min | AML.T0051 | PB-06 |
| **R18** | Agent IA qui sort un volume anormal pour lui | High | 31 min | AML.T0086 | PB-06 |
| **R19** | Journal effacé ou protection désactivée | Critical | 31 min | T1685.005 | PB-07 |
| **R20** | Source de logs muette ou illisible | High | 31 min | T1685 | PB-07 |
| **R21** | Balayage web | Medium | 16 min | T1595.002 | PB-03 |

En gras : ajoutées en v2. Les identifiants suivent ATT&CK v20 et MITRE ATLAS.

**Cycle d'une règle** : écrire `det_Rxx(s, e)` → l'ajouter à `detect_all` et à `DetectionRules` → ajouter l'attaque au générateur → tests → pull request → déploiement.

## 5. De l'alerte à l'enquête

| Fonction | Rôle |
|---|---|
| `incidents()` | regroupe les alertes d'une même victime |
| `entity_risk(1d)` | additionne les scores, pondérés par l'importance de l'actif |
| `attack_graph(s, e)` | relie l'adresse externe, le poste d'entrée et chaque cible (`make-graph`, `graph-match`) |
| `entity_timeline("ws-hr-03", 1d)` | chronologie d'une entité |
| `investigation_pack("ws-hr-03", 1d)` | dossier JSON pour l'analyste ou un agent IA ; le texte venu de l'attaquant y est signalé comme donnée non fiable |
| `auth_failure_anomalies(1d)` | pics d'échecs sans seuil fixe |
| `platform_health()` | état de la plateforme en 6 contrôles ([cas délicats de Fabric](CAS_DELICATS_FABRIC.md)) |
| `soc_metrics()` | MTTD, MTTA, MTTR et respect des objectifs |

## 6. Tableaux de bord

**Real-Time Dashboard** (45 tuiles) : SOC temps réel · Chaîne d'attaque · Chasse · Identité et IA · Santé du SIEM · Pilotage du SOC.

**Rapport Power BI** (7 pages, 24 visuels, 16 mesures) : Posture de sécurité · Incidents et risque · Attaquants et rejeu · Identité et agents IA · MITRE ATT&CK · Pilotage du SOC · Santé du SIEM.

**Aperçu local** sans Fabric : `make apercu` affiche les mêmes tuiles, avec le même KQL, dans le navigateur.

**Peut-on faire du Power BI avec l'essai Fabric ?** Oui : le rapport v1 a été publié et affiché dans l'essai le 17/12/2026. L'essai n'inclut ni Copilot, ni les agents de données ([Microsoft Learn](https://learn.microsoft.com/fabric/fundamentals/fabric-trial)).

## 7. Déploiement par notebook (essai Fabric)

1. Dans l'espace de travail : **Importer > Notebook > À partir de cet ordinateur** → `dist/nb_soc_deploy.ipynb`.
2. Ouvrir le notebook → **Tout exécuter**. Il crée ou met à jour l'Eventhouse, la base, le tableau de bord, le modèle et le rapport. Il peut être relancé sans risque.
3. Première fois seulement : modèle sémantique `SOC` → **Paramètres > Informations d'identification** → OAuth2 avec votre compte.
4. Importer et exécuter `dist/nb_soc_automation.ipynb` : il configure le pipeline `pl_soc_detections`, le planifie toutes les 5 minutes **pendant 1 heure**, puis injecte une force brute en direct.
5. **Alerte e-mail (Activator)** : base `kqldb_soc` → **Query with code** → exécuter la requête, puis **More > Add alert** :
   ```kusto
   Alerts
   | where ingestion_time() > ago(5m) and Severity in ("High", "Critical")
   | project AlertTime, Severity, RuleName, Entity, Evidence
   ```
   Fréquence 5 minutes, « Sur chaque événement », action **E-mail**, colonnes de contexte cochées.
6. Démo complète : `dist/nb_soc_attack.ipynb` (12 minutes).
7. Pannes de la plateforme : `dist/nb_soc_plateforme.ipynb` (environ 8 minutes), dans une base temporaire supprimée à la fin.

**Ce que fait `pl_soc_detections` à chaque passage :**

| Étape | Rôle | Si elle échoue |
|---|---|---|
| `Creneaux` | liste les créneaux perdus ou lus trop tôt | les détections passent, le passage finit en **échec** |
| `Rattrapage` | rejoue ces créneaux, 12 au plus | idem |
| `Detections` | lance les règles sur le créneau courant | pas de ligne au journal : le créneau sera rejoué |
| `Journal` | inscrit le passage dans `DetectionRuns` | idem |

> L'activité KQL d'un pipeline n'accepte que des **commandes** (elles commencent par un point). Pour lire des lignes, `Creneaux` passe donc par `.show version | … | union (…)`. Détails : [la panne réelle](CAS_DELICATS_FABRIC.md#la-panne-réelle--ce-que-17-tests-réussis-navaient-pas-vu).

> **Avant de relancer `nb_soc_deploy`, désactiver la règle Activator.** Le notebook rejoue 24 h de détections : toutes les alertes High et Critical sont écrites d'un coup, donc autant d'e-mails (plafond : 30 par heure et par destinataire).

> Le filtre porte sur `ingestion_time()` et non sur `AlertTime` : une alerte écrite quelques secondes après le passage d'Activator serait sinon perdue.

## 8. Déploiement par Git (CI/CD)

| Élément | Rôle |
|---|---|
| `kql/`, `dashboard/`, `powerbi/`, `deploy/` | sources |
| `fabric/` | mêmes éléments au **format Git de Fabric** (6 éléments), générés par `deploy/build_fabric_git.py` |
| `fabric/parameter.yml` | valeurs qui changent entre DEV et PROD, remplacées par fabric-cicd |
| `.github/workflows/ci.yml` | avant chaque fusion et chaque matin : 5 contrôles, sur un émulateur Kusto neuf |
| `.github/workflows/cd.yml` | après chaque fusion : contrôles, paquet signé, approbation, déploiement |

**Contrôles de la CI** : règles sur trois tirages différents (précision ≥ 95 %, rappel ≥ 80 %, aucune ligne perdue) ; 18 cas délicats du SIEM et 17 cas Fabric ; tuiles et modèle ; fichiers générés identiques à leur source ; aucune colonne renommée ou supprimée sans migration ; aucun secret, `parameter.yml` valide.

**Production, approbation et connexion Entra ID sans mot de passe** : voir [CICD.md](CICD.md). Le déploiement dans Fabric reste éteint tant que la variable `FABRIC_CD` ne vaut pas `actif`.

**Branches recommandées** : une branche par changement → pull request → CI verte → fusion → DEV → approbation → PROD. Ne jamais modifier une règle dans le portail de production.

## 9. Sécurité et confidentialité

- Moindre privilège : analystes en Lecteur ; rôles KQL `viewers` et `ingestors`.
- Aucun secret dans le code : jeton de session du notebook, OIDC pour la CI.
- Partage hors du SOC par `events_pseudonymized()` : comptes hachés, dernier octet des adresses effacé. Le hachage utilise une clé secrète (`PseudonymKey`) : sans elle, la liste du personnel suffirait à retrouver chacun. Cela reste une pseudonymisation, pas une anonymisation.
- Les textes venus de l'attaquant (nom d'utilisateur, URL, ligne de commande, prompt) sont toujours traités comme des données.

## 10. Coût et capacité

- Pipeline et alerte toutes les 5 minutes : la capacité reste active en continu. En essai, la planification s'arrête seule après 1 heure ; penser aussi à **arrêter la règle Activator** après une démo.
- Leviers : cache chaud court sur le brut, vue matérialisée pour l'historique, fenêtres courtes, rétention par table. Suivi avec l'application Capacity Metrics.
- L'essai dure 60 jours : tout est dans Git, donc rien n'est perdu à la fin.

## 11. Tests

```powershell
docker compose -f tests/docker-compose.yml up -d
```
```powershell
python tests/test_siem.py
```
```powershell
python tests/test_cas_delicats.py
```
```powershell
python tests/test_cas_fabric.py
```
```powershell
python tests/test_artifacts.py
```

**Derniers résultats** (24 h simulées, tirage 7) : 6 652 lignes brutes = 6 379 normalisées + 273 rejetées ; 21 règles sur 21 déclenchées ; 52 alertes regroupées en 19 incidents ; 18 cas délicats du SIEM sur 18 ; 17 cas Fabric sur 17. Les totaux varient un peu selon l'heure du test, car l'activité simulée suit les heures de bureau ; `tests/last_results.json` garde la dernière exécution.

**Dans l'essai Fabric** (données de la v1 conservées, plus 24 h de v2, le 25/12/2026) : 11 982 lignes brutes = 11 812 normalisées + 170 rejetées ; 94 alertes, dont 11 critiques ; 29 incidents. Première installation : 94 commandes KQL, 1 min 31 s. Deux relances ensuite : mêmes totaux, donc aucun doublon.
Ils prouvent la **logique** des règles, pas le taux de faux positifs sur un trafic réel. Avant une mise en production : faire tourner les règles sans notification quelques jours et régler les seuils.

## 12. Limites

- Données et flux de menaces simulés (à remplacer par exemple par abuse.ch ou MISP).
- Format PAN-OS réduit à 14 colonnes ; pas d'enrichissement ASN.
- Réponse limitée à la notification : pas d'isolement automatique d'un poste.
- Délais du SOC (MTTA, MTTR) simulés : ils montrent l'indicateur, pas une vraie équipe.

## 13. Recommandations

| Priorité | Action | Pourquoi |
|---|---|---|
| 1 | Brancher une vraie source par Eventstream | Passer de la simulation au réel |
| 2 | Activer le CD avec OIDC | Fermer la boucle Git → Fabric |
| 3 | Convertir quelques règles Sigma en KQL | Profiter des règles de la communauté |
| 4 | OneLake availability + Direct Lake pour l'historique long, sur une table sans données personnelles | Rapports sur un an sans charger l'Eventhouse ; la copie interdit l'effacement et la sécurité par ligne |
| 5 | Agent d'enquête branché sur `investigation_pack()`, en lecture seule | Tendance « agentic SOC », avec un humain qui décide |
