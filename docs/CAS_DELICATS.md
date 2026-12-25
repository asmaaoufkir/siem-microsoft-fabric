# Les 18 cas délicats d'un SIEM, et comment ils sont traités ici

Une règle qui détecte une attaque dans des données propres ne prouve pas grand-chose.
Ce document liste ce qui casse un SIEM en production. Pour ce qui casse la **plateforme** (capacité, pipeline, update policy,
droits), voir [les 17 cas délicats de Fabric](CAS_DELICATS_FABRIC.md). Chaque cas a un test automatique dans
[`tests/test_cas_delicats.py`](../tests/test_cas_delicats.py), rejoué dans sa propre base à chaque modification.

```powershell
make cas-delicats
```

## Temps et livraison des logs

| # | Problème | Traitement | Où |
|---|---|---|---|
| 1 | **Logs livrés 45 min en retard.** Une règle qui filtre sur l'heure de l'événement ne les voit jamais. | Les règles lisent par **heure d'arrivée** (`CollectedAt`) avec une journée de tolérance ; l'heure de l'événement sert à raconter l'histoire. | `arrived()` |
| 2 | **Doublons du collecteur** (livraison « au moins une fois »). 12 échecs livrés deux fois deviennent 24, au-dessus du seuil de 20. | `EventId` = empreinte SHA-256 de l'événement ; on compte les identifiants uniques. | `dedup()`, `count_distinct(EventId)` |
| 3 | **Pipeline relancé** sur le même créneau. | Étiquette `ingest-by:<créneau>` et `ingestIfNotExists` : la deuxième écriture est ignorée. | `run_detections`, pipeline `pl_soc_detections` |
| 6 | **Horloge en avance de 3 h.** L'événement « du futur » sort des fenêtres. | L'heure est ramenée à l'heure de collecte et l'écart est gardé dans l'événement. | `normalize_lines()` |

## Contenu hostile ou illisible

| # | Problème | Traitement | Où |
|---|---|---|---|
| 4 | **Injection dans le nom d'utilisateur SSH** : `root from 8.8.8.8 port 22`. Un parser naïf accuse Google. | Motif gourmand : la vraie adresse est après le **dernier** `from`. | `parse_sshd()` |
| 5 | **Attaquant en IPv6**, ou IPv4 écrite `::ffff:…`. | Nettoyage de l'adresse, test « adresse publique » valable pour les deux familles. | `clean_ip()`, `is_public_ip()` |
| 7 | **Le format Nginx change** (un champ de plus). Les règles n'ont plus rien à lire, sans aucune erreur visible. | Les lignes refusées sont gardées et regroupées par forme ; R20 alerte ; après correction du parser, on les rejoue **une seule fois**. | `parse_errors`, `reject_patterns()`, `reparse_rejects()` |
| 8 | **JSON tronqué, source inconnue.** | Mis de côté ; l'ingestion des autres lignes continue. | `parse_failures()` |
| 9 | **Log4Shell camouflé** : `${lower:j}`, `${::-j}`, encodage URL. | Requête décodée et désobfusquée avant la recherche du motif. | `web_requests_decoded()` |

## Faux positifs et contournements

| # | Problème | Traitement | Où |
|---|---|---|---|
| 10 | **Premier jour, aucun historique** : tout pays paraît « nouveau ». | Comparaison aux pays de toute l'organisation ; sans aucun historique, la règle se tait. | `det_R14()` |
| 11 | **Bombardement MFA refusé** pendant que la victime travaille chez elle. | La connexion acceptée doit venir du **même pays** que les refus. | `det_R13()` |
| 12 | **Wi-Fi puis 4G** : deux adresses, une seule session. | On compare les pays, pas les adresses. | `det_R15()` |
| 13 | **Toutes les sources muettes en même temps.** | C'est la collecte qui est en panne : pas de rafale d'alertes ; la page Santé le montre. | `det_R20()`, `source_health()` |
| 14 | **Référence empoisonnée** : après l'attaque, le pays de l'attaquant devient « habituel ». | Les adresses déjà en alerte sont exclues de la référence, sauf faux positif confirmé par un analyste (vrai voyage). | `known_countries()` |
| 15 | **Un compte déjà signalé** pour autre chose cache la seconde attaque. | Seules les règles où l'adresse est celle de l'**attaquant** comptent ; celle d'un employé signalé par R17 reste dans son historique. | `known_countries()` |
| 16 | **Exception oubliée** qui fait taire une règle pour toujours. | Chaque exception a une raison et une date de fin. | table `Allowlist` |

## Enquête et exploitation

| # | Problème | Traitement | Où |
|---|---|---|---|
| 17 | **Même poste attaqué deux fois** : les étapes des deux intrusions se mélangent. | Chaque étape est rattachée à la dernière entrée qui la précède. | `attack_edges()`, `attack_graph()` |
| 18 | **Mise à jour du SIEM sur une base remplie.** | Scripts rejouables, colonnes ajoutées sans perte (`extend_schema`), anciennes alertes conservées. | `kql/*.kql` |

## Pièges propres à Fabric et à Kusto

| Piège | Ce que j'ai fait | Source |
|---|---|---|
| Une update policy ne peut pas lire une autre table si la source est en **streaming**, activé par défaut dans un Eventhouse | Streaming désactivé sur `bronze_raw`, lots de 30 s | [Update policy](https://learn.microsoft.com/kusto/management/update-policy) |
| Une vue matérialisée n'accepte pas toutes les fonctions et se lit parfois avant d'être à jour | Agrégat simple, lecture par la vue et non par `materialized_view()` | [Limites](https://learn.microsoft.com/kusto/management/materialized-views/materialized-views-limitations) |
| La sécurité au niveau des lignes (RLS) est incompatible avec certaines update policies et vues | Partage hors du SOC par une fonction pseudonymisée avec une clé secrète, `events_pseudonymized()` | [RLS](https://learn.microsoft.com/kusto/management/row-level-security-policy) |
| Le retard d'ingestion fait rater des alertes aux règles planifiées | Fenêtre calculée sur l'arrivée, comme le recommande Microsoft pour Sentinel | [Ingestion delay](https://learn.microsoft.com/azure/sentinel/ingestion-delay) |
| L'API Fabric refuse une partie de définition vide | Base créée avec `creationPayload` | [Journal des erreurs](../videos/journal_erreurs_et_solutions.md) |
| Kusto refuse une commande (429) quand plusieurs clients écrivent en même temps | Nouvel essai avec une attente croissante mais **plafonnée**, pendant 3 minutes au plus. Mesuré avec 10 clients et une seule place d'ingestion : 0 écriture perdue sur 50, contre 5 quand le client renonçait après 7 essais | `deploy/kql_client.py` |
| Activator lit toutes les 5 minutes : un filtre sur l'heure de l'alerte peut rater celle qui vient d'être écrite | Filtre sur `ingestion_time()` | [Limites d'Activator](https://learn.microsoft.com/fabric/real-time-intelligence/data-activator/activator-limitations) |

## Ce qui n'est pas couvert

- Un attaquant très lent (quelques échecs par jour) passe sous les seuils de R01 ; `auth_failure_anomalies()` aide, sans garantie.
- R15 ne voit pas un jeton rejoué depuis le **même** pays.
- Une panne de collecte totale est visible sur la page Santé mais ne déclenche pas d'alerte : elle doit être surveillée de l'extérieur.
- Les seuils ont été réglés sur des données simulées ; ils sont à recaler sur un vrai trafic.
