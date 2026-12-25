# Journal du déploiement réel dans Fabric : erreurs et solutions

Sert de fil conducteur pour la vidéo. Heures locales ; l'enregistrement
`deploiement_fabric_brut.mkv` a démarré à **18:55:52** (minute vidéo = heure - 18:55:52, environ 34 min utiles).
Partie 2 `deploiement_fabric_brut_partie2.mkv` : de **19:30:41** à **19:49** (18 min).
Copies MP4 prêtes au montage : `deploiement_fabric_brut.mp4`, `deploiement_fabric_brut_partie2.mp4`.

| # | Heure (≈) | Étape | Erreur vue à l'écran | Cause | Solution | Vérification |
|---|-----------|-------|----------------------|-------|----------|--------------|
| 1 | 19:02 | Cellule 3 du notebook `nb_soc_deploy` (création de la base KQL) | `POST /workspaces/.../items -> 400` `InvalidPayloadSize` : *This item type doesn't support definition parts with empty payload* | Le code envoyait la définition de la KQL Database avec une partie `DatabaseSchema.kql` **vide** ; l'API Fabric refuse toute partie vide. L'Eventhouse `eh_soc`, elle, était déjà créée. | Créer la base avec `creationPayload` (`databaseType`, `parentEventhouseItemId`), la méthode documentée, puis poser le schéma par les scripts KQL. Le code ignore désormais toute partie vide, et le test local refuse une partie vide (il aurait attrapé l'erreur avant Fabric). | Test local `tests/test_artifacts.py` : OK, 5 éléments. Notebook régénéré, ré-importé, relancé (voir ligne suivante). |
| 2 | 19:18 | Cellule 3, script `03_parsers.kql` (update policy bronze → silver). L'Eventhouse est réutilisée, la base `kqldb_soc` est créée, `01_tables` et `02_reference` passent. | `Kusto 400 BadRequest` `InvalidPolicyOperationException` : *Referencing additional tables from update policy is not allowed when streaming ingestion is enabled on the source table. Disable streaming ingestion on the following table: 'bronze_raw'* | Un Eventhouse active l'ingestion **streaming** par défaut. En streaming, une update policy ne peut pas lire une autre table ; or le parser enrichit chaque événement avec la table `MitreTechniques` (lookup). L'émulateur local n'a pas le streaming activé : il ne pouvait pas montrer ce cas. | Dans `01_tables.kql` : `.alter table bronze_raw policy streamingingestion disable` puis une politique de lots courte (`ingestionbatching` 30 s, 500 éléments) pour garder une détection à la minute. Choix assumé : garder l'enrichissement MITRE à l'ingestion plutôt que dupliquer la table de référence dans le code. | Test local relancé, notebook régénéré et ré-importé (voir ligne suivante). |
| ✅ | 19:26 | Relance du notebook corrigé (`nb_soc_deploy(1)`) | Aucune : les 5 scripts KQL passent, 5 145 lignes brutes, 5 105 événements, 40 rejets, 31 alertes (mêmes chiffres qu'en local), tableau de bord, modèle et rapport créés. | — | — | Sortie du notebook à l'écran. |
| 3 | 19:27 | Ouverture du Real-Time Dashboard « SOC temps reel » | Message *Detected empty string in "clusterUri" property* puis toutes les tuiles bloquées sur « Loading… » | La source de données du tableau de bord était générée avec `clusterUri` vide ; Fabric ne la déduit pas de l'identifiant de la base. | Le générateur met un marqueur `__CLUSTER_URI__`, remplacé au déploiement par l'URI de l'Eventhouse. Le test local refuse désormais un `clusterUri` vide. | ✅ Après relance du notebook corrigé (19:47) : les 3 pages s'affichent avec les données (5 054 événements, 31 alertes, 4 critiques, 16 IP externes hostiles, carte des attaques, anomalies d'authentification, incidents, santé des sources). Le test local de ce correctif n'a pas pu tourner (Docker s'est arrêté). |
| 4 | 19:28 | Ouverture du rapport Power BI « SOC » | Les 4 pages s'affichent mais chaque visuel indique une exception ; bandeau *Impossible d'accéder à la source de données Extension, car les informations d'identification sont manquantes* | Normal pour un modèle DirectQuery créé par API : Power BI n'enregistre aucun identifiant pour la source Azure Data Explorer (Kusto). Ce n'est pas un défaut du code. | Paramètres du modèle sémantique → Informations d'identification de la source de données → Modifier → OAuth2 → se connecter (étape faite par la propriétaire du compte, une seule fois). En production : connexion cloud partagée ou identité de workspace. | Rapport rechargé (voir ligne suivante). |
| ✅ | 19:45 | Rapport Power BI après saisie des identifiants OAuth2 | Aucune : les 4 pages affichent les données réelles (5K événements, 31 alertes, 4 critiques, 8 incidents, délai moyen de détection 10,3 min ; précision 100 % par règle ; kill chain couverte, C2 à 77 %). | — | — | Captures à l'écran, pages Posture, Incidents, MITRE, Santé. |
| 5 | 19:42 | Ouverture du notebook ré-importé dans le navigateur intégré | Zone d'édition entièrement grise, même après rechargement et nouvel onglet | Fenêtre d'affichage trop étroite : à cette largeur, Fabric affiche un fond gris au lieu de l'éditeur (le tableau de bord a fait pareil). Pas une erreur du projet. | Élargir la fenêtre (le tableau de bord s'est affiché dès la largeur portée à 1400 px), ou ouvrir dans un navigateur classique : la relance a été faite ainsi. | ✅ |

## Leçon pour la vidéo
Un émulateur et une fausse API valident la logique, pas les règles exactes du service réel :
le premier déploiement réel sert aussi de test. On corrige, on ajoute le cas au test, on relance :
le notebook est idempotent (il réutilise l'Eventhouse déjà créée).

## Attaque en direct (17/12/2026)

| Heure | Étape | Ce qui s'est passé | Solution |
|---|---|---|---|
| 20:48–21:18 | 1er tournage | Enregistrement lancé, mais l'attaque n'a jamais atteint l'Eventhouse : aucune nouvelle alerte (dernière à 16:24), notebook sans sortie. Vidéo inutilisable (`attaque_direct_brut.mkv`, sans Fabric). | Vérifier dans le tableau de bord qu'une nouvelle alerte apparaît avant de clore le tournage. |
| 22:22–22:35 | 2e tournage | `nb_soc_attack` lancé depuis le navigateur intégré : 12 min 14 s, 110 événements injectés, 1re alerte à 22:26:53 (4 min), 8 alertes au total. Tableau de bord : 29 → 37 alertes, critiques 4 → 6 ; incident ws-hr-03 : 8 → 15 alertes. | ✅ `attaque_direct_v2.mkv` + captures dans la série vidéo. |

## Détections planifiées et alerte Activator, dans Fabric (nuit du 24 au 25/12/2026)

`nb_soc_automation` lancé depuis le navigateur intégré : pipeline `pl_soc_detections` configuré par l'API, planifié toutes les 5 minutes pendant 1 heure, puis force brute SSH en direct. Le notebook n'exécute **pas** les détections lui-même : seul le pipeline peut trouver l'attaque.

| Heure du journal | Ce qui s'est passé |
|---|---|
| :48 | 1er passage du pipeline : 8 événements reçus, sous le seuil de 20, aucune alerte |
| :53 | 2e passage : **R01 Medium** (force brute) |
| :56 | L'attaquant réussit sa connexion |
| :58 | 3e passage : **R02 High** (succès après échecs), R01 n'est pas répétée |
| 01:01:39 | **Activator se déclenche** (1 activation) pour l'alerte High |
| 01:03 | 4e passage : aucune nouvelle alerte, donc pas de doublon. Les 4 exécutions sont « Scheduled / Completed ». La planification s'arrête seule à 01:48 : 13 passages, 13 réussis |

| # | Problème | Cause | Solution |
|---|---|---|---|
| 6 | Deux fenêtres de l'éditeur de pipeline se figent (choix de la base, aperçu JSON), rien n'est enregistré | Interface Fabric dans le navigateur intégré | Pipeline défini **par le code**, avec l'API : plus fiable, et versionnable |
| 7 | Relancer le pipeline sur un même créneau pourrait écrire deux fois | L'écriture `.set-or-append` ajoute toujours | Étiquette `ingest-by:<créneau>` + `ingestIfNotExists` |
| 8 | L'alerte e-mail peut rater une alerte écrite juste après le passage d'Activator | Filtre sur `AlertTime`, l'heure du créneau | Filtre sur `ingestion_time()` : même leçon que pour les logs en retard |
| 9 | Bouton « Add alert » grisé | La requête doit avoir été exécutée d'abord | Exécuter, puis créer l'alerte |
| 10 | Action proposée par défaut : message Teams | Réglage d'usine d'Activator | Choisir **E-mail** |
| 11 | Captures entièrement grises dans le navigateur intégré | Taille d'écran simulée pendant que le panneau est masqué | Revenir à la taille normale du panneau |

## Développement de la version 2 (sur l'émulateur et la CI)

| # | Problème | Solution |
|---|---|---|
| 12 | La CI échoue avec une erreur 429 : trop de commandes à la suite sur l'émulateur | Nouvel essai avec attente croissante dans `kql_client.py` |
| 13 | Passer de v1 à v2 sur une base remplie : les colonnes ajoutées bloquent les écritures | `extend_schema=true`, et un test de mise à jour |
| 14 | L'attaquant devient « habituel » après sa première connexion | Adresses en alerte exclues de la référence, sauf faux positif confirmé |
| 15 | R13 accuse une victime qui travaille pendant qu'on bombarde son MFA | Exiger le même pays pour les refus et la connexion acceptée |
| 16 | Un balayage web passe inaperçu | Nouvelle règle R21 |
| 17 | Le graphe perd des étapes si le même poste est attaqué deux fois | Rattacher chaque étape à la dernière entrée |
| 18 | `make retard` affichait 42 échecs au lieu de 40 : 2 lignes livrées en double | Dédoublonner dans la démo aussi |
| 19 | Docker Desktop refuse de démarrer (fichier resté d'une session) | `scripts/reparer_docker.ps1` |
| 20 | 2 secondes d'attente à chaque requête sous Windows | `127.0.0.1` au lieu de `localhost` (essai IPv6 d'abord) |

## Installation de la version 2 dans Fabric (25/12/2026)

Prise vidéo : `fabric_v2_pages.mp4` (3 min 52, zone du navigateur seulement).

| # | Problème | Cause | Solution |
|---|---|---|---|
| 21 | Impossible d'importer les notebooks | Le panneau d'import attend un fichier choisi à la main | Construire la v2 **dans** le notebook présent, puis API officielle `updateDefinition` ; contrôle par empreinte SHA-256 |
| 22 | Erreur HTTP 430 au lancement | L'essai n'a accepté qu'une session Spark à la fois | Fermer l'autre session depuis « Surveillance » |
| 23 | L'historique de 24 h n'est pas rejoué | Le test regardait « y a-t-il des logs récents ? » : la v1 en avait | Regarder s'il manque **une source** |
| 24 | Deux alertes R12 avec le même `AlertId` | Un compte vu depuis deux nouveaux pays dans la même fenêtre | Une alerte par compte, et un test d'unicité |
| 25 | Le tableau de bord ne s'ouvre pas : « must be equal to one of the allowed values » | Palette « red » refusée pour une carte de chaleur | Palette « orange » ; le générateur refuse toute autre valeur |
| 26 | Lignes noires illisibles | Fabric colore seul les lignes contenant « High » ou « Critical ». Première hypothèse fausse : le nom de la colonne | Écrire les gravités en français |
| 27 | « Some category labels are hidden » | 21 règles dans un petit graphique | Les 10 plus lentes seulement |

## Les pannes de Fabric, provoquées dans l'essai (25/12/2026)

Explications : [docs/CAS_DELICATS_FABRIC.md](../docs/CAS_DELICATS_FABRIC.md).

| # | Problème | Cause | Solution |
|---|---|---|---|
| 28 | `.undo drop table` : aucune suppression trouvée | Dans Fabric, le journal porte l'**identifiant interne** de la base, pas son nom | `database_names()` cherche les deux |
| 29 | La table restaurée contient d'**anciennes** données, sans erreur | Le journal a 26 s de retard : la suppression visible était la précédente | Donner l'heure de la disparition, attendre le journal, refuser dans le doute |
| 30 | Le rapport de coût est vide dans Fabric, correct en local | Même cause que la 28, dans `.show queries` | Même correction ; cas repassé en 18 s |
| 31 | Des lignes perdues alors que le service répond 200 | L'échec est dans l'indicateur `HasErrors` de la réponse | Le client lève une erreur |
| 32 | `.purge` et `.create database` refusés | Fonctions non ouvertes dans l'essai Fabric | Effacement logique annoncé comme tel ; base créée par l'API |
| 33 | Mise à jour lancée trop tôt sur la vraie base | Clic sur la mauvaise cellule du notebook | Contrôle des totaux et de la dérive ; notebook et base à part pour les essais |
| 34 | Après une coupure, aucun créneau n'est rejoué : « Admin commands must have a dot » | L'activité KQL d'un pipeline refuse les requêtes ; le test local les acceptait | Une commande suivie de « \| union (requête) » ; test aussi strict que Fabric |
| 35 | Le pipeline est vert alors qu'une étape échoue | Les étapes suivantes contournent l'erreur, et seules les dernières comptent | Une activité `Fail` sur chaque étape contournée |
| 36 | Un test passe ou échoue selon le moment (vert le matin, rouge le soir, même code) | L'historique des requêtes est publié par paquets, environ une fois par minute (mesuré : de 6 à 54 s) ; le test n'attendait que 60 s | Attente jusqu'à 150 s, arrêtée dès que les lignes sont là |
| 37 | Les tests GitHub échouent au hasard avec une erreur 429, malgré les nouveaux essais | La petite machine n'accepte qu'une ingestion à la fois et quatre tests se la partagent : le client renonçait après 7 essais, et celui qui attend le plus longtemps perd toujours sa place | Attente plafonnée, et abandon après un délai (3 minutes) au lieu d'un nombre d'essais. Mesuré avec 10 clients : 0 écriture perdue sur 50, contre 5 avant |
