# Guide d'entretien : présenter ce projet

## 1. En 30 secondes

> J'ai reconstruit sur Microsoft Fabric le SIEM que j'avais fait avec Elastic. Six sources de logs arrivent brutes dans un Eventhouse, sont normalisées en KQL, et vingt et une règles tournent toutes les cinq minutes. Tout est du code : à chaque modification, la CI recrée une base, rejoue les attaques et mesure la précision. Les données sont simulées, et c'est voulu : je connais la vérité, donc je peux mesurer.

## 2. En 3 minutes : trois décisions à raconter

**1. Lire les logs par heure d'arrivée.** Un serveur coupé du réseau envoie ses logs 45 minutes plus tard. Une règle qui filtre sur l'heure de l'événement voit zéro échec ; filtrée sur l'heure d'arrivée, elle en voit quarante. Démo : `make retard`.

**2. Garder le brut et les rejets.** Le format Nginx change : les règles n'ont plus rien à lire, sans aucune erreur. Ici, les lignes refusées sont gardées, une règle prévient, on corrige le parser et on rejoue. Démo : `make format`.

**3. Provoquer les pannes de la plateforme.** Dans un SIEM, la panne dangereuse ressemble à une journée calme : zéro alerte. J'ai donc provoqué 17 pannes de Fabric (pipeline arrêté, update policy muette, sécurité par ligne trop large, table supprimée), et le système doit les voir et se réparer. Démo : `make cas-fabric`. Détail : [cas délicats de Fabric](CAS_DELICATS_FABRIC.md).

## 3. Démo de 5 minutes

| Minute | Action | Message |
|---|---|---|
| 0–1 | Real-Time Dashboard, page « SOC temps réel » | Ce que voit l'analyste |
| 1–2 | Page « Chaîne d'attaque » | Une histoire, pas une liste d'alertes |
| 2–3 | `make identite` | Le MFA est validé, le compte est volé quand même |
| 3–4 | GitHub : une exécution verte de la CI | Aucune règle ne part sans test |
| 4–5 | Power BI, page « Pilotage du SOC » | Ce que voit le responsable |

Sans réseau : `make apercu` affiche les mêmes tuiles en local.

## 4. Questions probables

### Architecture Fabric

| Question | Réponse courte |
|---|---|
| Pourquoi un Eventhouse et pas un Lakehouse ? | Recherche dans du texte récent, en secondes, en continu : c'est le rôle de Kusto. Le Lakehouse prend le relais pour l'historique long, par OneLake. |
| Pourquoi une update policy et pas Spark ? | Transactionnelle, exécutée à l'ingestion, versionnée avec la base, sans session à payer. |
| Sa limite ? | Une erreur bloque l'ingestion si elle est transactionnelle. D'où des parsers qui rejettent la ligne au lieu d'échouer. |
| Quel piège avez-vous rencontré ? | L'Eventhouse active le streaming par défaut ; une update policy qui lit une autre table est alors interdite. J'ai choisi des lots de 30 secondes. |
| Comment réduire le coût ? | Cache chaud court sur le brut, vue matérialisée, fenêtres courtes, rétention par table, Capacity Metrics. |
| Import, DirectQuery ou Direct Lake ? | DirectQuery ici, pour des alertes fraîches. Direct Lake pour l'historique. |
| Comment passer à 1 To par jour ? | Eventstream en entrée, ingestion par lots, partition et cache adaptés, règles sur des agrégats, tests de charge. **Je n'ai pas testé ce volume dans ce projet.** |

### Fiabilité

| Question | Réponse courte |
|---|---|
| Logs en retard ? | Fenêtres sur l'heure d'arrivée, une journée de tolérance. |
| Doublons ? | Empreinte de l'événement, comptage des identifiants uniques. |
| Pipeline relancé ? | Étiquette `ingest-by` : le même créneau n'est écrit qu'une fois. Validé dans Fabric. |
| Pipeline arrêté 3 heures ? | Journal des passages : le pipeline trouve les créneaux perdus et les rejoue, 12 par passage. Prouvé dans Fabric : 12 créneaux, 6 alertes retrouvées. |
| Un pipeline vert prouve-t-il que tout va bien ? | Non. Une erreur contournée ne se voit pas : j'ai eu un rattrapage en échec sous un « Completed ». J'ajoute une activité `Fail`. |
| Update policy en échec ? | Bronze = silver + rejets, vérifié par source et par heure. L'écart se répare une seule fois. |
| Table supprimée ? | `.undo drop table` dans Fabric ; sinon reconstruction depuis bronze, à l'identique. |
| Capacité dépassée ? | Fabric limite les requêtes, puis suspend l'ingestion. Je n'ai pas provoqué ce cas, j'ai testé son effet : l'arrêt des détections. |
| Qui surveille le SIEM ? | R20 pour une source muette ; la page Santé pour le reste. Une panne totale doit être surveillée de l'extérieur. |

### Sécurité

| Question | Réponse courte |
|---|---|
| Quelles attaques récentes couvrez-vous ? | Phishing par code d'appareil, jeton volé, bombardement MFA, consentement OAuth, injection de prompt, agent IA détourné. |
| Le MFA ne suffit pas ? | Avec le code d'appareil, la victime valide elle-même. Il faut le contexte : protocole, pays, session. |
| Comment évitez-vous les faux positifs ? | Références par compte et par agent, exceptions datées, seuils testés sur trois tirages. |
| Un attaquant peut-il tromper le SIEM ? | Il choisit une partie du texte des logs. Parser ancré à la fin de ligne, et textes hostiles signalés dans le dossier d'enquête. |

### DevOps et données

| Question | Réponse courte |
|---|---|
| Comment déployez-vous ? | Notebook autonome en essai ; format Git de Fabric et fabric-cicd pour DEV et PROD. **Le CD est écrit, il attend une identité Entra pour tourner.** |
| Comment testez-vous du KQL ? | Émulateur Kusto dans Docker : base neuve, attaques rejouées, précision et rappel mesurés. |
| Pourquoi pas Sentinel ? | C'est le bon choix pour un SIEM prêt à l'emploi. Mon but était de montrer l'ingénierie des données derrière ; le KQL se transpose. |
| Données personnelles ? | Accès limité, durées écrites, export pseudonymisé avec clé secrète, effacement dans toutes les couches. |
| Changement de schéma ? | Un garde-fou refuse dans la pull request une colonne renommée ou supprimée ; sinon, migration jouée une seule fois. |
| OneLake availability, toujours ? | Non : tant qu'elle est active, pas d'effacement de lignes ni de sécurité par ligne. Je l'ai vérifié dans Fabric. |

## 5. Ce qu'il faut dire honnêtement

- Les données sont **simulées** ; les chiffres de précision ne valent pas pour un vrai trafic.
- Je n'ai pas testé de gros volumes sur ce projet.
- Les délais des analystes sont simulés.
- J'ai utilisé un assistant IA pour accélérer l'écriture ; les choix, les tests et les limites, je sais les expliquer.

Une limite annoncée avant la question inspire plus confiance qu'une limite découverte.

## 6. Adapter au poste

| Poste | Insister sur |
|---|---|
| Data Engineer Fabric | Eventhouse, update policy, idempotence, CI/CD, coût |
| Data Engineer Azure | Event Hubs / Eventstream, OIDC, DirectQuery ou Direct Lake |
| SOC / Detection Engineer | Les 21 règles, le rappel mesuré, les playbooks |
| Architecte | Choix écartés, limites, passage à l'échelle |
| Consultant BI | Modèle sémantique, mesures, pilotage du SOC |

## 7. Pour la DP-700

| Thème | Où dans le projet |
|---|---|
| Eventhouse, KQL, fonctions | `kql/` |
| Update policy, vue matérialisée | `03_parsers.kql`, `05_gold.kql` |
| Eventstream ou lots : que choisir | documentation, section 3 |
| Orchestration, planification, idempotence, reprise | `fabric_automation.py`, `08_platform.kql` |
| Activator | documentation, section 7 |
| Git, pipelines de déploiement, fabric-cicd | `fabric/`, `.github/workflows/` |
| Sécurité et gouvernance | documentation, section 9 |
| Surveillance et optimisation | page Santé, Capacity Metrics |
