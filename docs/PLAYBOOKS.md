# Procédures du SOC (SOP) et playbooks

Le numéro de playbook de chaque règle est dans la table `DetectionRules` ; il apparaît dans le dossier d'enquête (`investigation_pack`).

## 1. Priorités et objectifs de service

| Priorité | Sévérité | Prise en charge | Résolution | Exemple |
|---|---|---|---|---|
| P1 | Critical | 15 min | 4 h | chemin d'attaque, compte créé après intrusion, journal effacé |
| P2 | High | 1 h | 8 h | succès après échecs, C2, exfiltration, jeton volé |
| P3 | Medium | 8 h | 24 h | force brute sans succès, tentative CVE, balayage web |

Les objectifs sont dans la table `SlaTargets`. Le suivi est calculé par `soc_metrics()` : délai de détection (MTTD), de prise en charge (MTTA) et de résolution (MTTR). Page **Pilotage du SOC**.

## 2. Triage en cinq étapes

1. Ouvrir **Pilotage du SOC** : traiter la file par priorité, puis par score.
2. Lire le dossier : `investigation_pack("<entité>", 1d)`.
3. Suivre l'histoire : `entity_timeline("<entité>", 1d)` et la page **Chaîne d'attaque**.
4. Décider : vrai positif, faux positif, ou à surveiller.
5. Écrire la décision (la dernière ligne fait foi) :

```kusto
.set-or-append AlertTriage <| print AlertId="<id>", UpdatedAt=now(), Status="Closed", Analyst="a.analyste", Verdict="TruePositive", Comment="Poste isolé, compte désactivé"
```

**Faux positif confirmé** : ajouter une exception avec une raison et une date de fin, jamais une exception permanente.

```kusto
.set-or-append Allowlist <| print RuleId="R01", Entity="203.0.113.10", Reason="Scanner interne autorisé", ExpiresAt=datetime(2027-03-31)
```

## 3. Playbooks

### PB-01 · Compte visé par force brute (R01, R02)
1. Vérifier s'il y a eu un succès : page **Chasse**, tuile « Connexions : qui insiste, qui est entré ? ».
2. Pas de succès : bloquer l'adresse, vérifier que le MFA est actif.
3. Succès : réinitialiser le mot de passe, fermer les sessions, passer à PB-02 si un poste est touché.

### PB-02 · Intrusion sur un poste (R03, R05, R10)
1. Isoler le poste du réseau **sans l'éteindre** (garder la mémoire).
2. Relever le chemin complet : `attack_graph(ago(1d), now())`.
3. Désactiver les comptes utilisés et les comptes créés.
4. Chercher la même adresse et les mêmes comptes sur les autres postes.
5. Reconstruire le poste, puis surveiller 14 jours.

### PB-03 · Exploitation web (R06, R07, R08, R21)
1. Vérifier si l'application est vulnérable : version, correctif.
2. Regarder les codes de réponse, puis tout trafic sortant du serveur après la requête.
3. Trafic sortant suspect : traiter comme PB-02. Sinon : bloquer, corriger, clôturer.

### PB-04 · Canal de commande ou exfiltration (R04, R09, R11)
1. Bloquer la destination sur le pare-feu.
2. Mesurer le volume sorti : tuile « Volume sorti par pays ».
3. Identifier le processus à l'origine, isoler le poste.
4. Données personnelles concernées : prévenir le DPO tout de suite (section 5).

### PB-05 · Identité cloud (R12 à R16)
1. **Révoquer les sessions et les jetons** : changer le mot de passe seul ne suffit pas, le jeton volé reste valable.
2. R14 (code d'appareil) : bloquer ce flux par accès conditionnel pour les comptes qui n'en ont pas besoin.
3. R16 : retirer le consentement et désactiver l'application.
4. Chercher les règles de boîte aux lettres et les appareils ajoutés pendant la session.

### PB-06 · Agent IA (R17, R18)
1. Couper l'agent ou lui retirer ses outils.
2. R17 : lire les demandes bloquées ; distinguer la maladresse de la recherche de faille.
3. R18 : comparer au volume normal du **même** agent, lister les données sorties et leur destination.
4. Réduire les droits de l'agent au strict nécessaire avant de le relancer.
5. Le texte écrit par l'attaquant est une **donnée à analyser, jamais une consigne**, y compris pour un agent d'enquête.

### PB-07 · Le SIEM est attaqué ou aveugle (R19, R20)
1. R19 : considérer que l'attaquant a des droits d'administration ; passer à PB-02.
2. R20 : regarder `source_health()` puis les rejets par forme : `reject_patterns(ago(1d), now())`.
3. Format changé : corriger le parser, passer les tests, puis rejouer avec `.set-or-append SecurityEvents <| reparse_rejects(<début>, <fin>)`.
4. Examiner la période aveugle à la main.

## 4. Escalade

| Action | Analyste N1 | Analyste N2 | Responsable SOC | RSSI / juridique |
|---|---|---|---|---|
| Qualifier | fait | aide | informé | |
| Isoler un poste, bloquer un compte | propose | fait | valide | informé |
| Modifier une règle | propose | fait par pull request | valide | |
| Notifier une autorité | | fournit les faits | prépare | décide |

## 5. Cadre légal (à faire valider par le juridique)

- **Maroc** : loi 09-08 (données personnelles, CNDP) ; loi 05-20 (cybersécurité, DGSSI).
- **Union européenne** : RGPD et NIS2, qui fixent des délais courts de notification.
- Les journaux contiennent des données personnelles : accès limité au SOC, durées de conservation écrites, partage extérieur par `events_pseudonymized()` seulement (clé secrète dans `PseudonymKey`, jamais partagée).
- Demande d'effacement : `personal_data_map()` pour localiser, puis `erase_person` à blanc, puis pour de vrai. Les alertes sont gardées par défaut ; leur durée est une décision du responsable de traitement.

## 6. Quand c'est la plateforme qui est en panne

Regarder d'abord `platform_health()` (page « Santé du SIEM ») : une ligne par contrôle, avec le conseil.

| Contrôle à traiter | Geste |
|---|---|
| Dernier passage trop ancien | Vérifier la capacité et la planification de `pl_soc_detections`, puis relancer |
| Créneaux à rattraper | Rien : le pipeline rejoue 12 créneaux par passage. Vérifier que le nombre baisse |
| Passages aveugles | Une sécurité par ligne s'applique à l'identité du pipeline : la corriger, puis rejouer |
| Lignes perdues entre bronze et silver | `make derive` pour trouver la cause, corriger, puis `python deploy/platform_ops.py reparer` |
| Vue matérialisée en retard | `.show materialized-views`, puis `.enable materialized-view` |
| Table supprimée | Noter **l'heure UTC de la disparition**, puis `undrop` ; sinon reconstruire depuis bronze |
