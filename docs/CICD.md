# CI/CD de production

```
Pull request ─► CI : 5 contrôles + « Feu vert » ── rouge ─► fusion refusée par le ruleset
                                                └─ vert ──► fusion possible
Fusion dans main ─► CD : mêmes contrôles ─► paquet signé ─► approbation ─► rapport de qualité (GitHub Pages)
                                                          └► approbation ─► Fabric PROD (si FABRIC_CD = actif)
Chaque matin, 06:00 UTC ─► CI sur main, sans modification du code
```

## Ce qui bloque une mauvaise modification

| Situation | Ce qui la refuse |
|---|---|
| Une règle passe sous 95 % de précision ou 80 % de rappel | `tests/test_siem.py` |
| Une règle devient moins bonne que sur `main` (plus de 3 points), ou disparaît | `tests/garde_qualite.py` |
| Quelqu'un baisse le seuil dans la même pull request | `garde_qualite.py` compare aux mesures de `main`, pas à celles de la branche |
| Une colonne est supprimée sans migration | `deploy/schema_guard.py` |
| Un secret est écrit dans le code | recherche dans la CI, et protection de GitHub à l'envoi |
| Un envoi direct dans `main` | ruleset `protection-main` |

## Connexion à Fabric par fédération Entra ID

GitHub présente un jeton court, signé, qui dit « je suis ce dépôt, dans l'environnement PROD ». Entra ID le vérifie et donne un accès temporaire. Aucun mot de passe n'existe, donc aucun ne peut fuir ni expirer.

Identité fédérée à créer sur l'application Entra ID :

| Champ | Valeur |
|---|---|
| Émetteur | `https://token.actions.githubusercontent.com` |
| Audience | `api://AzureADTokenExchange` |
| Sujet | `repo:asmaaoufkir@44227949/siem-microsoft-fabric@1510746918:environment:PROD` |

Les dépôts créés après le 15/07/2026 ont leurs numéros dans le sujet : si quelqu'un reprend un jour le même nom de dépôt, il n'obtient pas l'accès. L'ancien format, sans numéros, est refusé ici.

Ensuite :
1. rôle **Contributeur** pour l'application, sur l'espace de production seulement ;
2. portail d'administration Fabric : « Service principals can use Fabric APIs », limité à un groupe qui contient l'application ;
3. variables GitHub (ce ne sont pas des secrets) : `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `FABRIC_WORKSPACE_ID`, puis `FABRIC_CD` = `actif`.

## Bonnes pratiques appliquées

- **Un paquet, construit une fois** : ce qui est déployé est ce qui a été testé.
- **Provenance signée** : le déploiement refuse un paquet qui ne vient pas de ce dépôt (`gh attestation verify`).
- **Actions épinglées par empreinte** : une version piratée d'une action ne s'installe pas toute seule. Dependabot propose les mises à jour après 7 jours.
- **Droits minimaux** : chaque tâche ne reçoit que les permissions dont elle a besoin.
- **Un déploiement à la fois**, jamais coupé au milieu.
- **Revenir en arrière** : annuler la pull request (`Revert`) ; la version précédente repasse par les mêmes contrôles.

## Limites

- Une seule personne travaille sur ce dépôt : elle approuve ses propres déploiements. En équipe, activer « Prevent self-review » et exiger une relecture.
- Les mesures viennent de données simulées.
