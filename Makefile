# SIEM sur Microsoft Fabric : commandes locales (émulateur Kusto) et démos.
# Le déploiement dans Fabric se fait avec le notebook dist/nb_soc_deploy.ipynb.

.PHONY: help emulateur donnees tests notebooks alertes qualite chronologie incidents risque mitre sante anomalies politiques garde-fous parsing rejets cti exceptions triage delais planification activator apercu cas-delicats cas-fabric plateforme derive kql as-code identite agents-ia retard innocent doublons format graphe dossier pilotage

help:
	@echo "Commandes :"
	@echo "  make emulateur - démarre l'émulateur Kusto (Docker)"
	@echo "  make donnees   - charge 24 h simulées et rejoue les règles"
	@echo "  make tests     - tuiles, modèle Power BI et notebook de déploiement"
	@echo "  make notebooks - régénère les notebooks à importer dans Fabric"
	@echo "  make alertes   - alertes par règle et technique MITRE"
	@echo "  make qualite   - précision des règles et couverture kill chain"
	@echo "  make chronologie - étapes de l'attaque simulée et règles déclenchées"
	@echo "  make incidents - alertes regroupées en incidents"
	@echo "  make risque    - score de risque par entité"
	@echo "  make mitre     - alertes par tactique MITRE ATT&CK"
	@echo "  make sante     - santé des sources de logs"
	@echo "  make anomalies - pics d'échecs de connexion sans seuil fixe"
	@echo "  make politiques - réglages d'ingestion et rétention de l'Eventhouse"
	@echo "  make garde-fous - rejoue le déploiement et vérifie les erreurs corrigées"
	@echo "  make parsing   - un log brut et sa version normalisée"
	@echo "  make rejets    - bilan bronze -> silver et logs rejetés"
	@echo "  make cti       - flux de threat intel et alertes R11"
	@echo "  make exceptions - effet d'une exception datée (Allowlist)"
	@echo "  make triage    - qualifier une alerte (AlertTriage)"
	@echo "  make delais    - délai de détection par gravité"
	@echo "  make planification - détections planifiées toutes les 5 min (rejouées)"
	@echo "  make activator - alertes qui déclenchent un e-mail Activator"
	@echo "  make identite - phishing par code d'appareil : le MFA ne suffit pas"
	@echo "  make agents-ia - agent IA détourné et injections de prompt"
	@echo "  make retard - une attaque livrée 45 min en retard"
	@echo "  make innocent - l'attaquant qui fait accuser quelqu'un d'autre"
	@echo "  make doublons - logs en double et pipeline relancé"
	@echo "  make format - format de log changé : rejets et rejeu"
	@echo "  make graphe - chemin d'attaque trouvé par un graphe KQL"
	@echo "  make dossier - dossier d'enquête en JSON pour l'analyste ou l'agent"
	@echo "  make pilotage - délais du SOC comparés aux objectifs"
	@echo "  make kql F=det_R14 - code KQL d'une règle, lu dans la base"
	@echo "  make as-code   - éléments Fabric versionnés, CI et CD"
	@echo "  make cas-delicats - 18 tests de ce qui casse un SIEM"
	@echo "  make cas-fabric - 17 pannes de Fabric provoquées puis réparées"
	@echo "  make plateforme - état de la plateforme, une ligne par contrôle"
	@echo "  make derive    - écarts entre Git et la base"
	@echo "  make apercu    - tableaux de bord dans le navigateur (local)"

emulateur:
	docker compose -f tests/docker-compose.yml up -d

donnees:
	python tests/test_siem.py

tests:
	python tests/test_artifacts.py

notebooks:
	python deploy/build_notebooks.py

alertes:
	@bash scripts/demo.sh alertes

qualite:
	@bash scripts/demo.sh qualite

chronologie:
	@bash scripts/demo.sh chronologie

incidents:
	@bash scripts/demo.sh incidents

risque:
	@bash scripts/demo.sh risque

mitre:
	@bash scripts/demo.sh mitre

sante:
	@bash scripts/demo.sh sante

anomalies:
	@bash scripts/demo.sh anomalies

politiques:
	@bash scripts/demo.sh politiques

parsing:
	@bash scripts/demo.sh parsing

rejets:
	@bash scripts/demo.sh rejets

cti:
	@bash scripts/demo.sh cti

exceptions:
	@bash scripts/demo.sh exceptions

triage:
	@bash scripts/demo.sh triage

delais:
	@bash scripts/demo.sh delais

garde-fous:
	@python3 scripts/garde_fous.py 2>/dev/null || python scripts/garde_fous.py

planification:
	@python3 scripts/planification.py planification 2>/dev/null || python scripts/planification.py planification

activator:
	@python3 scripts/planification.py activator 2>/dev/null || python scripts/planification.py activator

cas-delicats:
	@python3 tests/test_cas_delicats.py 2>/dev/null || python tests/test_cas_delicats.py

cas-fabric:
	@python3 tests/test_cas_fabric.py 2>/dev/null || python tests/test_cas_fabric.py

plateforme:
	@python3 deploy/platform_ops.py sante 2>/dev/null || python deploy/platform_ops.py sante

derive:
	@python3 deploy/platform_ops.py derive 2>/dev/null || python deploy/platform_ops.py derive

apercu:
	python apercu/serve.py

identite agents-ia retard innocent doublons format graphe dossier pilotage as-code:
	@python3 scripts/cas.py $@ 2>/dev/null || python scripts/cas.py $@

kql:
	@python3 scripts/cas.py kql $(F) 2>/dev/null || python scripts/cas.py kql $(F)
