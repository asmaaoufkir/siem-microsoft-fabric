# SIEM sur Microsoft Fabric : commandes locales (émulateur Kusto) et démos.
# Le déploiement dans Fabric se fait avec le notebook dist/nb_soc_deploy.ipynb.

.PHONY: help emulateur donnees tests notebooks alertes qualite chronologie incidents risque mitre sante anomalies politiques garde-fous parsing rejets cti exceptions triage delais planification activator

help:
	@echo "Commandes :"
	@echo "  make emulateur - démarre l'émulateur Kusto (Docker)"
	@echo "  make donnees   - charge 24 h simulées et rejoue les règles"
	@echo "  make tests     - contrôle des tableaux de bord et du notebook"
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
