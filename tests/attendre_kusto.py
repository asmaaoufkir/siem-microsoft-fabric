"""
Attend que l'émulateur Kusto soit vraiment prêt.
Il répond à `.show version` environ 2 s avant d'accepter les politiques d'ingestion (« Streaming Ingestion not configured ») :
on teste donc la commande dont le déploiement a besoin, pas seulement le port.
"""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from kql_client import Kusto  # noqa: E402

admin, start = Kusto(os.environ.get("KUSTO_URL", "http://127.0.0.1:8089"), "NetDefaultDB"), time.time()
while True:
    try:
        admin.mgmt(".create-merge table pret (x: string)")
        admin.mgmt(".alter table pret policy streamingingestion disable")
        admin.mgmt(".drop table pret ifexists")
        break
    except Exception as e:            # connexion refusée, réponse coupée ou commande pas encore acceptée
        if time.time() - start > 120:
            raise SystemExit(f"Émulateur indisponible après 2 min : {str(e)[:400]}")
        time.sleep(1)
print(f"Émulateur prêt ({time.time() - start:.0f} s)")
