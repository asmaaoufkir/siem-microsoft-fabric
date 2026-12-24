"""
Contrôle des livrables sur l'émulateur (après test_siem.py) :
  1. chaque requête du Real-Time Dashboard et du modèle Power BI s'exécute ;
  2. les colonnes du modèle existent et ont le bon type ;
  3. le notebook de déploiement s'exécute de bout en bout avec une API Fabric SIMULÉE
     (le KQL part vers l'émulateur ; la création des éléments Fabric n'est PAS vérifiée ici).
"""

from __future__ import annotations

import base64
import io
import json
import sys
import types
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator"), str(ROOT / "powerbi"), str(ROOT / "dashboard")]

from kql_client import Kusto          # noqa: E402
import build_powerbi                  # noqa: E402
import build_dashboard                # noqa: E402

URI = "http://localhost:8089"
KUSTO_TYPES = {"string": {"String"}, "int64": {"Int32", "Int64"}, "double": {"Double"}, "dateTime": {"DateTime"}}


def check_queries(k: Kusto) -> int:
    errors = 0
    for _, title, *_rest, text, _opt in build_dashboard.TILES:
        try:
            n = len(k.query("let _startTime = ago(24h);\nlet _endTime = now();\n" + text))
            print(f"  tuile  {title:<45} {n} lignes")
            errors += n == 0
        except RuntimeError as e:
            errors += 1
            print(f"  ERREUR tuile {title}: {e}")
    for table, (kql, _, columns) in build_powerbi.TABLES.items():
        schema = {c["ColumnName"]: c["DataType"].split(".")[-1] for c in k.query(f"{kql} | getschema")}
        bad = [f"{n}:{t}!={schema.get(n)}" for n, t in columns if schema.get(n) not in KUSTO_TYPES[t]]
        errors += bool(bad)
        print(f"  modèle {table:<20} {'OK' if not bad else 'ERREUR ' + ', '.join(bad)}")
    return errors


def run_notebook() -> int:
    """Exécute les cellules de déploiement avec une fausse API Fabric."""
    items: dict[tuple[str, str], str] = {}
    real_urlopen = urllib.request.urlopen

    class Response(io.BytesIO):
        status, headers = 200, {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake(req, timeout=None):
        url = req.full_url
        if not url.startswith("https://api.fabric.microsoft.com"):
            return real_urlopen(req, timeout=timeout)
        body = json.loads(req.data) if req.data else {}
        for part in body.get("definition", {}).get("parts", []):
            text = base64.b64decode(part["payload"]).decode()
            assert text, f"partie vide refusée par Fabric (InvalidPayloadSize) : {part['path']}"
            assert "__CLUSTER_URI__" not in text and "__DATABASE_ID__" not in text, part["path"]
            if part["path"].endswith((".json", ".pbir", ".pbism")):
                doc = json.loads(text)
                if part["path"] == "RealTimeDashboard.json":   # vide : tuiles bloquées sur « Loading » dans Fabric
                    assert all(d["clusterUri"] for d in doc["dataSources"]), "clusterUri vide"
        if "/kqlDatabases/" in url:
            out = {"properties": {"queryServiceUri": URI}}
        elif req.get_method() == "POST" and url.endswith("/items"):
            items[(body["type"], body["displayName"])] = f"id-{len(items)}"
            out = {}
        elif req.get_method() == "GET":
            kind = url.split("type=")[1]
            out = {"value": [{"displayName": n, "id": i} for (t, n), i in items.items() if t == kind]}
        else:
            out = {}
        return Response(json.dumps(out).encode())

    urllib.request.urlopen = fake
    sys.modules["notebookutils"] = types.SimpleNamespace(
        runtime=types.SimpleNamespace(context={"currentWorkspaceId": "ws-test"}),
        credentials=types.SimpleNamespace(getToken=lambda audience: "jeton-factice"))
    admin = Kusto(URI, "NetDefaultDB")
    if any(r["DatabaseName"] == "kqldb_soc" for r in admin.mgmt(".show databases")):
        admin.mgmt(".drop database kqldb_soc")
    admin.mgmt(".create database kqldb_soc volatile")
    cells = json.loads((ROOT / "dist/nb_soc_deploy.ipynb").read_text(encoding="utf-8"))["cells"]
    env: dict = {}
    for cell in [c for c in cells if c["cell_type"] == "code"][:2]:
        exec("".join(cell["source"]), env)
    exec("".join([c for c in cells if c["cell_type"] == "code"][1]["source"]), env)   # relance : idempotence
    urllib.request.urlopen = real_urlopen
    print("  éléments demandés à l'API :", sorted(items))
    return 0 if len(items) == 5 else 1


if __name__ == "__main__":
    print("Requêtes des tableaux de bord")
    errors = check_queries(Kusto(URI, "soc_test"))
    print("Notebook de déploiement (API Fabric simulée)")
    errors += run_notebook()
    print("RÉSULTAT :", "OK" if not errors else f"{errors} erreur(s)")
    raise SystemExit(1 if errors else 0)
