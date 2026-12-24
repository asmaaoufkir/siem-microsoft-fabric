"""
Garde-fous du déploiement : rejoue le vrai code de déploiement (deploy/fabric_deploy.py,
sans historique) contre l'émulateur Kusto, avec une API Fabric SIMULÉE qui applique les
règles rencontrées lors du premier déploiement réel (voir videos/journal_erreurs_et_solutions.md).
La base de contrôle est créée puis supprimée : la base de démo n'est pas touchée.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator")]

from kql_client import Kusto          # noqa: E402
import fabric_deploy                  # noqa: E402

URI = os.environ.get("KUSTO_URL", "http://127.0.0.1:8089")
DB = fabric_deploy.DATABASE + "_controle"


def main() -> int:
    sent = {"items": 0, "empty": 0, "no_uri": 0}
    real = urllib.request.urlopen

    class Response(io.BytesIO):
        status, headers = 200, {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    items: dict[tuple[str, str], str] = {}

    def fake(req, timeout=None):
        url = req.full_url
        if not url.startswith(fabric_deploy.API):
            return real(req, timeout=timeout)
        body = json.loads(req.data) if req.data else {}
        for part in body.get("definition", {}).get("parts", []):
            text = base64.b64decode(part["payload"]).decode()
            sent["empty"] += not text
            if part["path"] == "RealTimeDashboard.json":
                sent["no_uri"] += sum(not d["clusterUri"] for d in json.loads(text)["dataSources"])
        if "/kqlDatabases/" in url:
            out = {"properties": {"queryServiceUri": URI}}
        elif req.get_method() == "POST" and url.endswith("/items"):
            items[(body["type"], body["displayName"])] = f"id-{len(items)}"
            sent["items"] += 1
            out = {}
        elif req.get_method() == "GET":
            kind = url.split("type=")[1]
            out = {"value": [{"displayName": n, "id": i} for (t, n), i in items.items() if t == kind]}
        else:
            out = {}
        return Response(json.dumps(out).encode())

    admin = Kusto(URI, "NetDefaultDB")
    if any(r["DatabaseName"] == DB for r in admin.mgmt(".show databases")):
        admin.mgmt(f".drop database {DB}")
    admin.mgmt(f".create database {DB} volatile")
    fabric_deploy.DATABASE = DB
    urllib.request.urlopen = fake
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            k = fabric_deploy.deploy(ROOT, "ws-controle", lambda: "jeton", "jeton", history_hours=0)
        streaming = json.loads(k.mgmt(".show table bronze_raw policy streamingingestion")[0]["Policy"])["IsEnabled"]
        tables = len(k.mgmt(".show tables"))
        functions = len(k.mgmt(".show functions"))
    finally:
        urllib.request.urlopen = real
        admin.mgmt(f".drop database {DB}")

    checks = [
        ("Erreur 1", "parties vides envoyées", sent["empty"], sent["empty"] == 0),
        ("Erreur 2", "streaming sur bronze_raw", "oui" if streaming else "non", not streaming),
        ("Erreur 3", "clusterUri vide (dashboard)", sent["no_uri"], sent["no_uri"] == 0),
    ]
    print("Garde-fous du déploiement (API Fabric simulée)")
    print("-" * 48)
    for name, label, value, ok in checks:
        print(f"{name}  {label:<27} {str(value):>4}  {'OK' if ok else 'ÉCHEC'}")
    print("-" * 48)
    print(f"{sent['items']} éléments créés, {tables} tables, {functions} fonctions")
    print("Base de contrôle supprimée")
    return 0 if all(ok for *_, ok in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
