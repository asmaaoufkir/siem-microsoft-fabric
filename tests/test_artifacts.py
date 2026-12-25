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
import os
import re
import sys
import types
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator"), str(ROOT / "powerbi"), str(ROOT / "dashboard")]

import kql_client                     # noqa: E402
from kql_client import Kusto          # noqa: E402
import build_powerbi                  # noqa: E402
import build_dashboard                # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from siem_gen import Generator    # noqa: E402
from test_siem import new_database   # noqa: E402

URI, DB = os.environ.get("KUSTO_URL", "http://127.0.0.1:8089"), os.environ.get("KUSTO_DB", "soc")
KUSTO_TYPES = {"string": {"String"}, "int64": {"Int32", "Int64"}, "double": {"Double"}, "dateTime": {"DateTime"}}


def check_queries(k: Kusto) -> int:
    errors = 0
    entity = k.query(build_dashboard.ENTITIES)[0]["Entity"]
    params = f'let _startTime = ago(24h);\nlet _endTime = now();\nlet _entite = "{entity}";\n'

    def tile(t):
        try:
            return t, len(k.query(params + t[7])), ""
        except RuntimeError as e:
            return t, 0, str(e)
    with ThreadPoolExecutor(4) as pool:
        for t, n, error in pool.map(tile, build_dashboard.KQL_TILES):
            print(f"  {'OK    ' if n else 'ERREUR'} {t[0]:<9} {t[1][:58]:<60} {n:>4} lignes {error[:300]}")
            errors += n == 0
    grid = {}
    for page, title, kind, x, y, w, h, *_ in build_dashboard.TILES:      # aucune tuile ne doit en recouvrir une autre
        for cell in ((page, i, j) for i in range(x, x + w) for j in range(y, y + h)):
            if cell in grid or x + w > 24:
                errors += 1
                print(f"  ERREUR disposition : {title} recouvre {grid.get(cell)}")
                break
            grid[cell] = title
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


def evaluate(expression: str, trigger: datetime, item: dict | None = None) -> str:
    """Évalue l'expression d'une activité comme Fabric : @concat, formatDateTime, pipeline().TriggerTime, item().Slot."""
    out = []
    for text, source, fmt in re.findall(r"'((?:[^']|'')*)'(?=, |\))|formatDateTime\((pipeline\(\)\.TriggerTime|item\(\)\.Slot), '([^']+)'\)",
                                        expression[len("@concat("):]):
        if not source:
            out.append(text.replace("''", "'"))
            continue
        value = trigger if source.startswith("pipeline") else datetime.fromisoformat(item["Slot"].replace("Z", "+00:00"))
        for token, code in (("yyyy", "%Y"), ("MM", "%m"), ("dd", "%d"), ("HH", "%H"), ("mm", "%M"), ("ss", "%S"), ("fff", f"{value.microsecond // 1000:03d}")):
            fmt = fmt.replace(token, code)
        out.append(value.strftime(fmt))
    return "".join(out)


def run_pipeline(db: Kusto, activities: list[dict], trigger: datetime) -> int:
    """Déroule le pipeline publié, activité par activité. Renvoie le nombre de créneaux rattrapés."""
    def run(a, item=None):
        command = evaluate(a["typeProperties"]["command"]["value"], trigger, item)
        if not command.startswith("."):
            raise RuntimeError(f"{a['name']} : Fabric refuse une requête dans cette activité, il faut une commande")
        return db.mgmt(command)

    slots, replay, detect, journal = activities[:4]      # les deux dernières signalent un échec : elles n'écrivent rien
    items = run(slots)
    for item in items:
        for a in replay["typeProperties"]["activities"]:
            run(a, item)
    run(detect), run(journal)
    return len(items)


def check_git_folder() -> int:
    """fabric/ : schéma Git déployable sur une base vide, références entre éléments cohérentes, commande du pipeline valide."""
    folder, errors = ROOT / "fabric", 0
    schema = (folder / "eh_soc.Eventhouse/.children/kqldb_soc.KQLDatabase/DatabaseSchema.kql").read_text(encoding="utf-8")
    db = new_database("schema_git")
    count = db.run_script(schema) + db.run_script(schema)              # deux fois : le schéma doit être rejouable
    expected = {r["Name"] for r in Kusto(URI, "kqldb_soc").mgmt(".show functions")}
    missing = expected - {r["Name"] for r in db.mgmt(".show functions")}
    print(f"  schéma Git : {count // 2} commandes, {len(expected) - len(missing)}/{len(expected)} fonctions")
    errors += bool(missing)
    ids = {json.loads(p.read_text(encoding="utf-8"))["config"]["logicalId"] for p in folder.rglob(".platform")}
    dash = json.loads((folder / "SOC temps reel.KQLDashboard/RealTimeDashboard.json").read_text(encoding="utf-8"))
    pipe = json.loads((folder / "pl_soc_detections.DataPipeline/pipeline-content.json").read_text(encoding="utf-8"))
    activities = pipe["properties"]["activities"]
    linked = {a["linkedService"]["objectId"] for a in (*activities, *activities[1]["typeProperties"]["activities"]) if "linkedService" in a}
    errors += len(ids) != 6 or dash["dataSources"][0]["database"] not in ids or len(linked) != 1 or not linked <= ids
    # une erreur contournée (« Completed ») doit garder une branche d'échec, sinon Fabric affiche le passage en vert
    by_condition = lambda c: {d["activity"] for a in activities for d in a.get("dependsOn", []) if c in d["dependencyConditions"] and (c != "Failed" or a["type"] == "Fail")}
    hidden = {"Creneaux", *by_condition("Completed")} - by_condition("Failed")
    errors += bool(hidden)
    print(f"  échecs contournés mais signalés : {'OK' if not hidden else 'ERREUR ' + str(hidden)}")
    # le pipeline publié est déroulé sur une vraie panne : 2 h d'arrêt, une attaque pendant l'arrêt, puis un redémarrage
    live, now = new_database("schema_git_run"), datetime.now(timezone.utc)
    for script in sorted((ROOT / "kql").glob("*.kql")):
        live.run_script(script.read_text(encoding="utf-8"))
    alerts = lambda: live.query('Alerts | where RuleId == "R01" | count')[0]["Count"]
    run_pipeline(live, activities, now - timedelta(minutes=120))
    attack = Generator(4)
    for i in range(30):
        attack.ssh(now - timedelta(minutes=70, seconds=-5 * i), "45.155.205.9", "root", False, "web-prod-01")
    live.ingest_bronze(attack.rows())
    time.sleep(1)                      # des logs entrés à la milliseconde du démarrage seraient, par prudence, relus une fois de plus
    restart = datetime.now(timezone.utc)
    replayed, found = run_pipeline(live, activities, restart), alerts()
    again = run_pipeline(live, activities, restart)                        # deuxième lancement du même créneau
    ok = replayed >= 7 and found == alerts() == 1 and again == 0
    errors += not ok
    print(f"  pipeline publié, après 2 h d'arrêt : {replayed} créneaux rattrapés, {found} attaque retrouvée, relance sans doublon : {'OK' if ok else 'ERREUR'}")
    print(f"  6 éléments, références internes : {'OK' if not errors else 'ERREUR'}")
    return errors


def check_throttling() -> int:
    """Le client patiente quand Kusto répond 429, et ne relance jamais une commande qui a échoué pour une autre raison."""
    calls = []

    class Busy(BaseHTTPRequestHandler):
        def do_POST(self):
            csl = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["csl"]
            calls.append(csl)
            code = 400 if csl == "faux" else 429 if csl == "sature" or calls.count(csl) <= 12 else 200
            body = json.dumps({"Tables": [{"Columns": [{"ColumnName": "n"}], "Rows": [[1]]}]}).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Busy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    k = Kusto(f"http://127.0.0.1:{server.server_port}", "x")
    clock, waits = [0.0], []

    def sleep(seconds: float) -> None:                           # horloge simulée : le test n'attend pas pour de vrai
        waits.append(seconds)
        clock[0] += seconds

    def refused(csl: str) -> bool:
        try:
            k.query(csl)
            return False
        except RuntimeError:
            return True

    with mock.patch.object(kql_client, "time", types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep)):
        results = {"12 refus de suite (429) puis succès": k.query("lent") == [{"n": 1}] and calls.count("lent") == 13,
                   "erreur 400 jamais relancée": refused("faux") and calls.count("faux") == 1}
        start = clock[0]
        results["service saturé : abandon au bout de 3 minutes"] = refused("sature") and 170 <= clock[0] - start <= 180
        results["attente plafonnée à 6 secondes"] = max(waits) <= 6
    server.shutdown()
    for name, ok in results.items():
        print(f"  {name} : {'OK' if ok else 'ERREUR'}")
    return sum(not ok for ok in results.values())


if __name__ == "__main__":
    print("Requêtes des tableaux de bord")
    errors = check_queries(Kusto(URI, DB))
    print("Notebook de déploiement (API Fabric simulée)")
    errors += run_notebook()
    print("Service saturé")
    errors += check_throttling()
    print("Dossier Git de Fabric")
    errors += check_git_folder()
    print("RÉSULTAT :", "OK" if not errors else f"{errors} erreur(s)")
    raise SystemExit(1 if errors else 0)
