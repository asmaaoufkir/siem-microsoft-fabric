"""
Aperçu local du Real-Time Dashboard : mêmes tuiles et même KQL que dans Fabric, dessinés dans le navigateur.
Sert au développement, aux tests et aux démos quand l'essai Fabric n'est pas disponible.

    python apercu/serve.py            puis http://127.0.0.1:8070

Le serveur n'accepte que les requêtes du tableau de bord (par identifiant), jamais du KQL libre.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "dashboard")]
import build_dashboard  # noqa: E402
from kql_client import Kusto  # noqa: E402

K = Kusto(os.environ.get("KUSTO_URL", "http://127.0.0.1:8089"), os.environ.get("KUSTO_DB", "soc"))
DASH = build_dashboard.build()
QUERIES = {q["id"]: q["text"] for q in DASH["queries"]}
ENTITY_QUERY = DASH["parameters"][1]["dataSource"]["queryRef"]["queryId"]


def run(query_id: str, hours: int, entity: str) -> dict:
    # json.dumps produit un littéral KQL sûr : l'entité ne peut pas sortir des guillemets
    params = f"let _startTime = ago({hours}h);\nlet _endTime = now();\nlet _entite = {json.dumps(entity)};\n"
    rows = K.query(params + QUERIES[query_id])
    return {"columns": list(rows[0]) if rows else [], "rows": [list(r.values()) for r in rows]}


class Handler(BaseHTTPRequestHandler):
    def send(self, code: int, body: bytes, kind: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        url = urllib.parse.urlparse(self.path)
        args = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        try:
            if url.path == "/":
                self.send(200, (ROOT / "apercu" / "index.html").read_bytes(), "text/html")
            elif url.path == "/dashboard.json":
                self.send(200, json.dumps(DASH | {"entityQuery": ENTITY_QUERY}).encode())
            elif url.path == "/tile" and args.get("id") in QUERIES:
                hours = min(168, max(1, int(re.sub(r"\D", "", args.get("hours", "24")) or 24)))
                self.send(200, json.dumps(run(args["id"], hours, args.get("entity", ""))).encode())
            else:
                self.send(404, b'{"error": "inconnu"}')
        except Exception as e:                       # l'erreur KQL s'affiche dans la tuile concernée
            self.send(500, json.dumps({"error": str(e)[:600]}).encode())

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8070"))
    print(f"Aperçu : http://127.0.0.1:{port}  (Ctrl+C pour arrêter)")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
