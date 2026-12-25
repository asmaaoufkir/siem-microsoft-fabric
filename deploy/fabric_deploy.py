"""
Déploiement dans un workspace Fabric, exécuté DEPUIS un notebook Fabric.
L'authentification utilise le jeton de la session : aucun secret dans le code.
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from kql_client import Kusto, open_with_retry
from siem_gen import Generator

API = "https://api.fabric.microsoft.com/v1"
EVENTHOUSE, DATABASE, MODEL, REPORT, DASHBOARD = "eh_soc", "kqldb_soc", "SOC", "SOC", "SOC temps reel"


class Fabric:
    def __init__(self, workspace_id: str, token):
        self.ws, self.token = workspace_id, token

    def call(self, method: str, url: str, body: dict | None = None):
        req = urllib.request.Request(url if url.startswith("http") else API + url,
                                     json.dumps(body).encode() if body is not None else None,
                                     {"Authorization": f"Bearer {self.token()}", "Content-Type": "application/json"},
                                     method=method)
        try:
            with open_with_retry(req, timeout=120, base_s=5) as r:
                raw = r.read()
                return r.status, r.headers, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {url} -> {e.code} : {e.read().decode(errors='replace')[:1500]}") from None

    def wait(self, status: int, headers) -> None:
        """Opérations longues : 202 + en-tête Location."""
        if status != 202:
            return
        url = headers["Location"]
        for _ in range(60):
            time.sleep(min(int(headers.get("Retry-After") or 5), 20))
            _, _, op = self.call("GET", url)
            if op.get("status") == "Succeeded":
                return
            if op.get("status") == "Failed":
                raise RuntimeError(f"Opération en échec : {json.dumps(op.get('error'))}")
        raise RuntimeError("Opération toujours en cours après le délai d'attente")

    def find(self, kind: str, name: str) -> str | None:
        url = f"/workspaces/{self.ws}/items?type={kind}"
        while url:
            _, _, page = self.call("GET", url)
            for item in page.get("value", []):
                if item["displayName"] == name:
                    return item["id"]
            url = page.get("continuationUri")
        return None

    def upsert(self, kind: str, name: str, parts: dict[str, str] | None = None,
               creation_payload: dict | None = None) -> str:
        """Crée l'élément, ou met à jour sa définition s'il existe déjà (idempotent).
        L'API refuse une partie de définition vide (InvalidPayloadSize) : on ne les envoie pas."""
        definition = {"parts": [{"path": p, "payload": base64.b64encode(t.encode()).decode(), "payloadType": "InlineBase64"}
                                for p, t in (parts or {}).items() if t]}
        item = self.find(kind, name)
        if item is None:
            body = ({"displayName": name, "type": kind}
                    | ({"definition": definition} if parts else {})
                    | ({"creationPayload": creation_payload} if creation_payload else {}))
            status, headers, _ = self.call("POST", f"/workspaces/{self.ws}/items", body)
            self.wait(status, headers)
            item = self.find(kind, name)
            print(f"créé : {kind} {name}")
        elif parts:
            status, headers, _ = self.call("POST", f"/workspaces/{self.ws}/items/{item}/updateDefinition",
                                           {"definition": definition})
            self.wait(status, headers)
            print(f"mis à jour : {kind} {name}")
        else:
            print(f"existe : {kind} {name}")
        return item


def folder_parts(folder: Path, replace: dict[str, str]) -> dict[str, str]:
    parts = {}
    for f in sorted(folder.rglob("*")):
        if f.is_file() and f.name != ".platform":
            text = f.read_text(encoding="utf-8")
            for old, new in replace.items():
                text = text.replace(old, new)
            parts[f.relative_to(folder).as_posix()] = text
    return parts


def deploy(root: Path, workspace_id: str, fabric_token, kusto_token, history_hours: int = 24) -> Kusto:
    fab = Fabric(workspace_id, fabric_token)
    eventhouse = fab.upsert("Eventhouse", EVENTHOUSE)
    # Base vide rattachée à l'Eventhouse : creationPayload documenté ; le schéma vient ensuite des scripts KQL.
    db_id = fab.find("KQLDatabase", DATABASE) or fab.upsert("KQLDatabase", DATABASE, creation_payload={
        "databaseType": "ReadWrite", "parentEventhouseItemId": eventhouse})
    _, _, info = fab.call("GET", f"/workspaces/{workspace_id}/kqlDatabases/{db_id}")
    uri = info["properties"]["queryServiceUri"]
    k = Kusto(uri, DATABASE, kusto_token)

    for script in sorted((root / "kql").glob("*.kql")):
        print(f"KQL {script.name} : {k.run_script(script.read_text(encoding='utf-8'))} commandes")

    # Il manque une source sur la période (base neuve, simulation trop ancienne, source ajoutée par une nouvelle
    # version) : une journée complète est rejouée, l'existant est conservé
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    gen = Generator(seed=7).history(end, history_hours)
    rows = gen.rows()
    seen = {r["SourceType"] for r in k.query(f"bronze_raw | where CollectedAt > ago({history_hours}h) | distinct SourceType")}
    if {r["SourceType"] for r in rows} - seen:
        k.load_threat_intel(gen.threat_intel())
        k.ingest_bronze(rows)
        print(f"historique : {len(rows)} lignes brutes ; détections rejouées : "
              f"{k.replay_detections(end - timedelta(hours=history_hours), end)} exécutions")
        k.mgmt(f".set-or-append AlertTriage <| simulate_triage(datetime({end:%Y-%m-%dT%H:%M:%SZ}))")

    dashboard = (root / "dashboard" / "RealTimeDashboard.json").read_text(encoding="utf-8")
    dashboard = (dashboard.replace("__DATABASE_ID__", db_id).replace("__WORKSPACE_ID__", workspace_id)
                 .replace("__CLUSTER_URI__", uri))   # vide = tuiles bloquées sur « Loading »
    fab.upsert("KQLDashboard", DASHBOARD, {"RealTimeDashboard.json": dashboard})

    model_id = fab.upsert("SemanticModel", MODEL, folder_parts(
        root / "powerbi" / "SOC.SemanticModel", {"__CLUSTER_URI__": uri, "__DATABASE_NAME__": DATABASE}))
    parts = folder_parts(root / "powerbi" / "SOC.Report", {})
    parts["definition.pbir"] = json.dumps({
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/report/definitionProperties/2.0.0/schema.json",
        "version": "4.0", "datasetReference": {"byConnection": {"connectionString": f"semanticmodelid={model_id}"}}})
    fab.upsert("Report", REPORT, parts)

    print(f"\nTerminé. URI Eventhouse : {uri}")
    for table in ("bronze_raw", "SecurityEvents", "parse_errors", "Alerts"):
        print(f"  {table:<15} {k.query(f'{table} | count')[0]['Count']}")
    return k


def simulate_attack(k: Kusto, minutes: int = 12) -> None:
    """Démo en direct : une kill chain injectée au fil de l'eau, détectée toutes les minutes."""
    start = datetime.now(timezone.utc)
    gen = Generator()
    gen.kill_chain(start, minutes=minutes)
    k.mgmt(".set-or-append ThreatIntel <| datatable(Indicator:string, Feed:string, Confidence:string)[\n"
           + ",".join(f'"{ip}","sim-c2-tracker","High"' for ip, s in gen.attackers.items() if s.endswith("c2")) + "]")
    pending = sorted(gen.events, key=lambda e: e["_ts"])
    while pending:
        now = datetime.now(timezone.utc)
        due = [e for e in pending if e["_ts"] <= now]
        pending = pending[len(due):]
        if due:
            k.ingest_bronze([{x: v for x, v in e.items() if x != "_ts"} for e in due])
        k.run_detections(datetime.now(timezone.utc))
        alerts = k.query(f"Alerts | where AlertTime >= datetime({start:%Y-%m-%dT%H:%M:%SZ}) | count")[0]["Count"]
        print(f"{now:%H:%M:%S} UTC : +{len(due)} événements, {alerts} alertes depuis le début")
        if pending:
            time.sleep(60)
