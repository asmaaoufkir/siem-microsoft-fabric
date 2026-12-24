"""
Détections planifiées dans Fabric, déployées « as code » (exécuté DEPUIS un notebook Fabric).

- Pipeline `pl_soc_detections` : une activité KQL qui lance `.set-or-append Alerts <| new_alerts(<créneau>)`.
  Le créneau (heure de déclenchement, à la minute) sert aussi d'étiquette d'ingestion : une nouvelle tentative
  automatique ou un double lancement n'écrit pas les alertes une seconde fois.
- Planification toutes les 5 minutes, avec une date de fin : la capacité d'essai n'est pas consommée indéfiniment.
- Démo : une force brute SSH injectée en direct ; c'est le pipeline planifié, et lui seul, qui la détecte.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from fabric_deploy import DATABASE, Fabric
from kql_client import Kusto
from siem_gen import Generator

PIPELINE = "pl_soc_detections"
SLOT = "formatDateTime(pipeline().TriggerTime, 'yyyy-MM-ddTHH:mm:00Z')"
TIMEZONE = "Romance Standard Time"      # Paris


def detection_command(slot: str) -> str:
    """Même commande que Kusto.run_detections, testée sur l'émulateur."""
    return (f""".set-or-append Alerts with (tags='["ingest-by:{slot}"]', ingestIfNotExists='["{slot}"]') """
            f"<| new_alerts(datetime({slot}))")


def as_expression(slot_expression: str) -> str:
    """La commande en expression de pipeline : @concat('…', formatDateTime(…), '…'), apostrophes doublées."""
    pieces = [f"'{piece}'" for piece in detection_command("\0").replace("'", "''").split("\0")]
    return "@concat(" + f", {slot_expression}, ".join(pieces) + ")"


def pipeline_definition(workspace_id: str, db_id: str, query_uri: str) -> str:
    return json.dumps({"properties": {"activities": [{
        "name": "Detections",
        "type": "KustoQueryLanguage",
        "dependsOn": [],
        "policy": {"timeout": "0.00:10:00", "retry": 1, "retryIntervalInSeconds": 30,
                   "secureOutput": False, "secureInput": False},
        "typeProperties": {"command": {"value": as_expression(SLOT), "type": "Expression"}, "commandTimeout": "00:10:00"},
        "linkedService": {"name": DATABASE, "objectId": db_id, "properties": {
            "annotations": [], "type": "KustoDatabase",
            "typeProperties": {"workspaceId": workspace_id, "endpoint": query_uri, "database": db_id}}},
    }]}}, indent=2)


def deploy_pipeline(fab: Fabric, kusto_token, every_min: int = 5, hours: float = 1.0) -> tuple[str, Kusto]:
    db_id = fab.find("KQLDatabase", DATABASE)
    if db_id is None:
        raise RuntimeError("Base kqldb_soc introuvable : lancer d'abord nb_soc_deploy")
    _, _, info = fab.call("GET", f"/workspaces/{fab.ws}/kqlDatabases/{db_id}")
    query_uri = info["properties"]["queryServiceUri"]
    item = fab.upsert("DataPipeline", PIPELINE, {"pipeline-content.json": pipeline_definition(fab.ws, db_id, query_uri)})

    # Planification : heure locale de Paris, sans fuseau dans la chaîne (format attendu par l'API).
    paris = ZoneInfo("Europe/Paris")
    start = datetime.now(paris).replace(second=0, microsecond=0) + timedelta(minutes=1)
    schedule = {"enabled": True, "configuration": {
        "type": "Cron", "interval": every_min, "localTimeZoneId": TIMEZONE,
        "startDateTime": f"{start:%Y-%m-%dT%H:%M:%S}",
        "endDateTime": f"{start + timedelta(hours=hours):%Y-%m-%dT%H:%M:%S}"}}
    base = f"/workspaces/{fab.ws}/items/{item}/jobs/Pipeline/schedules"
    _, _, existing = fab.call("GET", base)
    if existing.get("value"):
        fab.call("PATCH", f"{base}/{existing['value'][0]['id']}", schedule)
        print(f"planification mise à jour : toutes les {every_min} min, jusqu'à {start + timedelta(hours=hours):%H:%M} (Paris)")
    else:
        fab.call("POST", base, schedule)
        print(f"planification créée : toutes les {every_min} min, jusqu'à {start + timedelta(hours=hours):%H:%M} (Paris)")
    return item, Kusto(query_uri, DATABASE, kusto_token)


def runs(fab: Fabric, item: str, since: datetime) -> list[dict]:
    _, _, page = fab.call("GET", f"/workspaces/{fab.ws}/items/{item}/jobs/instances")
    out = [r for r in page.get("value", [])
           if r.get("startTimeUtc") and datetime.fromisoformat(r["startTimeUtc"][:19]).replace(tzinfo=timezone.utc) >= since]
    return sorted(out, key=lambda r: r["startTimeUtc"])


def live_brute_force(fab: Fabric, item: str, k: Kusto, minutes: int = 16) -> None:
    """Injecte une force brute SSH au fil de l'eau ; n'appelle JAMAIS les détections : c'est le travail du pipeline."""
    start = datetime.now(timezone.utc)
    gen = Generator()
    gen.ssh_brute_force(start, success=True)          # 60 échecs en 8 min, puis une connexion réussie
    ip = next(iter(gen.attackers))
    pending = sorted(gen.events, key=lambda e: e["_ts"])
    print(f"Attaque : force brute SSH depuis {ip}\n")
    while True:
        now = datetime.now(timezone.utc)
        due = [e for e in pending if e["_ts"] <= now]
        pending = pending[len(due):]
        if due:
            k.ingest_bronze([{x: v for x, v in e.items() if x != "_ts"} for e in due])
        done = [r for r in runs(fab, item, start) if r.get("status") in ("Completed", "Failed", "Cancelled")]
        alerts = k.query(f'Alerts | where Entity == "{ip}" | summarize n = count(), regles = strcat_array(make_set(strcat(RuleId, " ", Severity)), ", ")')[0]
        print(f"{now:%H:%M} UTC : +{len(due):>2} événements | exécutions du pipeline : {len(done)} "
              f"| alertes : {alerts['n']} {alerts['regles']}")
        if now >= start + timedelta(minutes=minutes):
            break
        time.sleep(60)
    print("\nExécutions du pipeline pendant l'attaque :")
    for r in runs(fab, item, start):
        print(f"  {r['startTimeUtc'][11:16]} UTC  {r.get('invokeType', ''):<10} {r.get('status')}")
