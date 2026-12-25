"""
Détections planifiées dans Fabric, déployées « as code » (exécuté DEPUIS un notebook Fabric).

- Pipeline `pl_soc_detections`, quatre étapes, et une branche d'échec pour que rien ne rate en silence :
    1. Creneaux     : liste les créneaux perdus (pipeline arrêté, capacité bridée) ou lus trop tôt (logs arrivés après) ;
    2. Rattrapage   : les rejoue un par un, du plus ancien au plus récent (12 au plus par passage) ;
    3. Detections   : lance `new_alerts(<créneau>)`, même si le rattrapage a échoué ;
    4. Journal      : inscrit le passage. Un échec de 3 ne laisse pas de ligne : le créneau sera donc rattrapé.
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
from kql_client import Kusto, detection_command, journal_command
from siem_gen import Generator

PIPELINE = "pl_soc_detections"
SLOT = "formatDateTime(pipeline().TriggerTime, 'yyyy-MM-ddTHH:mm:00Z')"
TIMEZONE = "Romance Standard Time"      # Paris


STARTED = "formatDateTime(pipeline().TriggerTime, 'yyyy-MM-ddTHH:mm:ss.fffZ')"
REPLAYED = "formatDateTime(item().Slot, 'yyyy-MM-ddTHH:mm:ssZ')"
MAX_REPLAYS = 12
# L'activité KQL d'un pipeline n'accepte que des commandes (« Admin commands must have a dot »), jamais une requête.
# Une commande peut en revanche être suivie d'un « | » : on y ajoute les lignes de la requête.
SLOTS_COMMAND = (".show version | project Slot = datetime(null) | union (slots_to_replay(datetime(\0slot\0), 1d)) "
                 f"| where isnotnull(Slot) | top {MAX_REPLAYS} by Slot asc")


def as_expression(template: str, **expressions: str) -> str:
    """Une commande en expression de pipeline : @concat('…', formatDateTime(…), '…'), apostrophes doublées.
    Les valeurs dynamiques sont repérées par \0nom\0 dans la commande."""
    pieces = template.replace("'", "''").split("\0")
    return "@concat(" + ", ".join(expressions[p] if i % 2 else f"'{p}'" for i, p in enumerate(pieces) if p) + ")"


def pipeline_definition(workspace_id: str, db_id: str, query_uri: str) -> str:
    base = {"name": DATABASE, "objectId": db_id, "properties": {
        "annotations": [], "type": "KustoDatabase",
        "typeProperties": {"workspaceId": workspace_id, "endpoint": query_uri, "database": db_id}}}

    def kql(name: str, command: str, after: dict[str, list[str]] | None = None) -> dict:
        return {"name": name, "type": "KustoQueryLanguage",
                "dependsOn": [{"activity": a, "dependencyConditions": c} for a, c in (after or {}).items()],
                "policy": {"timeout": "0.00:10:00", "retry": 1, "retryIntervalInSeconds": 30,
                           "secureOutput": False, "secureInput": False},
                "typeProperties": {"command": {"value": command, "type": "Expression"}, "commandTimeout": "00:10:00"},
                "linkedService": base}

    def failure(name: str, watched: str, message: str) -> dict:
        """Les détections passent même si le rattrapage échoue. Sans cette branche, Fabric afficherait « Completed » :
        l'état d'un pipeline est celui de ses dernières activités, une erreur contournée disparaît."""
        return {"name": name, "type": "Fail", "dependsOn": [{"activity": watched, "dependencyConditions": ["Failed"]}],
                "typeProperties": {"message": message, "errorCode": "RATTRAPAGE"}}

    slot = {"slot": SLOT, "started": STARTED}
    replay = {"slot": REPLAYED, "started": STARTED}
    return json.dumps({"properties": {"activities": [
        kql("Creneaux", as_expression(SLOTS_COMMAND, **slot)),
        {"name": "Rattrapage", "type": "ForEach",
         "dependsOn": [{"activity": "Creneaux", "dependencyConditions": ["Succeeded"]}],
         "typeProperties": {
             "items": {"value": "@activity('Creneaux').output.value", "type": "Expression"}, "isSequential": True,
             "activities": [
                 kql("Rejouer", as_expression(detection_command("\0slot\0", "\0slot\0/\0started\0"), **replay)),
                 kql("Inscrire", as_expression(journal_command("\0slot\0", "\0started\0", "catch-up"), **replay),
                     {"Rejouer": ["Succeeded"]})]}},
        kql("Detections", as_expression(detection_command("\0slot\0", "\0slot\0"), **slot),
            {"Rattrapage": ["Completed", "Skipped"]}),
        kql("Journal", as_expression(journal_command("\0slot\0", "\0started\0", "scheduled"), **slot),
            {"Detections": ["Succeeded"]}),
        failure("RattrapageRate", "Rattrapage", "Des créneaux perdus n'ont pas été rejoués : voir platform_health()"),
        failure("CreneauxRate", "Creneaux", "Recherche des créneaux perdus en échec : voir platform_health()"),
    ]}}, indent=2)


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
