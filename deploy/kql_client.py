"""
Client Kusto minimal (bibliothèque standard), partagé par les tests locaux et le
notebook Fabric : le même code déploie et alimente l'émulateur et l'Eventhouse.
"""

from __future__ import annotations

import json
import random
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone


PATIENCE_S = 180


def open_with_retry(request: urllib.request.Request, timeout: int, base_s: float = 0.5):
    """Réessaie quand le service répond 429 (trop de requêtes) : la commande a été refusée AVANT exécution, la relancer
    est donc sans risque. Attente demandée par le service (Retry-After), sinon croissante avec une part de hasard, pour
    que des clients parallèles ne reviennent pas tous au même instant. L'attente est plafonnée et on renonce après un
    DÉLAI, pas après N essais : sur une petite capacité (une ingestion à la fois), celui qui attend le plus longtemps
    entre deux essais perd toujours sa place. Toute autre erreur remonte aussitôt."""
    deadline, wait = time.monotonic() + PATIENCE_S, base_s
    while True:
        try:
            return urllib.request.urlopen(request, timeout=timeout)
        except urllib.error.HTTPError as e:
            asked = e.headers.get("Retry-After", "")
            pause = min(float(asked), 120) if asked.isdigit() else wait * random.uniform(0.5, 1.5)
            if e.code != 429 or time.monotonic() + pause > deadline:
                raise
            time.sleep(pause)
            wait = min(wait * 2, base_s * 8)


class Kusto:
    def __init__(self, uri: str, database: str, token=None):
        self.uri, self.database, self.token = uri.rstrip("/"), database, token

    def _call(self, path: str, csl: str) -> list[dict]:
        headers = {"Content-Type": "application/json; charset=utf-8", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token() if callable(self.token) else self.token}"
        req = urllib.request.Request(f"{self.uri}{path}", json.dumps({"db": self.database, "csl": csl}).encode("utf-8"), headers)
        try:
            with open_with_retry(req, timeout=300) as r:
                body = json.load(r)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Kusto {e.code}: {e.read().decode(errors='replace')[:1500]}\n--- commande ---\n{csl[:600]}") from None
        table = body["Tables"][0]
        names = [c["ColumnName"] for c in table["Columns"]]
        if any(isinstance(row, dict) for row in table["Rows"]):      # erreur partielle dans la réponse
            raise RuntimeError(f"Kusto: {table['Rows']}\n{csl[:600]}")
        return [dict(zip(names, row)) for row in table["Rows"]]

    def mgmt(self, csl: str) -> list[dict]:
        return self._call("/v1/rest/mgmt", csl)

    def query(self, csl: str) -> list[dict]:
        return self._call("/v1/rest/query", csl)

    # ------------------------------------------------------------------ déploiement
    def run_script(self, text: str) -> int:
        commands = split_commands(text)
        for command in commands:
            self.mgmt(command)
        return len(commands)

    # ------------------------------------------------------------------ données
    def ingest_bronze(self, rows: list[dict], batch: int = 1000, creation_time: datetime | None = None) -> None:
        """Ingestion « inline » : adaptée à une simulation. En production : Eventstream.
        creation_time : reprise d'historique ; la rétention et le cache comptent à partir de cette date, pas d'aujourd'hui."""
        created = f", creationTime='{creation_time:%Y-%m-%dT%H:%M:%SZ}'" if creation_time else ""
        for i in range(0, len(rows), batch):
            payload = "\n".join(json.dumps(r, separators=(",", ":")) for r in rows[i:i + batch])
            result = self.mgmt(".ingest inline into table bronze_raw with (format='multijson', "
                      f"ingestionMappingReference='bronze_json'{created}) <|\n" + payload)
            # Le service répond 200 même quand l'update policy a échoué : seul HasErrors le dit. Policy transactionnelle :
            # rien n'est écrit, on peut renvoyer le lot. Sinon bronze est écrit et silver ne l'est pas : réparer, ne PAS renvoyer.
            if any(r.get("HasErrors") for r in result):
                raise RuntimeError(f"Ingestion en erreur, lignes {i} à {i + len(rows[i:i + batch]) - 1} : "
                                   f".show ingestion failures (opération {result[0].get('OperationId')})")

    def load_threat_intel(self, rows: list[dict]) -> None:
        values = ",\n".join(f'"{r["Indicator"]}","{r["Feed"]}","{r["Confidence"]}"' for r in rows)
        self.mgmt(".set-or-replace ThreatIntel <| datatable(Indicator:string, Feed:string, Confidence:string)[\n" + values + "]")

    def run_detections(self, as_of: datetime, mode: str = "scheduled", journal: bool = True) -> None:
        """Idempotent : le créneau sert d'étiquette d'ingestion. Relancer le même créneau n'écrit rien,
        même si le pipeline est réessayé ou lancé deux fois en parallèle. Un rattrapage a sa propre étiquette :
        il doit pouvoir relire un créneau déjà passé (logs arrivés après) ; new_alerts écarte les doublons."""
        slot, started = f"{as_of:%Y-%m-%dT%H:%M:%SZ}", f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%S.%fZ}"
        self.mgmt(detection_command(slot, slot if mode == "scheduled" else f"{slot}/{started}"))
        if journal:
            self.mgmt(journal_command(slot, started, mode))

    def replay_detections(self, start: datetime, end: datetime, step_min: int = 15) -> int:
        """Rejoue la planification des règles sur l'historique, comme le pipeline en production."""
        t, runs = start + timedelta(minutes=step_min), 0
        while t < end + timedelta(minutes=step_min):
            self.run_detections(min(t, end).astimezone(timezone.utc), journal=False)
            t += timedelta(minutes=step_min)
            runs += 1
        first, step = f"{start.astimezone(timezone.utc):%Y-%m-%dT%H:%M:%SZ}", f"{step_min}m"       # un seul ajout au journal
        self.mgmt(f""".set-or-append DetectionRuns <| range i from 1 to {runs} step 1 | project Slot = min_of(datetime({first}) + i * {step}, """
                  f"""datetime({end.astimezone(timezone.utc):%Y-%m-%dT%H:%M:%SZ})), RanAt = now(), Mode = "history", EventsSeen = long(null), NewAlerts = long(null)""")
        return runs


def detection_command(slot: str, tag: str) -> str:
    """Commande de détection d'un créneau : la même dans les tests, dans le notebook et dans le pipeline Fabric."""
    return (f""".set-or-append Alerts with (tags='["ingest-by:{tag}"]', ingestIfNotExists='["{tag}"]') """
            f"<| new_alerts(datetime({slot}))")


def journal_command(slot: str, started: str, mode: str) -> str:
    return f'.set-or-append DetectionRuns <| detection_run(datetime({slot}), datetime({started}), "{mode}")'


def split_commands(text: str) -> list[str]:
    """Découpe un script .kql : chaque commande commence par un point en colonne 0."""
    commands, current = [], []
    for line in text.splitlines():
        if re.match(r"^\.[a-z]", line):
            if current:
                commands.append(current)
            current = [line]
        elif current and not (line.startswith("//")):
            current.append(line)
    if current:
        commands.append(current)
    return ["\n".join(c).strip() for c in commands]
