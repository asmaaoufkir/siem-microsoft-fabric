"""
Gestes d'exploitation de la plateforme : rattraper, réparer, vérifier avant de déployer, effacer, restaurer, comparer à Git.
Le même code tourne sur l'émulateur (tests/test_cas_fabric.py) et dans l'Eventhouse (notebook nb_soc_plateforme).

    python deploy/platform_ops.py derive | sante | cout | rattraper | reparer        # sur la base locale
"""

from __future__ import annotations

import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from kql_client import Kusto, split_commands

ROOT = Path(__file__).resolve().parents[1]
stamp = lambda t: f"datetime({t.astimezone(timezone.utc):%Y-%m-%dT%H:%M:%S.%fZ})"


# ---------------------------------------------------------------------- détections manquées
def catch_up(k: Kusto, as_of: datetime, lookback: str = "1d") -> list[str]:
    """Rejoue, du plus ancien au plus récent, les créneaux que personne n'a lus. L'ordre compte : la suppression
    des doublons compare chaque alerte à celles déjà écrites."""
    slots = [r["Slot"] for r in k.query(f"slots_to_replay({stamp(as_of)}, {lookback})")]
    for slot in slots:
        k.run_detections(datetime.fromisoformat(slot.replace("Z", "+00:00")), mode="catch-up")
    return slots


# ---------------------------------------------------------------------- bronze -> silver
def repair(k: Kusto, start: datetime, end: datetime) -> dict[str, int]:
    """Réécrit dans silver (ou dans les rejets) les lignes restées dans bronze. Relançable : EventId écarte l'existant.
    Heure par heure : sur une journée d'un coup, une petite base manque de mémoire. Interrompue, la réparation reprend où elle en était."""
    done = {"SecurityEvents": 0, "parse_errors": 0}
    hours = k.query(f"bronze_raw | where CollectedAt between ({stamp(start)} .. {stamp(end)}) | distinct Hour = bin(CollectedAt, 1h) | order by Hour asc")
    for hour in (datetime.fromisoformat(r["Hour"].replace("Z", "+00:00")) for r in hours):
        window = f"{stamp(max(hour, start))}, {stamp(min(hour + timedelta(hours=1), end))}"
        for table, function in (("SecurityEvents", "missing_events"), ("parse_errors", "missing_rejects")):
            done[table] += sum(r["RowCount"] for r in k.mgmt(f".set-or-append {table} <| {function}({window})"))
    return done


def check_parsers(k: Kusto) -> list[str]:
    """À lancer avant et après un déploiement : une update policy exige les mêmes colonnes, dans le même ordre et du même
    type que la table. Sinon l'ingestion échoue, ou silver se vide sans erreur (IsTransactional = false)."""
    problems = []
    for table, function in (("SecurityEvents", "parse_events"), ("parse_errors", "parse_failures")):
        want = [tuple(c.split(":")) for c in k.mgmt(f".show table {table} cslschema")[0]["Schema"].split(",")]
        got = [(r["ColumnName"], r["ColumnType"]) for r in k.query(f"{function}() | getschema | order by ColumnOrdinal asc")]
        for i in range(max(len(want), len(got))):
            w, g = (want[i] if i < len(want) else None), (got[i] if i < len(got) else None)
            if w != g:
                problems.append(f"{table}, colonne {i + 1} : la table attend {w}, {function}() produit {g}")
    return problems


# ---------------------------------------------------------------------- droit à l'effacement
PERSONAL = {     # ordre imposé : bronze d'abord, sinon une réparation recréerait dans silver ce qu'on vient d'effacer
    "bronze_raw": "Raw has '{u}'",
    "parse_errors": "Raw has '{u}'",
    "SecurityEvents": "TargetUsername has '{u}' or ActorUsername has '{u}' or CommandLine has '{u}' or tostring(AdditionalFields) has '{u}'",
    "Alerts": "Entity has '{u}' or tostring(Evidence) has '{u}'",
}


def erase_person(k: Kusto, user: str, dry_run: bool = True, keep_alerts: bool = True) -> dict[str, int]:
    """Efface une personne de toutes les couches. À blanc par défaut. Les alertes sont gardées par défaut :
    preuve d'incident, durée fixée par le responsable de traitement. L'effacement est logique : les anciens
    fichiers ne partent qu'après leur délai de rétention physique."""
    if not re.fullmatch(r"[\w.@-]{3,100}", user):
        raise ValueError("Identifiant refusé : lettres, chiffres, . _ @ - seulement")
    blocked = onelake_tables(k)
    if blocked & set(PERSONAL):
        raise RuntimeError(f"Disponibilité OneLake active sur {sorted(blocked)} : la suppression y est refusée, la désactiver d'abord")
    done = {}
    for table, where in PERSONAL.items():
        if table == "Alerts" and keep_alerts:
            continue
        condition = where.format(u=user)
        done[table] = k.query(f"{table} | where {condition} | count")[0]["Count"]
        if not dry_run and done[table]:
            k.mgmt(f".delete table {table} records <| {table} | where {condition}")
    return done


def onelake_tables(k: Kusto) -> set[str]:
    """Tables dont la copie OneLake est active : renommage, changement de type, suppression de lignes et RLS y sont refusés."""
    active = set()
    for r in k.mgmt(".show tables | project TableName"):
        policy = k.mgmt(f".show table {r['TableName']} policy mirroring")
        if policy and re.search(r'"IsEnabled"\s*:\s*true', policy[0].get("Policy") or ""):
            active.add(r["TableName"])
    return active


def database_names(k: Kusto) -> str:
    """Nom affiché ET identifiant interne de la base. Dans Fabric, `.show journal` et `.show queries` portent l'identifiant :
    filtrer sur le nom affiché rend un résultat vide, sans erreur."""
    row = next((r for r in k.mgmt(".show databases") if k.database in (r["DatabaseName"], r["PrettyName"])), {})
    return ", ".join(f"'{n}'" for n in sorted({k.database, row.get("DatabaseName") or k.database}))


# ---------------------------------------------------------------------- table supprimée par erreur
def undrop(k: Kusto, table: str, since: str, wait_s: int = 120) -> int:
    """Annule la suppression d'une table disparue après `since` (heure UTC, ISO). Fabric seulement : l'émulateur n'a pas ce journal.

    Le journal est en retard (26 s mesurées) : sans `since`, une suppression plus ancienne serait annulée à la place
    de la bonne, et la table reviendrait avec un contenu périmé, sans erreur."""
    drops = (f".show journal | where Database in ({database_names(k)}) and Event == 'DROP-TABLE' and EntityName == '{table}' "
             f"and EventTimestamp >= datetime({since}) | top 1 by EventTimestamp desc | project OriginalEntityVersion")
    deadline = time.time() + wait_s
    while not (log := k.mgmt(drops)):
        if time.time() > deadline:
            raise RuntimeError(f"Aucune suppression de {table} depuis {since} dans le journal : rien n'est restauré")
        time.sleep(5)
    k.mgmt(f".undo drop table {table} version=\"{log[0]['OriginalEntityVersion']}\"")
    return k.query(f"{table} | count")[0]["Count"]


# ---------------------------------------------------------------------- dérive entre Git et la base
def drift(k: Kusto, root: Path = ROOT) -> list[str]:
    """Ce qui a été changé à la main dans la base depuis le déploiement : fonctions, colonnes, update policies."""
    flat = lambda text: re.sub(r"\s+", "", text or "")
    commands = [c for f in sorted((root / "kql").glob("*.kql")) for c in split_commands(f.read_text(encoding="utf-8"))]
    live_f = {r["Name"]: flat(r["Parameters"]) + flat(r["Body"]) for r in k.mgmt(".show functions")}
    live_t = {r["TableName"] for r in k.mgmt(".show tables | project TableName")}
    git_f, git_t, out = {}, {}, []
    for c in commands:
        if m := re.match(r"^\.create-or-alter function with \([^)]*\) (\w+)\s*(.*)$", c, re.S):
            git_f[m[1]] = flat(m[2])
        elif m := re.match(r"^\.create-merge table (\w+)\s*\((.*)\)\s*$", c, re.S):
            git_t[m[1]] = flat(m[2])
        elif m := re.match(r"^\.set-or-replace (\w+) .*?<\| datatable\((.*?)\)\s*\[", c, re.S):
            git_t[m[1]] = flat(m[2])
        elif (m := re.match(r"^\.alter table (\w+) policy update @'(.*)'\s*$", c, re.S)) and m[1] in live_t:
            keys = ("IsEnabled", "Source", "Query", "IsTransactional", "PropagateIngestionProperties")
            read = lambda text: [re.search(rf'"{key}"\s*:\s*("[^"]*"|\w+)', text or "")[1] for key in keys] if text and "Source" in text else None
            if read(m[2]) != read(k.mgmt(f".show table {m[1]} policy update")[0]["Policy"]):
                out.append(f"update policy modifiée : {m[1]}")
    out += [f"fonction absente de la base : {f}" for f in sorted(git_f.keys() - live_f.keys())]
    out += [f"fonction hors Git : {f}" for f in sorted(live_f.keys() - git_f.keys())]
    out += [f"fonction modifiée à la main : {f}" for f in sorted(git_f.keys() & live_f.keys()) if git_f[f] != live_f[f]]
    out += [f"table absente de la base : {t}" for t in sorted(git_t.keys() - live_t)]
    out += [f"table hors Git : {t}" for t in sorted(live_t - git_t.keys() - {"SchemaMigrations"})]
    for t in sorted(git_t.keys() & live_t):
        live = flat(k.mgmt(f".show table {t} cslschema")[0]["Schema"])
        if live != git_t[t]:
            extra = [c for c in live.split(",") if c not in git_t[t].split(",")]
            missing = [c for c in git_t[t].split(",") if c not in live.split(",")]
            out.append(f"colonnes différentes : {t} (en plus : {extra or '-'} ; en moins : {missing or '-'})")
    return out


# ---------------------------------------------------------------------- évolutions de schéma et coût
def apply_migrations(k: Kusto, folder: Path = ROOT / "deploy" / "migrations") -> list[str]:
    """Joue une seule fois, dans l'ordre, les fichiers .kql qui renomment ou suppriment des colonnes, AVANT la publication du schéma."""
    k.mgmt(".create-merge table SchemaMigrations (Name:string, AppliedAt:datetime)")
    done = {r["Name"] for r in k.query("SchemaMigrations")}
    todo = [f for f in sorted(folder.glob("*.kql")) if f.name not in done]
    for f in todo:
        k.run_script(f.read_text(encoding="utf-8"))
        k.mgmt(f'.set-or-append SchemaMigrations <| print Name = "{f.name}", AppliedAt = now()')
    return [f.name for f in todo]


def cost_report(k: Kusto, top: int = 5) -> list[dict]:
    """Requêtes de lecture qui ont consommé le plus de processeur depuis 24 h, regroupées par texte."""
    return k.mgmt(rf""".show queries | where StartedOn > ago(1d) and Database in ({database_names(k)}) and State == "Completed"
        | extend Query = replace_regex(replace_regex(Text, @"let _\w+ *= *[^;]*;", ""), @"\s+", " ")
        | summarize Runs = count(), CpuSec = round(sum(TotalCpu) / 1s, 2), MaxSec = round(max(Duration) / 1s, 2) by Query = substring(trim(" ", Query), 0, 90)
        | top {top} by CpuSec desc""")


def main(action: str) -> int:
    k = Kusto(os.environ.get("KUSTO_URL", "http://127.0.0.1:8089"), os.environ.get("KUSTO_DB", "soc"))
    now = datetime.now(timezone.utc)
    if action == "derive":
        found = check_parsers(k) + drift(k)
        print("\n".join(found) or "Aucune dérive : la base correspond à Git")
        return 1 if found else 0
    if action == "sante":
        for r in k.query("platform_health()"):
            print(f"  {r['Status']:<10} {r['Check']:<52} {r['Value']}")
    elif action == "rattraper":
        print(f"créneaux rejoués : {catch_up(k, now) or 'aucun'}")
    elif action == "cout":
        for r in cost_report(k):
            print(f"  {r['CpuSec']:>7} s de processeur, {r['Runs']:>4} fois : {r['Query']}")
    elif action == "reparer":
        print(f"lignes réécrites : {repair(k, now - timedelta(days=1), now)}")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else ""))
