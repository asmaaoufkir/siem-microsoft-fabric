"""
Preuve dans le vrai Fabric : les pannes de tests/test_cas_fabric.py sont rejouées dans une base KQL TEMPORAIRE de l'Eventhouse,
plus celles que l'émulateur ne sait pas reproduire. La base du SOC (kqldb_soc) n'est jamais touchée.

Lancé depuis le notebook dist/nb_soc_plateforme.ipynb. Un cas à la fois : pas de rafale sur la capacité d'essai.
"""

from __future__ import annotations

import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from fabric_deploy import EVENTHOUSE, Fabric
from kql_client import Kusto
from platform_ops import undrop

PROOF_DB = "kqldb_soc_preuve"


def temporary_database(fab: Fabric, kusto_token) -> tuple[str, Kusto]:
    item = fab.upsert("KQLDatabase", PROOF_DB, creation_payload={
        "databaseType": "ReadWrite", "parentEventhouseItemId": fab.find("Eventhouse", EVENTHOUSE)})
    _, _, info = fab.call("GET", f"/workspaces/{fab.ws}/kqlDatabases/{item}")
    k = Kusto(info["properties"]["queryServiceUri"], PROOF_DB, kusto_token)
    k.ingestion = Kusto(info["properties"]["ingestionServiceUri"], PROOF_DB, kusto_token)   # .purge ne passe que par lui
    return item, k


def empty(k: Kusto) -> Kusto:
    """Vide la base temporaire entre deux cas (vues, puis tables, puis fonctions)."""
    if k.database != PROOF_DB:
        raise RuntimeError("Refusé : cette fonction ne vide que la base temporaire")
    for v in k.mgmt(".show materialized-views | project Name"):
        k.mgmt(f".drop materialized-view {v['Name']}")
    if tables := [t["TableName"] for t in k.mgmt(".show tables | project TableName")]:
        k.mgmt(f".drop tables ({', '.join(tables)}) ifexists")
    if functions := [f["Name"] for f in k.mgmt(".show functions | project Name")]:
        k.mgmt(f".drop functions ({', '.join(functions)}) ifexists")
    return k


def refused(run, command: str) -> str:
    try:
        run(command)
        return ""
    except RuntimeError as e:
        text = re.sub(r"\\+", "", re.sub(r"\\+[rn]", " ", str(e)))   # le service imbrique ses erreurs en JSON échappé
        kinds, messages = re.findall(r'"@type"\s*:\s*"[\w.]*?(\w+)"', text), re.findall(r'"@message"\s*:\s*"([^"]+)', text)
        return f"refusé, {kinds[-1]} : {messages[-1][:170]}" if kinds and messages else text[:230]


# ---------------------------------------------------------------------- ce que l'émulateur ne sait pas montrer
def only_in_fabric(k: Kusto) -> None:
    empty(k)
    k.mgmt(".set-or-append T <| range i from 1 to 1000 step 1 | project Ts = now(), U = strcat('u', i % 10), V = i")

    since, t0 = k.query("print T = now()")[0]["T"], time.time()
    k.mgmt(".drop table T")
    print(f"  Table supprimée puis .undo drop table : {undrop(k, 'T', since)} lignes retrouvées sur 1000, "
          f"après {time.time() - t0:.0f} s (retard du journal compris)")

    k.mgmt(".create materialized-view with (backfill=true) mvT on table T { T | summarize N = count() by U }")
    k.mgmt(".disable materialized-view mvT")
    k.mgmt(".set-or-append T <| range i from 1 to 500 step 1 | project Ts = now(), U = 'nouveau', V = i")
    read = lambda: k.query('print a = toscalar(mvT | summarize sum(N)), b = toscalar(materialized_view("mvT") | summarize sum(N))')[0]
    stopped, t0 = read(), time.time()
    k.mgmt(".enable materialized-view mvT")
    while (read()["b"] or 0) < 1500 and time.time() - t0 < 240:
        time.sleep(10)
    print(f"  Vue arrêtée : par son nom {stopped['a']}, partie calculée {stopped['b']} ; réactivée : {read()['b']} après {time.time() - t0:.0f} s")

    k.mgmt(".delete table T records <| T | where U == 'u3'")
    late = k.query("print t = toscalar(T | where U == 'u3' | count), v = toscalar(mvT | where U == 'u3' | summarize sum(N))")[0]
    print(f"  Lignes de u3 effacées : table {late['t']}, vue {late['v']} (la vue garde ce qu'elle a déjà compté)")
    k.mgmt(".drop materialized-view mvT")

    for label, command in (("purge, point d'accès des requêtes", ".purge table T records in database " + k.database + " with (noregrets='true') <| where U == 'u4'"),
                           ("création d'une base par KQL", ".create database essai_refuse"),
                           ("accès restreint", ".alter table T policy restricted_view_access true")):
        print(f"  Commande « {label} » : {refused(k.mgmt, command) or 'acceptée'}")
        if command.startswith(".purge"):
            print(f"  Commande « purge, point d'accès d'ingestion » : {refused(k.ingestion.mgmt, command) or 'acceptée'}")
    print(f"  Lecture d'une table à accès restreint par le propriétaire : {refused(k.query, 'T | count') or 'acceptée'}")
    onelake_limits(k)


def onelake_limits(k: Kusto) -> None:
    """Ce qui est refusé dès qu'une table est aussi copiée dans OneLake."""
    empty(k)
    k.mgmt(".set-or-append T <| range i from 1 to 1000 step 1 | project Ts = now(), U = strcat('u', i % 10), V = i")
    print(f"  Copie OneLake activée : {refused(k.mgmt, '.alter-merge table T policy mirroring dataformat=parquet with (IsEnabled=true)') or 'acceptée'}")
    for label, command in (("changer un type", ".alter column T.V type=string"),
                           ("effacer des lignes", ".delete table T records <| T | where U == 'u5'"),
                           ("sécurité par ligne", ".alter table T policy row_level_security enable \"T | where U == 'u1'\""),
                           ("ajouter une colonne", ".alter-merge table T (Ajout:string)"),
                           ("renommer une colonne", ".rename column T.V to Valeur"), ("renommer la table", ".rename table T to T2")):
        print(f"    avec la copie active, {label} : {refused(k.mgmt, command) or 'accepté'}")
    empty(k)


def replay_cases(k: Kusto, root: Path, names: list[str] | None = None) -> int:
    sys.path[:0] = [str(root / "tests")]
    import test_cas_fabric as cases
    cases.new_database = lambda name, persist=False: empty(k)
    good = 0
    for name in names or list(cases.CASES):
        cases.NOW, t0 = datetime.now(timezone.utc).replace(second=0, microsecond=0), time.time()
        ok, label, detail = cases.run(name)
        good += ok
        print(f"  {'OK   ' if ok else 'ÉCHEC'} {time.time() - t0:>4.0f} s  {label}{chr(10) + '        ' + detail if detail else ''}", flush=True)
        time.sleep(3)
    print(f"RÉSULTAT DANS FABRIC : {good}/{len(names or cases.CASES)}")
    return good


def drop_temporary(fab: Fabric, item: str) -> None:
    _, _, info = fab.call("GET", f"/workspaces/{fab.ws}/items/{item}")
    if info["displayName"] != PROOF_DB:
        raise RuntimeError(f"Refusé : {info['displayName']} n'est pas la base temporaire")
    fab.call("DELETE", f"/workspaces/{fab.ws}/items/{item}")
    print(f"supprimée : {PROOF_DB}")
