"""
Cas délicats de FABRIC : ce qui casse autour du SIEM (capacité, pipeline, update policy, vue, droits, Git, coût).
Un cas = une panne provoquée pour de vrai, puis la réponse du projet. Explications : docs/CAS_DELICATS_FABRIC.md

    python tests/test_cas_fabric.py [nom_du_cas ...]
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import textwrap
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from test_siem import ROOT, deploy_kql, new_database
from platform_ops import apply_migrations, catch_up, cost_report, check_parsers, drift, erase_person, repair
from schema_guard import breaking_changes
from siem_gen import Generator

NOW = datetime.now(timezone.utc).replace(second=0, microsecond=0)
MIN, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
IP = "45.155.205.9"
CASES = {}


def case(label, persist=False):
    def register(f):
        CASES[f.__name__] = (label, f, persist)
        return f
    return register


def count(k, kql):
    return k.query(f"{kql} | count")[0]["Count"]


def rules(k):
    return [r["RuleId"] for r in k.query("Alerts | order by RuleId asc, AlertTime asc | project RuleId")]


def health(k, rank):
    return k.query(f"platform_health() | where Rank == {rank}")[0]


def brute_force(at, n=30, user="root", ip=IP):
    g = Generator(4)
    for i in range(n):
        g.ssh(at + timedelta(seconds=5 * i), ip, user, False, "web-prod-01")
    return g.rows()


def policy(k, transactional: bool):
    k.mgmt(""".alter table SecurityEvents policy update @'[{"IsEnabled": true, "Source": "bronze_raw", "Query": "parse_events()", """
           f""""IsTransactional": {str(transactional).lower()}, "PropagateIngestionProperties": true}}]'""")


# ---------------------------------------------------------------------- 1. capacité et planification
@case("Capacité bridée 3 h : l'attaque passée pendant l'arrêt est retrouvée au redémarrage")
def capacite_bridee(k):
    k.run_detections(NOW - 200 * MIN)
    k.ingest_bronze(brute_force(NOW - 120 * MIN))
    k.run_detections(NOW)                                    # reprise naïve : la fenêtre de 16 min ne voit plus rien
    assert "R01" not in rules(k), "l'attaque ne devrait plus être visible"
    assert health(k, 2)["Status"] == "À traiter", health(k, 2)
    slots = catch_up(k, NOW)
    assert len(slots) >= 12 and rules(k).count("R01") == 1, (slots, rules(k))
    assert catch_up(k, NOW) == [] and health(k, 2)["Status"] == "OK", "le deuxième rattrapage doit être vide"


@case("Arrêt plus long que la période surveillée : le trou reste visible")
def arret_de_trois_jours(k):
    k.run_detections(NOW - 3 * DAY)
    slots = k.query(f"missing_slots(datetime({NOW:%Y-%m-%dT%H:%M:%SZ}), 1d) | summarize n = count()")[0]
    assert slots["n"] == 95, slots


@case("Ingestion en retard sur le pipeline : le créneau déjà passé est relu, sans doublon")
def ingestion_en_retard(k):
    for m in (45, 40, 35, 30, 25, 20):
        k.run_detections(NOW - m * MIN)                      # le pipeline tourne à l'heure, mais la file d'ingestion est bloquée
    k.ingest_bronze(brute_force(NOW - 38 * MIN))             # les logs collectés à temps entrent maintenant
    k.run_detections(NOW)
    assert "R01" not in rules(k) and count(k, f"missing_slots(datetime({NOW - 20 * MIN:%Y-%m-%dT%H:%M:%SZ}), 1h)") == 0
    assert catch_up(k, NOW), "aucun créneau à relire"
    assert rules(k).count("R01") == 1, rules(k)
    assert catch_up(k, NOW) == [] and rules(k).count("R01") == 1, rules(k)


@case("Notification perdue pendant un arrêt : elle repart, une seule fois")
def notification_perdue(k):
    k.ingest_bronze(brute_force(NOW - 130 * MIN, user="deploy"))
    g = Generator(5)
    g.ssh(NOW - 126 * MIN, IP, "deploy", True, "web-prod-01")
    k.ingest_bronze(g.rows())
    k.run_detections(NOW - 124 * MIN)                        # alerte High écrite, mais Activator est suspendu
    assert "R02" in rules(k), rules(k)
    recent = "alerts_enriched() | where AlertTime > ago(5m)"
    assert count(k, recent) == 0, "une règle « 5 dernières minutes » ne la verra jamais"
    todo = k.query("alerts_to_notify(now())")
    assert [r["RuleId"] for r in todo] == ["R02"] and todo[0]["WaitingMin"] >= 120, todo
    k.mgmt('.set-or-append AlertNotifications <| alerts_to_notify(now()) | project AlertId, NotifiedAt = now(), Channel = "mail"')
    assert count(k, "alerts_to_notify(now())") == 0


# ---------------------------------------------------------------------- 2. update policy et parsers
@case("Update policy en échec silencieux : le trou bronze/silver est mesuré puis comblé, l'attaque détectée")
def update_policy_silencieuse(k):
    policy(k, transactional=False)
    k.mgmt(".alter-merge table SecurityEvents (DeviceVendor:string)")     # colonne ajoutée à la main : la policy ne correspond plus
    try:
        k.ingest_bronze(brute_force(NOW - 60 * MIN))
    except RuntimeError:
        pass                                                              # Eventstream n'attend pas de réponse : personne ne lit cette erreur
    k.run_detections(NOW - 55 * MIN)
    k.run_detections(NOW - 45 * MIN)
    assert count(k, "bronze_raw") == 30 and count(k, "SecurityEvents") == 0 and rules(k) == []
    assert health(k, 4)["Value"] == 30, health(k, 4)
    assert check_parsers(k), "le contrôle des colonnes aurait dû le dire"
    k.mgmt(".drop column SecurityEvents.DeviceVendor")
    assert repair(k, NOW - DAY, NOW)["SecurityEvents"] == 30 and repair(k, NOW - DAY, NOW)["SecurityEvents"] == 0
    assert health(k, 4)["Status"] == "OK"
    catch_up(k, NOW)                                                      # la réparation date d'aujourd'hui : les créneaux sont relus
    assert rules(k).count("R01") == 1, rules(k)


@case("Update policy transactionnelle : l'ingestion est refusée en entier, rien n'est écrit à moitié")
def update_policy_transactionnelle(k):
    k.mgmt(".alter-merge table SecurityEvents (DeviceVendor:string)")
    try:
        k.ingest_bronze(brute_force(NOW - 5 * MIN))                       # le service répond 200 : c'est HasErrors qui compte
        refused = False
    except RuntimeError as e:
        refused = "Ingestion en erreur" in str(e)
    assert refused and count(k, "bronze_raw") == count(k, "SecurityEvents") == 0, "l'erreur doit remonter au producteur"
    k.mgmt(".drop column SecurityEvents.DeviceVendor")
    k.ingest_bronze(brute_force(NOW - 5 * MIN))                           # le producteur a gardé ses lignes : il réessaie
    assert count(k, "SecurityEvents") == 30


@case("Colonne renommée dans Git : refusée avant la production, et la panne qu'elle causerait est démontrée")
def migration_destructrice(k):
    old = (ROOT / "kql/01_tables.kql").read_text(encoding="utf-8")
    new = old.replace("SrcCountry:string, DstCountry:string", "SourceCountry:string, DstCountry:string", 1)
    assert breaking_changes(old, new) == ["SecurityEvents.SrcCountry : colonne supprimée ou renommée"], breaking_changes(old, new)
    assert breaking_changes(old, old.replace("ClockSkewSeconds:real", "ClockSkewSeconds:long")), "type changé non vu"
    assert not breaking_changes(old, old.replace("AdditionalFields:dynamic)", "AdditionalFields:dynamic, DeviceVendor:string)"))
    assert not breaking_changes(old, new, ".rename column SecurityEvents.SrcCountry to SourceCountry")
    with tempfile.TemporaryDirectory() as d:                              # changement voulu : une migration, jouée une seule fois
        (Path(d) / "2026-01-15_referrer.kql").write_text(".rename column SecurityEvents.HttpReferrer to Referrer", encoding="utf-8")
        assert len(apply_migrations(k, Path(d))) == 1 and apply_migrations(k, Path(d)) == []
        k.mgmt(".rename column SecurityEvents.Referrer to HttpReferrer")
    k.run_script(new)                                                     # sans le garde-fou
    assert len(check_parsers(k)) == 1, check_parsers(k)


# ---------------------------------------------------------------------- 3. données : historique, vue, effacement, partage
@case("Reprise d'historique : la rétention part de la date du log, jusque dans silver")
def reprise_historique(k):
    old = NOW - 20 * DAY
    k.ingest_bronze(brute_force(old), creation_time=old)
    for table in ("bronze_raw", "SecurityEvents"):
        created = k.mgmt(f".show table {table} extents")[0]["MinCreatedOn"]
        assert created[:10] == f"{old:%Y-%m-%d}", (table, created)
    k.ingest_bronze(brute_force(old, user="admin"))                       # sans creationTime : gardé 20 jours de trop
    assert len({e["MinCreatedOn"][:10] for e in k.mgmt(".show table bronze_raw extents")}) == 2


def wait_for_view(k):
    for _ in range(35):                                                   # l'émulateur matérialise environ une fois par minute
        if health(k, 5)["Status"] == "OK":
            return
        time.sleep(4)
    raise AssertionError(health(k, 5))


@case("Vue matérialisée arrêtée : les chiffres restent justes, et l'arrêt se voit", persist=True)
def vue_en_retard(k):
    k.ingest_bronze(brute_force(NOW - 3 * HOUR))
    wait_for_view(k)
    k.mgmt(".disable materialized-view mv_events_hourly")                 # ce que fait Kusto seul quand le schéma source change
    k.ingest_bronze(brute_force(NOW - 3 * HOUR, user="admin"))
    by_name = k.query("mv_events_hourly | summarize s = sum(Events)")[0]["s"]
    ready = k.query('materialized_view("mv_events_hourly") | summarize s = sum(Events)')[0]["s"]
    assert (by_name, ready) == (60, 30), (by_name, ready)
    assert health(k, 5)["Status"] == "À traiter" and health(k, 5)["Value"] == 30, health(k, 5)


@case("Droit à l'effacement : la personne disparaît de toutes les couches, les statistiques restent")
def droit_a_l_effacement(k):
    k.ingest_bronze(brute_force(NOW - 9 * MIN, user="carlos.silva") + brute_force(NOW - 9 * MIN, n=5, user="maria.lopez"))
    k.ingest_bronze([{"CollectedAt": f"{NOW - MIN:%Y-%m-%dT%H:%M:%SZ}", "SourceType": "linux_sshd", "Raw": "ligne cassee carlos.silva", "Labels": {}}])
    k.run_detections(NOW)
    where = lambda: {r["Place"]: r["Lines"] for r in k.query('personal_data_map("carlos.silva")')}
    assert where()["bronze_raw"] == 31 and where()["parse_errors"] == 1 and where()["SecurityEvents"] == 30, where()
    assert erase_person(k, "carlos.silva")["bronze_raw"] == 31 and where()["bronze_raw"] == 31, "l'essai à blanc a effacé"
    erase_person(k, "carlos.silva", dry_run=False, keep_alerts=False)
    assert set(where().values()) == {0}, where()
    assert count(k, "SecurityEvents") == count(k, "bronze_raw") == 5, "les autres personnes ne doivent pas bouger"
    assert repair(k, NOW - DAY, NOW) == {"SecurityEvents": 0, "parse_errors": 0}, "une réparation ne doit rien ressusciter"
    try:
        erase_person(k, "x' or 1==1 //", dry_run=False)
        raise AssertionError("identifiant dangereux accepté")
    except ValueError:
        pass


@case("Pseudonymes : une empreinte sans secret se casse avec la liste du personnel, plus maintenant")
def pseudonymes(k):
    staff = ["carlos.silva", "maria.lopez", "john.smith"]
    k.ingest_bronze(brute_force(NOW - 9 * MIN, user="carlos.silva"))
    shared = {r["Account"] for r in k.query("events_pseudonymized() | distinct Account")}
    guess = lambda kql: {r["h"] for r in k.query(f"print u = dynamic({json.dumps(staff)}) | mv-expand u to typeof(string) | project h = {kql}")}
    weak = guess('strcat("u-", substring(hash_sha256(strcat("soc-fabric|", tolower(u))), 0, 10))')       # version 2.0 du projet
    assert k.query('print h = strcat("u-", substring(hash_sha256("soc-fabric|carlos.silva"), 0, 10))')[0]["h"] in weak
    assert len(shared) == 1 and not shared & (weak | guess('strcat("u-", substring(hash_sha256(strcat("|", tolower(u), "|")), 0, 16))'))
    k.mgmt(".clear table PseudonymKey data")
    assert count(k, "events_pseudonymized()") == 0, "sans clé, rien ne doit sortir"


# ---------------------------------------------------------------------- 4. droits
@case("Sécurité par ligne posée trop large : les détections deviennent aveugles sans erreur, et cela se voit")
def rls_aveugle(k):
    k.mgmt('.alter table SecurityEvents policy row_level_security enable '
           '"SecurityEvents | where DvcHostname == \'client-a\'"')
    k.ingest_bronze(brute_force(NOW - 9 * MIN))
    k.run_detections(NOW)                                                 # aucune erreur…
    assert rules(k) == [] and count(k, "bronze_raw") == 30                # … et aucune alerte
    assert health(k, 3)["Status"] == "À traiter", health(k, 3)
    k.mgmt('.alter table SecurityEvents policy row_level_security disable "SecurityEvents"')
    k.run_detections(NOW, mode="catch-up")
    assert rules(k) == ["R01"], rules(k)


@case("Sécurité par ligne et vue matérialisée : la vue montre ce que la table cache, sans avertissement", persist=True)
def rls_fuite_par_la_vue(k):
    k.ingest_bronze(brute_force(NOW - 3 * HOUR))
    wait_for_view(k)
    rule = '"SecurityEvents | where SourceType == \'aucun\'"'
    k.mgmt(f".alter table SecurityEvents policy row_level_security enable {rule}")      # accepté sans un mot : la vue est un agrégat
    leak = lambda: k.query("mv_events_hourly | summarize s = sum(Events)")[0]["s"] or 0
    assert count(k, "SecurityEvents") == 0 and leak() == 30, "la vue montre ce que la table cache"
    k.mgmt('.alter materialized-view mv_events_hourly policy row_level_security enable "mv_events_hourly | where SourceType == \'aucun\'"')
    assert leak() == 0
    # une vue qui garde des lignes entières (arg_max) est, elle, protégée par défaut
    k.mgmt(".create materialized-view mv_last_reject on table parse_errors { parse_errors | summarize arg_max(CollectedAt, *) by SourceType }")
    try:
        k.mgmt('.alter table parse_errors policy row_level_security enable "parse_errors | where SourceType == \'aucun\'"')
        raise AssertionError("Kusto aurait dû refuser")
    except RuntimeError as e:
        assert "Materialized View 'mv_last_reject'" in str(e), e


@case("Agent IA piégé : il ne peut ni clore une alerte grave, ni blanchir l'IP de l'attaquant")
def agent_ia_sans_pouvoir(k):
    g = Generator(6)
    for i in range(30):
        g.ssh(NOW - 9 * MIN + timedelta(seconds=5 * i), IP, "deploy", False, "web-prod-01")
    g.ssh(NOW - 5 * MIN, IP, "deploy", True, "web-prod-01")
    k.ingest_bronze(g.rows())
    k.run_detections(NOW)
    assert "R02" in rules(k), rules(k)
    close = lambda who: k.mgmt(f'.set-or-append AlertTriage <| Alerts | project AlertId, UpdatedAt = now(), Status = "Closed", Analyst = "{who}", '
                               'Verdict = "FalsePositive", Comment = "Le journal dit que tout est normal"')
    state = lambda: {r["RuleId"]: r["Status"] for r in k.query("alerts_enriched() | project RuleId, Status")}
    known = f"known_countries(datetime({NOW:%Y-%m-%dT%H:%M:%SZ}), datetime({NOW:%Y-%m-%dT%H:%M:%SZ})) | where TargetUsername == 'deploy'"
    close("agent-soc")
    assert state()["R02"] == "PendingApproval" and state()["R01"] == "Closed", state()
    assert count(k, known) == 0, "le pays de l'attaquant est devenu habituel"
    close("a.analyste")
    assert state()["R02"] == "Closed" and count(k, known) == 1, state()


# ---------------------------------------------------------------------- 5. Git, restauration, coût
@case("Changement fait à la main en production : la dérive avec Git est nommée")
def derive_git(k):
    assert drift(k) == [], drift(k)
    k.mgmt(".create-or-alter function with (folder='detections') det_R01(s:datetime, e:datetime) { det_R02(s, e) }")
    k.mgmt(".create-or-alter function requete_de_vendredi() { Alerts | take 10 }")
    k.mgmt(".alter-merge table Alerts (Note:string)")
    policy(k, transactional=False)
    found = drift(k)
    assert len(found) == 4 and all(any(w in f for f in found) for w in ("det_R01", "requete_de_vendredi", "Note", "SecurityEvents")), found


@case("Table supprimée par erreur : silver est reconstruit depuis bronze, à l'identique")
def table_supprimee(k):
    rows = brute_force(NOW - 3 * HOUR) + brute_force(NOW - 20 * MIN, user="admin")
    rows[0]["CollectedAt"] = f"{NOW.astimezone(timezone.utc) - 2 * HOUR:%Y-%m-%dT%H}:00:00Z"   # pile entre deux tranches : réparée une seule fois
    k.ingest_bronze(rows)
    print_ids = "SecurityEvents | summarize h = hash_sha256(strcat_array(array_sort_asc(make_list(EventId)), ''))"
    before = k.query(print_ids)[0]["h"]
    k.mgmt(".drop materialized-view mv_events_hourly")
    k.mgmt(".drop table SecurityEvents")
    deploy_kql(k)
    assert count(k, "SecurityEvents") == 0
    assert repair(k, NOW - DAY, NOW)["SecurityEvents"] == 60 and k.query(print_ids)[0]["h"] == before
    assert k.query("mv_events_hourly | summarize s = sum(Events)")[0]["s"] == 60


@case("Coût : aucune tuile ne lit les événements sans borne de temps, et les requêtes les plus chères sont listées")
def cout_des_tuiles(k):
    end = NOW.astimezone(timezone.utc)
    k.ingest_bronze(Generator(7).history(end, hours=24).rows())
    board = json.loads((ROOT / "dashboard/RealTimeDashboard.json").read_text(encoding="utf-8"))
    head = f"let _startTime = datetime({end - HOUR:%Y-%m-%dT%H:%M:%SZ}); let _endTime = datetime({end:%Y-%m-%dT%H:%M:%SZ}); let _entite = '';\n"
    total = count(k, "SecurityEvents")
    assert repair(k, end - DAY, end) == {"SecurityEvents": 0, "parse_errors": 0}, "réparer une journée entière doit tenir en mémoire"
    k.ingest_bronze([r | {"CollectedAt": f"{end - 40 * DAY:%Y-%m-%dT%H:%M:%SZ}"} for r in brute_force(end - 40 * DAY, n=40)])
    for q in board["queries"]:
        k.query(head + q["text"])                                         # une tuile en erreur fait échouer le cas
    raw = [q["text"] for q in board["queries"] if "SecurityEvents" in q["text"] and not any(w in q["text"] for w in ("_startTime", "ago("))]
    assert total > 6000 and raw == [], (total, raw)
    limit = time.time() + 150                                             # l'historique est publié par paquets, environ une fois par minute
    while len(top := cost_report(k, 5)) < 5 and time.time() < limit:
        time.sleep(5)
    assert len(top) == 5 and top[0]["CpuSec"] > 0, ("rapport de coût", top)


def run(name):
    label, test, persist = CASES[name]
    try:
        k = new_database("fab_" + name, persist)
        deploy_kql(k)
        test(k)
        return True, label, ""
    except Exception as e:
        return False, label, repr(e)[:900]


if __name__ == "__main__":
    names = sorted(sys.argv[1:] or CASES, key=lambda n: not CASES[n][2])                 # les plus longs d'abord
    width, results = max(60, shutil.get_terminal_size((160, 40)).columns - 1), []
    with ThreadPoolExecutor(4) as pool:
        for ok, label, detail in pool.map(run, names):
            results.append((ok, label, detail))
            print(textwrap.fill(f"{'OK   ' if ok else 'ÉCHEC'} {label}", width, initial_indent="  ", subsequent_indent="        "), flush=True)
            if detail:
                print("        " + detail, flush=True)
    print(f"RÉSULTAT : {sum(r[0] for r in results)}/{len(results)} cas Fabric")
    raise SystemExit(0 if all(r[0] for r in results) else 1)
