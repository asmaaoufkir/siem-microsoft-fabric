"""
Test de bout en bout sur l'émulateur Kusto local :
déploie tout le KQL, ingère des logs bruts, rejoue les détections, mesure le résultat.

    docker compose -f tests/docker-compose.yml up -d
    python tests/test_siem.py
"""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator")]

from kql_client import Kusto                      # noqa: E402
from siem_gen import Generator                    # noqa: E402

URI = os.environ.get("KUSTO_URL", "http://127.0.0.1:8089")
DB = os.environ.get("KUSTO_DB", "soc")
RULES = [f"R{i:02d}" for i in range(1, 22)]
MIN_PRECISION, MIN_RECALL = 95, 80


def new_database(name: str, persist: bool = False) -> Kusto:
    """En mémoire par défaut. persist : sur le disque du conteneur, seul mode où l'émulateur matérialise les vues (environ 1 min)."""
    admin = Kusto(URI, "NetDefaultDB")
    if any(r["DatabaseName"] == name for r in admin.mgmt(".show databases")):
        admin.mgmt(f".drop database {name}")
    folder = f"/kustodata/dbs/{name}_{int(time.time())}"
    admin.mgmt(f".create database {name} " + (f'persist (@"{folder}/md", @"{folder}/data")' if persist else "volatile"))
    return Kusto(URI, name)


def deploy_kql(k: Kusto) -> int:
    return sum(k.run_script(f.read_text(encoding="utf-8")) for f in sorted((ROOT / "kql").glob("*.kql")))


def main() -> int:
    """SEED et END_OFFSET_H (heures) permettent de vérifier que le résultat ne dépend ni du tirage ni de l'heure."""
    t0 = time.time()
    seed, offset = int(os.environ.get("SEED", 7)), float(os.environ.get("END_OFFSET_H", 0))
    k = new_database(DB)
    print(f"KQL    : {deploy_kql(k)} commandes")
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(hours=offset)
    gen = Generator(seed=seed).history(end, hours=24)
    rows = gen.rows()
    k.load_threat_intel(gen.threat_intel())
    k.ingest_bronze(rows)
    print(f"ingest : {len(rows)} lignes brutes ({time.time() - t0:.0f} s)")
    print(f"replay : {k.replay_detections(end - timedelta(hours=24), end)} exécutions des règles ({time.time() - t0:.0f} s)")
    k.mgmt(f".set-or-append AlertTriage <| simulate_triage(datetime({end:%Y-%m-%dT%H:%M:%SZ}))")

    one = lambda q: k.query(q)[0]
    silver = one("SecurityEvents | count")["Count"]
    errors = one("parse_errors | count")["Count"]
    window = f"datetime({end - timedelta(hours=24):%Y-%m-%dT%H:%M:%SZ}), datetime({end:%Y-%m-%dT%H:%M:%SZ})"
    result = {
        "bronze_rows": one("bronze_raw | count")["Count"],
        "silver_rows": silver,
        "parse_error_rows": errors,
        "by_source": k.query("SecurityEvents | summarize Events=count() by SourceType | order by SourceType asc"),
        "geo_resolved_pct": one("SecurityEvents | where is_public_ip(SrcIpAddr) | summarize p=round(100.0*countif(isnotempty(SrcCountry))/count(),1)")["p"],
        "alerts": one("Alerts | count")["Count"],
        "alerts_by_rule": k.query("Alerts | summarize Alerts=count() by RuleId | order by RuleId asc"),
        "detection_quality": k.query("detection_quality() | order by RuleId asc"),
        "detection_recall": k.query("detection_recall() | order by RuleId asc"),
        "kill_chain_coverage": k.query("kill_chain_coverage() | order by Stage asc"),
        "silent_sources": k.query("Alerts | where RuleId == 'R20' | project AlertTime, Entity, Evidence"),
        "attack_replay": k.query("attack_replay() | order by Start asc | project Scenario, Stages, Events, Verdict, DetectedAfterMin, Rules"),
        "incidents": one("incidents() | count")["Count"],
        "top_risk": k.query("entity_risk(2d) | top 5 by RiskIndex desc"),
        "source_health": k.query("source_health() | order by SourceType asc | project SourceType, Events24h, ParseErrors24h, ParseErrorPct, P95LagSeconds, Duplicates24h, SkewedEvents, Health"),
        "soc_metrics": k.query("soc_metrics() | order by Priority asc"),
        "attack_graph": k.query(f"attack_graph({window}) | order by Host asc, MinutesAfterEntry asc | project Host, Step, TargetRole, MinutesAfterEntry"),
        "attack_paths": k.query(f"attack_paths({window}) | project DvcHostname, Tactics, SpanMin, Path"),
        "auth_pivot_benign": one(f"let bad = SecurityEvents | where tostring(Labels.ground_truth) == 'malicious' | distinct SrcIpAddr; auth_pivot({window}) | where SrcIpAddr !in (bad) | count")["Count"],
        "attackers_benign": one(f"let bad = SecurityEvents | where tostring(Labels.ground_truth) == 'malicious' | distinct SrcIpAddr; attackers({window}) | where SrcIpAddr !in (bad) | count")["Count"],
        "materialized_view_events": one("events_hourly() | summarize s=sum(Events)")["s"],
        "anomaly_series": one("auth_failure_anomalies(1d) | count")["Count"],
    }
    checks = {
        "aucune ligne perdue (silver + rejets = bronze)": silver + errors == result["bronze_rows"],
        "vue matérialisée cohérente avec silver": result["materialized_view_events"] == silver,
        "chaque alerte a un identifiant unique": one("Alerts | summarize u=count_distinct(AlertId)")["u"] == result["alerts"],
        "les 21 règles se déclenchent": [r["RuleId"] for r in result["alerts_by_rule"]] == RULES,
        f"précision >= {MIN_PRECISION} % par règle": all(r["PrecisionPct"] >= MIN_PRECISION for r in result["detection_quality"]),
        f"rappel >= {MIN_RECALL} % par règle": len(result["detection_recall"]) == 19 and all(r["RecallPct"] >= MIN_RECALL for r in result["detection_recall"]),
        "chaque étape de la kill chain est détectée": len(result["kill_chain_coverage"]) == 10 and all(r["Covered"] > 0 for r in result["kill_chain_coverage"]),
        "chasse : 2 chemins d'attaque, aucun utilisateur légitime accusé": len(result["attack_paths"]) == 2 and max(p["SpanMin"] for p in result["attack_paths"]) <= 45 and result["auth_pivot_benign"] == result["attackers_benign"] == 0,
        "chaque attaque injectée est détectée": all(r["Verdict"] == "DÉTECTÉE" for r in result["attack_replay"]),
    }
    days = {r["TableName"]: r for r in k.mgmt(""".show tables details | project TableName,
        Keep = toint(totimespan(todynamic(RetentionPolicy).SoftDeletePeriod) / 1d), Hot = toint(totimespan(todynamic(CachingPolicy).DataHotSpan) / 1d)""")}
    growing = [days[t] for t in ("bronze_raw", "SecurityEvents", "parse_errors", "Alerts", "AlertTriage", "AlertNotifications", "DetectionRuns")]
    checks["brut gardé aussi longtemps que le propre (reconstruction possible)"] = days["bronze_raw"]["Keep"] >= days["SecurityEvents"]["Keep"]
    checks["conservation et cache limités sur chaque table qui grossit"] = all((r["Keep"] or 9999) <= 365 and (r["Hot"] or 9999) <= 90 for r in growing)      # vide = aucune limite
    result |= {"checks": checks, "run_at_utc": end.isoformat(), "duration_s": round(time.time() - t0)}
    if DB == "soc":
        (ROOT / "tests" / "last_results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    for name in ("alerts_by_rule", "silent_sources", "detection_quality", "detection_recall", "attack_replay", "attack_graph") if "-v" in sys.argv else ():
        print(name, *[tuple(r.values()) for r in result[name]], sep="\n  ")
    print(f"alertes: {result['alerts']} ; incidents : {result['incidents']}")
    for name, ok in checks.items():
        print(f"  {'OK    ' if ok else 'ÉCHEC '} {name}")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
