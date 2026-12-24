"""
Test de bout en bout sur l'émulateur Kusto local :
déploie tout le KQL, ingère des logs bruts, rejoue les détections, mesure le résultat.

    docker compose -f tests/docker-compose.yml up -d
    python tests/test_siem.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator")]

from kql_client import Kusto                      # noqa: E402
from siem_gen import Generator                    # noqa: E402

URI = "http://localhost:8089"
DB = "soc_test"
RULES = [f"R{i:02d}" for i in range(1, 13)]


def setup_database() -> Kusto:
    admin = Kusto(URI, "NetDefaultDB")
    if any(r["DatabaseName"] == DB for r in admin.mgmt(".show databases")):
        admin.mgmt(f".drop database {DB}")
    admin.mgmt(f".create database {DB} volatile")
    return Kusto(URI, DB)


def main() -> int:
    k = setup_database()
    for script in sorted((ROOT / "kql").glob("*.kql")):
        print(f"deploy {script.name}: {k.run_script(script.read_text(encoding='utf-8'))} commandes")

    end = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    gen = Generator(seed=7).history(end, hours=24)
    rows = gen.rows()
    k.load_threat_intel(gen.threat_intel())
    k.ingest_bronze(rows)

    # un utilisateur légitime se connecte depuis un pays inhabituel (cible de R12)
    travel = Generator(seed=99)
    travel.ssh(end - timedelta(minutes=30), "175.45.176.77", "yuki.tanaka", True, "bastion-01",
               {"ground_truth": "malicious", "scenario": "stolen_password", "stage": "04-initial-access"})
    k.ingest_bronze(travel.rows())
    print(f"ingest : {len(rows) + 1} lignes brutes")
    print(f"replay : {k.replay_detections(end - timedelta(hours=24), end)} exécutions des règles")

    one = lambda q: k.query(q)[0]
    silver = one("SecurityEvents | count")["Count"]
    errors = one("parse_errors | count")["Count"]
    result = {
        "bronze_rows": one("bronze_raw | count")["Count"],
        "silver_rows": silver,
        "parse_error_rows": errors,
        "by_source": k.query("SecurityEvents | summarize Events=count() by SourceType | order by SourceType asc"),
        "geo_resolved_pct": one("SecurityEvents | where isnotempty(SrcIpAddr) and not(ipv4_is_private(SrcIpAddr)) | summarize p=round(100.0*countif(isnotempty(SrcCountry))/count(),1)")["p"],
        "alerts_by_rule": k.query("Alerts | summarize Alerts=count() by RuleId | order by RuleId asc"),
        "detection_quality": k.query("detection_quality() | order by RuleId asc"),
        "kill_chain_coverage": k.query("kill_chain_coverage() | order by Stage asc"),
        "incidents": one("incidents() | count")["Count"],
        "top_risk": k.query("entity_risk(2d) | top 5 by RiskIndex desc"),
        "source_health": k.query("source_health() | project SourceType, Events24h, ParseErrors24h, ParseErrorPct, P95LagSeconds, Health"),
        "materialized_view_events": one("events_hourly() | summarize s=sum(Events)")["s"],
        "anomaly_series": one("auth_failure_anomalies(1d) | count")["Count"],
    }

    checks = {
        "aucune ligne perdue (silver + rejets = bronze)": silver + errors == result["bronze_rows"],
        "vue matérialisée cohérente avec silver": result["materialized_view_events"] == silver,
        "les 12 règles se déclenchent": [r["RuleId"] for r in result["alerts_by_rule"]] == RULES,
        "précision >= 90 % par règle": all(r["PrecisionPct"] >= 90 for r in result["detection_quality"]),
        "chaque étape de la kill chain est détectée": len(result["kill_chain_coverage"]) == 10 and all(r["Covered"] > 0 for r in result["kill_chain_coverage"]),
    }
    result["checks"] = checks
    result["run_at_utc"] = end.isoformat()
    (ROOT / "tests" / "last_results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=1, ensure_ascii=False))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
