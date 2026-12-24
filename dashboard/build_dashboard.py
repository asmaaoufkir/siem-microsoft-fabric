"""
Real-Time Dashboard « as code » (rôle des dashboards Kibana pour le temps réel).

    python dashboard/build_dashboard.py
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

OUT = Path(__file__).resolve().parent / "RealTimeDashboard.json"
NS = uuid.NAMESPACE_URL
WINDOW = "| where TimeGenerated between (_startTime .. _endTime)"
ALERTS = "Alerts | where AlertTime between (_startTime .. _endTime)"

# (page, titre, visuel, x, y, largeur, hauteur, requête, options)
TILES = [
    ("soc", "Événements", "card", 0, 0, 4, 3, f"SecurityEvents {WINDOW} | count", {}),
    ("soc", "Alertes", "card", 4, 0, 4, 3, f"{ALERTS} | count", {}),
    ("soc", "Alertes critiques", "card", 8, 0, 4, 3, f'{ALERTS} | where Severity == "Critical" | count', {}),
    ("soc", "IP externes hostiles", "card", 12, 0, 4, 3,
     f"SecurityEvents {WINDOW} | where isnotempty(TechniqueId) and isnotempty(SrcCountry) | summarize dcount(SrcIpAddr)", {}),
    ("soc", "Événements par source", "line", 0, 3, 16, 6,
     f"SecurityEvents {WINDOW} | summarize Events = count() by bin(TimeGenerated, 15m), SourceType", {}),
    ("soc", "Carte des attaques", "map", 16, 0, 8, 9,
     f"SecurityEvents {WINDOW} | where isnotempty(TechniqueId) and isnotempty(SrcCountry)\n"
     "| summarize Signals = count() by SrcIpAddr\n| extend g = geo_info_from_ip_address(SrcIpAddr)\n"
     "| project SrcIpAddr, Signals, Latitude = todouble(g.latitude), Longitude = todouble(g.longitude)",
     {"map__type": "bubble", "map__latitudeColumn": "Latitude", "map__longitudeColumn": "Longitude"}),
    ("soc", "Dernières alertes", "table", 0, 9, 24, 8,
     f"{ALERTS} | project AlertTime, Severity, RuleName, Entity, TechniqueId, EventCount | order by AlertTime desc | take 50", {}),
    ("hunt", "Anomalies d'échecs d'authentification", "line", 0, 0, 24, 7,
     "auth_failure_anomalies(1d)\n| mv-expand TimeGenerated to typeof(datetime), Failures to typeof(long), Baseline to typeof(real)\n"
     "| summarize Failures = sum(Failures), Baseline = sum(Baseline) by TimeGenerated", {}),
    ("hunt", "Incidents corrélés", "table", 0, 7, 24, 7, "incidents() | order by LastSeen desc", {}),
    ("hunt", "Entités à risque", "table", 0, 14, 12, 7, "entity_risk(1d) | top 15 by RiskIndex desc", {}),
    ("hunt", "Chronologie du poste le plus à risque", "table", 12, 14, 12, 7,
     "let e = toscalar(entity_risk(1d) | top 1 by RiskIndex desc | project Entity);\n"
     "SecurityEvents | where TimeGenerated > ago(1d) and DvcHostname == e and isnotempty(TechniqueId)\n"
     "| project TimeGenerated, DvcHostname, TechniqueId, TargetUsername, SrcIpAddr | order by TimeGenerated desc | take 100", {}),
    ("health", "Santé des sources", "table", 0, 0, 24, 6, "source_health()", {}),
    ("health", "Rejets de parsing", "line", 0, 6, 12, 7,
     "parse_errors | where CollectedAt between (_startTime .. _endTime) | summarize Errors = count() by bin(CollectedAt, 1h), SourceType", {}),
    ("health", "Précision des règles", "table", 12, 6, 12, 7, "detection_quality() | order by RuleId asc", {}),
]
PAGES = [("soc", "SOC temps réel"), ("hunt", "Investigation"), ("health", "Santé du SIEM")]


def uid(*parts: object) -> str:
    return str(uuid.uuid5(NS, "/".join(map(str, parts))))


def build(database_id: str = "__DATABASE_ID__", workspace_id: str = "__WORKSPACE_ID__",
          cluster_uri: str = "__CLUSTER_URI__") -> dict:
    ds = uid("datasource")
    tiles, queries = [], []
    for page, title, kind, x, y, w, h, text, options in TILES:
        qid = uid("query", page, title)
        used = [v for v in ("_startTime", "_endTime") if v in text]
        queries.append({"id": qid, "dataSource": {"kind": "inline", "dataSourceId": ds}, "text": text, "usedVariables": used})
        tiles.append({"id": uid("tile", page, title), "title": title, "visualType": kind, "pageId": uid("page", page),
                      "layout": {"x": x, "y": y, "width": w, "height": h},
                      "queryRef": {"kind": "query", "queryId": qid}, "visualOptions": options})
    return {
        "schema_version": "60", "title": "SOC temps réel",
        "autoRefresh": {"enabled": True, "defaultInterval": "30s"},
        "tiles": tiles, "queries": queries, "baseQueries": [],
        "pages": [{"id": uid("page", p), "name": n} for p, n in PAGES],
        "dataSources": [{"kind": "kusto-trident", "scopeId": "kusto-trident", "clusterUri": cluster_uri, "database": database_id,
                         "name": "kqldb_soc", "id": ds, "workspace": workspace_id}],
        "parameters": [{"kind": "duration", "id": uid("param"), "displayName": "Période", "description": "",
                        "beginVariableName": "_startTime", "endVariableName": "_endTime",
                        "defaultValue": {"kind": "dynamic", "count": 24, "unit": "hours"}, "showOnPages": {"kind": "all"}}],
    }


if __name__ == "__main__":
    OUT.write_text(json.dumps(build(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"OK : {len(TILES)} tuiles sur {len(PAGES)} pages")
