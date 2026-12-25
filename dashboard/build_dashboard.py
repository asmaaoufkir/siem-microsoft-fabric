"""
Real-Time Dashboard « as code » (rôle des dashboards Kibana pour le temps réel) : 6 pages.

    python dashboard/build_dashboard.py
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

OUT = Path(__file__).resolve().parent / "RealTimeDashboard.json"
NS = uuid.NAMESPACE_URL
W = "_startTime, _endTime"
EVENTS = "SecurityEvents | where TimeGenerated between (_startTime .. _endTime)"
ALERTS = "Alerts | where AlertTime between (_startTime .. _endTime)"
# Fabric colorie d'office les lignes contenant « High » ou « Critical » (fond noir, sans réglage pour l'éviter) : gravités en français
GRAVITE = "['Gravité'] = case(Severity == 'Critical', 'Critique', Severity == 'High', 'Élevée', Severity == 'Medium', 'Moyenne', 'Basse')"

# Entité proposée dans le filtre de la page Chasse : les plus risquées d'abord
ENTITIES = "entity_risk(7d) | top 30 by RiskIndex desc | project Entity"


def color(column: str, above: float, name: str) -> dict:
    """Règle de couleur : la cellule est colorée au-dessus d'un seuil (format relevé dans des dashboards exportés de Fabric)."""
    return {"id": uid("rule", column, above), "ruleType": "colorByCondition", "applyToColumn": column, "hideText": False, "applyTo": "cells",
            "conditions": [{"operator": ">", "column": column, "values": [str(above)]}], "chainingOperator": "and",
            "colorStyle": "bold", "color": name, "tag": "", "icon": None, "ruleName": "", "visualType": "table"}


def uid(*parts: object) -> str:
    return str(uuid.uuid5(NS, "/".join(map(str, parts))))


PALETTES = {"blue", "green", "purple", "orange", "pink", "yellow"}   # seules valeurs acceptées par Fabric (« red » bloque l'ouverture)


def heat(x: str, y: str, value: str, palette: str) -> dict:
    if palette not in PALETTES:
        raise ValueError(f"palette inconnue de Fabric : {palette}")
    return {"xColumn": x, "yColumn": y, "xColumnTitle": "", "yColumnTitle": "", "heatMap__dataColumn": value, "heatMap__colorPaletteKey": palette}


BUBBLES = {"map__type": "bubble", "map__latitudeColumn": "Latitude", "map__longitudeColumn": "Longitude", "map__labelColumn": "SrcIpAddr",
           "map__sizeColumn": "Signals", "map__sizeDisabled": False, "map__geoType": "numeric", "map__geoPointColumn": None}
RISK = {"colorRulesDisabled": False, "colorRules": [color("RiskScore", 69, "red")]}

# (page, titre, visuel, x, y, largeur, hauteur, requête, options) ; grille de 24 colonnes
TILES = [
    # ------------------------------------------------------------------ 1. que se passe-t-il maintenant ?
    ("soc", "Événements", "card", 0, 0, 4, 3, f"{EVENTS} | count", {}),
    ("soc", "Alertes", "card", 4, 0, 4, 3, f"{ALERTS} | count", {}),
    ("soc", "Alertes critiques", "card", 8, 0, 4, 3, f'{ALERTS} | where Severity == "Critical" | count', {}),
    ("soc", "IP externes hostiles", "card", 12, 0, 4, 3, f"attackers({W}) | count", {}),
    ("soc", "Événements par source", "stackedarea", 0, 3, 16, 6,
     f"{EVENTS} | summarize Events = count() by bin(TimeGenerated, 15m), SourceType", {}),
    ("soc", "Carte des attaques", "map", 16, 0, 8, 9,
     f"{EVENTS} | where isnotempty(TechniqueId) and isnotempty(SrcCountry)\n"
     "| summarize Signals = count() by SrcIpAddr\n| extend g = geo_info_from_ip_address(SrcIpAddr)\n"
     "| project SrcIpAddr, Signals, Latitude = todouble(g.latitude), Longitude = todouble(g.longitude)", BUBBLES),
    ("soc", "Dernières alertes", "table", 0, 9, 16, 9,
     f"{ALERTS} | project AlertTime, {GRAVITE}, RiskScore, RuleName, Entity, TechniqueId, EventCount | order by AlertTime desc | take 50", RISK),
    ("soc", "Alertes par gravité", "pie", 16, 9, 8, 9, f"{ALERTS} | summarize Alertes = count() by {GRAVITE}", {}),
    # ------------------------------------------------------------------ 2. l'attaque, étape par étape
    ("attaque", "Tactiques ATT&CK dans le temps (une intrusion allume une colonne)", "heatmap", 0, 0, 24, 8,
     f"tactic_timeline({W}, 30m) | order by Tactic desc, Slot asc | project Heure = Slot, Tactic, Signals", heat("Heure", "Tactic", "Signals", "orange")),
    ("attaque", "Chemin d'attaque par poste (minutes après le premier signal)", "table", 0, 8, 24, 5,
     f"attack_paths({W}) | order by Tactics desc | project DvcHostname, Tactics, Events, SpanMin, Path", {}),
    ("attaque", "Graphe d'attaque : de l'IP externe à la cible", "table", 0, 13, 12, 8,
     f"attack_graph({W}) | order by Host asc, MinutesAfterEntry asc | project Attacker, Host, Step, Target, MinutesAfterEntry", {}),
    ("attaque", "Incidents corrélés", "table", 12, 13, 12, 8,
     f"incidents() | order by LastSeen desc | project LastSeen, IncidentEntity, {GRAVITE}, AlertCount, Tactics, Rules, AssetRole", {}),
    # ------------------------------------------------------------------ 3. chasse
    ("chasse", "Attaquants externes classés par risque", "table", 0, 0, 14, 8,
     f"attackers({W}) | top 25 by Risk desc | project SrcIpAddr, Country, Risk, Foothold, Tactics, Sources, Signals, Techniques",
     {"colorRulesDisabled": False, "colorRules": [color("Risk", 69, "red")]}),
    ("chasse", "Connexions : qui insiste, qui est entré ?", "table", 14, 0, 10, 8,
     f"auth_pivot({W}) | order by Successes desc, Failures desc | project SrcIpAddr, Verdict, Failures, Accounts, LoggedOnAs", {}),
    ("chasse", "Sessions régulières vers Internet (C2)", "table", 0, 8, 14, 6,
     f"beaconing({W}) | top 15 by RegularPct desc | project SrcIpAddr, DstIpAddr, DstCountry, Verdict, Sessions, IntervalSec, RegularPct, MaxMB", {}),
    ("chasse", "Volume sorti par pays (Mo)", "bar", 14, 8, 10, 6, f"egress_by_country({W}) | top 10 by MB desc | project Country, MB", {}),
    ("chasse", "Attaques web par type", "bar", 0, 14, 8, 6, f"web_attacks({W}) | order by Requests desc | project Type, Requests", {}),
    ("chasse", "Échecs de connexion : mesurés et attendus", "line", 8, 14, 16, 6,
     "auth_failure_anomalies(1d)\n| mv-expand TimeGenerated to typeof(datetime), Failures to typeof(long), Baseline to typeof(real)\n"
     "| summarize ['Mesurés'] = sum(Failures), Attendus = round(sum(Baseline), 1) by TimeGenerated", {}),
    ("chasse", "Entités à risque", "table", 0, 20, 10, 8, "entity_risk(1d) | top 15 by RiskIndex desc", {}),
    ("chasse", "Chronologie de l'entité choisie", "table", 10, 20, 14, 8,
     "entity_timeline(_entite, 1d) | where isnotempty(TechniqueId)\n"
     "| project TimeGenerated, SourceType, TechniqueId, SrcIpAddr, DvcHostname, TargetUsername | order by TimeGenerated desc | take 200", {}),
    # ------------------------------------------------------------------ 4. identité cloud et agents IA
    ("identite", "Demandes MFA refusées", "card", 0, 0, 6, 3, f'{EVENTS} | where ResultCode == "500121" | count', {}),
    ("identite", "Connexions par code d'appareil", "card", 6, 0, 6, 3,
     f'{EVENTS} | where AuthProtocol == "deviceCode" and EventResult == "Success" | count', {}),
    ("identite", "Injections de prompt bloquées", "card", 12, 0, 6, 3,
     f'{EVENTS} | where SourceType == "ai_gateway" and EventResult == "Failure" | count', {}),
    ("identite", "Mo sortis par les agents IA", "card", 18, 0, 6, 3,
     f'{EVENTS} | where SourceType == "ai_gateway" | summarize round(sum(SrcBytes) / 1048576.0, 0)', {}),
    ("identite", "Connexions cloud par résultat", "line", 0, 3, 12, 7,
     f'{EVENTS} | where EventType == "CloudSignIn"\n| extend Resultat = case(ResultCode == "0", "réussie", ResultCode == "500121", "MFA refusé", "mot de passe faux")\n'
     "| summarize Connexions = count() by bin(TimeGenerated, 1h), Resultat", {}),
    ("identite", "Données sorties par agent IA (Mo)", "line", 12, 3, 12, 7,
     f'{EVENTS} | where SourceType == "ai_gateway" and EventType == "tool_call"\n'
     "| summarize Mo = round(sum(SrcBytes) / 1048576.0, 1) by bin(TimeGenerated, 1h), AppName", {}),
    ("identite", "Sessions cloud vues depuis plusieurs pays", "table", 0, 10, 12, 6,
     f'{EVENTS} | where SourceType == "entra_id" and isnotempty(SessionId) and EventResult == "Success"\n'
     "| summarize Debut = min(TimeGenerated), Ips = make_set(SrcIpAddr) by TargetUsername, SessionId, SrcCountry | order by Debut asc\n"
     "| summarize Pays = strcat_array(make_list(SrcCountry), \" -> \"), Adresses = sum(array_length(Ips)), n = count() by TargetUsername, SessionId\n"
     "| where n > 1 | project TargetUsername, SessionId, Pays, Adresses", {}),
    ("identite", "Consentements OAuth", "table", 12, 10, 12, 6,
     f'{EVENTS} | where EventType == "OAuthConsent"\n'
     "| project TimeGenerated, TargetUsername, AppName, Permissions = tostring(AdditionalFields.permissions), ['Éditeur vérifié'] = tostring(AdditionalFields.publisher_verified)", {}),
    ("identite", "Alertes identité et IA", "table", 0, 16, 24, 6,
     f'{ALERTS} | where RuleId in ("R12", "R13", "R14", "R15", "R16", "R17", "R18")\n'
     f"| project AlertTime, {GRAVITE}, RiskScore, RuleName, Entity, Evidence = tostring(Evidence) | order by AlertTime desc", RISK),
    # ------------------------------------------------------------------ 5. le SIEM est-il fiable ?
    ("sante", "Santé des sources", "table", 0, 0, 24, 6, "source_health() | order by SourceType asc",
     {"colorRulesDisabled": False, "colorRules": [color("MinutesSilent", 15, "red"), color("ParseErrorPct", 1, "yellow")]}),
    ("sante", "Arrivée des logs par source (un trou = une source muette)", "heatmap", 0, 6, 14, 7,
     f"source_heatmap({W}) | order by Slot asc | project Heure = Slot, SourceType, Events", heat("Heure", "SourceType", "Events", "blue")),
    ("sante", "Retard de collecte (secondes)", "line", 14, 6, 10, 7, f"ingest_lag({W}) | order by Slot asc", {}),
    ("sante", "Rejets de parsing par motif", "table", 0, 13, 14, 6,
     f"reject_patterns({W}) | top 10 by Rejects desc | project SourceType, Rejects, Shape, FirstSeen, LastSeen", {}),
    ("sante", "Champs remplis par source (%)", "table", 14, 13, 10, 6, f"field_completeness({W}) | order by SourceType asc", {}),
    ("sante", "Qualité par règle (vérité terrain simulée)", "table", 0, 19, 12, 9,
     "detection_quality() | lookup kind=leftouter detection_recall() on RuleId | order by RuleId asc\n"
     "| project RuleId, RuleName, PrecisionPct, RecallPct, Attacks, Detected, FalsePositives", {}),
    ("sante", "Rejeu des attaques simulées", "table", 12, 19, 12, 9,
     "attack_replay() | order by Start desc | project Start, Scenario, Stages, Verdict, DetectedAfterMin, Rules", {}),
    ("sante", "État de la plateforme Fabric", "table", 0, 28, 14, 7,
     "platform_health() | order by Rank asc | project ['Contrôle'] = Check, ['État'] = Status, Valeur = Value, ['Que faire'] = Advice", {}),
    ("sante", "Passages de détection par heure (un trou = pipeline arrêté)", "stackedcolumn", 14, 28, 10, 7,
     "DetectionRuns | where Slot between (_startTime .. _endTime) | summarize Passages = count() by bin(Slot, 1h), Mode", {}),
    # ------------------------------------------------------------------ 6. pilotage du SOC
    ("pilotage", "", "markdownCard", 0, 0, 24, 2,
     "**Prise en charge simulée.** Les statuts, analystes et délais de traitement viennent de `simulate_triage()` : ils montrent les indicateurs, "
     "pas le travail d'une vraie équipe. Les délais de **détection** sont mesurés.", {}),
    ("pilotage", "Objectifs de service par priorité (minutes)", "table", 0, 2, 24, 5, f"soc_metrics() | order by Priority asc | extend {GRAVITE} | project-away Severity | project-reorder Priority, ['Gravité']", {}),
    ("pilotage", "Alertes par heure et par gravité", "stackedcolumn", 0, 7, 12, 7,
     f"{ALERTS} | summarize Alertes = count() by bin(AlertTime, 1h), {GRAVITE}", {}),
    ("pilotage", "Délai de détection : les 10 règles les plus lentes (min)", "bar", 12, 7, 12, 7,
     f"alerts_enriched() | where AlertTime between (_startTime .. _endTime) | summarize Minutes = round(avg(DetectionDelayMin), 1) by RuleId | top 10 by Minutes desc", {}),
    ("pilotage", "Alertes par analyste", "bar", 0, 14, 8, 7,
     'alerts_enriched() | summarize Alertes = count() by Analyste = iff(isempty(Analyst), "non attribuée", Analyst) | order by Alertes desc', {}),
    ("pilotage", "Verdicts", "pie", 8, 14, 6, 7,
     'alerts_enriched() | summarize Alertes = count() by Verdict = iff(isempty(Verdict), "en attente", Verdict)', {}),
    ("pilotage", "Alertes à traiter, les plus risquées d'abord", "table", 14, 14, 10, 7,
     'alerts_enriched() | where Status != "Closed" | order by RiskScore desc, AlertTime asc | project AlertTime, RiskScore, RuleName, Entity, Status | take 25', RISK),
]
PAGES = [("soc", "SOC temps réel"), ("attaque", "Chaîne d'attaque"), ("chasse", "Chasse"), ("identite", "Identité et IA"),
         ("sante", "Santé du SIEM"), ("pilotage", "Pilotage du SOC")]
KQL_TILES = [t for t in TILES if t[2] != "markdownCard"]


def build(database_id: str = "__DATABASE_ID__", workspace_id: str = "__WORKSPACE_ID__",
          cluster_uri: str = "__CLUSTER_URI__") -> dict:
    ds = uid("datasource")
    source = {"kind": "inline", "dataSourceId": ds}
    tiles, queries = [], [{"id": uid("query", "entities"), "dataSource": source, "text": ENTITIES, "usedVariables": []}]
    for page, title, kind, x, y, w, h, text, options in TILES:
        qid = uid("query", page, title)
        tile = {"id": uid("tile", page, title), "title": title, "visualType": kind, "pageId": uid("page", page),
                "layout": {"x": x, "y": y, "width": w, "height": h}, "visualOptions": options}
        if kind == "markdownCard":
            tile["markdownText"] = text
        else:
            used = [v for v in ("_startTime", "_endTime", "_entite") if v in text]
            queries.append({"id": qid, "dataSource": source, "text": text, "usedVariables": used})
            tile["queryRef"] = {"kind": "query", "queryId": qid}
        tiles.append(tile)
    return {
        "schema_version": "60", "title": "SOC temps réel",
        "autoRefresh": {"enabled": True, "defaultInterval": "30s"},
        "tiles": tiles, "queries": queries, "baseQueries": [],
        "pages": [{"id": uid("page", p), "name": n} for p, n in PAGES],
        "dataSources": [{"kind": "kusto-trident", "scopeId": "kusto-trident", "clusterUri": cluster_uri, "database": database_id,
                         "name": "kqldb_soc", "id": ds, "workspace": workspace_id}],
        "parameters": [
            {"kind": "duration", "id": uid("param"), "displayName": "Période", "description": "",
             "beginVariableName": "_startTime", "endVariableName": "_endTime",
             "defaultValue": {"kind": "dynamic", "count": 24, "unit": "hours"}, "showOnPages": {"kind": "all"}},
            {"kind": "string", "id": uid("param", "entity"), "displayName": "Entité", "description": "", "variableName": "_entite",
             "selectionType": "scalar", "includeAllOption": False, "defaultValue": {"kind": "query-result"},
             "dataSource": {"kind": "query", "columns": {"value": "Entity"}, "queryRef": {"kind": "query", "queryId": uid("query", "entities")}},
             "showOnPages": {"kind": "selection", "pageIds": [uid("page", "chasse")]}}],
    }


if __name__ == "__main__":
    OUT.write_text(json.dumps(build(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"OK : {len(TILES)} tuiles sur {len(PAGES)} pages")
