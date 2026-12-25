"""
Power BI « as code » : génère le modèle sémantique (TMDL, DirectQuery sur l'Eventhouse)
et le rapport (PBIR). La sortie est au format projet Power BI, versionnable dans Git.

    python powerbi/build_powerbi.py
"""

from __future__ import annotations

import json
import shutil
import uuid
from pathlib import Path

OUT = Path(__file__).resolve().parent
MODEL, REPORT = OUT / "SOC.SemanticModel", OUT / "SOC.Report"
S, I, D, T = "string", "int64", "double", "dateTime"

# table -> (requête KQL, mode de stockage, colonnes)
TABLES = {
    "Alerts": ("alerts_enriched()", "directQuery", [
        ("AlertId", S), ("AlertTime", T), ("AlertDate", T), ("RuleId", S), ("RuleName", S), ("Severity", S),
        ("RiskScore", I), ("TechniqueId", S), ("TacticName", S), ("Entity", S), ("EntityType", S), ("SrcIpAddr", S),
        ("DvcHostname", S), ("FirstSeen", T), ("LastSeen", T), ("EventCount", I), ("DetectionDelayMin", D),
        ("Status", S), ("Analyst", S), ("Verdict", S), ("Evidence", S)]),
    "Events": ("events_hourly()", "directQuery", [
        ("Hour", T), ("EventDate", T), ("SourceType", S), ("EventCategory", S), ("EventResult", S),
        ("SrcCountry", S), ("TechniqueId", S), ("Events", I)]),
    "Incidents": ("incidents()", "directQuery", [
        ("IncidentId", S), ("IncidentDate", T), ("IncidentEntity", S), ("Severity", S), ("AlertCount", I),
        ("Tactics", I), ("Rules", S), ("FirstSeen", T), ("LastSeen", T), ("AssetRole", S), ("Criticality", I)]),
    "EntityRisk": ("entity_risk(7d)", "directQuery", [
        ("Entity", S), ("RiskIndex", D), ("RiskLevel", S), ("Rules", I), ("Alerts", I), ("Criticality", I), ("AssetRole", S)]),
    "SourceHealth": ("source_health()", "directQuery", [
        ("SourceType", S), ("LastEvent", T), ("Events24h", I), ("P95LagSeconds", D), ("ParseErrors24h", I),
        ("MinutesSilent", I), ("ParseErrorPct", D), ("Health", S)]),
    "DetectionQuality": ("detection_quality()", "directQuery", [
        ("RuleId", S), ("RuleName", S), ("EventsFired", I), ("TruePositives", I), ("FalsePositives", I), ("PrecisionPct", D)]),
    "KillChainCoverage": ("kill_chain_coverage()", "directQuery", [
        ("Stage", S), ("Events", I), ("TaggedAtIngest", I), ("Covered", I), ("SignalsPct", D), ("WithRulesPct", D)]),
    "DetectionRecall": ("detection_recall()", "directQuery", [
        ("RuleId", S), ("Attacks", I), ("Detected", I), ("RecallPct", D)]),
    "Attackers": ("attackers(ago(7d), now())", "directQuery", [
        ("SrcIpAddr", S), ("Country", S), ("Risk", I), ("Foothold", S), ("Tactics", I), ("Sources", I), ("Techniques", S), ("Signals", I), ("FirstSeen", T)]),
    "AttackReplay": ("attack_replay()", "directQuery", [
        ("Start", T), ("Scenario", S), ("Stages", I), ("Events", I), ("Verdict", S), ("DetectedAfterMin", I), ("Rules", S)]),
    "Identity": ("identity_hourly()", "directQuery", [
        ("Hour", T), ("EventDate", T), ("SrcCountry", S), ("AppName", S), ("Outcome", S), ("SignIns", I)]),
    "AiAgents": ("ai_hourly()", "directQuery", [
        ("Hour", T), ("EventDate", T), ("Agent", S), ("Calls", I), ("Blocked", I), ("OutMB", D)]),
    "SocKpi": ("soc_metrics()", "directQuery", [
        ("Priority", S), ("Severity", S), ("AlertCount", I), ("Acked", I), ("Closed", I), ("FalsePositives", I), ("MttdMin", D), ("MttaMin", D),
        ("AckTargetMin", I), ("SlaPct", D), ("MttrMin", D)]),
    "Rules": ("DetectionRules", "dual", [
        ("RuleId", S), ("RuleName", S), ("Severity", S), ("RiskScore", I), ("TechniqueId", S), ("EntityType", S),
        ("SuppressionMinutes", I), ("Playbook", S)]),
    "Mitre": ("MitreTechniques", "dual", [
        ("TechniqueId", S), ("TechniqueName", S), ("TacticId", S), ("TacticName", S), ("TacticOrder", I)]),
}

MEASURES = {
    "Alerts": [
        ("Nb alertes", "COUNTROWS(Alerts)", "#,##0"),
        ("Alertes critiques", 'CALCULATE([Nb alertes], Alerts[Severity] = "Critical")', "#,##0"),
        ("Alertes ouvertes", 'CALCULATE([Nb alertes], Alerts[Status] <> "Closed")', "#,##0"),
        ("Délai de détection moyen (min)", "AVERAGE(Alerts[DetectionDelayMin])", "#,##0.0"),
        ("Techniques ATT&CK détectées", "DISTINCTCOUNT(Alerts[TechniqueId])", "#,##0"),
    ],
    "Events": [
        ("Événements", "SUM(Events[Events])", "#,##0"),
        ("Échecs d'authentification", 'CALCULATE([Événements], Events[EventCategory] = "Authentication", Events[EventResult] = "Failure")', "#,##0"),
    ],
    "Incidents": [
        ("Nb incidents", "COUNTROWS(Incidents)", "#,##0"),
        ("Incidents critiques", 'CALCULATE([Nb incidents], Incidents[Severity] = "Critical")', "#,##0"),
    ],
    "DetectionQuality": [
        ("Précision des règles", "DIVIDE(SUM(DetectionQuality[TruePositives]), SUM(DetectionQuality[EventsFired]))", "0.0 %"),
    ],
    "DetectionRecall": [
        ("Rappel des règles", "DIVIDE(SUM(DetectionRecall[Detected]), SUM(DetectionRecall[Attacks]))", "0.0 %"),
    ],
    "Identity": [
        ("Connexions cloud", "SUM(Identity[SignIns])", "#,##0"),
        ("Demandes MFA refusées", 'CALCULATE([Connexions cloud], Identity[Outcome] = "MFA refusé")', "#,##0"),
    ],
    "AiAgents": [
        ("Appels aux agents IA", "SUM(AiAgents[Calls])", "#,##0"),
        ("Appels bloqués", "SUM(AiAgents[Blocked])", "#,##0"),
        ("Mo sortis par les agents", "SUM(AiAgents[OutMB])", "#,##0.0"),
    ],
}

RELATIONSHIPS = [
    ("Alerts.AlertDate", "Calendar.Date"), ("Events.EventDate", "Calendar.Date"),
    ("Incidents.IncidentDate", "Calendar.Date"), ("Alerts.RuleId", "Rules.RuleId"),
    ("DetectionQuality.RuleId", "Rules.RuleId"), ("DetectionRecall.RuleId", "Rules.RuleId"),
    ("Identity.EventDate", "Calendar.Date"), ("AiAgents.EventDate", "Calendar.Date"), ("Alerts.TechniqueId", "Mitre.TechniqueId"),
    ("Events.TechniqueId", "Mitre.TechniqueId"),
]


def q(name: str) -> str:
    return name if name.isidentifier() and name.isascii() else "'" + name.replace("'", "''") + "'"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def dump(path: Path, obj: dict) -> None:
    write(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def platform(path: Path, kind: str, name: str) -> None:
    dump(path / ".platform", {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/gitIntegration/platformProperties/2.0.0/schema.json",
        "metadata": {"type": kind, "displayName": name},
        "config": {"version": "2.0", "logicalId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"siem-fabric/{kind}/{name}"))}})


def build_model() -> None:
    d = MODEL / "definition"
    dump(MODEL / "definition.pbism", {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/item/semanticModel/definitionProperties/1.0.0/schema.json",
        "version": "5.0", "settings": {"qnaEnabled": False}})
    platform(MODEL, "SemanticModel", "SOC")
    write(d / "database.tmdl", "database\n\tcompatibilityLevel: 1604\n")
    write(d / "model.tmdl", "model Model\n\tculture: fr-FR\n\tdefaultPowerBIDataSourceVersion: powerBI_V3\n\tdiscourageImplicitMeasures\n\n"
          + "".join(f"ref table {t}\n" for t in [*TABLES, "Calendar"]))
    write(d / "expressions.tmdl", "".join(
        f'expression {n} = "{v}" meta [IsParameterQuery=true, Type="Text", IsParameterQueryRequired=true]\n\n'
        for n, v in [("ClusterUri", "__CLUSTER_URI__"), ("DatabaseName", "__DATABASE_NAME__")]))

    for table, (kql, mode, columns) in TABLES.items():
        lines = [f"table {table}", ""]
        for name, dax, fmt in MEASURES.get(table, []):
            lines += [f"\tmeasure {q(name)} = {dax}", f"\t\tformatString: {fmt}", ""]
        for name, kind in columns:
            lines += [f"\tcolumn {name}", f"\t\tdataType: {kind}", "\t\tsummarizeBy: none", f"\t\tsourceColumn: {name}", ""]
        lines += [f"\tpartition {table} = m", f"\t\tmode: {mode}", "\t\tsource =",
                  "\t\t\t\tlet",
                  f'\t\t\t\t    Source = AzureDataExplorer.Contents(ClusterUri, DatabaseName, "{kql}")',
                  "\t\t\t\tin",
                  "\t\t\t\t    Source", ""]
        write(d / "tables" / f"{table}.tmdl", "\n".join(lines))

    write(d / "tables" / "Calendar.tmdl", "\n".join([
        "table Calendar", "\tdataCategory: Time", "",
        "\tcolumn Date", "\t\tdataType: dateTime", "\t\tisKey", "\t\tformatString: dd/MM/yyyy", "\t\tsummarizeBy: none",
        "\t\tisNameInferred", "\t\tsourceColumn: [Date]", "",
        "\tpartition Calendar = calculated", "\t\tmode: import", "\t\tsource = CALENDAR(TODAY() - 90, TODAY() + 1)", ""]))

    rels = []
    for src, dst in RELATIONSHIPS:
        rid = uuid.uuid5(uuid.NAMESPACE_URL, src + dst)
        rels.append(f"relationship {rid}\n\tfromColumn: {src}\n\ttoColumn: {dst}\n")
    write(d / "relationships.tmdl", "\n".join(rels))


# ---------------------------------------------------------------------- rapport
def col(table: str, name: str) -> dict:
    return {"field": {"Column": {"Expression": {"SourceRef": {"Entity": table}}, "Property": name}},
            "queryRef": f"{table}.{name}", "nativeQueryRef": name}


def mea(table: str, name: str) -> dict:
    return {"field": {"Measure": {"Expression": {"SourceRef": {"Entity": table}}, "Property": name}},
            "queryRef": f"{table}.{name}", "nativeQueryRef": name}


def lit(value: str) -> dict:
    return {"expr": {"Literal": {"Value": value}}}


def visual(kind: str, title: str, x: int, y: int, w: int, h: int, **roles) -> dict:
    return {"visualType": kind, "title": title, "pos": (x, y, w, h), "roles": roles}


def columns(table: str, *names: str) -> list:
    return [col(table, n) for n in names]


PAGES = [
    ("posture", "Posture de sécurité", [
        visual("cardVisual", "Indicateurs clés", 20, 20, 1240, 130, Data=[
            mea("Events", "Événements"), mea("Alerts", "Nb alertes"), mea("Alerts", "Alertes critiques"),
            mea("Incidents", "Nb incidents"), mea("Alerts", "Délai de détection moyen (min)")]),
        visual("lineChart", "Événements par heure et par source", 20, 170, 820, 260,
               Category=[col("Events", "Hour")], Series=[col("Events", "SourceType")], Y=[mea("Events", "Événements")]),
        visual("donutChart", "Alertes par sévérité", 860, 170, 400, 260,
               Category=[col("Alerts", "Severity")], Y=[mea("Alerts", "Nb alertes")]),
        visual("clusteredBarChart", "Alertes par règle", 20, 450, 620, 250,
               Category=[col("Alerts", "RuleName")], Y=[mea("Alerts", "Nb alertes")]),
        visual("clusteredBarChart", "Échecs d'authentification par pays source", 660, 450, 600, 250,
               Category=[col("Events", "SrcCountry")], Y=[mea("Events", "Échecs d'authentification")]),
    ]),
    ("incidents", "Incidents et risque", [
        visual("tableEx", "Incidents corrélés", 20, 20, 1240, 250, Values=columns(
            "Incidents", "IncidentId", "IncidentEntity", "Severity", "AlertCount", "Tactics", "Rules", "FirstSeen", "LastSeen")),
        visual("tableEx", "Entités les plus à risque (risk-based alerting)", 20, 290, 520, 410, Values=columns(
            "EntityRisk", "Entity", "RiskIndex", "RiskLevel", "Rules", "AssetRole")),
        visual("tableEx", "Alertes", 560, 290, 700, 410, Values=columns(
            "Alerts", "AlertTime", "RuleName", "Severity", "Entity", "Status")),
    ]),
    ("mitre", "MITRE ATT&CK", [
        visual("pivotTable", "Matrice tactiques × techniques (alertes)", 20, 20, 760, 420,
               Rows=[col("Mitre", "TacticName"), col("Mitre", "TechniqueName")], Values=[mea("Alerts", "Nb alertes")]),
        visual("clusteredBarChart", "Alertes par tactique", 800, 20, 460, 420,
               Category=[col("Mitre", "TacticName")], Y=[mea("Alerts", "Nb alertes")]),
        visual("tableEx", "Couverture de la kill chain simulée", 20, 460, 1240, 240, Values=columns(
            "KillChainCoverage", "Stage", "Events", "TaggedAtIngest", "Covered", "SignalsPct", "WithRulesPct")),
    ]),
    ("attaquants", "Attaquants et rejeu", [
        visual("tableEx", "Attaquants externes classés par risque", 20, 20, 1240, 330, Values=columns(
            "Attackers", "SrcIpAddr", "Country", "Risk", "Foothold", "Tactics", "Sources", "Signals", "Techniques")),
        visual("tableEx", "Rejeu des attaques simulées : détectées, et en combien de temps", 20, 370, 1240, 330, Values=columns(
            "AttackReplay", "Start", "Scenario", "Stages", "Events", "Verdict", "DetectedAfterMin", "Rules")),
    ]),
    ("identite", "Identité et agents IA", [
        visual("cardVisual", "Indicateurs clés", 20, 20, 1240, 130, Data=[
            mea("Identity", "Connexions cloud"), mea("Identity", "Demandes MFA refusées"), mea("AiAgents", "Appels aux agents IA"),
            mea("AiAgents", "Appels bloqués"), mea("AiAgents", "Mo sortis par les agents")]),
        visual("lineChart", "Connexions cloud par résultat", 20, 170, 610, 260,
               Category=[col("Identity", "Hour")], Series=[col("Identity", "Outcome")], Y=[mea("Identity", "Connexions cloud")]),
        visual("lineChart", "Données sorties par agent IA (Mo)", 650, 170, 610, 260,
               Category=[col("AiAgents", "Hour")], Series=[col("AiAgents", "Agent")], Y=[mea("AiAgents", "Mo sortis par les agents")]),
        visual("clusteredBarChart", "Connexions cloud par pays", 20, 450, 610, 250,
               Category=[col("Identity", "SrcCountry")], Y=[mea("Identity", "Connexions cloud")]),
        visual("clusteredBarChart", "Appels bloqués par agent", 650, 450, 610, 250,
               Category=[col("AiAgents", "Agent")], Y=[mea("AiAgents", "Appels bloqués")]),
    ]),
    ("pilotage", "Pilotage du SOC", [
        visual("tableEx", "Objectifs de service (prise en charge simulée, détection mesurée)", 20, 20, 1240, 200, Values=columns(
            "SocKpi", "Priority", "Severity", "AlertCount", "Closed", "FalsePositives", "MttdMin", "MttaMin", "AckTargetMin", "SlaPct", "MttrMin")),
        visual("clusteredBarChart", "Alertes par analyste", 20, 240, 610, 460,
               Category=[col("Alerts", "Analyst")], Y=[mea("Alerts", "Nb alertes")]),
        visual("clusteredBarChart", "Alertes par playbook à suivre", 650, 240, 610, 460,
               Category=[col("Rules", "Playbook")], Y=[mea("Alerts", "Nb alertes")]),
    ]),
    ("sante", "Santé du SIEM", [
        visual("tableEx", "Sources : fraîcheur, latence, parsing", 20, 20, 1240, 190, Values=columns(
            "SourceHealth", "SourceType", "Health", "LastEvent", "MinutesSilent", "Events24h", "P95LagSeconds", "ParseErrors24h", "ParseErrorPct")),
        visual("cardVisual", "Qualité des détections", 20, 230, 1240, 130, Data=[
            mea("DetectionQuality", "Précision des règles"), mea("DetectionRecall", "Rappel des règles"), mea("Alerts", "Techniques ATT&CK détectées")]),
        visual("tableEx", "Précision par règle (vérité terrain simulée)", 20, 380, 1240, 320, Values=columns(
            "DetectionQuality", "RuleId", "RuleName", "EventsFired", "TruePositives", "FalsePositives", "PrecisionPct")),
    ]),
]


def build_report() -> None:
    d = REPORT / "definition"
    base = "https://developer.microsoft.com/json-schemas/fabric/item/report"
    dump(REPORT / "definition.pbir", {
        "$schema": f"{base}/definitionProperties/2.0.0/schema.json", "version": "4.0",
        "datasetReference": {"byPath": {"path": "../SOC.SemanticModel"}}})
    platform(REPORT, "Report", "SOC")
    dump(d / "version.json", {"$schema": f"{base}/definition/versionMetadata/1.0.0/schema.json", "version": "2.0.0"})
    dump(d / "report.json", {
        "$schema": f"{base}/definition/report/3.1.0/schema.json",
        "themeCollection": {"baseTheme": {"name": "CY25SU12", "type": "SharedResources",
                            "reportVersionAtImport": {"visual": "2.5.0", "report": "3.1.0", "page": "2.3.0"}}},
        "resourcePackages": [{"name": "SharedResources", "type": "SharedResources", "items": [
            {"name": "CY25SU12", "path": "BaseThemes/CY25SU12.json", "type": "BaseTheme"}]}],
        "settings": {"useStylableVisualContainerHeader": True, "defaultDrillFilterOtherVisuals": True}})
    dump(d / "pages" / "pages.json", {"$schema": f"{base}/definition/pagesMetadata/1.0.0/schema.json",
         "pageOrder": [p[0] for p in PAGES], "activePageName": PAGES[0][0]})
    for name, label, visuals in PAGES:
        folder = d / "pages" / name
        dump(folder / "page.json", {"$schema": f"{base}/definition/page/2.0.0/schema.json", "name": name,
             "displayName": label, "displayOption": "FitToPage", "height": 720, "width": 1280})
        for n, v in enumerate(visuals):
            vid = uuid.uuid5(uuid.NAMESPACE_URL, f"{name}/{n}").hex[:20]
            x, y, w, h = v["pos"]
            dump(folder / "visuals" / vid / "visual.json", {
                "$schema": f"{base}/definition/visualContainer/2.0.0/schema.json", "name": vid,
                "position": {"x": x, "y": y, "z": n, "width": w, "height": h, "tabOrder": n},
                "visual": {"visualType": v["visualType"],
                           "query": {"queryState": {role: {"projections": p} for role, p in v["roles"].items()}},
                           "visualContainerObjects": {"title": [{"properties": {
                               "show": lit("true"), "text": lit("'" + v["title"].replace("'", "''") + "'")}}]},
                           "drillFilterOtherVisuals": True}})


if __name__ == "__main__":
    for folder in (MODEL, REPORT):
        shutil.rmtree(folder, ignore_errors=True)
    build_model()
    build_report()
    print(f"OK : {len(TABLES) + 1} tables, {sum(map(len, MEASURES.values()))} mesures, "
          f"{len(PAGES)} pages, {sum(len(p[2]) for p in PAGES)} visuels")
