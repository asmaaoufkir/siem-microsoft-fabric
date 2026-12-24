"""
Génère fabric/ : les éléments du SOC au format d'intégration Git de Fabric, à partir de la source unique (kql/, dashboard/, powerbi/).

    python deploy/build_fabric_git.py

- Les identifiants sont des « logicalId » stables : ils ne dépendent d'aucun workspace, fabric-cicd les remplace au déploiement.
- DatabaseSchema.kql ne contient que ce que Fabric versionne (tables, fonctions, update policies, vues, mappings).
  Les données de référence et les politiques (rétention, cache, lots) sont posées ensuite par deploy/cicd_deploy.py.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "dashboard"), str(ROOT / "generator")]
import build_dashboard  # noqa: E402
from fabric_automation import PIPELINE, pipeline_definition  # noqa: E402
from fabric_deploy import DASHBOARD, DATABASE, EVENTHOUSE  # noqa: E402
from kql_client import split_commands  # noqa: E402

OUT = ROOT / "fabric"
SAME_WORKSPACE = "00000000-0000-0000-0000-000000000000"
VERSIONED = re.compile(r"^\.(create-merge table|create-or-alter (function|table \w+ ingestion|materialized-view)|alter table \w+ policy update)")


def logical_id(kind: str, name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"siem-fabric/{kind}/{name}"))


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def platform(folder: Path, kind: str, name: str) -> None:
    write(folder / ".platform", {
        "$schema": "https://developer.microsoft.com/json-schemas/fabric/gitIntegration/platformProperties/2.0.0/schema.json",
        "metadata": {"type": kind, "displayName": name}, "config": {"version": "2.0", "logicalId": logical_id(kind, name)}})


def database_schema() -> str:
    commands = []
    for script in sorted((ROOT / "kql").glob("*.kql")):
        for c in split_commands(script.read_text(encoding="utf-8")):
            data = re.match(r"^\.set-or-replace (\w+) .*?<\| datatable\((.*?)\)\s*\[", c, re.S)
            if data:                                         # table de référence : le schéma ici, les lignes après
                commands.append(f".create-merge table {data[1]} ({data[2]})")
            elif c.startswith(".create ifnotexists materialized-view"):
                commands.append(c.replace(".create ifnotexists", ".create-or-alter", 1))
            elif VERSIONED.match(c):
                commands.append(c)
    return "// Fichier généré par deploy/build_fabric_git.py : modifier kql/, pas ce fichier\n\n" + "\n\n".join(commands) + "\n"


def main() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    eventhouse, database = logical_id("Eventhouse", EVENTHOUSE), logical_id("KQLDatabase", DATABASE)

    folder = OUT / f"{EVENTHOUSE}.Eventhouse"
    platform(folder, "Eventhouse", EVENTHOUSE)
    write(folder / "EventhouseProperties.json", {})
    folder = folder / ".children" / f"{DATABASE}.KQLDatabase"
    platform(folder, "KQLDatabase", DATABASE)
    write(folder / "DatabaseProperties.json", {"databaseType": "ReadWrite", "parentEventhouseItemId": eventhouse,
                                              "oneLakeCachingPeriod": "P30D", "oneLakeStandardStoragePeriod": "P90D"})
    write(folder / "DatabaseSchema.kql", database_schema())

    folder = OUT / f"{DASHBOARD}.KQLDashboard"
    platform(folder, "KQLDashboard", DASHBOARD)
    # clusterUri vide : c'est la convention Git, fabric-cicd le remplit avec l'adresse de la base du même nom
    dash = build_dashboard.build(database, SAME_WORKSPACE, "")
    dash["dataSources"][0]["databaseArtifactId"] = database
    write(folder / "RealTimeDashboard.json", dash)

    folder = OUT / f"{PIPELINE}.DataPipeline"
    platform(folder, "DataPipeline", PIPELINE)
    write(folder / "pipeline-content.json", pipeline_definition(SAME_WORKSPACE, database, "__CLUSTER_URI__") + "\n")

    for item in ("SOC.SemanticModel", "SOC.Report"):
        shutil.copytree(ROOT / "powerbi" / item, OUT / item)

    uri = f"$items.Eventhouse.{EVENTHOUSE}.$queryserviceuri"
    write(OUT / "parameter.yml", f"""# Valeurs qui changent d'un environnement à l'autre, remplacées par fabric-cicd au déploiement.
find_replace:
  - find_value: "__CLUSTER_URI__"
    replace_value:
      DEV: "{uri}"
      PROD: "{uri}"
    item_type: ["SemanticModel", "DataPipeline"]
  - find_value: "__DATABASE_NAME__"
    replace_value:
      DEV: "{DATABASE}"
      PROD: "{DATABASE}"
    item_type: "SemanticModel"
""")
    print(f"OK : fabric/ ({sum(1 for f in OUT.rglob('*') if f.is_file())} fichiers, 6 éléments)")


if __name__ == "__main__":
    main()
