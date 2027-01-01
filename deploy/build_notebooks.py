"""
Assemble quatre notebooks autonomes (tout le code du projet est embarqué) :
  dist/nb_soc_deploy.ipynb   : à importer dans le workspace Fabric puis « Tout exécuter »
  dist/nb_soc_attack.ipynb   : démo d'attaque en direct
  dist/nb_soc_automation.ipynb : détections planifiées et force brute en direct
  dist/nb_soc_plateforme.ipynb : pannes de Fabric rejouées dans une base temporaire

    python deploy/build_notebooks.py
"""

from __future__ import annotations

import base64
import io
import json
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = [*ROOT.glob("kql/*.kql"), ROOT / "generator/siem_gen.py", ROOT / "generator/cti_partenaire.csv", ROOT / "deploy/kql_client.py",
         ROOT / "deploy/fabric_deploy.py", ROOT / "deploy/fabric_automation.py", ROOT / "deploy/platform_ops.py",
         ROOT / "deploy/fabric_proof.py", ROOT / "deploy/schema_guard.py", ROOT / "tests/test_siem.py", ROOT / "tests/test_cas_fabric.py",
         ROOT / "dashboard/RealTimeDashboard.json",
         *ROOT.glob("powerbi/SOC.SemanticModel/**/*"), *ROOT.glob("powerbi/SOC.Report/**/*")]


def bundle() -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted((p for p in FILES if p.is_file()), key=lambda p: p.relative_to(ROOT).as_posix()):
            entry = zipfile.ZipInfo(f.relative_to(ROOT).as_posix(), (2026, 1, 1, 0, 0, 0))
            z.writestr(entry, f.read_bytes(), zipfile.ZIP_DEFLATED)
    return base64.b64encode(buf.getvalue()).decode()


def code(source: str, hidden: bool = False) -> dict:
    meta = {"jupyter": {"source_hidden": True}} if hidden else {}
    return {"cell_type": "code", "execution_count": None, "metadata": meta, "outputs": [], "source": source.splitlines(True)}


def md(source: str) -> dict:
    return {"cell_type": "markdown", "metadata": {}, "source": source.splitlines(True)}


def content(text: str) -> tuple[str, dict[str, bytes]]:
    """Notebook sans son archive, et fichiers de l'archive : la compression varie d'une machine à l'autre, pas le contenu."""
    packed = re.search(r'b64decode\(\\"([A-Za-z0-9+/=]+)', text)[1]
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(packed))) as z:
        return text.replace(packed, ""), {name: z.read(name) for name in z.namelist()}


def notebook(path: Path, cells: list[dict]) -> None:
    path.parent.mkdir(exist_ok=True)
    text = json.dumps({"cells": cells, "nbformat": 4, "nbformat_minor": 5, "metadata": {
        "language_info": {"name": "python"}, "kernelspec": {"name": "synapse_pyspark", "display_name": "Synapse PySpark"}}},
        indent=1, ensure_ascii=False) + "\n"
    if not path.exists() or content(path.read_text(encoding="utf-8")) != content(text):
        path.write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    unpack = code(f'''import base64, io, sys, zipfile
from pathlib import Path
ROOT = Path("/tmp/siem_fabric")
zipfile.ZipFile(io.BytesIO(base64.b64decode("{bundle()}"))).extractall(ROOT)
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator")]
import notebookutils
WORKSPACE_ID = notebookutils.runtime.context["currentWorkspaceId"]
fabric_token = lambda: notebookutils.credentials.getToken("pbi")
kusto_token = lambda: notebookutils.credentials.getToken("kusto")''', hidden=True)

    notebook(ROOT / "dist/nb_soc_deploy.ipynb", [
        md("# Déploiement du SOC sur Microsoft Fabric\n\nCrée l'Eventhouse, la base KQL (tables, parsers, détections), "
           "charge 24 h d'historique simulé, puis publie le Real-Time Dashboard, le modèle sémantique et le rapport Power BI.\n\n"
           "Relançable sans risque : les éléments existants sont mis à jour.\n\n**Fichier généré** par `deploy/build_notebooks.py`."),
        unpack,
        code("from fabric_deploy import deploy\nk = deploy(ROOT, WORKSPACE_ID, fabric_token, kusto_token, history_hours=24)"),
        md("## Contrôles"),
        code('for q in ["source_health()", "detection_quality() | order by RuleId asc", "incidents()"]:\n    display(spark.createDataFrame([{c: str(v) for c, v in r.items()} for r in k.query(q)]))'),
    ])
    notebook(ROOT / "dist/nb_soc_attack.ipynb", [
        md("# Démo : attaque en direct\n\nInjecte une kill chain complète pendant 12 minutes. Ouvrir le Real-Time Dashboard à côté.\n\n"
           "À lancer après `nb_soc_deploy`."),
        unpack,
        code('''from fabric_deploy import Fabric, simulate_attack, DATABASE
from kql_client import Kusto
fab = Fabric(WORKSPACE_ID, fabric_token)
_, _, info = fab.call("GET", f"/workspaces/{WORKSPACE_ID}/kqlDatabases/{fab.find('KQLDatabase', DATABASE)}")
simulate_attack(Kusto(info["properties"]["queryServiceUri"], DATABASE, kusto_token), minutes=12)'''),
    ])
    notebook(ROOT / "dist/nb_soc_automation.ipynb", [
        md("# Détections planifiées\n\nDéploie le pipeline `pl_soc_detections` (activité KQL `new_alerts`) et sa planification "
           "toutes les 5 minutes pendant 1 heure, puis injecte une force brute SSH en direct : "
           "c'est le pipeline planifié qui la détecte.\n\nÀ lancer après `nb_soc_deploy`."),
        unpack,
        code('''from fabric_deploy import Fabric
from fabric_automation import deploy_pipeline, live_brute_force
fab = Fabric(WORKSPACE_ID, fabric_token)
item, k = deploy_pipeline(fab, kusto_token, every_min=5, hours=1)'''),
        md("## Attaque en direct (16 minutes)"),
        code("live_brute_force(fab, item, k, minutes=16)"),
    ])
    notebook(ROOT / "dist/nb_soc_plateforme.ipynb", [
        md("# Pannes de Fabric, provoquées puis réparées\n\nCrée une base KQL temporaire dans l'Eventhouse, y rejoue les cas de "
           "`docs/CAS_DELICATS_FABRIC.md` un par un, puis la supprime. La base du SOC n'est pas touchée.\n\nÀ lancer après `nb_soc_deploy`."),
        unpack,
        code("""from fabric_deploy import Fabric
from fabric_proof import drop_temporary, only_in_fabric, replay_cases, temporary_database
fab = Fabric(WORKSPACE_ID, fabric_token)
item, k = temporary_database(fab, kusto_token)"""),
        md("## Ce que l'émulateur ne sait pas montrer"),
        code("only_in_fabric(k)"),
        md("## Les cas testés dans la CI, rejoués ici"),
        code("replay_cases(k, ROOT)"),
        md("## Nettoyage"),
        code("drop_temporary(fab, item)"),
    ])
    print(f"OK : dist/nb_soc_deploy.ipynb ({(ROOT / 'dist/nb_soc_deploy.ipynb').stat().st_size // 1024} Ko), dist/nb_soc_attack.ipynb")


if __name__ == "__main__":
    main()
