"""
Déploiement continu, lancé par .github/workflows/cd.yml (jamais depuis un poste) :
  1. fabric-cicd publie les éléments de fabric/ dans le workspace cible ;
  2. les scripts kql/ sont rejoués : politiques et données de référence, que Fabric ne versionne pas (scripts idempotents).

Identité : fédération OIDC GitHub -> Entra ID (azure/login). Aucun secret n'est stocké dans le dépôt.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from azure.identity import AzureCliCredential
from fabric_cicd import FabricWorkspace, publish_all_items

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator")]
from fabric_deploy import DATABASE, Fabric  # noqa: E402
from kql_client import Kusto  # noqa: E402

ITEMS = ["Eventhouse", "KQLDatabase", "KQLDashboard", "DataPipeline", "SemanticModel", "Report"]


def main() -> None:
    workspace_id, environment = os.environ["FABRIC_WORKSPACE_ID"], os.environ["FABRIC_ENVIRONMENT"]
    credential = AzureCliCredential()
    publish_all_items(FabricWorkspace(workspace_id=workspace_id, environment=environment, repository_directory=str(ROOT / "fabric"),
                                      item_type_in_scope=ITEMS, token_credential=credential))
    # Pas de suppression automatique des éléments orphelins : un Eventhouse effacé emporte ses données.

    fab = Fabric(workspace_id, lambda: credential.get_token("https://api.fabric.microsoft.com/.default").token)
    _, _, info = fab.call("GET", f"/workspaces/{workspace_id}/kqlDatabases/{fab.find('KQLDatabase', DATABASE)}")
    uri = info["properties"]["queryServiceUri"]
    k = Kusto(uri, DATABASE, lambda: credential.get_token(f"{uri}/.default").token)
    for script in sorted((ROOT / "kql").glob("*.kql")):
        print(f"KQL {script.name} : {k.run_script(script.read_text(encoding='utf-8'))} commandes")
    rules = k.query("DetectionRules | count")[0]["Count"]
    failures = k.mgmt(".show ingestion failures | where FailedOn > ago(1h) and OriginatesFromUpdatePolicy == true | count")[0]["Count"]
    print(f"Contrôle : {rules} règles actives, {failures} échec(s) d'update policy depuis 1 h")
    if rules == 0 or failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
