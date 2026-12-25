"""
Déploiement continu, lancé par .github/workflows/cd.yml (jamais depuis un poste) :
  1. les migrations (colonnes renommées ou supprimées) sont jouées, une seule fois, si la base existe déjà ;
  2. fabric-cicd publie les éléments de fabric/ dans le workspace cible ;
  3. les scripts kql/ sont rejoués : politiques et données de référence, que Fabric ne versionne pas (scripts idempotents) ;
  4. contrôle : règles présentes, aucun échec d'update policy, parsers conformes aux tables, aucune dérive avec Git.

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
from platform_ops import apply_migrations, check_parsers, drift  # noqa: E402

ITEMS = ["Eventhouse", "KQLDatabase", "KQLDashboard", "DataPipeline", "SemanticModel", "Report"]


def database(fab: Fabric, credential) -> Kusto | None:
    item = fab.find("KQLDatabase", DATABASE)
    if item is None:
        return None
    _, _, info = fab.call("GET", f"/workspaces/{fab.ws}/kqlDatabases/{item}")
    uri = info["properties"]["queryServiceUri"]
    return Kusto(uri, DATABASE, lambda: credential.get_token(f"{uri}/.default").token)


def main() -> None:
    workspace_id, environment = os.environ["FABRIC_WORKSPACE_ID"], os.environ["FABRIC_ENVIRONMENT"]
    credential = AzureCliCredential()
    fab = Fabric(workspace_id, lambda: credential.get_token("https://api.fabric.microsoft.com/.default").token)
    if existing := database(fab, credential):
        print(f"Migrations : {apply_migrations(existing) or 'aucune'}")
    publish_all_items(FabricWorkspace(workspace_id=workspace_id, environment=environment, repository_directory=str(ROOT / "fabric"),
                                      item_type_in_scope=ITEMS, token_credential=credential))
    # Pas de suppression automatique des éléments orphelins : un Eventhouse effacé emporte ses données.

    k = database(fab, credential)
    for script in sorted((ROOT / "kql").glob("*.kql")):
        print(f"KQL {script.name} : {k.run_script(script.read_text(encoding='utf-8'))} commandes")
    rules = k.query("DetectionRules | count")[0]["Count"]
    failures = k.mgmt(".show ingestion failures | where FailedOn > ago(1h) and OriginatesFromUpdatePolicy == true | count")[0]["Count"]
    print(f"Contrôle : {rules} règles actives, {failures} échec(s) d'update policy depuis 1 h")
    problems = check_parsers(k) + drift(k)
    print("\n".join(problems) or "Aucune dérive : la base correspond à Git")
    if rules == 0 or failures or problems:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
