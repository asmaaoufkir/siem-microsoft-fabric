"""Vérifie fabric/parameter.yml avec la bibliothèque fabric-cicd elle-même, sans se connecter à Fabric (utilisé par la CI)."""

from pathlib import Path

from fabric_cicd._parameter._utils import validate_parameter_file

ITEMS = ["Eventhouse", "KQLDatabase", "KQLDashboard", "DataPipeline", "SemanticModel", "Report"]
for environment in ("DEV", "PROD"):
    ok = validate_parameter_file(repository_directory=str(Path(__file__).resolve().parents[1] / "fabric"),
                                 item_type_in_scope=ITEMS, environment=environment)
    print(f"{environment} : {'OK' if ok else 'ERREUR'}")
    if not ok:
        raise SystemExit(1)
