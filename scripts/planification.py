"""
Détections planifiées et alerte Activator, rejouées sur l'émulateur Kusto.

Dans Fabric, un pipeline lance `.set-or-append Alerts <| new_alerts(now())` toutes les 5 minutes,
et Activator envoie un e-mail pour chaque nouvelle alerte High ou Critical.
Ici, le même code KQL tourne dans une base temporaire : une force brute SSH réussie est injectée,
puis la tâche est rejouée toutes les 5 minutes sur la période. La base est supprimée à la fin :
la base de démo n'est pas touchée.

    python scripts/planification.py planification   # les exécutions de la tâche planifiée
    python scripts/planification.py activator       # ce qu'Activator notifierait
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator")]

from kql_client import Kusto       # noqa: E402
from siem_gen import Generator     # noqa: E402

URI = os.environ.get("KUSTO_URL", "http://localhost:8089")
DB = "soc_planification"
STEP = 5          # minutes, comme le pipeline Fabric
ACTIVATOR = 'Alerts | where AlertTime > ago(5m) and Severity in ("High", "Critical")'


def setup() -> tuple[Kusto, Kusto, datetime]:
    admin = Kusto(URI, "NetDefaultDB")
    if any(r["DatabaseName"] == DB for r in admin.mgmt(".show databases")):
        admin.mgmt(f".drop database {DB}")
    admin.mgmt(f".create database {DB} volatile")
    k = Kusto(URI, DB)
    for script in sorted((ROOT / "kql").glob("*.kql")):
        k.run_script(script.read_text(encoding="utf-8"))
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0) - timedelta(minutes=20)
    gen = Generator(seed=11)
    gen.ssh_brute_force(start, success=True)     # 60 échecs en 8 min, puis une connexion réussie
    k.ingest_bronze(gen.rows())
    return admin, k, start


def runs(k: Kusto, start: datetime) -> list[tuple[datetime, list[dict]]]:
    out = []
    for i in range(1, 4):
        as_of = start + timedelta(minutes=STEP * i)
        before = {r["AlertId"] for r in k.query("Alerts | project AlertId")}
        k.run_detections(as_of)
        new = [r for r in k.query("Alerts | project AlertId, RuleId, Severity, Entity, AlertTime")
               if r["AlertId"] not in before]
        out.append((as_of, new))
    return out


def main(mode: str) -> int:
    admin, k, start = setup()
    try:
        results = runs(k, start)
        if mode == "planification":
            print(f"Tâche planifiée : new_alerts(), toutes les {STEP} min")
            print("-" * 48)
            print("Injecté : force brute SSH, 60 échecs + 1 succès")
            print("-" * 48)
            for as_of, new in results:
                rules = ", ".join(f"{a['RuleId']} {a['Severity']}" for a in new) or "-"
                print(f"{as_of:%H:%M}  +{len(new)} alerte(s)  {rules}")
            print("-" * 48)
            print("Déjà signalé : pas de doublon au 3e passage")
        else:
            notify = [a for _, new in results for a in new if a["Severity"] in ("High", "Critical")]
            total = sum(len(new) for _, new in results)
            print("Règle Activator : nouvelle alerte High ou Critical")
            print("-" * 48)
            print("Alerts | where AlertTime > ago(5m)")
            print('  and Severity in ("High", "Critical")')
            print("-" * 48)
            for _, new in results:
                for a in new:
                    sent = "e-mail" if a["Severity"] in ("High", "Critical") else "tableau de bord"
                    print(f"{a['RuleId']}  {a['Severity']:<8}  {a['Entity']:<16} -> {sent}")
            print("-" * 48)
            print(f"{total} alertes, {len(notify)} e-mail(s) envoyé(s)")
        print("Base temporaire supprimée")
    finally:
        admin.mgmt(f".drop database {DB}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "planification"))
