"""
Refuse une modification qui rend une règle moins bonne que sur la branche de base.

    python tests/garde_qualite.py <commit de base>

Compare tests/last_results.json (mesures que test_siem.py vient d'écrire) aux mesures enregistrées dans le commit de base.
La référence vient de la base, pas de la branche : baisser un seuil ou modifier la référence dans la même PR ne suffit pas.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MEASURES = "tests/last_results.json"
TOLERANCE = 3.0     # points : les tirages et l'heure font varier un peu les mesures


def rates(result: dict) -> dict[tuple[str, str], float]:
    return {(r["RuleId"], "précision"): r["PrecisionPct"] for r in result["detection_quality"]} | {
        (r["RuleId"], "rappel"): r["RecallPct"] for r in result["detection_recall"]}


def compare(base: dict, new: dict) -> list[tuple[str, str, float, float]]:
    """Règles dégradées. Une règle absente des nouvelles mesures compte pour 0."""
    before, after = rates(base), rates(new)
    return [(rule, kind, old, after.get((rule, kind), 0.0)) for (rule, kind), old in sorted(before.items())
            if after.get((rule, kind), 0.0) < old - TOLERANCE]


def base_measures(commit: str) -> dict:
    for ref in (commit, "HEAD~1", "HEAD"):
        out = subprocess.run(["git", "show", f"{ref}:{MEASURES}"], cwd=ROOT, capture_output=True) if ref else None
        if out and out.returncode == 0:
            return json.loads(out.stdout.decode("utf-8"))
    raise SystemExit("Mesures de référence introuvables")


def main() -> int:
    new = json.loads((ROOT / MEASURES).read_text(encoding="utf-8"))
    lost = compare(base_measures(sys.argv[1] if len(sys.argv) > 1 else ""), new)
    lines = ["## Qualité des règles", "", f"{len(new['detection_quality'])} règles mesurées, {new['alerts']} alertes.", ""]
    lines += ["| Règle | Mesure | Avant | Maintenant |", "|---|---|---|---|"] + [f"| {r} | {k} | {a} % | **{b} %** |" for r, k, a, b in lost] if lost else ["Aucune règle moins bonne qu'avant."]
    print("\n".join(lines))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    for rule, kind, old, now in lost:
        print(f"::error title=Règle dégradée::{rule} : {kind} {old} % -> {now} %")
    return 1 if lost else 0


if __name__ == "__main__":
    raise SystemExit(main())
