"""
Garde-fou de migration : refuse une modification de table qui détruirait des données en production.

`.create-merge table` ne renomme pas et ne supprime rien : une colonne renommée dans Git donne une NOUVELLE colonne vide
en fin de table, l'update policy ne correspond plus, et l'ingestion s'arrête. Ce contrôle compare deux versions de kql/.

    python deploy/schema_guard.py [référence Git, par défaut origin/main]

Changement voulu : l'écrire dans deploy/migrations/<date>_<nom>.kql (ex. `.rename column T.Ancien to Nouveau`), exécuté avant le schéma.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TABLE = re.compile(r"^\.create-merge table (\w+)\s*\(([^)]*)\)", re.M)


def tables(text: str) -> dict[str, list[tuple[str, str]]]:
    return {t: [tuple(x.strip() for x in c.split(":")) for c in cols.split(",")] for t, cols in TABLE.findall(text)}


def breaking_changes(old: str, new: str, migrations: str = "") -> list[str]:
    before, after, out = tables(old), tables(new), []
    for table, cols in before.items():
        if table not in after:
            if not re.search(rf"\.drop table {table}\b", migrations):
                out.append(f"{table} : table supprimée")
            continue
        now = dict(after[table])
        for name, kind in cols:
            if name not in now and not re.search(rf"\.(rename|drop) column {table}\.{name}\b", migrations):
                out.append(f"{table}.{name} : colonne supprimée ou renommée")
            elif name in now and now[name] != kind and not re.search(rf"\.alter column {table}\.{name}\b", migrations):
                out.append(f"{table}.{name} : type changé, {kind} -> {now[name]}")
        renamed = dict(re.findall(rf"\.rename column {table}\.(\w+) to (\w+)", migrations))
        dropped = set(re.findall(rf"\.drop column {table}\.(\w+)", migrations))
        kept = [renamed.get(c[0], c[0]) for c in cols if c[0] not in dropped]
        if not out and kept != [c[0] for c in after[table]][:len(kept)]:
            out.append(f"{table} : une nouvelle colonne doit être ajoutée en fin de liste")
    return out


def main(ref: str) -> int:
    shown = subprocess.run(["git", "show", f"{ref}:kql/01_tables.kql"], cwd=ROOT, capture_output=True)
    if shown.returncode:
        print(f"Référence {ref} introuvable : contrôle impossible")
        return 2
    migrations = "\n".join(f.read_text(encoding="utf-8") for f in sorted((ROOT / "deploy/migrations").glob("*.kql")))
    found = breaking_changes(shown.stdout.decode("utf-8"), (ROOT / "kql/01_tables.kql").read_text(encoding="utf-8"), migrations)
    print("\n".join(found) or f"Schéma compatible avec {ref}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "origin/main"))
