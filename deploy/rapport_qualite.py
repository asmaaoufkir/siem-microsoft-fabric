"""Écrit la page web du rapport de qualité à partir des mesures de la CI : python deploy/rapport_qualite.py <mesures.json> <dossier>"""

from __future__ import annotations

import json
import os
import sys
from html import escape
from pathlib import Path

STYLE = """body{font:16px/1.5 system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1b2733}
table{border-collapse:collapse;width:100%}td,th{padding:.4rem .6rem;border-bottom:1px solid #d5dde5;text-align:left}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}small{color:#51606f}"""


def page(result: dict, commit: str) -> str:
    recall = {r["RuleId"]: f"{r['RecallPct']:g} %" for r in result["detection_recall"]}
    rows = "".join(f"<tr><td>{r['RuleId']}</td><td>{escape(r['RuleName'])}</td><td class=n>{r['PrecisionPct']:g} %</td>"
                   f"<td class=n>{recall.get(r['RuleId'], 'non mesuré')}</td></tr>" for r in result["detection_quality"])
    checks = "".join(f"<li>{'✅' if ok else '❌'} {escape(name)}</li>" for name, ok in result["checks"].items())
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Qualité des règles du SIEM</title><style>{STYLE}</style></head><body>
<h1>Qualité des règles du SIEM</h1>
<p>{result['bronze_rows']} logs simulés sur 24 h, {result['alerts']} alertes. Données simulées : les attaques sont connues, donc la qualité se mesure.</p>
<ul>{checks}</ul>
<table><tr><th>Règle</th><th>Nom</th><th class=n>Précision</th><th class=n>Rappel</th></tr>{rows}</table>
<p><small>Commit {escape(commit[:7])}, mesuré le {escape(result['run_at_utc'][:16].replace('T', ' à '))} UTC.</small></p></body></html>
"""


if __name__ == "__main__":
    source, folder = Path(sys.argv[1]), Path(sys.argv[2])
    folder.mkdir(parents=True, exist_ok=True)
    html = page(json.loads(source.read_text(encoding="utf-8")), os.environ.get("GITHUB_SHA", "local"))
    (folder / "index.html").write_text(html, encoding="utf-8", newline="\n")
    print(f"{folder / 'index.html'} : {len(html)} caractères")
