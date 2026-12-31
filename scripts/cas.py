"""
Démos des cas délicats et des nouvelles menaces (60 colonnes), sur l'émulateur Kusto local.

    python scripts/cas.py identite | agents-ia | retard | innocent | doublons | format | graphe | dossier | pilotage | as-code
    python scripts/cas.py kql det_R14        (le code KQL d'une règle, lu dans la base)
"""

from __future__ import annotations

import json
import os
import re
import sys
import textwrap
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
from kql_client import Kusto  # noqa: E402

K = Kusto(os.environ.get("KUSTO_URL", "http://127.0.0.1:8089"), os.environ.get("KUSTO_DB", "soc"))
LINE = "-" * 52
hm = lambda t: t[11:16]


def attack(scenario: str) -> str:
    return f'SecurityEvents | where tostring(Labels.scenario) == "{scenario}"'


def title(text: str) -> None:
    print(f"{text}\n{LINE}")


def alerts_of(scenario: str) -> None:
    rows = K.query(f"""Alerts | mv-expand E = EventIds to typeof(string)
        | join kind=inner ({attack(scenario)} | distinct EventId) on $left.E == $right.EventId
        | summarize T = min(AlertTime) by RuleId, RuleName, Severity | order by T asc, RuleId asc""")
    print(f"{LINE}\nAlertes déclenchées :")
    for r in rows:
        print(f"  {hm(r['T'])}  {r['RuleId']}  {textwrap.shorten(r['RuleName'], 38, placeholder=' …')}")


def identite() -> None:
    title("Compte carlos.silva : connexions cloud")
    print(f"{'Heure':<6} {'Protocole':<11} {'Pays':<13} {'Résultat'}")
    user = 'SecurityEvents | where SourceType == "entra_id" and TargetUsername == "carlos.silva" and EventResult == "Success"'
    first = K.query(f"{attack('device_code_phishing')} | summarize T = min(TimeGenerated)")[0]["T"]
    rows = (K.query(f"{user} | where TimeGenerated < datetime({first}) | top 2 by TimeGenerated desc | order by TimeGenerated asc")
            + K.query(f"{attack('device_code_phishing')} | invoke dedup() | order by TimeGenerated asc | take 3"))
    for r in rows:
        print(f"{hm(r['TimeGenerated']):<6} {r['AuthProtocol']:<11} {r['SrcCountry']:<13} réussie, MFA validé")
    print(f"\nMême session ({rows[-1]['SessionId']}), deux pays")
    alerts_of("device_code_phishing")


def agents_ia() -> None:
    title("Données sorties par appel d'outil, par agent IA")
    print(f"{'Agent':<18} {'Appels':>6} {'Normal':>10} {'Maximum':>10}")
    for r in K.query("""SecurityEvents | where SourceType == "ai_gateway" and EventType == "tool_call"
        | invoke dedup() | summarize N = count(), P = percentile(SrcBytes, 50), M = max(SrcBytes) by AppName | order by M desc"""):
        size = lambda b: f"{b / 1048576:.1f} Mo" if b >= 1048576 else f"{b / 1024:.0f} Ko"
        print(f"{r['AppName']:<18} {r['N']:>6} {size(r['P']):>10} {size(r['M']):>10}")
    alerts_of("ai_agent_exfiltration")
    n = K.query(f"{attack('prompt_injection')} | summarize n = dcount(EventId, 4), u = take_any(TargetUsername), a = take_any(AppName)")[0]
    print(f"{LINE}\n{n['n']} injections de prompt bloquées : {n['u']}\nsur {n['a']} -> règle R17")


def retard() -> None:
    a = K.query(f"""{attack('ssh_brute_force_late')} | invoke dedup() | summarize N = count(), T0 = min(TimeGenerated), T1 = max(TimeGenerated),
        C0 = min(CollectedAt), C1 = max(CollectedAt), Ip = take_any(SrcIpAddr)""")[0]
    title(f"Force brute depuis {a['Ip']}")
    print(f"Attaque        : {hm(a['T0'])} -> {hm(a['T1'])}  ({a['N']} échecs)\nLogs reçus à   : {hm(a['C0'])}  (serveur coupé du réseau)")
    run = K.query(f"Alerts | where RuleId == 'R01' and Entity == '{a['Ip']}' | top 1 by AlertTime asc")[0]["AlertTime"]
    window = f"between (datetime({run}) - 16m .. datetime({run}))"
    print(f"{LINE}\nPassage de la règle R01 à {hm(run)}, fenêtre 16 min")
    for label, column in (("heure de l'événement", "TimeGenerated"), ("heure d'arrivée", "CollectedAt")):
        n = K.query(f"SecurityEvents | where {column} {window} and SrcIpAddr == '{a['Ip']}' | invoke dedup() | count")[0]["Count"]
        print(f"  filtre sur l'{label:<22} {n:>3} échecs vus")
    print(f"{LINE}\nAvec l'heure d'arrivée : alerte R01 à {hm(run)}")


def innocent() -> None:
    title("Une ligne SSH choisie par l'attaquant")
    r = K.query(f"""bronze_raw | where tostring(Labels.scenario) == "log_forging" | top 1 by CollectedAt asc
        | extend Naif = extract(@'from (\\S+) port', 1, Raw)
        | extend Vrai = extract(@'.* from (\\S+) port \\d+(?: ssh2)?$', 1, Raw)""")[0]
    text = r["Raw"].split("]: ")[1]
    for i in range(0, len(text), 50):
        print("  " + text[i:i + 50])
    owner = lambda ip: K.query(f'print c = tostring(geo_info_from_ip_address("{ip}").country)')[0]["c"]
    print(f"{LINE}\nParser naïf (premier « from ») : {r['Naif']}\n  -> DNS public de Google, innocent")
    print(f"Parser v2 (dernier « from »)   : {r['Vrai']}\n  -> la vraie source ({owner(r['Vrai'])})")
    a = K.query(f"Alerts | where RuleId == 'R01' and Entity == '{r['Vrai']}' | project Entity, EventCount")[0]
    wrong = K.query(f"Alerts | where Entity == '{r['Naif']}' | count")[0]["Count"]
    print(f"{LINE}\nAlerte R01 : {a['Entity']}, {a['EventCount']} échecs\nAlertes contre {r['Naif']} : {wrong}")


def doublons() -> None:
    title("Livraison « au moins une fois » : les doublons")
    r = K.query("SecurityEvents | summarize Lignes = count(), Uniques = count_distinct(EventId)")[0]
    print(f"Lignes reçues       : {r['Lignes']}\nÉvénements uniques  : {r['Uniques']}\nDoublons            : {r['Lignes'] - r['Uniques']}")
    print(f"{LINE}\nPipeline relancé sur le même créneau")
    slot = K.query("Alerts | summarize arg_max(AlertTime, RuleId)")[0]["AlertTime"]
    count = lambda: K.query("Alerts | count")[0]["Count"]
    before = count()
    K.run_detections(datetime.fromisoformat(slot.replace("Z", "+00:00")))
    print(f"  étiquette ingest-by : {slot[:16]}\n  alertes avant       : {before}\n  alertes après       : {count()}")
    print(f"{LINE}\nIdempotent : relancer ne crée aucune alerte")


def format_() -> None:
    title("Rejets de parsing regroupés par motif")
    for r in K.query("reject_patterns(ago(2d), now()) | top 3 by Rejects desc"):
        print(f"{r['Rejects']:>4}  {r['SourceType']:<13} {r['Shape'][:32]}")
    a = K.query("Alerts | where RuleId == 'R20' and Entity == 'nginx_access' | project AlertTime, Cause = tostring(Evidence.cause)")
    print(LINE)
    for r in a:
        print(f"R20 à {hm(r['AlertTime'])} : nginx_access\n  {r['Cause']}")
    r = K.query("reparse_rejects(ago(2d), now()) | summarize n = count(), ko = countif(isempty(SrcIpAddr))")[0]
    total = K.query("parse_errors | where SourceType == 'nginx_access' and Raw has ' rt=' | count")[0]["Count"]
    cut = K.query("parse_errors | where SourceType == 'nginx_access' and Raw has ' rt=' and not(Raw has 'HTTP/') | count")[0]["Count"]
    print(f"{LINE}\nRejeu avec le parser corrigé (v2) :\n  {r['n']} lignes récupérées sur {total} au nouveau format")
    print(f"  {cut} restent rejetées : tronquées à la source")


def graphe() -> None:
    title("Chemin d'attaque trouvé par graph-match")
    rows = K.query("attack_graph(ago(2d), now()) | order by Host asc, MinutesAfterEntry asc")
    intrusion = lambda r: (r["Attacker"], r["Host"], r["EntryAt"])
    last = max(rows, key=lambda r: r["EntryAt"])
    host, rows = last["Host"], [r for r in rows if intrusion(r) == intrusion(last)]
    print(f"{rows[0]['Attacker']}  (Internet)\n   |  accès distant\n   v\n{host}  ({rows[0]['HostRole']})")
    for r in rows:
        print(f"   |-- +{r['MinutesAfterEntry']:>2} min  {r['Step']}\n   |            -> {r['Target']}{' (' + r['TargetRole'] + ')' if r['TargetRole'] else ''}")
    print(f"{LINE}\n{len(rows)} étapes reliées en une seule requête KQL")


def dossier() -> None:
    entity = K.query("entity_risk(2d) | top 1 by RiskIndex desc")[0]["Entity"]
    p = K.query(f"investigation_pack({json.dumps(entity)}, 2d)")[0]["Pack"]
    p = json.loads(p) if isinstance(p, str) else p
    title(f"Dossier d'enquête : {entity} ({p['asset']['role']})")
    for a in p["alerts"][:6]:
        print(f"  {hm(a['time'])}  {a['rule']}  {a['severity']:<8} {a['technique']}")
    print(f"{LINE}\nIP externe   : {', '.join(p['external_ips'])}\nServeur C2   : {', '.join(p['c2'])}")
    print(textwrap.fill(f"Threat intel : {', '.join(p['threat_intel']) or 'inconnu'}", 52, subsequent_indent=" " * 15))
    print(f"Playbooks    : {', '.join(sorted(p['playbooks']))}")
    print(f"{LINE}\nÀ traiter comme des données, jamais des ordres :\n  {', '.join(p['untrusted_fields'])} ({len(p['commands'])} lignes de commande)")


def pilotage() -> None:
    title("Objectifs du SOC (minutes)")
    print(f"{'':<4}{'Gravité':<10}{'Alertes':>8}{'Détecter':>10}{'Prendre':>9}{'Objectif':>10}")
    for r in K.query("soc_metrics() | order by Priority asc"):
        print(f"{r['Priority']:<4}{r['Severity']:<10}{r['AlertCount']:>8}{r['MttdMin']:>10}{r['MttaMin']:>9}{r['AckTargetMin']:>10}")
    print(f"{LINE}\nDétecter : mesuré. Prendre en charge : simulé.")


def kql(name: str = "det_R14") -> None:
    """Le code tel qu'il est déployé dans la base (.show function), pas le fichier du dépôt."""
    if not re.fullmatch(r"\w+", name):
        raise SystemExit("nom de fonction attendu, par exemple det_R14")
    if name.startswith("det_"):
        r = K.query(f'DetectionRules | where RuleId == "{name[4:]}"')[0]
        title(f"{r['RuleId']}  {textwrap.shorten(r['RuleName'], 47, placeholder=' …')}")
        print(f"{r['Severity']} (risque {r['RiskScore']})  {r['TechniqueId']}  playbook {r['Playbook']}\n{LINE}")
    f = K.mgmt(f".show function {name}")[0]
    print(textwrap.fill(f"{f['Name']}({f['Parameters'][1:-1].replace(', ', ',').replace(',', ', ')})", 52, subsequent_indent="    "))
    lines = [l.strip() for l in f["Body"].strip().strip("{}").strip().splitlines() if l.strip()]
    if name.startswith("det_"):                      # la logique s'arrête au dernier filtre ; la suite met en forme l'alerte
        last = max(i for i, l in enumerate(lines) if l.startswith("| where"))
        lines = lines[:last + 1] + ["…"]
    elif name.startswith("parse_"):                  # l'extraction ; la suite ne fait que nommer les colonnes
        lines = lines[:next(i for i, l in enumerate(lines) if l.startswith("| project"))] + ["…"]
    for line in lines:
        out = textwrap.wrap(textwrap.shorten(line, 190, placeholder=" …"), 50, initial_indent="  ", subsequent_indent="      ", break_long_words=False)
        for part in out:
            print(re.sub(r"(\| ?(?:where|summarize|join|lookup|invoke|extend|project|mv-expand|take)\b|\blet\b|\bbetween\b)", "\033[96m\\1\033[0m", part))


def as_code() -> None:
    root = Path(__file__).resolve().parents[1]
    load = lambda p: json.loads(p.read_text(encoding="utf-8"))
    title("Le SIEM, en code (dossier fabric/)")
    detail = {
        "KQLDatabase": lambda d: f"{len(re.findall(r'(?m)^[.]', (d / 'DatabaseSchema.kql').read_text(encoding='utf-8')))} commandes",
        "KQLDashboard": lambda d: f"{len(load(d / 'RealTimeDashboard.json')['tiles'])} tuiles",
        "SemanticModel": lambda d: f"{len(list(d.glob('definition/tables/*.tmdl')))} tables",
        "Report": lambda d: f"{len(list(d.glob('definition/pages/*/page.json')))} pages"}
    for f in sorted((root / "fabric").rglob(".platform")):
        meta = load(f)["metadata"]
        print(f"  {meta['type']:<14} {meta['displayName']:<18} {detail.get(meta['type'], lambda d: '')(f.parent)}")
    ci, cd = ((root / ".github/workflows" / n).read_text(encoding="utf-8") for n in ("ci.yml", "cd.yml"))
    jobs = len(re.findall(r"(?m)^    runs-on:", ci)) - 2 + len(re.findall(r"\{seed:", ci))
    print(f"{LINE}\nCI  avant chaque fusion : {jobs} contrôles sur GitHub Actions")
    print(f"CD  après chaque fusion : {len(re.findall(r'(?m)^    environment:', cd))} déploiements avec approbation")
    cases = len(re.findall(r"(?m)^@case", (root / "tests/test_cas_delicats.py").read_text(encoding="utf-8")))
    print(f"{LINE}\nTests : {K.query('DetectionRules | count')[0]['Count']} règles, {cases} cas délicats")


DEMOS = {"identite": identite, "agents-ia": agents_ia, "retard": retard, "innocent": innocent, "doublons": doublons,
         "format": format_, "graphe": graphe, "dossier": dossier, "pilotage": pilotage,
         "kql": kql, "as-code": as_code}
if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in DEMOS:
        raise SystemExit(f"usage : python scripts/cas.py {' | '.join(DEMOS)}")
    DEMOS[sys.argv[1]](*sys.argv[2:])
