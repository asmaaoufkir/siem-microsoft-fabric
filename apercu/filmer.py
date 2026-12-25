"""
Filme le tableau de bord local pendant qu'une attaque simulée est rejouée en accéléré dans l'émulateur Kusto.

    python apercu/filmer.py retard innocent ...      (sans argument : tous les scénarios)

Rien n'est dessiné à l'avance : les logs sont ingérés, les règles tournent, les tuiles relisent la base.
Le journal en bas de l'image n'affiche une ligne qu'une fois l'action réellement faite.
Résultat : apercu/clips/<scénario>.mp4 (1000 x 1180, sans son). Nécessite playwright et ffmpeg.
"""

from __future__ import annotations

import base64
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "deploy"), str(ROOT / "generator"), str(ROOT / "tests")]
from siem_gen import Generator  # noqa: E402
from test_siem import deploy_kql, new_database  # noqa: E402

W, H, FPS = 1000, 1180, 30
CLIPS = ROOT / "apercu" / "clips"
MIN = lambda n: timedelta(minutes=n)

# tuiles filmées, hauteurs, durée simulée (min) rejouée en `seconds`, tuile dont on ouvre le KQL à la fin
SCENARIOS = {
    "code-appareil": dict(title="Identité cloud", tiles=["Connexions par code d'appareil", "Sessions cloud vues", "Alertes identité et IA"],
                          heights=[130, 200, 490], minutes=30, seconds=13, attack=lambda g, t: g.device_code_phishing(t + MIN(3)), kql=1),
    "agent-ia": dict(title="Agents IA", tiles=["Mo sortis par les agents IA", "Données sorties par agent IA", "Alertes identité et IA"],
                     heights=[130, 420, 290], minutes=18, seconds=13, attack=lambda g, t: g.ai_agent_exfiltration(t + MIN(3)), kql=1),
    "retard": dict(title="Santé du SIEM", tiles=["Retard de collecte", "Échecs de connexion", "Dernières alertes"], heights=[310, 310, 190], minutes=56, seconds=14,
                   attack=lambda g, t: g.late_brute_force(t + MIN(2)), kql=0),
    "innocent": dict(title="Chasse", tiles=["Attaquants externes", "Connexions : qui insiste", "Dernières alertes"], heights=[200, 330, 280], minutes=12, seconds=12,
                     attack=lambda g, t: g.log_forging(t + MIN(2)), kql=0,
                     note="Nom envoyé : « root from 8.8.8.8 port 22 ssh2 »"),
    "doublons": dict(title="SOC temps réel", tiles=["Événements", "Alertes", "Dernières alertes"], heights=[130, 130, 480], minutes=14, seconds=9,
                     attack=lambda g, t: g.ssh_brute_force(t + MIN(1), success=True), again=True),
    "format": dict(title="Santé du SIEM", tiles=["Alertes", "Rejets de parsing par motif", "Dernières alertes"], heights=[130, 420, 270], minutes=45, seconds=14,
                   incident="nginx_access", kql=1, note="Nginx change de format : « rt=0.123 » en fin de ligne"),
    "graphe": dict(title="Chaîne d'attaque", tiles=["Tactiques ATT&CK", "Graphe d'attaque", "Chemin d'attaque par poste"], heights=[370, 250, 190], minutes=48, seconds=15,
                   attack=lambda g, t: g.kill_chain(t + MIN(3)), kql=1),
}

OVERLAY = """
const css=document.createElement('style');css.textContent=`
#jr{position:fixed;left:24px;right:24px;bottom:18px;height:206px;background:#06080b;border:1px solid #2c2f36;border-left:6px solid #ff6b4a;border-radius:10px;
 padding:12px 18px;font:20px/1.5 Consolas,monospace;overflow:hidden;z-index:5}
#jr b{display:flex;justify-content:space-between;font:600 19px "Segoe UI",sans-serif;color:#9c9c9c;margin-bottom:4px}
#jr div{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}#jr .a{color:#ff8b6f;font-weight:700}
#cur{position:fixed;z-index:99999;width:30px;height:30px;pointer-events:none;left:0;top:0}
.kql{font-size:19px!important;padding:3px 14px!important}`;document.head.append(css);
const jr=document.createElement('div');jr.id='jr';jr.innerHTML='<b><span>Simulation accélérée ×SPEED</span><span id="sim"></span></b><section style="all:unset;display:block" id="jl"></section>';document.body.append(jr);
const c=document.createElement('div');c.id='cur';c.innerHTML='<svg viewBox="0 0 24 24" width="30" height="30"><path d="M4 2l15 11-7 1 4 7-3 1.500-4-7-5 5z" fill="#fff" stroke="#000" stroke-width="1.300"/></svg>';document.body.append(c);
addEventListener('mousemove',e=>{c.style.left=e.clientX+'px';c.style.top=e.clientY+'px';const d=document.querySelector('dialog[open]');(d||document.body).append(c)});
window.jline=(t,a,k)=>{const l0=document.getElementById('jl').lastChild;if(k&&l0&&l0.dataset.k===k){l0.textContent=t;return}const d=document.createElement('div');d.textContent=t;if(k)d.dataset.k=k;if(a)d.className='a';const l=document.getElementById('jl');l.append(d);while(l.children.length>5)l.firstChild.remove()};
window.jtime=t=>{document.getElementById('sim').textContent=t};
"""


def film(name: str, port: int) -> None:
    s = SCENARIOS[name]
    k = new_database("film_" + name.replace("-", "_"))
    deploy_kql(k)
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = now - MIN(s["minutes"])
    gen = Generator(seed=11)
    if s.get("incident"):
        gen.incidents = [(s["incident"], start + MIN(4), now + MIN(5), "format")]
    gen.baseline(now - timedelta(hours=24), 24)
    gen.noise_parse_errors(now - timedelta(hours=24), 24)
    k.load_threat_intel(gen.threat_intel())
    if s.get("attack"):
        s["attack"](gen, start)
    events = sorted((e for e in gen.events if e["_ts"] <= now), key=lambda e: e["_ts"])
    clean = lambda batch: [{x: v for x, v in e.items() if x != "_ts"} for e in batch]
    k.ingest_bronze(clean([e for e in events if e["_ts"] < start]))
    k.replay_detections(now - timedelta(hours=24), start, step_min=60)
    print(f"{name} : journée calme, {k.query('Alerts | count')[0]['Count']} alerte(s) avant l'attaque", flush=True)

    server = subprocess.Popen([sys.executable, str(ROOT / "apercu" / "serve.py")], stdout=subprocess.DEVNULL,
                              env=os.environ | {"KUSTO_DB": k.database, "PORT": str(port), "PYTHONIOENCODING": "utf-8"})
    todo: queue.Queue = queue.Queue()
    finished = threading.Event()
    known: set[str] = set()

    def detect(at: datetime) -> int:
        k.run_detections(at)
        new = [a for a in k.query("Alerts | project AlertId, RuleId, Severity, Entity | order by RuleId asc") if a["AlertId"] not in known]
        for a in new:
            known.add(a["AlertId"])
            todo.put(("line", f"{at:%H:%M}  ALERTE {a['RuleId']} {a['Severity']}  {a['Entity']}", True))
        return len(new)

    def replay() -> None:
        try:
            known.update(a["AlertId"] for a in k.query("Alerts | project AlertId"))
            note = s.get("note", "")
            pending, t0, last, total = [e for e in events if e["_ts"] >= start], time.time(), start, 0
            while True:
                sim = min(now, start + (now - start) * ((time.time() - t0) / s["seconds"]))
                due = [e for e in pending if e["_ts"] <= sim]
                pending = pending[len(due):]
                todo.put(("time", f"heure simulée {sim:%H:%M} UTC"))
                if due:
                    k.ingest_bronze(clean(due))
                    if note and any(e["Labels"] or " rt=" in e["Raw"] for e in due):
                        todo.put(("line", f"{sim:%H:%M}  {note}", False))
                        note = ""
                    hostile = [e for e in due if e["Labels"]]
                    late = hostile and hostile[0]["_ts"] - datetime.fromisoformat(hostile[0]["Raw"][:27].replace("Z", "") + "+00:00") if name == "retard" and hostile else None
                    if hostile:                      # même ligne mise à jour tant qu'aucune alerte ne s'intercale
                        total += len(hostile)
                        todo.put(("line", f"{sim:%H:%M}  logs de l'attaque reçus : {total}" + (f", {late.seconds // 60} min de retard" if late else ""), False, "attaque"))
                if sim - last >= MIN(s["minutes"]) / 7 or sim == now:
                    detect(sim)
                    last = sim
                todo.put(("refresh",))
                if sim == now:
                    break
                time.sleep(0.45)
            if s.get("again"):                       # tout est livré une 2e fois, puis le pipeline est relancé
                time.sleep(1.5)
                batch = [e for e in events if e["Labels"] and e["_ts"] >= start]
                k.ingest_bronze(clean(batch))
                todo.put(("line", f"Le collecteur renvoie les {len(batch)} mêmes logs", False))
                todo.put(("refresh",))
                time.sleep(2)
                before = k.query("Alerts | count")[0]["Count"]
                k.run_detections(now)
                k.run_detections(now + timedelta(seconds=30))
                after = k.query("Alerts | count")[0]["Count"]
                todo.put(("line", f"Règles relancées 2 fois : {after - before} alerte en plus", True))
                todo.put(("refresh",))
                time.sleep(3)
        finally:
            finished.set()

    frames = Path(tempfile.mkdtemp(prefix="film_"))
    shots: list[tuple[float, Path]] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": W, "height": H})
            url = (f"http://127.0.0.1:{port}/?every=3600&title={quote(s['title'])}&tiles={quote('|'.join(s['tiles']))}"
                   f"&h={','.join(map(str, s['heights']))}")
            for _ in range(40):
                try:
                    page.goto(url)
                    break
                except Exception:
                    time.sleep(0.25)
            page.evaluate(OVERLAY.replace("SPEED", str(round(s["minutes"] * 60 / s["seconds"]))))
            page.mouse.move(520, 1010)
            page.wait_for_timeout(1500)
            cdp = page.context.new_cdp_session(page)

            def on_frame(f):
                path = frames / f"{len(shots):05d}.jpg"
                path.write_bytes(base64.b64decode(f["data"]))
                shots.append((f["metadata"]["timestamp"], path))
                cdp.send("Page.screencastFrameAck", {"sessionId": f["sessionId"]})

            cdp.on("Page.screencastFrame", on_frame)
            cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 95, "everyNthFrame": 1})
            page.wait_for_timeout(1200)
            worker = threading.Thread(target=replay, daemon=True)
            worker.start()
            while not finished.is_set() or not todo.empty():
                while not todo.empty():
                    kind, *args = todo.get()
                    if kind == "line":
                        page.evaluate("([t,a,k])=>jline(t,a,k)", args if len(args) == 3 else [*args, None])
                    elif kind == "time":
                        page.evaluate("t=>jtime(t)", args[0])
                    else:
                        page.evaluate("refresh()")
                page.wait_for_timeout(120)
            page.wait_for_timeout(2200)
            if "kql" in s:                            # la requête KQL de la tuile, telle qu'elle est déployée
                b = page.locator(".kql").nth(s["kql"]).bounding_box()
                page.mouse.move(b["x"] + b["width"] / 2, b["y"] + b["height"] / 2, steps=28)
                page.wait_for_timeout(250)
                page.mouse.down()
                page.mouse.up()
                page.wait_for_timeout(3600)
            page.evaluate("document.getElementById('cur').style.opacity=.99")      # dernière image à jour
            page.wait_for_timeout(200)
            end = time.time()
            cdp.send("Page.stopScreencast")
            browser.close()
        listing = "".join(f"file '{path.as_posix()}'\nduration {max(0.001, (shots[i + 1][0] if i + 1 < len(shots) else end) - t):.4f}\n"
                          for i, (t, path) in enumerate(shots)) + f"file '{shots[-1][1].as_posix()}'\n"
        (frames / "liste.txt").write_text(listing, encoding="utf-8")
        CLIPS.mkdir(exist_ok=True)
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(frames / "liste.txt"), "-vf",
                        f"fps={FPS},scale={W}:{H}", "-c:v", "libx264", "-crf", "16", "-pix_fmt", "yuv420p", str(CLIPS / f"{name}.mp4")], check=True)
        print(f"{name} : {len(shots)} images, {shots[-1][0] - shots[0][0]:.1f} s, "
              f"{len(k.query('Alerts | count')) and k.query('Alerts | count')[0]['Count']} alerte(s) à la fin", flush=True)
    finally:
        server.terminate()
        shutil.rmtree(frames, ignore_errors=True)


if __name__ == "__main__":
    names = sys.argv[1:] or list(SCENARIOS)
    for i, scenario in enumerate(names):
        film(scenario, int(os.environ.get("PORT_FILM", "8081")) + i)
