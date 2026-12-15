"""Build demo.html: the real MiniFW dashboard page + the real engine running in Pyodide.

Run from anywhere:  python web/build_demo.py
"""
import json
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(PROJECT))
from minifw.dashboard import INDEX_HTML  # noqa: E402

SOURCES = ["minifw/__init__.py", "minifw/packet.py", "minifw/rules.py", "minifw/engine.py",
           "minifw/dashboard.py", "minifw/backends/__init__.py", "minifw/backends/base.py",
           "minifw/backends/simulator.py"]
bundle = {f: (PROJECT / f).read_text(encoding="utf-8") for f in SOURCES}
bundle["minifw_web.py"] = (HERE / "py" / "minifw_web.py").read_text(encoding="utf-8")
bundle["demo_rules.json"] = (PROJECT / "demo" / "demo_rules.json").read_text(encoding="utf-8")
bundle_json = json.dumps(bundle).replace("</", "<\\/")

HEAD = r"""<meta name="claude:search" content="Online demo of the MiniFW firewall dashboard. The real Python firewall engine runs in the browser and filters simulated network traffic; you watch packets being allowed or blocked live, launch a port scan or flood and see alerts and automatic bans, and edit firewall rules. Looks like a dark security operations console.">
<style>
#demo-bar{position:fixed;left:0;right:0;bottom:0;z-index:9000;background:#0d2b26;border-top:2px solid #e6f5c8;
 color:#e6f5c8;font:14px/1.4 Inter,system-ui,sans-serif;padding:10px 16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
#demo-bar b{color:#fff}
#demo-bar .msg{flex:1 1 320px;min-width:0}
#demo-bar button{font:600 14px Inter,system-ui,sans-serif;min-height:44px;padding:0 16px;border-radius:8px;
 border:1px solid #e6f5c8;background:#e6f5c8;color:#00463c;cursor:pointer}
#demo-bar button.ghost{background:transparent;color:#e6f5c8}
#demo-bar button.red{background:#ff6f59;border-color:#ff6f59;color:#1b0c08}
#demo-bar button:focus-visible{outline:3px solid #ff6f59;outline-offset:2px}
body{padding-bottom:90px}
#demo-load{position:fixed;inset:0;z-index:9999;background:#0a0e16;color:#e3e9f4;display:grid;place-items:center;
 font:16px/1.5 Inter,system-ui,sans-serif;text-align:center;padding:24px}
#demo-load h2{font-size:28px;margin:0 0 8px;color:#fff}
#demo-load .bar{width:min(360px,80vw);height:6px;background:#1f2b40;border-radius:3px;margin:18px auto 8px;overflow:hidden}
#demo-load .bar i{display:block;height:100%;width:5%;background:#7ff0b4;transition:width .3s}
@media (prefers-reduced-motion:reduce){#demo-load .bar i{transition:none}}
</style>
<script>
{
const PY = "https://cdn.jsdelivr.net/pyodide/v0.27.7/full/";
const realFetch = window.fetch.bind(window);
const sources = new Set();
let W = null, paused = false;
const step = (txt, pct) => {
  const s = document.getElementById("demo-step"), b = document.getElementById("demo-pct");
  if (s) s.textContent = txt; if (b) b.style.width = pct + "%";
};
window.__minifwReady = (async () => {
  await new Promise(r => document.readyState === "loading" ? document.addEventListener("DOMContentLoaded", r) : r());
  step("Downloading Python for the browser (Pyodide, about 10 MB)…", 15);
  await new Promise((res, rej) => {
    const s = document.createElement("script"); s.src = PY + "pyodide.js";
    s.onload = res; s.onerror = () => rej(new Error("Could not download Pyodide. Check the internet connection and reload."));
    document.head.appendChild(s);
  });
  step("Starting Python…", 45);
  const py = await loadPyodide({ indexURL: PY });
  step("Loading the MiniFW engine and rules…", 85);
  const files = JSON.parse(document.getElementById("minifw-src").textContent);
  py.FS.mkdirTree("/home/pyodide/minifw/backends");
  for (const [f, txt] of Object.entries(files))
    py.FS.writeFile(f === "demo_rules.json" ? "/demo_rules.json" : "/home/pyodide/" + f, txt);
  py.runPython("import sys; sys.path.insert(0, '/home/pyodide'); import minifw_web as W");
  W = py.globals.get("W");
  setInterval(() => {
    if (paused) return;
    W.tick(0.1);
    const evs = JSON.parse(W.drain());
    for (const e of evs) { const data = JSON.stringify(e); for (const es of sources) es.onmessage && es.onmessage({ data }); }
  }, 100);
  step("Ready", 100);
  document.getElementById("demo-load").remove();
})();
window.__minifwReady.catch(e => step("Demo could not start: " + e.message, 100));

window.fetch = async (input, init = {}) => {
  const url = input instanceof Request ? input.url : String(input);
  if (!url.startsWith("/api/")) return realFetch(input, init);
  await window.__minifwReady;
  const [status, body] = JSON.parse(W.handle(init.method || "GET", url, init.body || ""));
  return new Response(body, { status, headers: { "Content-Type": "application/json" } });
};
window.EventSource = class {
  constructor(url) {
    this.url = url; this.readyState = 0; sources.add(this);
    window.__minifwReady.then(() => { if (this.readyState === 2) return; this.readyState = 1; this.onopen && this.onopen({}); })
      .catch(() => {});
  }
  close() { this.readyState = 2; sources.delete(this); }
  addEventListener() {}
};
document.addEventListener("click", ev => {
  const b = ev.target.closest("[data-attack],#demo-pause");
  if (!b) return;
  if (b.id === "demo-pause") { paused = !paused; b.textContent = paused ? "Resume traffic" : "Pause traffic"; return; }
  window.__minifwReady.then(() => {
    const r = JSON.parse(W.attack(b.dataset.attack));
    document.getElementById("demo-msg").textContent =
      ({ scan: "Port scan", flood: "SYN flood", ssh: "SSH login attempt" })[r.kind] + " launched from " + r.src + ". Watch the alerts, the feed and the Banned IPs panel.";
  });
});
}
</script>
"""

BODY = r"""<div id="demo-load" role="status" aria-live="polite"><div>
<h2>MiniFW live demo</h2>
<div>The real MiniFW firewall engine is starting inside your browser.</div>
<div class="bar"><i id="demo-pct"></i></div>
<div id="demo-step">Loading…</div></div></div>
<div id="demo-bar" role="region" aria-label="Demo controls">
<div class="msg" id="demo-msg"><b>Demo mode.</b> The real MiniFW engine (Python, running in your browser) is filtering simulated traffic. On a laptop it filters live network traffic.</div>
<button type="button" class="red" data-attack="scan">Launch port scan</button>
<button type="button" class="red" data-attack="flood">Launch flood</button>
<button type="button" data-attack="ssh">SSH from internet</button>
<button type="button" class="ghost" id="demo-pause">Pause traffic</button>
</div>
<script type="application/json" id="minifw-src">__BUNDLE__</script>
"""

html = INDEX_HTML.replace("<title>MiniFW - Live Firewall Dashboard</title>",
                          "<title>MiniFW live dashboard demo</title>" + HEAD, 1)
assert "minifwReady" in html
html = html.replace("<body>", "<body>" + BODY.replace("__BUNDLE__", bundle_json), 1)
assert "demo-bar" in html
(HERE / "demo.html").write_text(html, encoding="utf-8", newline="\n")
print("wrote", HERE / "demo.html", len(html), "bytes")
