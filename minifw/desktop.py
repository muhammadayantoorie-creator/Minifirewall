"""MiniFW desktop app: the live dashboard in its own window, with demo buttons.

    python -m minifw.desktop              real filtering (asks for Administrator rights)
    python -m minifw.desktop --simulate   simulated packets, no rights needed

Real mode starts the WinDivert backend and a few local test servers (demo/servers.py);
the buttons then send genuine traffic to them (demo/traffic.py). If real filtering
cannot start, the app says why and runs the simulator, so there is always a demo.
Every start uses a fresh copy of demo/demo_rules.json.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

from . import Firewall, RuleSet
from .backends.simulator import ME, SimulatorBackend, _pkt
from .dashboard import INDEX_HTML, _make_handler, _Server
from .packet import IN

ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
OUTSIDER = "198.51.100.7"          # source address of simulated demo traffic
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 2222, 2323, 3306,
              3389, 4445, 5900, 8000]


class DesktopApp:
    def __init__(self, simulate: bool = False):
        self.mode, self.problem = "simulation", ""
        self.fw = Firewall(self._demo_rules())
        self.servers: list = []
        self.backend = None
        self._busy = threading.Lock()
        self.httpd = _Server(("127.0.0.1", 0), self._handler())
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        threading.Thread(target=self.httpd.serve_forever, daemon=True,
                         kwargs={"poll_interval": 0.2}).start()
        if not simulate:
            try:
                self._start_real()
                self.mode = "real"
            except Exception as e:             # not admin, driver blocked, port in use ...
                self._stop_servers()
                self.problem = str(e)
        if self.mode != "real":
            self.backend = SimulatorBackend(self.fw)
            self.backend.start()
        self.fw.start_maintenance()

    @staticmethod
    def _demo_rules() -> RuleSet:
        text = (ROOT / "demo" / "demo_rules.json").read_text(encoding="utf-8")
        return RuleSet.from_dict(json.loads(text))

    def _start_real(self):
        from .backends.windivert import WinDivertBackend
        sys.path.insert(0, str(ROOT / "demo"))
        import servers
        self.servers = [s for _label, _desc, s in servers.build_servers("127.0.0.1")]
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        backend = WinDivertBackend(self.fw, exclude_ports=(self.port,))
        backend.start()
        self.backend = backend

    def _stop_servers(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.servers = []

    def close(self):
        if self.backend:
            self.backend.stop()                # first: normal traffic flows again
        self._stop_servers()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.fw.close()

    # ------------------------------------------------------------ demo buttons
    def run_demo(self, kind: str) -> dict:
        actions = {"traffic": self._traffic, "scan": self._scan, "flood": self._flood,
                   "reset": self._reset}
        if kind not in actions:
            raise KeyError(kind)
        if not self._busy.acquire(blocking=False):
            return {"title": "Please wait", "text": "The previous test is still running.", "rows": []}
        try:
            return actions[kind]()
        finally:
            self._busy.release()

    def _simulate(self, proto, port, sport=50000, icmp_type=8):
        return self.fw.inspect(_pkt(IN, proto, OUTSIDER, ME, sport, port, icmp_type=icmp_type))

    def _traffic(self) -> dict:
        services = [("Web server", "TCP", 8000), ("SSH", "TCP", 2222), ("Telnet", "TCP", 2323),
                    ("Windows file sharing (SMB)", "TCP", 4445), ("UDP echo", "UDP", 5454),
                    ("Ping", "ICMP", None)]
        rows = []
        if self.mode == "real":
            import traffic
            host, start = "127.0.0.1", time.time()
            results = traffic.round_attempts(host, 1.0) + [traffic.os_ping(host)]
            blocked = [e for e in self.fw.recent(500) if e["ts"] >= start and e["action"] == "DENY"]
            for (name, proto, port), r in zip(services, results):
                ok = r.status == "SUCCESS"
                why = next((e["reason"] for e in blocked
                            if e["protocol"] == proto and e["dst_port"] == port), r.detail)
                rows.append({"name": name, "port": port, "ok": ok, "why": "answered" if ok else why})
        else:
            for i, (name, proto, port) in enumerate(services):
                d = self._simulate(proto, port or 0, 50000 + i)
                rows.append({"name": name, "port": port, "ok": d.allowed, "why": d.reason})
        n = sum(r["ok"] for r in rows)
        return {"title": "Normal traffic", "rows": rows,
                "text": f"{n} services reachable, {len(rows) - n} blocked by the firewall."}

    def _attack_report(self, title, sent, start) -> dict:
        time.sleep(0.2)
        alerts = [a["message"] for a in list(self.fw.alerts) if a["ts"] >= start
                  and a.get("src_ip") in ("127.0.0.1", OUTSIDER)]
        bans = {b["ip"] for b in self.fw.list_bans()} & {"127.0.0.1", OUTSIDER}
        text = sent + " " + (" ".join(a + "." for a in alerts) or "No new alert was raised.")
        if bans:
            text += " Try Normal traffic now: everything is blocked until the ban ends or you press Reset."
        return {"title": title, "rows": [], "text": text}

    def _scan(self) -> dict:
        start = time.time()
        if self.mode == "real":
            import traffic
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(len(SCAN_PORTS)) as pool:
                list(pool.map(lambda p: traffic.probe_port("127.0.0.1", p, 0.5), SCAN_PORTS))
        else:
            for port in SCAN_PORTS:
                self._simulate("TCP", port, 61000)
                time.sleep(0.04)
        return self._attack_report("Port scan", f"{len(SCAN_PORTS)} ports were probed.", start)

    def _flood(self) -> dict:
        start, count = time.time(), 200
        if self.mode == "real":
            import traffic
            from concurrent.futures import ThreadPoolExecutor
            t0 = time.perf_counter()
            with ThreadPoolExecutor(100) as pool:
                got = list(pool.map(lambda i: traffic.flood_one("127.0.0.1", 8000, 0.7, t0 + i / count),
                                    range(count)))
            passed = got.count("SUCCESS")
        else:
            passed = 0
            for i in range(count):
                passed += self._simulate("TCP", 8000, 20000 + i).allowed
                time.sleep(0.003)
        return self._attack_report("Flood", f"{count} connections were opened in about a second: "
                                            f"{passed} passed, {count - passed} blocked.", start)

    def _reset(self) -> dict:
        fw, fresh = self.fw, self._demo_rules()
        for b in fw.list_bans():
            fw.unban(b["ip"])
        with fw._lock, fw.ruleset._lock:
            fw.ruleset.rules = fresh.rules
            fw.ruleset.default_action = fresh.default_action
            fw.ruleset.protection = fresh.protection
            fw.ruleset.blocklist, fw.ruleset._blockset = fresh.blocklist, fresh._blockset
            for table in (fw._probes, fw._alerted, fw._rate, fw._flood_alerted, fw._conns, fw._answered):
                table.clear()
        fw.note("demo reset: original rules, no bans, empty blocklist")
        return {"title": "Reset", "rows": [], "text": "The original rules are back; all bans and the threat blocklist are removed."}

    # ------------------------------------------------------------ web page
    def _handler(self):
        app, base = self, _make_handler(self.fw)

        class Handler(base):
            def _get(self):
                if self.path in ("/", "/index.html"):
                    return self._send(200, ctype="text/html", raw=PAGE.encode("utf-8"))
                if self.path == "/api/demo":
                    return self._send(200, {"mode": app.mode, "problem": app.problem})
                super()._get()

            def _post(self):
                if self.path.startswith("/api/demo/"):
                    self._body()
                    return self._send(200, app.run_demo(self.path.rsplit("/", 1)[1]))
                super()._post()

        return Handler


BAR = r"""
<style>
body{padding-bottom:84px}
#app-bar{position:fixed;left:0;right:0;bottom:0;z-index:900;display:flex;flex-wrap:wrap;gap:10px;align-items:center;
 padding:12px 20px;background:#0a2220;border-top:1px solid #24504a;font:14px/1.4 "Segoe UI",system-ui,sans-serif}
#app-mode{font-weight:600;margin-right:auto}
#app-mode.real{color:#6ff0ae}#app-mode.simulation{color:#ffd166}
#app-bar button,#app-out button{font:600 14px "Segoe UI",system-ui,sans-serif;min-height:40px;padding:0 16px;border-radius:8px;
 border:1px solid #3b7a70;background:#163f3a;color:#f4f8ec;cursor:pointer}
#app-bar button:hover{background:#1f544d}#app-bar button:disabled{opacity:.5;cursor:default}
#app-bar button.attack{background:#7a2b21;border-color:#b53a2e}#app-bar button.attack:hover{background:#963628}
#app-bar button:focus-visible,#app-out button:focus-visible{outline:2px solid #86d3f7;outline-offset:2px}
#app-out{position:fixed;right:20px;bottom:80px;z-index:901;width:min(560px,calc(100vw - 40px));max-height:60vh;overflow:auto;
 background:#0d2926;border:1px solid #3b7a70;border-radius:12px;padding:16px 18px;box-shadow:0 12px 40px #000a;
 font:14px/1.5 "Segoe UI",system-ui,sans-serif}
#app-out[hidden]{display:none}
#app-out h2{font-size:16px;margin:0 0 4px}#app-out p{margin:0 0 8px}
#app-out table{width:100%;border-collapse:collapse;margin:8px 0 12px}
#app-out td{font:14px/1.4 "Segoe UI",system-ui,sans-serif;white-space:normal;padding:6px 12px 6px 0;border-top:1px solid #24504a;vertical-align:top}
#app-out .y{color:#6ff0ae;font-weight:600}#app-out .n{color:#ffb0a3;font-weight:600}
</style>
<div id="app-out" role="status" hidden></div>
<div id="app-bar" role="region" aria-label="Demo controls">
 <span id="app-mode">Starting…</span>
 <button data-demo="traffic">Normal traffic</button>
 <button data-demo="scan" class="attack">Port scan</button>
 <button data-demo="flood" class="attack">Flood attack</button>
 <button data-demo="reset">Reset</button>
</div>
<script>
(() => {
 const out = document.getElementById('app-out'), mode = document.getElementById('app-mode');
 const el = (tag, text, cls) => { const e = document.createElement(tag); e.textContent = text; if (cls) e.className = cls; return e; };
 const show = r => {
  out.replaceChildren(el('h2', r.title), el('p', r.text));
  if (r.rows && r.rows.length) {
   const t = document.createElement('table');
   for (const x of r.rows) { const tr = t.insertRow();
    tr.append(el('td', x.name + (x.port ? ' (port ' + x.port + ')' : '')),
              el('td', x.ok ? 'ALLOWED' : 'BLOCKED', x.ok ? 'y' : 'n'), el('td', x.why)); }
   out.append(t);
  }
  const b = el('button', 'Close'); b.onclick = () => { out.hidden = true; }; out.append(b); out.hidden = false;
 };
 fetch('/api/demo').then(r => r.json()).then(d => {
  mode.className = d.mode;
  mode.textContent = d.mode === 'real' ? 'Real filtering: this laptop\'s traffic' : 'Simulation: no real traffic is filtered';
  if (d.problem) show({title: 'Running in simulation mode', text: 'Real filtering could not start: ' + d.problem});
 });
 const buttons = [...document.querySelectorAll('[data-demo]')];
 for (const b of buttons) b.onclick = async () => {
  buttons.forEach(x => x.disabled = true);
  show({title: b.textContent, text: 'Running…'});
  try { const r = await fetch('/api/demo/' + b.dataset.demo, {method: 'POST'}); const d = await r.json();
        show(r.ok ? d : {title: 'Error', text: d.error}); }
  catch (e) { show({title: 'Error', text: String(e)}); }
  buttons.forEach(x => x.disabled = false);
 };
})();
</script>
"""
PAGE = INDEX_HTML.replace("</body>", BAR + "</body>", 1)
assert "app-bar" in PAGE


def relaunch_as_admin() -> bool:
    """Ask Windows for Administrator rights. True if an elevated copy was started."""
    import ctypes
    import subprocess
    if getattr(sys, "frozen", False):
        args, folder = [], Path(sys.executable).parent
    else:
        args, folder = ["-m", "minifw.desktop"], ROOT
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                            subprocess.list2cmdline(args), str(folder), 1)
    return r > 32


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    simulate = "--simulate" in args or sys.platform != "win32"
    if not simulate:
        from .backends.windivert import is_admin
        if not is_admin() and relaunch_as_admin():
            return 0
    app = DesktopApp(simulate)
    try:
        try:
            import webview
            webview.create_window("MiniFW - Mini Firewall", app.url, width=1360, height=860,
                                  min_size=(900, 600), background_color="#061a18")
            webview.start()
        except Exception:                      # no window engine: use the normal browser
            import webbrowser
            webbrowser.open(app.url)
            if sys.platform == "win32":
                import ctypes
                ctypes.windll.user32.MessageBoxW(
                    None, "MiniFW is open in your browser.\nPress OK to stop the firewall.", "MiniFW", 0x40)
            else:
                input(f"MiniFW is open at {app.url} - press Enter to stop. ")
    finally:
        app.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
