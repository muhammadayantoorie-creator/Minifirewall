"""MiniFW live web dashboard (standard library only, fully offline).

    from minifw.dashboard import start_dashboard
    t = start_dashboard(fw, "127.0.0.1", 8080)   # non-blocking; t.server.shutdown() stops it

HTTP API (JSON): GET /api/state, /api/events, /api/stream (SSE), /api/rules;
POST /api/rules, PATCH|DELETE /api/rules/<id>, POST /api/rules/<id>/move,
POST /api/default, POST /api/check (dry run, no counters touched);
GET|POST /api/bans, DELETE /api/bans/<ip>; GET|PATCH /api/protection.
"""
from __future__ import annotations

import json
import queue
import ipaddress
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

from .packet import Packet
from .rules import Rule, RuleError

RULE_FIELDS = ("action", "direction", "protocol", "src", "dst", "src_port", "dst_port",
               "description", "enabled")
_RULE_PATH = re.compile(r"^/api/rules/([^/]+)(/move)?$")
_BAN_PATH = re.compile(r"^/api/bans/([^/]+)$")


def _num(v, what):
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise RuleError(f"{what} must be a number")
    try:
        return float(v)
    except ValueError:
        raise RuleError(f"{what} must be a number") from None


def _clean_rule_fields(body: dict, partial: bool) -> dict:
    out = {}
    for k in RULE_FIELDS:
        if k not in body:
            continue
        v = body[k]
        if k == "enabled":
            if not isinstance(v, bool):
                raise RuleError("enabled must be true or false")
        elif v is None:
            v = "any" if k not in ("description",) else ""
        elif not isinstance(v, (str, int)) or isinstance(v, bool):
            raise RuleError(f"{k} must be a string")
        else:
            v = str(v).strip()
            if k in ("src", "dst", "src_port", "dst_port") and v == "":
                v = "any"
        out[k] = v
    unknown = set(body) - set(RULE_FIELDS) - {"position", "id"}
    if unknown:
        raise RuleError("unknown field(s): " + ", ".join(sorted(unknown)))
    return out


def _make_handler(fw):
    rs = fw.ruleset

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "MiniFW"

        def log_message(self, *a):  # keep the console clean
            pass

        # ---------------------------------------------------------- helpers
        def _send(self, code, obj=None, ctype="application/json", raw=None):
            data = raw if raw is not None else json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if "text" in ctype or "json" in ctype else ""))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _err(self, code, msg):
            self._send(code, {"error": str(msg)})

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 65536:
                raise RuleError("request body too large")
            if n == 0:
                return {}
            try:
                b = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise RuleError("body is not valid JSON")
            if not isinstance(b, dict):
                raise RuleError("JSON body must be an object")
            return b

        def _trusted(self) -> bool:
            """Refuse requests that another website makes through the user's browser."""
            host = (self.headers.get("Host") or "").strip().lower()
            origin = (self.headers.get("Origin") or "").strip().lower()
            if origin and urlparse(origin).netloc != host:
                return False                     # cross-site request
            name = urlparse("//" + host).hostname
            if name in (None, "localhost"):
                return True
            try:
                ipaddress.ip_address(name)       # a foreign name here means DNS rebinding
                return True
            except ValueError:
                return False

        def _dispatch(self, fn):
            try:
                if not self._trusted():
                    self.close_connection = True
                    self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 65536))
                    return self._err(403, "request from another website refused")
                fn()
            except KeyError as e:
                self._err(404, f"no such rule: {e.args[0] if e.args else ''}")
            except (RuleError, ValueError, TypeError) as e:
                msg = str(e)
                if type(e) is ValueError and msg.startswith("invalid literal"):
                    msg = "invalid port: use a number, a range like 1000-2000, or a list like 80,443"
                self._err(400, msg)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:  # never kill the server thread
                try:
                    self._err(500, f"internal error: {e}")
                except Exception:
                    pass

        # ---------------------------------------------------------- verbs
        def do_GET(self):
            self._dispatch(self._get)

        def do_POST(self):
            self._dispatch(self._post)

        def do_PATCH(self):
            self._dispatch(self._patch)

        def do_DELETE(self):
            self._dispatch(self._delete)

        def _get(self):
            u = urlparse(self.path)
            if u.path in ("/", "/index.html"):
                return self._send(200, ctype="text/html", raw=INDEX_HTML.encode())
            if u.path == "/api/state":
                return self._send(200, fw.snapshot())
            if u.path == "/api/events":
                try:
                    n = int(parse_qs(u.query).get("n", ["200"])[0])
                except ValueError:
                    raise RuleError("n must be an integer")
                return self._send(200, fw.recent(max(1, min(n, 1000))))
            if u.path == "/api/rules":
                return self._send(200, rs.to_dict())
            if u.path == "/api/bans":
                return self._send(200, fw.list_bans())
            if u.path == "/api/protection":
                return self._send(200, dict(fw.protection))
            if u.path == "/api/stream":
                return self._stream()
            self._err(404, "not found")

        def _post(self):
            path = urlparse(self.path).path
            if path == "/api/rules":
                b = self._body()
                fields = _clean_rule_fields(b, partial=False)
                pos = b.get("position")
                if pos is not None and (not isinstance(pos, int) or isinstance(pos, bool)):
                    raise RuleError("position must be an integer")
                rule = Rule(**fields)
                rs.add(rule, pos)
                fw.note(f"Rule added: {rule.describe()}", rule_id=rule.id)
                return self._send(201, rule.to_dict())
            if path == "/api/default":
                a = str(self._body().get("action", "")).upper()
                rs.set_default(a)
                fw.note(f"Default policy set to {a}")
                return self._send(200, {"default_action": rs.default_action})
            if path == "/api/check":
                return self._send(200, self._check(self._body()))
            if path == "/api/bans":
                b = self._body()
                ip = b.get("ip")
                if not isinstance(ip, str) or not ip.strip():
                    raise RuleError("ip is required")
                secs = b.get("seconds")
                if secs in (None, ""):
                    secs = None
                else:
                    secs = _num(secs, "seconds")
                    if secs <= 0:
                        raise RuleError("seconds must be positive")
                reason = str(b.get("reason") or "manual ban").strip()[:120] or "manual ban"
                return self._send(201, fw.ban(ip, secs, reason=reason, auto=False))
            m = _RULE_PATH.match(path)
            if m and m.group(2):
                pos = self._body().get("position")
                if not isinstance(pos, int) or isinstance(pos, bool):
                    raise RuleError("position must be an integer")
                rs.move(m.group(1), pos)  # raises KeyError -> 404
                fw.note(f"Rule {m.group(1)} moved to position {pos + 1}", rule_id=m.group(1))
                return self._send(200, rs.to_dict())
            self._err(404, "not found")

        def _patch(self):
            if urlparse(self.path).path == "/api/protection":
                b = self._body()
                changes = {}
                for k, v in b.items():
                    if k == "auto_ban" and not isinstance(v, bool):
                        raise RuleError("auto_ban must be true or false")
                    if k == "whitelist" and not isinstance(v, (list, str)):
                        raise RuleError("whitelist must be a list or a comma-separated string")
                    changes[k] = v
                if not changes:
                    raise RuleError("no protection settings supplied")
                before = dict(fw.protection)
                new = rs.set_protection(**changes)
                diff = ", ".join(f"{k}={new[k]}" for k in new if new[k] != before.get(k))
                fw.note("Protection updated: " + (diff or "no change"))
                return self._send(200, new)
            m = _RULE_PATH.match(urlparse(self.path).path)
            if not m or m.group(2):
                return self._err(404, "not found")
            fields = _clean_rule_fields(self._body(), partial=True)
            if not fields:
                raise RuleError("no updatable fields supplied")
            rule = rs.update(m.group(1), **fields)
            fw.note(f"Rule updated: {rule.describe()}" + ("" if rule.enabled else "  [disabled]"),
                    rule_id=rule.id)
            self._send(200, rule.to_dict())

        def _delete(self):
            mb = _BAN_PATH.match(urlparse(self.path).path)
            if mb:
                ip = unquote(mb.group(1))
                if not fw.unban(ip):
                    return self._err(404, f"{ip} is not banned")
                return self._send(200, {"unbanned": ip})
            m = _RULE_PATH.match(urlparse(self.path).path)
            if not m or m.group(2):
                return self._err(404, "not found")
            rule = rs.remove(m.group(1))
            fw.note(f"Rule removed: {rule.describe()}", rule_id=rule.id)
            self._send(200, {"removed": rule.id})

        # ---------------------------------------------------------- dry run
        def _check(self, b: dict) -> dict:
            proto = str(b.get("protocol", "TCP")).upper()
            if proto not in ("TCP", "UDP", "ICMP"):
                raise RuleError("protocol must be TCP, UDP or ICMP")
            direction = str(b.get("direction", "IN")).upper()
            if direction not in ("IN", "OUT"):
                raise RuleError("direction must be IN or OUT")
            import ipaddress
            ips = []
            for k in ("src_ip", "dst_ip"):
                try:
                    ips.append(str(ipaddress.IPv4Address(str(b.get(k, "")).strip())))
                except ValueError:
                    raise RuleError(f"{k} is not a valid IPv4 address")
            ports = []
            for k in ("src_port", "dst_port"):
                v = b.get(k)
                if proto == "ICMP" or v in (None, ""):
                    ports.append(None)
                    continue
                try:
                    v = int(v)
                except (TypeError, ValueError):
                    raise RuleError(f"{k} must be a number 0-65535")
                if not 0 <= v <= 65535:
                    raise RuleError(f"{k} must be a number 0-65535")
                ports.append(v)
            pkt = Packet(src_ip=ips[0], dst_ip=ips[1], protocol=proto, length=60,
                         src_port=ports[0], dst_port=ports[1], direction=direction,
                         tcp_flags="S" if proto == "TCP" else "")
            peer = ips[0] if direction == "IN" else ips[1]
            now = time.time()
            bans = {x["ip"]: x for x in fw.list_bans()}
            hit = bans.get(peer)
            other = bans.get(ips[1] if direction == "IN" else ips[0])
            if hit:
                left = max(0.0, hit["until"] - now)
                return {"action": "DENY", "rule_id": None, "position": None, "rule": None,
                        "banned": hit, "stateful_note": fw.stateful,
                        "reason": f"banned {peer} ({hit['reason']}, {left:.0f}s left)"}
            with rs._lock:  # read-only walk: no hit counters, no stats
                for idx, r in enumerate(rs.rules):
                    if r.matches(pkt):
                        return {"action": r.action, "rule_id": r.id, "position": idx,
                                "banned": None, "other_banned": other,
                                "rule": r.to_dict(),
                                "reason": f"matched rule {r.id}"
                                          + (f" ({r.description})" if r.description else ""),
                                "stateful_note": fw.stateful}
                default = rs.default_action
            return {"action": default, "rule_id": None, "position": None, "rule": None,
                    "banned": None, "other_banned": other,
                    "reason": f"no rule matched: default policy ({default})",
                    "stateful_note": fw.stateful}

        # ---------------------------------------------------------- SSE
        def _stream(self):
            q: queue.Queue = queue.Queue(maxsize=2000)

            def cb(event):  # runs in the firewall's packet path: must never block
                try:
                    q.put_nowait(event)
                except queue.Full:
                    pass

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.close_connection = True
            fw.subscribe(cb)
            try:
                self.wfile.write(b"retry: 2000\n: connected\n\n")
                self.wfile.flush()
                last = time.time()
                while not self.server._stop_streams.is_set():
                    try:
                        ev = q.get(timeout=1.0)
                        self.wfile.write(b"data: " + json.dumps(ev).encode() + b"\n\n")
                        # flush in batches when a burst is queued
                        if q.empty():
                            self.wfile.flush()
                        last = time.time()
                    except queue.Empty:
                        if time.time() - last >= 15:
                            self.wfile.write(b": keep-alive\n\n")
                            self.wfile.flush()
                            last = time.time()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            finally:
                fw.unsubscribe(cb)

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *a, **kw):
        self._stop_streams = threading.Event()
        super().__init__(*a, **kw)

    def shutdown(self):
        self._stop_streams.set()
        super().shutdown()


def start_dashboard(fw, host: str = "127.0.0.1", port: int = 8080) -> threading.Thread:
    """Start the dashboard in a daemon thread and return it (``thread.server`` is the HTTP server)."""
    server = _Server((host, port), _make_handler(fw))
    t = threading.Thread(target=server.serve_forever, name="minifw-dashboard", daemon=True,
                         kwargs={"poll_interval": 0.2})
    t.server = server
    t.url = f"http://{host}:{server.server_address[1]}/"
    t.start()
    return t


# =====================================================================
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MiniFW - Live Firewall Dashboard</title>
<style>
:root{--bg:#0a0e16;--p:#111826;--p2:#0e1420;--bd:#1f2b40;--tx:#e3e9f4;--mut:#8493ad;--dim:#5a6a86;
--ok:#7ff0b4;--okd:#2fb57a;--bad:#ff5c70;--badd:#a4222f;--acc:#59c8f5;--warn:#ffc857;
--mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",Menlo,monospace;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
html{color-scheme:dark}
body{margin:0;background:radial-gradient(1200px 500px at 70% -10%,#13203a 0,transparent 60%),var(--bg);color:var(--tx);font:13px/1.4 var(--sans);-webkit-font-smoothing:antialiased}
button,input,select{font:inherit;color:inherit}
header{display:flex;align-items:center;gap:18px;padding:10px 20px;border-bottom:1px solid var(--bd);background:#0b111dd9;position:sticky;top:0;z-index:20;backdrop-filter:blur(8px)}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:19px;letter-spacing:.3px}
.logo svg{width:26px;height:26px}
.logo small{font-weight:500;font-size:11px;color:var(--mut);letter-spacing:1.5px;text-transform:uppercase;margin-left:2px}
.sp{flex:1}
.hstat{display:flex;flex-direction:column;line-height:1.15}
.hstat b{font-size:10px;font-weight:600;color:var(--dim);letter-spacing:1.2px;text-transform:uppercase}
.hstat span{font:600 14px var(--mono)}
.live{display:flex;align-items:center;gap:8px;font-weight:700;letter-spacing:1.5px;font-size:12px;padding:6px 12px;border:1px solid var(--bd);border-radius:20px;background:var(--p2)}
.dot{width:9px;height:9px;border-radius:50%;background:var(--bad)}
.live.on{color:var(--ok)} .live.on .dot{background:var(--ok);animation:pulse 1.6s infinite}
.live.off{color:var(--bad)}
@keyframes pulse{0%{box-shadow:0 0 0 0 #7ff0b488}70%{box-shadow:0 0 0 8px #7ff0b400}100%{box-shadow:0 0 0 0 #7ff0b400}}
.seg{display:inline-flex;border:1px solid var(--bd);border-radius:8px;overflow:hidden;background:var(--p2)}
.seg button{border:0;background:none;padding:5px 12px;cursor:pointer;color:var(--mut);font-weight:600;font-size:12px}
.seg button.act{background:#1b2a46;color:var(--tx)}
.seg button.act.a{color:var(--ok)} .seg button.act.d{color:var(--bad)}
.seg button:hover:not(.act){background:#162036}
main{padding:16px 20px 40px;max-width:1700px;margin:0 auto}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:14px}
.kpi{background:linear-gradient(180deg,var(--p),var(--p2));border:1px solid var(--bd);border-radius:12px;padding:12px 14px;position:relative;overflow:hidden}
.kpi:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--c,var(--acc))}
.kpi label{display:block;font-size:10.5px;font-weight:600;letter-spacing:1.2px;text-transform:uppercase;color:var(--mut)}
.kpi .v{font:600 28px/1.15 var(--mono);margin-top:4px;font-variant-numeric:tabular-nums}
.kpi .s{font-size:11px;color:var(--dim)}
.grid{display:grid;grid-template-columns:minmax(0,1fr) 380px;gap:14px;align-items:start}
.col{display:flex;flex-direction:column;gap:14px;min-width:0}
.card{background:var(--p);border:1px solid var(--bd);border-radius:12px;min-width:0}
.card>h2{margin:0;padding:11px 14px;font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:var(--mut);font-weight:700;display:flex;align-items:center;gap:10px;border-bottom:1px solid var(--bd)}
.card>h2 .r{margin-left:auto;display:flex;gap:8px;align-items:center;text-transform:none;letter-spacing:0;font-weight:500}
.pad{padding:12px 14px}
.legend{display:flex;gap:14px;font-size:12px;color:var(--tx);text-transform:none;letter-spacing:0;font-weight:500}
.legend i{display:inline-block;width:18px;height:0;border-top:3px solid;vertical-align:middle;margin-right:6px}
.legend i.a{border-color:var(--ok)} .legend i.b{border-color:var(--bad);border-top-style:dashed}
canvas{width:100%;height:190px;display:block}
.btn{border:1px solid var(--bd);background:#16213a;border-radius:7px;padding:5px 11px;cursor:pointer;font-weight:600;font-size:12px;color:var(--tx)}
.btn:hover{background:#1d2b4a;border-color:#2c4170}
.btn.pri{background:#1b5d7c;border-color:#2a7ea6}.btn.pri:hover{background:#21739a}
.btn.sm{padding:2px 8px}
.btn:disabled{opacity:.4;cursor:default}
input,select{background:#0a101b;border:1px solid var(--bd);border-radius:7px;padding:5px 9px;min-width:0;outline:0}
input:focus,select:focus{border-color:var(--acc);box-shadow:0 0 0 2px #59c8f522}
.feedwrap{max-height:500px;overflow:auto}
table{width:100%;border-collapse:collapse}
th{position:sticky;top:0;background:#0f1624;text-align:left;font-size:10.5px;letter-spacing:1px;text-transform:uppercase;color:var(--dim);padding:7px 10px;font-weight:600;z-index:2;white-space:nowrap}
td{padding:5px 10px;border-top:1px solid #172033;white-space:nowrap;font-family:var(--mono);font-size:12px}
td.t{color:var(--mut)} td.r{color:var(--mut);max-width:380px;overflow:hidden;text-overflow:ellipsis;font-family:var(--sans)}
tr.bad td{background:#3a111a55}
tr.bad td:first-child{box-shadow:inset 3px 0 var(--bad)}
tr.ok td:first-child{box-shadow:inset 3px 0 #2fb57a55}
tr.meta td{color:var(--acc);font-family:var(--sans);white-space:normal;background:#0f1d33}
tr.meta.al td{color:var(--warn);background:#33290d;font-weight:600}
tr.new td{animation:flash 1.2s ease-out}
@keyframes flash{from{background:#59c8f544}to{}}
.badge{display:inline-block;padding:1px 8px;border-radius:5px;font:700 10.5px var(--mono);letter-spacing:.6px;min-width:62px;text-align:center}
.badge.ok{background:#12372a;color:var(--ok);border:1px solid #2fb57a77}
.badge.bad{background:#4a1220;color:#ff9aa8;border:1px solid #ff5c7099}
.badge.info{background:#12304a;color:var(--acc)}
.f-allow tr.bad,.f-allow tr.meta,.f-block tr.ok,.f-block tr.meta,tr.s-hide{display:none}
.empty{padding:22px;text-align:center;color:var(--dim)}
.alerts{max-height:270px;overflow:auto}
.al{padding:9px 14px;border-top:1px solid #172033;border-left:3px solid var(--warn);background:#2a210a66}
.al:first-child{border-top:0}
.al b{color:var(--warn);font-size:11px;letter-spacing:1px}
.al div{margin-top:2px} .al small{color:var(--mut);font-family:var(--mono)}
.al.fresh{animation:flash2 2s ease-out}
@keyframes flash2{from{background:#ffc85766}to{}}
.top h3{margin:0 0 6px;font-size:11px;color:var(--mut);font-weight:600}
.bar{display:grid;grid-template-columns:110px 1fr 38px;align-items:center;gap:8px;margin:4px 0;font:12px var(--mono)}
.bar>div{height:9px;background:#0a101b;border-radius:5px;overflow:hidden}
.bar>div>i{display:block;height:100%;background:linear-gradient(90deg,#a4222f,#ff5c70);border-radius:5px}
.bar span:last-child{text-align:right;color:var(--mut)}
.frm{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.frm label{display:flex;flex-direction:column;gap:3px;font-size:10.5px;color:var(--mut);letter-spacing:.5px;text-transform:uppercase;font-weight:600}
.frm label.w{grid-column:1/-1}
.frm input,.frm select{font-family:var(--mono);font-size:12px;text-transform:none;letter-spacing:0;color:var(--tx);font-weight:400}
.verdict{margin-top:10px;padding:10px 12px;border-radius:8px;border:1px solid var(--bd);display:none}
.verdict.ok{display:block;background:#0f2a21;border-color:#2fb57a88}
.verdict.bad{display:block;background:#33101a;border-color:#ff5c7099}
.verdict strong{font-size:16px;letter-spacing:.5px}
.verdict.ok strong{color:var(--ok)}.verdict.bad strong{color:#ff9aa8}
.err{color:#ff9aa8;margin-top:8px;min-height:16px;font-size:12px}
tr.rule td{font-size:12px} tr.rule.dis td{opacity:.45} tr.rule.dis td.ctl{opacity:1}
tr.rule.hl td{background:#59c8f522;box-shadow:inset 0 1px var(--acc),inset 0 -1px var(--acc)}
tr.rule.hl td:first-child{box-shadow:inset 3px 0 var(--acc),inset 0 1px var(--acc),inset 0 -1px var(--acc)}
td.num{color:var(--dim);text-align:right} td.hits{text-align:right;font-weight:700;font-variant-numeric:tabular-nums}
td.hits.bump{animation:flash 1s}
td.desc{font-family:var(--sans);color:var(--mut);white-space:normal;min-width:160px}
.sw{position:relative;display:inline-block;width:30px;height:17px}
.sw input{opacity:0;width:0;height:0;position:absolute}
.sw span{position:absolute;inset:0;background:#2a3550;border-radius:10px;cursor:pointer;transition:.15s}
.sw span:before{content:"";position:absolute;left:2px;top:2px;width:13px;height:13px;border-radius:50%;background:#aab5cc;transition:.15s}
.sw input:checked+span{background:#1f7a5a}.sw input:checked+span:before{transform:translateX(13px);background:#fff}
.sw input:focus-visible+span{outline:2px solid var(--acc)}
.ctl{white-space:nowrap;text-align:right}
.addf{display:grid;grid-template-columns:90px 80px 80px repeat(2,minmax(150px,1.4fr)) repeat(2,90px) minmax(140px,1.5fr) 64px auto;gap:8px;align-items:end;padding:12px 14px;border-top:1px solid var(--bd);background:#0d1421;border-radius:0 0 12px 12px}
.addf label{display:flex;flex-direction:column;gap:3px;font-size:10px;color:var(--mut);text-transform:uppercase;letter-spacing:.8px;font-weight:600}
.addf input,.addf select{font-family:var(--mono);font-size:12px;width:100%}
#toast{position:fixed;top:64px;left:50%;transform:translate(-50%,-30px);background:#3b2c06;border:1px solid var(--warn);color:#ffe3a0;padding:11px 20px;border-radius:10px;font-weight:600;box-shadow:0 8px 30px #000a;opacity:0;pointer-events:none;transition:.3s;z-index:50;max-width:80vw}
#toast.show{opacity:1;transform:translate(-50%,0)}
@media(max-width:1250px){.grid{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(3,1fr)}.addf{grid-template-columns:repeat(4,1fr)}}
@media(max-width:700px){.kpis{grid-template-columns:repeat(2,1fr)}header{flex-wrap:wrap}.addf{grid-template-columns:repeat(2,1fr)}}
.rwrap{overflow-x:auto}
.al.k-PORT_SCAN{border-left-color:var(--warn)}
.al.k-FLOOD{border-left-color:#ff9d4d;background:#33200d88}.al.k-FLOOD b{color:#ffab66}
.al.k-AUTO_BAN{border-left-color:var(--bad);background:#3a111a77;border-left-style:double;border-left-width:5px}.al.k-AUTO_BAN b{color:#ff9aa8}
tr.meta.al.k-FLOOD td{color:#ffab66;background:#33200d}
tr.meta.al.k-AUTO_BAN td{color:#ff9aa8;background:#3a111a}
#toast.k-FLOOD{background:#3a2208;border-color:#ff9d4d;color:#ffd2a8}
#toast.k-AUTO_BAN{background:#3a111a;border-color:var(--bad);color:#ffc2cb}
.chip{display:inline-block;padding:0 6px;margin-right:6px;border-radius:4px;font:700 10px var(--mono);letter-spacing:.5px;vertical-align:1px}
.chip.ban{background:#4a1220;color:#ff9aa8;border:1px solid #ff5c7088}
.chip.rl{background:#3a2208;color:#ffab66;border:1px solid #ff9d4d88}
.chip.auto{background:#33290d;color:var(--warn);border:1px solid #ffc85788}
.chip.man{background:#12304a;color:var(--acc);border:1px solid #59c8f588}
.bans{max-height:230px;overflow:auto}
.ban-row{display:grid;grid-template-columns:1fr auto auto;gap:2px 10px;align-items:center;padding:8px 14px;border-top:1px solid #172033}
.ban-row:first-child{border-top:0}
.ban-row .ip{font:700 13px var(--mono)}
.ban-row .why{color:var(--mut);font-size:11.5px;grid-column:1}
.ban-row .cd{font:600 13px var(--mono);color:var(--warn);text-align:right;font-variant-numeric:tabular-nums}
.ban-row .btn{grid-row:1/3;grid-column:3;justify-self:end}
.ban-row .cd{grid-row:1;grid-column:2;justify-self:end}
.mini{display:grid;grid-template-columns:1fr 70px auto;gap:6px;padding:10px 14px;border-top:1px solid var(--bd);background:#0d1421;border-radius:0 0 12px 12px}
.mini input{font-family:var(--mono);font-size:12px;width:100%}
.mini input.w{grid-column:1/-1}
.pf{display:grid;grid-template-columns:1fr 1fr;gap:8px 10px}
.pf label{display:flex;flex-direction:column;gap:3px;font-size:10.5px;color:var(--mut);letter-spacing:.5px;text-transform:uppercase;font-weight:600}
.pf label.w{grid-column:1/-1}
.pf input[type=text],.pf input[type=number]{font-family:var(--mono);font-size:12px;color:var(--tx);font-weight:400}
.pf .tg{flex-direction:row;align-items:center;gap:10px;text-transform:none;letter-spacing:0;font-size:12.5px;color:var(--tx);font-weight:600}
.pf small{color:var(--dim);font-weight:400;text-transform:none;letter-spacing:0}
.res{font:10.5px var(--mono);color:var(--dim);margin-top:1px;white-space:normal;max-width:240px}
.res.un{color:#ffab66;cursor:help}
.hint{padding:0 14px 10px;color:var(--dim);font-size:11.5px}
.kpi .s b{color:var(--mut);font-weight:600}
</style></head><body>
<header>
 <div class="logo"><svg viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 7.5 5 13 12 15 7-2 12-7.5 12-15V7z" fill="#12304a" stroke="#59c8f5" stroke-width="2"/><path d="M10 16l4 4 8-9" fill="none" stroke="#7ff0b4" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/></svg>MiniFW<small>Packet Filter</small></div>
 <div class="sp"></div>
 <div class="hstat"><b>Uptime</b><span id="uptime">--</span></div>
 <div class="hstat"><b>Mode</b><span id="mode">--</span></div>
 <div class="hstat"><b>Default policy</b>
  <div class="seg" id="defseg"><button data-a="ALLOW" class="a">ALLOW</button><button data-a="DENY" class="d">DENY</button></div></div>
 <div class="live off" id="live"><span class="dot"></span><span id="livet">OFFLINE</span></div>
</header>
<div id="toast" role="alert"></div>
<main>
 <section class="kpis">
  <div class="kpi" style="--c:var(--acc)"><label>Total packets</label><div class="v" id="k-total">0</div><div class="s" id="k-bytes">&nbsp;</div></div>
  <div class="kpi" style="--c:var(--ok)"><label>Allowed</label><div class="v" id="k-allowed" style="color:var(--ok)">0</div><div class="s">forwarded</div></div>
  <div class="kpi" style="--c:var(--bad)"><label>Blocked</label><div class="v" id="k-blocked" style="color:var(--bad)">0</div><div class="s" id="k-rate">0% of all packets</div></div>
  <div class="kpi" style="--c:var(--bad)"><label>Banned now</label><div class="v" id="k-bans" style="color:#ff9aa8">0</div><div class="s" id="k-bans-s">IPs blocked</div></div>
  <div class="kpi" style="--c:#b69cff"><label>Active connections</label><div class="v" id="k-conns">0</div><div class="s">tracked flows</div></div>
  <div class="kpi" style="--c:var(--warn)"><label>Alerts</label><div class="v" id="k-alerts">0</div><div class="s">scans, floods, bans</div></div>
 </section>
 <div class="grid">
  <div class="col">
   <section class="card"><h2>Traffic - packets / second, last 60 s
     <span class="r legend"><span><i class="a"></i>Allowed</span><span><i class="b"></i>Blocked</span></span></h2>
     <div class="pad"><canvas id="chart"></canvas></div></section>
   <section class="card"><h2>Live packet feed
     <span class="r">
      <span class="seg" id="fseg"><button data-f="" class="act">All</button><button data-f="f-allow">Allowed</button><button data-f="f-block">Blocked</button></span>
      <input id="search" placeholder="Search ip, port, proto..." style="width:170px" aria-label="Search feed">
      <button class="btn" id="pause">Pause</button><button class="btn" id="clear">Clear</button></span></h2>
     <div class="feedwrap"><table><thead><tr><th>Time</th><th>Verdict</th><th>Dir</th><th>Proto</th><th>Source</th><th>Destination</th><th>Flags</th><th>Reason</th></tr></thead>
      <tbody id="feed"></tbody></table><div class="empty" id="feedempty">Waiting for traffic...</div></div></section>
   <section class="card"><h2>Protection <span class="r" id="protsum" style="color:var(--dim)"></span></h2><div class="pad">
     <form class="pf" id="protf">
      <label class="tg w"><span class="sw"><input type="checkbox" name="auto_ban" aria-label="Auto-ban"><span></span></span>Auto-ban scanners and flooders</label>
      <label>Auto-ban length (s)<input type="number" name="ban_seconds" min="1" max="86400"></label>
      <label title="new inbound connections per second per source IP">Rate limit / s (0 = off)<input type="number" name="rate_limit" min="0"></label>
      <label class="w" title="never rate-limited or auto-banned">Whitelist (IPs / CIDRs, comma separated)<input type="text" name="whitelist" placeholder="e.g. 192.168.1.5, 10.0.0.0/24" autocomplete="off"></label>
      <button class="btn pri" type="submit" style="grid-column:1/-1">Save protection settings</button></form>
     <div class="err" id="proterr"></div></div></section>
  </div>
  <div class="col">
   <section class="card"><h2>Alerts <span class="r" id="alcount" style="color:var(--warn)"></span></h2>
     <div class="alerts" id="alerts"><div class="empty">No alerts. All quiet.</div></div></section>
   <section class="card"><h2>Banned IPs <span class="r" id="bancount" style="color:#ff9aa8"></span></h2>
     <div class="bans" id="bans"><div class="empty">No IPs banned.</div></div>
     <form class="mini" id="banf">
      <input class="w" name="ip" placeholder="Ban an IP address, e.g. 203.0.113.9" aria-label="IP to ban" autocomplete="off">
      <input name="reason" placeholder="reason (optional)" aria-label="Ban reason" autocomplete="off">
      <input name="seconds" type="number" min="1" placeholder="secs" aria-label="Ban seconds" title="Ban length in seconds (empty = default)">
      <button class="btn pri" type="submit">Ban</button></form>
     <div class="err" id="banerr" style="padding:0 14px 8px"></div></section>
   <section class="card"><h2>Top blocked</h2><div class="pad top">
     <h3>Source IPs</h3><div id="topsrc"></div><h3 style="margin-top:12px">Destination ports</h3><div id="topport"></div></div></section>
   <section class="card"><h2>Test a packet</h2><div class="pad">
     <form id="chk" class="frm">
      <label>Protocol<select name="protocol"><option>TCP</option><option>UDP</option><option>ICMP</option></select></label>
      <label>Direction<select name="direction"><option>IN</option><option>OUT</option></select></label>
      <label>Source IP<input name="src_ip" value="198.51.100.7"></label>
      <label>Destination IP<input name="dst_ip" value="192.168.1.10"></label>
      <label>Source port<input name="src_port" value="40000"></label>
      <label>Dest port<input name="dst_port" value="23"></label>
      <button class="btn pri w" style="grid-column:1/-1" type="submit">Check verdict (dry run)</button></form>
     <div class="verdict" id="verdict"></div></div></section>
  </div>
 </div>
 <section class="card" style="margin-top:14px"><h2>Firewall rules <span class="r" style="color:var(--dim)">first match wins, top to bottom</span></h2>
  <div class="rwrap"><table><thead><tr><th style="text-align:right">#</th><th>On</th><th>Action</th><th>Dir</th><th>Proto</th><th>Source</th><th>Destination</th><th style="text-align:right">Hits</th><th>Description</th><th></th></tr></thead>
   <tbody id="rules"></tbody></table></div>
  <form class="addf" id="addf">
   <label>Action<select name="action"><option>DENY</option><option>ALLOW</option></select></label>
   <label>Direction<select name="direction"><option>ANY</option><option>IN</option><option>OUT</option></select></label>
   <label>Protocol<select name="protocol"><option>ANY</option><option>TCP</option><option>UDP</option><option>ICMP</option></select></label>
   <label>Source<input name="src" placeholder="any, IP, CIDR or host name" title="IP, CIDR or host name (e.g. facebook.com)"></label>
   <label>Destination<input name="dst" placeholder="any, IP, CIDR or host name" title="IP, CIDR or host name (e.g. facebook.com)"></label>
   <label>Src port<input name="src_port" placeholder="any"></label>
   <label>Dst port<input name="dst_port" placeholder="80,443"></label>
   <label>Description<input name="description" placeholder="what is this rule for?"></label>
   <label>Pos #<input name="position" placeholder="end"></label>
   <button class="btn pri" type="submit">+ Add rule</button>
  </form>
  <div class="hint">Source and destination accept an <b>IP, CIDR or host name</b> (e.g. <code>facebook.com</code>). Names are resolved to IPv4 addresses via DNS and refreshed every 5 minutes.</div>
  <div class="err" id="adderr" style="padding:0 14px 12px"></div>
 </section>
</main>
<script>
"use strict";
const $=s=>document.querySelector(s);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(method,path,body){
  const r=await fetch(path,{method,headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
  let j={};try{j=await r.json()}catch(e){}
  if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j;}
const fmtN=n=>Number(n||0).toLocaleString('en-US');
function fmtBytes(b){b=b||0;const u=['B','KB','MB','GB'];let i=0;while(b>=1024&&i<3){b/=1024;i++}return (i?b.toFixed(1):b)+' '+u[i]}
function fmtUp(s){s=Math.floor(s);const h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60;return String(h).padStart(2,'0')+':'+String(m).padStart(2,'0')+':'+String(x).padStart(2,'0')}
function fmtT(ts){const d=new Date(ts*1000);return d.toTimeString().slice(0,8)+'.'+String(d.getMilliseconds()).padStart(3,'0')}
let toastT;function toast(msg,kind){const t=$('#toast');t.className=kind?kindCls(kind):'';t.textContent=msg;t.classList.add('show');clearTimeout(toastT);toastT=setTimeout(()=>t.classList.remove('show'),6000)}

/* ---------- chart ---------- */
const buckets={};  // second -> [allowed, blocked]
function bump(ts,allowed){const s=Math.floor(ts);const b=buckets[s]||(buckets[s]=[0,0]);b[allowed?0:1]++}
function drawChart(){
  const cv=$('#chart'),dpr=window.devicePixelRatio||1,W=cv.clientWidth,H=cv.clientHeight;
  if(!W)return;cv.width=W*dpr;cv.height=H*dpr;const c=cv.getContext('2d');c.setTransform(dpr,0,0,dpr,0,0);c.clearRect(0,0,W,H);
  const now=Math.floor(Date.now()/1000),N=60,L=38,R=8,T=8,B=20,pw=W-L-R,ph=H-T-B;
  const A=[],K=[];let mx=5;
  for(let i=0;i<N;i++){const b=buckets[now-N+1+i]||[0,0];A.push(b[0]);K.push(b[1]);mx=Math.max(mx,b[0],b[1])}
  for(const k in buckets)if(k<now-N-5)delete buckets[k];
  const step=mx<=10?2:mx<=25?5:mx<=60?10:mx<=150?25:mx<=300?50:Math.pow(10,Math.floor(Math.log10(mx)));
  mx=Math.ceil(mx/step)*step;
  c.font='10px ui-monospace,Consolas,monospace';c.fillStyle='#6d7d99';c.strokeStyle='#1c2740';c.lineWidth=1;c.textAlign='right';
  for(let v=0;v<=mx;v+=step){const y=T+ph-(v/mx)*ph;c.beginPath();c.moveTo(L,Math.round(y)+.5);c.lineTo(W-R,Math.round(y)+.5);c.stroke();c.fillText(v,L-6,y+3)}
  c.textAlign='center';[[0,'-60s'],[15,'-45s'],[30,'-30s'],[45,'-15s'],[59,'now']].forEach(([i,t])=>c.fillText(t,L+i/(N-1)*pw,H-5));
  const X=i=>L+i/(N-1)*pw,Y=v=>T+ph-v/mx*ph;
  function line(d,col,fill,dash,w){
    c.beginPath();d.forEach((v,i)=>i?c.lineTo(X(i),Y(v)):c.moveTo(X(i),Y(v)));
    c.save();c.setLineDash(dash);c.strokeStyle=col;c.lineWidth=w;c.lineJoin='round';c.stroke();c.restore();
    c.lineTo(X(N-1),Y(0));c.lineTo(X(0),Y(0));c.closePath();
    const g=c.createLinearGradient(0,T,0,T+ph);g.addColorStop(0,fill);g.addColorStop(1,'#0000');c.fillStyle=g;c.fill();}
  line(A,'#7ff0b4','#7ff0b440',[],2);
  line(K,'#ff5c70','#ff5c7038',[6,4],2.4);
}

const KIND={PORT_SCAN:['PORT SCAN','\u26A0'],FLOOD:['FLOOD','\u26A1'],AUTO_BAN:['AUTO-BAN','\u26D4']};
function kindLabel(k){return (KIND[k]||[k])[0]}
function kindIcon(k){return (KIND[k]||[0,'\u26A0'])[1]}
function kindCls(k){return 'k-'+String(k).replace(/[^A-Z_]/g,'')}

/* ---------- feed ---------- */
let paused=false,filt='',query='',nrows=0,missed=0;
const feed=$('#feed');
function trim(){while(feed.children.length>200)feed.lastChild.remove()}
function reasonChip(r){r=String(r||'');
  if(/^banned /.test(r))return '<span class="chip ban">BANNED</span>';
  if(/^rate limit/.test(r))return '<span class="chip rl">RATE LIMIT</span>';return ''}
function rowFor(e){
  let html,cls,txt;
  if(e.type==='packet'){
    const ok=e.action==='ALLOW';
    const sp=e.src_port!=null?':'+e.src_port:'',dp=e.dst_port!=null?':'+e.dst_port:'';
    const fl=e.protocol==='ICMP'?('type '+(e.icmp_type==null?'?':e.icmp_type)):(e.tcp_flags||'');
    cls=ok?'ok':'bad';
    txt=[e.action,e.direction,e.protocol,e.src_ip+sp,e.dst_ip+dp,fl,e.reason].join(' ').toLowerCase();
    html='<td class="t">'+fmtT(e.ts)+'</td><td><span class="badge '+cls+'">'+(ok?'ALLOWED':'BLOCKED')+'</span></td><td>'+(e.direction==='IN'?'&darr; IN':'&uarr; OUT')+'</td><td>'+esc(e.protocol)+'</td><td>'+esc(e.src_ip+sp)+'</td><td>'+esc(e.dst_ip+dp)+'</td><td>'+esc(fl)+'</td><td class="r" title="'+esc(e.reason)+'">'+reasonChip(e.reason)+esc(e.reason)+'</td>';
  }else{
    const al=e.type==='alert';cls='meta'+(al?' al k-'+String(e.kind).replace(/[^A-Z_]/g,''):'');
    txt=((al?e.kind+' ':'')+e.message).toLowerCase();
    html='<td class="t">'+fmtT(e.ts)+'</td><td><span class="badge info">'+(al?esc(kindLabel(e.kind)):'INFO')+'</span></td><td colspan="6">'+esc(e.message)+'</td>';
  }
  const tr=document.createElement('tr');tr.className=cls;tr.dataset.txt=txt;tr.innerHTML=html;
  if(query&&!txt.includes(query))tr.classList.add('s-hide');
  return tr;
}
function addRow(e,isNew){
  if(paused&&isNew){missed++;$('#pause').textContent='Resume ('+missed+' new)';return}
  const tr=rowFor(e);if(isNew)tr.classList.add('new');
  feed.insertBefore(tr,feed.firstChild);trim();$('#feedempty').style.display='none';
}
$('#fseg').onclick=ev=>{const b=ev.target.closest('button');if(!b)return;filt=b.dataset.f;
  [...$('#fseg').children].forEach(x=>x.classList.toggle('act',x===b));feed.className=filt};
$('#search').oninput=ev=>{query=ev.target.value.trim().toLowerCase();
  for(const tr of feed.children)tr.classList.toggle('s-hide',!!query&&!tr.dataset.txt.includes(query))};
$('#pause').onclick=()=>{paused=!paused;missed=0;$('#pause').textContent=paused?'Resume':'Pause';$('#pause').classList.toggle('pri',paused)};
$('#clear').onclick=()=>{feed.innerHTML='';$('#feedempty').style.display=''};

/* ---------- SSE ---------- */
let es,retry;
function setLive(on){const l=$('#live');l.className='live '+(on?'on':'off');$('#livet').textContent=on?'LIVE':'OFFLINE'}
function connect(){
  clearTimeout(retry);if(es)es.close();
  es=new EventSource('/api/stream');
  es.onopen=()=>setLive(true);
  es.onmessage=m=>{let e;try{e=JSON.parse(m.data)}catch(x){return}
    if(e.type==='packet')bump(e.ts,e.action==='ALLOW');
    if(e.type==='alert'){toast(kindIcon(e.kind)+' '+kindLabel(e.kind)+': '+e.message,e.kind);poll()}
    if(e.type==='info'&&/banned|unbanned|expired|Protection/.test(e.message))pollSoon();
    if(e.type==='info'&&/^Rule /.test(e.message))pollSoon();
    addRow(e,true)};
  es.onerror=()=>{setLive(false);es.close();retry=setTimeout(connect,2000)};
}

/* ---------- state polling ---------- */
let state=null,upBase=0,upAt=0,lastStructure='',hlId=null,pollPending=false,seenAlerts=new Set();
function pollSoon(){setTimeout(poll,150)}
async function poll(){
  try{state=await api('GET','/api/state');renderState();if(!es||es.readyState===2)connect()}
  catch(e){setLive(false)}
}
function renderState(){
  const s=state.stats||{},t=s.total||0,a=s.allowed||0,d=s.denied||0;
  $('#k-total').textContent=fmtN(t);$('#k-allowed').textContent=fmtN(a);$('#k-blocked').textContent=fmtN(d);
  $('#k-rate').textContent=(t?(d/t*100):0).toFixed(1)+'% of all packets';$('#k-conns').textContent=fmtN(state.active_connections);
  $('#k-alerts').textContent=fmtN(s.alerts);$('#k-bytes').textContent=fmtBytes(s.bytes)+' inspected';
  upBase=state.uptime;upAt=Date.now();
  $('#mode').textContent=state.stateful?'STATEFUL':'STATELESS';
  const da=state.ruleset.default_action;[...$('#defseg').children].forEach(b=>b.classList.toggle('act',b.dataset.a===da));
  bars('#topsrc',state.top_blocked_src);bars('#topport',state.top_blocked_port);
  const al=state.alerts||[];$('#alcount').textContent=al.length?al.length+' recent':'';
  const fresh=new Set();
  $('#alerts').innerHTML=al.length?al.slice().reverse().map(x=>{const k=x.ts+x.message;const f=!seenAlerts.has(k)&&seenAlerts.size>0;fresh.add(k);
    return '<div class="al '+kindCls(x.kind)+(f?' fresh':'')+'"><b>'+kindIcon(x.kind)+' '+esc(kindLabel(x.kind))+'</b> <small>'+fmtT(x.ts)+'</small><div>'+esc(x.message)+'</div>'+
    (x.ports&&x.ports.length?'<small>ports: '+esc(x.ports.slice(0,12).join(', '))+(x.ports.length>12?' ...':'')+'</small>':'')+'</div>'}).join(''):'<div class="empty">No alerts. All quiet.</div>';
  seenAlerts=fresh.size?fresh:seenAlerts;
  renderRules(state.ruleset.rules);
  renderBans(state.bans||[]);renderProt(state.protection||{});
}
/* ---------- bans & protection ---------- */
let banBase=0,banAt=0;
function cdText(s){s=Math.max(0,Math.ceil(s));const m=Math.floor(s/60);return m>=60?Math.floor(m/60)+'h '+String(m%60).padStart(2,'0')+'m':m+':'+String(s%60).padStart(2,'0')}
let banKey='';
function renderBans(list){
  list=list.slice().sort((a,b)=>a.until-b.until);
  $('#k-bans').textContent=fmtN(list.length);
  $('#k-bans-s').textContent=list.length?(list.filter(b=>b.auto).length+' auto, '+list.filter(b=>!b.auto).length+' manual'):'IPs blocked';
  $('#bancount').textContent=list.length?list.length+' active':'';
  const key=JSON.stringify(list.map(b=>[b.ip,b.until,b.reason,b.auto]));
  if(key===banKey)return;banKey=key;
  $('#bans').innerHTML=list.length?list.map(b=>
    '<div class="ban-row" data-ip="'+esc(b.ip)+'" data-until="'+b.until+'"><span class="ip">'+esc(b.ip)+' <span class="chip '+(b.auto?'auto':'man')+'">'+(b.auto?'AUTO':'MANUAL')+'</span></span>'+
    '<span class="cd" data-cd></span><span class="why" title="'+esc(b.reason)+'">'+esc(b.reason)+'</span><button class="btn sm" data-unban>Unban</button></div>').join('')
    :'<div class="empty">No IPs banned. Flood or scan this host, or ban one below.</div>';
  tickBans();
}
function tickBans(){const now=Date.now()/1000;
  for(const r of document.querySelectorAll('#bans .ban-row')){const left=parseFloat(r.dataset.until)-now;
    r.querySelector('[data-cd]').textContent=left>0?cdText(left)+' left':'expiring...';}}
$('#bans').onclick=async ev=>{const b=ev.target.closest('[data-unban]');if(!b)return;const ip=b.closest('.ban-row').dataset.ip;
  try{await api('DELETE','/api/bans/'+encodeURIComponent(ip));toast('\u2714 '+ip+' unbanned');banKey='';poll()}catch(e){toast(e.message);poll()}};
$('#banf').onsubmit=async ev=>{ev.preventDefault();const f=Object.fromEntries(new FormData(ev.target).entries()),body={};$('#banerr').textContent='';
  if(f.ip&&f.ip.trim())body.ip=f.ip.trim();if(f.reason&&f.reason.trim())body.reason=f.reason.trim();
  if(f.seconds&&f.seconds.trim())body.seconds=Number(f.seconds);
  try{await api('POST','/api/bans',body);ev.target.reset();banKey='';poll()}catch(e){$('#banerr').textContent='\u2716 '+e.message}};
let protDirty=false;
function renderProt(p){
  $('#protsum').textContent=(p.auto_ban?'auto-ban on':'auto-ban off')+' \u00B7 '+(p.rate_limit?p.rate_limit+'/s limit':'no rate limit');
  const f=$('#protf');if(protDirty||f.contains(document.activeElement))return;
  f.auto_ban.checked=!!p.auto_ban;f.ban_seconds.value=p.ban_seconds;f.rate_limit.value=p.rate_limit;f.whitelist.value=(p.whitelist||[]).join(', ');
}
$('#protf').oninput=()=>{protDirty=true};
$('#protf').onsubmit=async ev=>{ev.preventDefault();saveProt(true)};
$('#protf').elements.auto_ban.onchange=()=>saveProt(false);
async function saveProt(){const f=$('#protf');$('#proterr').textContent='';
  try{await api('PATCH','/api/protection',{auto_ban:f.auto_ban.checked,ban_seconds:Number(f.ban_seconds.value),rate_limit:Number(f.rate_limit.value),whitelist:f.whitelist.value});
    protDirty=false;toast('\u2714 protection settings saved');await poll()}
  catch(e){$('#proterr').textContent='\u2716 '+e.message}}
function bars(sel,list){const el=$(sel);if(!list||!list.length){el.innerHTML='<div style="color:var(--dim)">nothing blocked yet</div>';return}
  const mx=Math.max(...list.map(x=>x[1]));
  el.innerHTML=list.map(([k,v])=>'<div class="bar"><span title="'+esc(k)+'">'+esc(k)+'</span><div><i style="width:'+(v/mx*100)+'%"></i></div><span>'+fmtN(v)+'</span></div>').join('')}
function resNote(r,side){const h=r.resolved&&r.resolved[side];if(!h)return '';
  if(!h.ips||!h.ips.length)return '<div class="res un" title="'+esc(h.error||'not resolved yet')+'">unresolved</div>';
  const shown=h.ips.slice(0,3).join(', ')+(h.ips.length>3?' +'+(h.ips.length-3)+' more':'');
  return '<div class="res" title="'+esc(h.name+' = '+h.ips.join(', '))+'">'+esc(shown)+'</div>'}
function renderRules(rules){
  const key=JSON.stringify(rules.map(r=>[r.id,r.action,r.direction,r.protocol,r.src,r.dst,r.src_port,r.dst_port,r.description,r.enabled,r.resolved]))+hlId;
  if(key!==lastStructure){lastStructure=key;
    $('#rules').innerHTML=rules.length?rules.map((r,i)=>
     '<tr class="rule'+(r.enabled?'':' dis')+(r.id===hlId?' hl':'')+'" data-id="'+esc(r.id)+'"><td class="num">'+(i+1)+'</td>'+
     '<td class="ctl" style="text-align:left"><label class="sw"><input type="checkbox" data-act="tog" '+(r.enabled?'checked':'')+' aria-label="enable rule"><span></span></label></td>'+
     '<td><span class="badge '+(r.action==='ALLOW'?'ok':'bad')+'">'+esc(r.action)+'</span></td><td>'+esc(r.direction)+'</td><td>'+esc(r.protocol)+'</td>'+
     '<td>'+esc(r.src)+':'+esc(r.src_port)+resNote(r,'src')+'</td><td>'+esc(r.dst)+':'+esc(r.dst_port)+resNote(r,'dst')+'</td><td class="hits" data-hits>'+fmtN(r.hits)+'</td>'+
     '<td class="desc">'+esc(r.description)+' <span style="color:var(--dim);font-family:var(--mono);font-size:10.5px">['+esc(r.id)+']</span></td>'+
     '<td class="ctl"><button class="btn sm" data-act="up" '+(i?'':'disabled')+' title="Move up">&uarr;</button> <button class="btn sm" data-act="down" '+(i<rules.length-1?'':'disabled')+' title="Move down">&darr;</button> <button class="btn sm" data-act="del" title="Delete rule">Delete</button></td></tr>').join('')
     :'<tr><td colspan="10" class="empty">No rules - everything follows the default policy.</td></tr>';
  }else{
    const rows=$('#rules').children;
    rules.forEach((r,i)=>{const td=rows[i]&&rows[i].querySelector('[data-hits]');if(!td)return;const v=fmtN(r.hits);
      if(td.textContent!==v){td.textContent=v;td.classList.remove('bump');void td.offsetWidth;td.classList.add('bump')}});
  }
}
$('#rules').onclick=async ev=>{
  const b=ev.target.closest('button');if(!b)return;const tr=b.closest('tr'),id=tr.dataset.id;
  const idx=[...tr.parentNode.children].indexOf(tr);
  try{
    if(b.dataset.act==='up')await api('POST','/api/rules/'+encodeURIComponent(id)+'/move',{position:idx-1});
    else if(b.dataset.act==='down')await api('POST','/api/rules/'+encodeURIComponent(id)+'/move',{position:idx+1});
    else if(b.dataset.act==='del'){
      if(b.dataset.arm!=='1'){b.dataset.arm='1';b.textContent='Sure?';b.classList.add('pri');setTimeout(()=>{b.dataset.arm='';b.textContent='Delete';b.classList.remove('pri')},2500);return}
      await api('DELETE','/api/rules/'+encodeURIComponent(id))}
    poll();
  }catch(e){toast(e.message)}
};
$('#rules').onchange=async ev=>{const i=ev.target;if(i.dataset.act!=='tog')return;
  try{await api('PATCH','/api/rules/'+encodeURIComponent(i.closest('tr').dataset.id),{enabled:i.checked});poll()}catch(e){toast(e.message);poll()}};
$('#defseg').onclick=async ev=>{const b=ev.target.closest('button');if(!b)return;
  try{await api('POST','/api/default',{action:b.dataset.a});poll()}catch(e){toast(e.message)}};
$('#addf').onsubmit=async ev=>{ev.preventDefault();const f=new FormData(ev.target),body={};$('#adderr').textContent='';
  for(const [k,v] of f.entries()){const s=v.trim();if(k==='position'){if(s!==''){const n=parseInt(s,10);if(isNaN(n)||n<1){$('#adderr').textContent='Position must be a number >= 1';return}body.position=n-1}}else if(s!=='')body[k]=s}
  try{await api('POST','/api/rules',body);ev.target.reset();poll()}catch(e){$('#adderr').textContent='✖ '+e.message}};
$('#chk').onsubmit=async ev=>{ev.preventDefault();const body=Object.fromEntries(new FormData(ev.target).entries()),v=$('#verdict');
  try{const r=await api('POST','/api/check',body);const ok=r.action==='ALLOW';
    v.className='verdict '+(ok?'ok':'bad');
    v.innerHTML='<strong>'+(ok?'ALLOWED':'BLOCKED')+'</strong><div style="margin-top:4px">'+esc(r.reason)+'</div>'+(r.rule?'<div style="margin-top:4px;color:var(--mut);font-family:var(--mono);font-size:11.5px">rule #'+(r.position+1)+': '+esc(r.rule.action+' '+r.rule.direction+' '+r.rule.protocol+' '+r.rule.src+':'+r.rule.src_port+' -> '+r.rule.dst+':'+r.rule.dst_port)+'</div>':'')+
      (r.banned?'<div style="margin-top:4px;color:#ffab66">'+esc(r.banned.ip)+' is currently banned ('+(r.banned.auto?'auto':'manual')+'): all its traffic is dropped before the rules are checked.</div>':'')+(r.other_banned?'<div style="margin-top:4px;color:var(--mut);font-size:11.5px">Note: '+esc(r.other_banned.ip)+' (the other end) is banned.</div>':'')+
      (state&&state.stateful?'<div style="margin-top:6px;color:var(--dim);font-size:11px">Dry run of the rule table only; stateful replies to tracked connections are allowed regardless.</div>':'');
    hlId=r.rule_id;lastStructure='';if(state)renderRules(state.ruleset.rules);
    const hl=document.querySelector('tr.rule.hl');if(hl)hl.scrollIntoView({block:'nearest',behavior:'smooth'});
  }catch(e){v.className='verdict bad';v.innerHTML='<strong>Invalid input</strong><div style="margin-top:4px">'+esc(e.message)+'</div>'}};

/* ---------- boot ---------- */
setInterval(()=>{if(state)$('#uptime').textContent=fmtUp(upBase+(Date.now()-upAt)/1000)},500);
setInterval(tickBans,500);setInterval(drawChart,500);window.addEventListener('resize',drawChart);
setInterval(poll,1500);
(async()=>{
  try{const ev=await api('GET','/api/events?n=200');ev.forEach(e=>{bump(e.ts,e.action==='ALLOW');addRow(e,false)})}catch(e){}
  await poll();connect();drawChart();
})();
</script></body></html>
"""
