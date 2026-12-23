"""MiniFW live web dashboard (standard library only, fully offline).

    from minifw.dashboard import start_dashboard
    t = start_dashboard(fw, "127.0.0.1", 8080)   # non-blocking; t.server.shutdown() stops it

HTTP API (JSON): GET /api/state, /api/events, /api/stream (SSE), /api/rules;
POST /api/rules, PATCH|DELETE /api/rules/<id>, POST /api/rules/<id>/move,
POST /api/default, POST /api/check (dry run, no counters touched);
GET|POST /api/bans, DELETE /api/bans/<ip>; GET|PATCH /api/protection;
GET|POST|DELETE /api/blocklist (threat list: POST {"text": "..."} replaces it).
"""
from __future__ import annotations

import json
import queue
import ipaddress
import re
import sys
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

        def _body(self, limit: int = 65536) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > limit:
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
            if u.path == "/api/blocklist":
                with rs._lock:
                    entries = list(rs.blocklist)
                return self._send(200, {"size": len(entries), "entries": entries})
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
            if path == "/api/blocklist":
                b = self._body(limit=8 * 1024 * 1024)
                text = b.get("text", b.get("entries", ""))
                if not isinstance(text, (str, list)):
                    raise RuleError("text must be the list as a string")
                res = rs.set_blocklist(text)
                fw.note(f"Threat blocklist loaded: {res['size']} entries"
                        + (f", {res['skipped_count']} lines skipped" if res["skipped_count"] else ""))
                return self._send(200, res)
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
                    if k in ("auto_ban", "drop_invalid") and not isinstance(v, bool):
                        raise RuleError(f"{k} must be true or false")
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
            if urlparse(self.path).path == "/api/blocklist":
                rs.set_blocklist([])
                fw.note("Threat blocklist cleared")
                return self._send(200, {"size": 0})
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
                    ips.append(ipaddress.ip_address(str(b.get(k, "")).strip()))
                except ValueError:
                    raise RuleError(f"{k} is not a valid IPv4 or IPv6 address")
            if ips[0].version != ips[1].version:
                raise RuleError("source and destination must both be IPv4 or both IPv6")
            version, ips = ips[0].version, [str(x) for x in ips]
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
                         tcp_flags="S" if proto == "TCP" else "", version=version)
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
            if rs.blocked(peer) and not fw._whitelisted(peer):
                return {"action": "DENY", "rule_id": None, "position": None, "rule": None,
                        "banned": None, "blocklisted": peer, "stateful_note": fw.stateful,
                        "reason": f"blocklisted {peer} (threat list): dropped before the rules"}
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
    # On Windows SO_REUSEADDR would let a second copy share the port silently
    allow_reuse_address = sys.platform != "win32"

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
:root{--bg:#061a18;--p:#0d2926;--p2:#0a2220;--bd:#24504a;--tx:#f4f8ec;--mut:#b4ccc3;--dim:#8fada4;
--ok:#6ff0ae;--okd:#35b87c;--bad:#ff7262;--badd:#b53a2e;--acc:#86d3f7;--warn:#ffd166;
--mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",Menlo,monospace;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
html{color-scheme:dark}
body{margin:0;background:radial-gradient(1200px 500px at 70% -10%,#11453e 0,transparent 60%),var(--bg);color:var(--tx);font:13px/1.4 var(--sans);-webkit-font-smoothing:antialiased}
button,input,select{font:inherit;color:inherit}
header{display:flex;align-items:center;gap:18px;padding:10px 20px;border-bottom:1px solid var(--bd);background:#071f1cd9;position:sticky;top:0;z-index:20;backdrop-filter:blur(8px)}
.logo{display:flex;align-items:center;gap:10px;font-weight:700;font-size:19px;letter-spacing:.3px}
.logo img{width:26px;height:26px;border-radius:6px}
.logo small{font-weight:500;font-size:11px;color:var(--mut);letter-spacing:1.5px;text-transform:uppercase;margin-left:2px}
.sp{flex:1}
.hstat{display:flex;flex-direction:column;line-height:1.15}
.hstat b{font-size:10px;font-weight:600;color:var(--dim);letter-spacing:1.2px;text-transform:uppercase}
.hstat span{font:600 14px var(--mono)}
.live{display:flex;align-items:center;gap:8px;font-weight:700;letter-spacing:1.5px;font-size:12px;padding:6px 12px;border:1px solid var(--bd);border-radius:20px;background:var(--p2)}
.dot{width:9px;height:9px;border-radius:50%;background:var(--bad)}
.live.on{color:var(--ok)} .live.on .dot{background:var(--ok);animation:pulse 1.6s infinite}
.live.off{color:var(--bad)}
@keyframes pulse{0%{box-shadow:0 0 0 0 #6ff0ae88}70%{box-shadow:0 0 0 8px #6ff0ae00}100%{box-shadow:0 0 0 0 #6ff0ae00}}
.seg{display:inline-flex;border:1px solid var(--bd);border-radius:8px;overflow:hidden;background:var(--p2)}
.seg button{border:0;background:none;padding:5px 12px;cursor:pointer;color:var(--mut);font-weight:600;font-size:12px}
.seg button.act{background:#1d4f48;color:var(--tx)}
.seg button.act.a{color:var(--ok)} .seg button.act.d{color:var(--bad)}
.seg button:hover:not(.act){background:#153b36}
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
.btn{border:1px solid var(--bd);background:#163f3a;border-radius:7px;padding:5px 11px;cursor:pointer;font-weight:600;font-size:12px;color:var(--tx)}
.btn:hover{background:#1f544d;border-color:#3b7a70}
.btn.pri{background:#1f7a6a;border-color:#35a08c}.btn.pri:hover{background:#238070}
.btn.sm{padding:2px 8px}
.btn:disabled{opacity:.4;cursor:default}
input,select{background:#061c1a;border:1px solid var(--bd);border-radius:7px;padding:5px 9px;min-width:0;outline:0}
input:focus,select:focus{border-color:var(--acc);box-shadow:0 0 0 2px #86d3f722}
.feedwrap{max-height:500px;overflow:auto}
table{width:100%;border-collapse:collapse}
th{position:sticky;top:0;background:#0b2522;text-align:left;font-size:10.5px;letter-spacing:1px;text-transform:uppercase;color:var(--dim);padding:7px 10px;font-weight:600;z-index:2;white-space:nowrap}
td{padding:5px 10px;border-top:1px solid #1a3f3a;white-space:nowrap;font-family:var(--mono);font-size:12px}
td.t{color:var(--mut)} td.r{color:var(--mut);max-width:380px;overflow:hidden;text-overflow:ellipsis;font-family:var(--sans)}
tr.bad td{background:#4a1c1755}
tr.bad td:first-child{box-shadow:inset 3px 0 var(--bad)}
tr.ok td:first-child{box-shadow:inset 3px 0 #35b87c55}
tr.meta td{color:var(--acc);font-family:var(--sans);white-space:normal;background:#0f3540}
tr.meta.al td{color:var(--warn);background:#3d3210;font-weight:600}
tr.new td{animation:flash 1.2s ease-out}
@keyframes flash{from{background:#86d3f744}to{}}
.badge{display:inline-block;padding:1px 8px;border-radius:5px;font:700 10.5px var(--mono);letter-spacing:.6px;min-width:62px;text-align:center}
.badge.ok{background:#0f4a33;color:var(--ok);border:1px solid #35b87c77}
.badge.bad{background:#5a211a;color:#ffb0a3;border:1px solid #ff726299}
.badge.info{background:#12465a;color:var(--acc)}
.f-allow tr.bad,.f-allow tr.meta,.f-block tr.ok,.f-block tr.meta,tr.s-hide{display:none}
.empty{padding:22px;text-align:center;color:var(--dim)}
.alerts{max-height:270px;overflow:auto}
.al{padding:9px 14px;border-top:1px solid #1a3f3a;border-left:3px solid var(--warn);background:#3a300f66}
.al:first-child{border-top:0}
.al b{color:var(--warn);font-size:11px;letter-spacing:1px}
.al div{margin-top:2px} .al small{color:var(--mut);font-family:var(--mono)}
.al.fresh{animation:flash2 2s ease-out}
@keyframes flash2{from{background:#ffd16666}to{}}
.top h3{margin:0 0 6px;font-size:11px;color:var(--mut);font-weight:600}
.bar{display:grid;grid-template-columns:110px 1fr 38px;align-items:center;gap:8px;margin:4px 0;font:12px var(--mono)}
.bar>div{height:9px;background:#061c1a;border-radius:5px;overflow:hidden}
.bar>div>i{display:block;height:100%;background:linear-gradient(90deg,#b53a2e,#ff7262);border-radius:5px}
.bar span:last-child{text-align:right;color:var(--mut)}
.frm{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.frm label{display:flex;flex-direction:column;gap:3px;font-size:10.5px;color:var(--mut);letter-spacing:.5px;text-transform:uppercase;font-weight:600}
.frm label.w{grid-column:1/-1}
.frm input,.frm select{font-family:var(--mono);font-size:12px;text-transform:none;letter-spacing:0;color:var(--tx);font-weight:400}
.verdict{margin-top:10px;padding:10px 12px;border-radius:8px;border:1px solid var(--bd);display:none}
.verdict.ok{display:block;background:#0f4030;border-color:#35b87c88}
.verdict.bad{display:block;background:#4a1c17;border-color:#ff726299}
.verdict strong{font-size:16px;letter-spacing:.5px}
.verdict.ok strong{color:var(--ok)}.verdict.bad strong{color:#ffb0a3}
.err{color:#ffb0a3;margin-top:8px;min-height:16px;font-size:12px}
tr.rule td{font-size:12px} tr.rule.dis td{opacity:.45} tr.rule.dis td.ctl{opacity:1}
tr.rule.hl td{background:#86d3f722;box-shadow:inset 0 1px var(--acc),inset 0 -1px var(--acc)}
tr.rule.hl td:first-child{box-shadow:inset 3px 0 var(--acc),inset 0 1px var(--acc),inset 0 -1px var(--acc)}
td.num{color:var(--dim);text-align:right} td.hits{text-align:right;font-weight:700;font-variant-numeric:tabular-nums}
td.hits.bump{animation:flash 1s}
td.desc{font-family:var(--sans);color:var(--mut);white-space:normal;min-width:160px}
.sw{position:relative;display:inline-block;width:30px;height:17px}
.sw input{opacity:0;width:0;height:0;position:absolute}
.sw span{position:absolute;inset:0;background:#2b554f;border-radius:10px;cursor:pointer;transition:.15s}
.sw span:before{content:"";position:absolute;left:2px;top:2px;width:13px;height:13px;border-radius:50%;background:#c9dcd4;transition:.15s}
.sw input:checked+span{background:#22945f}.sw input:checked+span:before{transform:translateX(13px);background:#fff}
.sw input:focus-visible+span{outline:2px solid var(--acc)}
.ctl{white-space:nowrap;text-align:right}
.addf{display:grid;grid-template-columns:90px 80px 80px repeat(2,minmax(150px,1.4fr)) repeat(2,90px) minmax(140px,1.5fr) 64px auto;gap:8px;align-items:end;padding:12px 14px;border-top:1px solid var(--bd);background:#0a2421;border-radius:0 0 12px 12px}
.addf label{display:flex;flex-direction:column;gap:3px;font-size:10px;color:var(--mut);text-transform:uppercase;letter-spacing:.8px;font-weight:600}
.addf input,.addf select{font-family:var(--mono);font-size:12px;width:100%}
#toast{position:fixed;top:64px;left:50%;transform:translate(-50%,-30px);background:#453608;border:1px solid var(--warn);color:#ffe9b3;padding:11px 20px;border-radius:10px;font-weight:600;box-shadow:0 8px 30px #000a;opacity:0;pointer-events:none;transition:.3s;z-index:50;max-width:80vw}
#toast.show{opacity:1;transform:translate(-50%,0)}
@media(max-width:1250px){.grid{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(3,1fr)}.addf{grid-template-columns:repeat(4,1fr)}}
@media(max-width:700px){.kpis{grid-template-columns:repeat(2,1fr)}header{flex-wrap:wrap}.addf{grid-template-columns:repeat(2,1fr)}}
.rwrap{overflow-x:auto}
.al.k-PORT_SCAN{border-left-color:var(--warn)}
.al.k-FLOOD{border-left-color:#ffa552;background:#43290f88}.al.k-FLOOD b{color:#ffb877}
.al.k-AUTO_BAN{border-left-color:var(--bad);background:#4a1c1777;border-left-style:double;border-left-width:5px}.al.k-AUTO_BAN b{color:#ffb0a3}
tr.meta.al.k-FLOOD td{color:#ffb877;background:#43290f}
tr.meta.al.k-AUTO_BAN td{color:#ffb0a3;background:#4a1c17}
#toast.k-FLOOD{background:#482c0d;border-color:#ffa552;color:#ffdcb8}
#toast.k-AUTO_BAN{background:#4a1c17;border-color:var(--bad);color:#ffd0c7}
.chip{display:inline-block;padding:0 6px;margin-right:6px;border-radius:4px;font:700 10px var(--mono);letter-spacing:.5px;vertical-align:1px}
.chip.ban{background:#5a211a;color:#ffb0a3;border:1px solid #ff726288}
.chip.rl{background:#482c0d;color:#ffb877;border:1px solid #ffa55288}
.chip.auto{background:#3d3210;color:var(--warn);border:1px solid #ffd16688}
.chip.man{background:#12465a;color:var(--acc);border:1px solid #86d3f788}
.bans{max-height:230px;overflow:auto}
.ban-row{display:grid;grid-template-columns:1fr auto auto;gap:2px 10px;align-items:center;padding:8px 14px;border-top:1px solid #1a3f3a}
.ban-row:first-child{border-top:0}
.ban-row .ip{font:700 13px var(--mono)}
.ban-row .why{color:var(--mut);font-size:11.5px;grid-column:1}
.ban-row .cd{font:600 13px var(--mono);color:var(--warn);text-align:right;font-variant-numeric:tabular-nums}
.ban-row .btn{grid-row:1/3;grid-column:3;justify-self:end}
.ban-row .cd{grid-row:1;grid-column:2;justify-self:end}
.mini{display:grid;grid-template-columns:1fr 70px auto;gap:6px;padding:10px 14px;border-top:1px solid var(--bd);background:#0a2421;border-radius:0 0 12px 12px}
.mini input{font-family:var(--mono);font-size:12px;width:100%}
.mini input.w{grid-column:1/-1}
.pf{display:grid;grid-template-columns:1fr 1fr;gap:8px 10px}
.pf label{display:flex;flex-direction:column;gap:3px;font-size:10.5px;color:var(--mut);letter-spacing:.5px;text-transform:uppercase;font-weight:600}
.pf label.w{grid-column:1/-1}
.pf input[type=text],.pf input[type=number]{font-family:var(--mono);font-size:12px;color:var(--tx);font-weight:400}
.pf .tg{flex-direction:row;align-items:center;gap:10px;text-transform:none;letter-spacing:0;font-size:12.5px;color:var(--tx);font-weight:600}
.pf textarea{background:#061c1a;border:1px solid var(--bd);border-radius:7px;padding:6px 9px;outline:0;resize:vertical;font:400 12px var(--mono);color:var(--tx);text-transform:none;letter-spacing:0;min-height:70px}
.pf textarea:focus{border-color:var(--acc);box-shadow:0 0 0 2px #86d3f722}
.pf .blb{grid-column:1/-1;display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap}
.pf small{color:var(--dim);font-weight:400;text-transform:none;letter-spacing:0}
.res{font:10.5px var(--mono);color:var(--dim);margin-top:1px;white-space:normal;max-width:240px}
.res.un{color:#ffb877;cursor:help}
.hint{padding:0 14px 10px;color:var(--dim);font-size:11.5px}
.kpi .s b{color:var(--mut);font-weight:600}
.rwarn{color:var(--warn);font-size:11.5px;margin-top:3px}
</style></head><body>
<header>
 <div class="logo"><img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAguElEQVR42qWbe7xkVXXnv2vvc+p1X3373UDTNN0gDQ3aICIqiEZ8BYLiA43PmDg6MWZiSHRMxomTqMmYODHGQfOJUZzRmIdGIupIFA2iCALyaERooKVf9Os+69bjPPbea/7Yp+rWbYzzmZn6fOpW3Tqn6py19lq/tdZvrS08+WGAEN9OT2H0CpQrEfN0hFNQ6oiAUr0ICMQ/1XsZvDfV5/EzEYnnA4ICVH8B1ZWvaHyqgob4XHGujn65egoCOcpBRe9CuJEgX4X5xSfLVt3WCcJbwAMpZuo3wPwGyOlRoBMfywIPBRNTnTr4f3DOQGhBh/qSEXlDPE9HhGZEIRpGFEOljEoBg/cAKoO1QQBFQcNehI8TFj8OlCMyPkkB1YHxsxB7PZJcVP1KGMipg4UTWX5iVq78QOgRwcFUx0YuOzimy6sXhQonrPKIFQxWW0eegwXVFdahCCoKihoBVPUO8G+GzkOjSpCVwk8/G8KXMWYdIg6MAeIPyOA+K6EH3xQzstKjwg1cQJcVMHAFYxFrUREkBNT7eP+jpv4zFTBqFaOWcoJLDK0lAARRDQiJKsdReTnMf38gsyz7xdozEXcbImtAHCLJqP8uv46s7ojviwgq5oTPTDTD6nwxFklqqE3QzMdLWzA1QcsS9Q7UxwXUgI7iwYmWMHSDn3FO5YS6Ek8cSILKLFo+C5b2AMZWd5si6dcRuw0ZCH+CqQ4BbSC8Gb6KGfkMUx0zw++JsZi0jmm0CA4INS569cu4+LffyvyRRZb2H4UkwaTpKCwuK27U5Z7kRvLk/0UiHK6EOCNxYceBZ0F2PRBsvOKq38DYtyA4MMkKRB9FczHRKwYrvUIR9oTjBjEGSVJMo0GQFM1hy1OfxpV//B5Oe+cbObxtK5tf9AKm165l8ZH95PNtqNcx1jJYRznBomQg3InAPIo/K/BoxUmmsoRToD4L2e0CqycxuhsxmwVRlcHSMaKEgWByQgQYIH98VQYoHIU3tToeC33H9CmbufDXXsupb3gFM2MN2vMl3Z6jR42paUv9wBEOfebzPPbP36BszyN1QUKBlgWqHkIYQe0RdwgBHQXIE8OkBkS1igjxAwFB9YCqnCuY6V8G+3mEMIxjA9QTiYZD9O/lcDcaARgqADGITZC0hg9A3zOxYSMXvPoKtr351bS3bGB2PuD6BTLWIBdoH/OEoiRpNVg1BvLgT9j7mb/l8Le/Q8g6SMOCOrQsIISoAA0VtmgEUQ3Lfh+0ClUVBmhYGS7juSGukr5OxK75B8W8slKAXWlKI3FdKlAbRfhBfBeDpDUwKcErFIHJDRvZ9bIXs+X1V5OduYWjSxC6GZKm6KSl/eBBFr7/Q1ovuAJaNcqFHOfBjNcZr4G99y6OffGLHPnebfjOPNRs9ETvwLso9CggDlY9VKFRR6PKk0KpRzGoflGwax8TkdNVUMSIVKY8UIRUSU00iugK0QctkiRIkuBJoAzgYe3pWzn7yhey9VW/SL59M0c70F/KsMZiJ1N6SwXH/v4fOHL95yiOHGHs7J1MveXt1J/5HHwfwlKOw2AnUibrIA/dx8KNNzD7ve+RHzsKiSCpgeAhODSEYeQYKmIkhMZoEqJSQoUsqqqqgoa9Ism6TEXqQ7St/F1H01hiCMNaxCZgEgIGigBeSSen2LLrXLZf9ULWXn4ZnXWrmO9AuZQhxqATNUKA+W9+m4Of/Gu699+HNGpImpCUPTx1xp7/YiaueQu65QxcF9xSH4elNlljrAG1I/vpf//bLNz6bXp7HiL0epCY+CQgwaGhwopKEUKICqpMXzT+L5VyVDUX0g0qRF/XYVgzlTdEobEpiqBewSkEIZ2YYMMZ2zjtsovZ+PxLMTvPoV0X2guK7+WYxGImUkKAhR/8kCc+/RkWb/0ugsM2m0zUClpp4NDxhLEJoexk+LFVNF7wS9SveCO6aQuhB6GXEzxoo059HNIiw+67n/Ku79G7907yAwfw7cVoBckArCur8B7UI8Gj1fuhWwzyBalt1BXhzCRIUiMYG5PFMoAaaI0xtX49G56ylY0X7mL64mdQO+spZOM12hn02iWm9JhaHRkTykxp3/59jn7+Cyx+/1Y072PHahj1SChJFT72mx1+vM/ysS+2qLUsASg6JbJ6PbXLrsQ+/xrCSdsJJWivxGUlQVJsK6XRgtTlJEcfpdhzD+VP7qF87Cf4Y4cJ/bzKWhVMhQm+gOAq4X3lDopIbZMO0B4xSNokYKnVx5g6+RTWbt/KurPPZNWu82g95UxYt5ZOCu0M8nYJpUOSFBlLIIHi6ALzN3+bYzd8hc6P7gSXYVp1hID4EsFTs0p3SXj7VQWf+OA8X/j7Ju/8izF63mLqdYpccf0cmVyLefrz4LlXw7ZnoCZBu6D9Puo82BpSr2EbkBow+Sx25nF03x7yvbvRJ/YSjjyBb89DyBCfQ/CoBqRyFaG2SaPwFpPW0BJ2vvrVnPvOX8GvXo9ZM0VmoZtDv6+U/QK8xqytYSEFt1jS2X0/szfdxPx3bqbYvx+MYpo1UBcFr0DKoCRWyQvl2WfDtz48TzpZcsttTV7zgSk6pRDEUEpK8ELIcqg1kdPPRS64nLDj+bDutJjV9oGsD3kBQSBpQFLDNEBSSCQjZYbef3sH4dEfIzagrlh2haAky2VqNH/VwKZnXkS26wzmDnvCQokrPdamSMOSTtXxHsq5Lt37fsL8rbey+L3b6D30Y+h3oW6RVooED2Uf0VDFkZiQgCIaL1xkMWwVM/Dc83v89a8Lr/3TFmlNUO9xaqCZEDSgD99JePAOZPI65LRz0R2XIFsvhHVnwMQU6oG+g6UlwkIAY/FeyDedgplaD2E3miyn84NUJ6FKbmSQziaWkCb02wFKj9qUZDylmO/Re+indHffz8Ld99LZfT/Fwf1orwOpReoJMlFHfQlFPwoag211ySi8QbEopYPpViCxgZApxXG44plL/OplwnXfbNJqlYRgofSAEJIEqdUhX0If+C7c/6/QnETWbUFPPRdO3olsOAedPh2SJvQzcIr0XSx5RqvRQSarkECVyo6EvNBq0veGEotrd9n7gQ+ydO+95EcOod12RNBagqQWM1GPVZzLo29VK15VHxhZVkQsjKMC1BueutUhWqK5wXpF+8rv/EKfG+6oMZdBIuAQNICoR6WMYJ0mqNSQkKOHHkT33R/DdGsaaU3A+a9FL3grFO0YtUbL8pE0P97XSL2gKBhDSOuUDrxa8rkFjt/0DbIDj4KUmPE6ZryOWAVfoEUfXA7BIcFHU0exBCyBmgk0rCIBUgkYIg60ksCLz8ugAIqAyZTQMZwyXfLip+RkOSR4TIjnGwKiVSjzBeIyNJSoNdBsovUGhAKOPgJHHgW1UDooNdICqsM1HmURjIwSQ6rDyi44cA6KzGGrpAVfoGWGln0IZQwrVX5uqlUe3KwVJbWBvK+861WOC7YHigwaCeR94TlnOZ59dklYAFMKZBByRTPlstMd9oTfG76vrAwNEWd8GRfAZRBK1KaxoC0cuICWAXVuSGkNC8fqjakyohVFYxCDczGPCB7UFdG3h0lElVZqqArGCHJGKh+vXlMCVoWrLsr4vdd0wUMq0DDK712dkXhP6AlkUXApQDLYPuUYTwJGIZEImAPXMdW1BmsoFagKA6WU4ELMUstQKcKNVM2C6jIQJjoAqCErGygLF13Agx9ydZX5BT+km2SZ/ow5hygiigVSo7gCzjvNccYpjm1r4bzNgd37DO99ecazdua4OcGWWrmBxFeFsTLQMkpfBAmKUaiJUqoZqXoDQcyT+MDoxo0InqVDyhLKfCVxMkQpiWFQRxnS4CmynMJV1kUS08tRpnaZEcAoSCW4VKtkgZpRujm8+zUZrbpDHUw3HJfvgPdc3cPNgclAC6LgJUhR1Sx9Ysj0yppUMaIc61tqVil0mQCvSM9qgWSZFzAtKMtYF/gc8u7KumZI1YUVsFgtrFL2MpyHvAwUUgebDgmJZfKlYmtEMRXDaAUsSiNVOovK268ouPoXcvx8oJhXtk87/vLNXWp5gCWQLtCvnhmELCqi3RW8D4SgnDNZ8jfP7lLDk6iSEq83ig0nmAGkE9ENXIAyg7wfSVgFtcmQuhMxmEEIlAGxEQJle4mgUOSB0jSQej2a/8jKyzDOU70GLErdKtkS/NIzPB94Wx+/oFgn9NqG33pxwamrAm4eTKZoBtqrLKFHzOwKYd+sYFRJvXLJ2pJLNpe8fXtOrwjUqusMrr+M51F4MQZqk1AW4ENc/awHrdXI+FrIc0hqYC0qJpYKK/hDDfQX5vEKvgiorSNjk0MLUAa0e2X+WqGzRLN3mXDBaZ7rru1RLzx0onCrTGD7tMfPg8kF7Qn0obMg3PKAYEoIOdBTHjsGZamcN1nwxtMK8hnhHVtyzmg6XBiA4XLwltHVNynYSSh60W3z+ZgPZIvItguQC69C+/2oBLGDMLjcT0DBzc2iDsoiQJJiJlZHRJRR0NNhojNAaAJMN5SPvytjVcPhFuJK042r67sR5emB64Lx8JV7DPfsM0gQNIN8yfCDw4ZtLc9HnpaxRpVeGzaEwJVrS3IXE6RB6BXV5VQmhJgFJhOQdaLV9magKMBawt1fR867FPnFd0K/RGrNqMhlJQQwQnH0aAzzXgkGdM3GqnKSocmLMHQBg5IaJe8G3vmynB3bCsrjYAqN1VtXo3n3IfSUogN1lB/+xPCXPzRsngB6gbqHHxwQVlvP/7g4Z0cz0F4SKCHrCxe3PA0TYotqkAus6CZ5SKfANqDsxF7P4uGYJwjR7P/lM5hX/CZywYvRPIsK0BNao/nsccgc3htcAFm/OV7UCAMq1KgOn5aYE21Zq/zyJRnheEBy0J5EUiMTtA+uD5oLDYV/uivh2m8mTNaFp60K5EuQ9ZStDeW6C0o2GWVuyRByKHpCrwebCUwbxYd4XRmx2miVDq2vjZBcdGJIWXgcfBmZoVodPbIXOb4H84Z3I40pEoaMX0Ui2oTi2DGkvUBgGp+Brjs15oxaUQcaET8KrySiFJlw0XmedfVAPh8zO3KwDlwhuAJqATod4WO3Wr6+VyiNcM6qwMlNpV8IWsBqlLwv9DzUVMkKwTmh9GCdMCbKbKjcr6piBykRGpDmBpQAoUR8B+b3gbHRYgbk7uITJLteRHnOMweJUMX8hihZOT9LmDmCrl2LZgrrtkKjhQQXEx6qla8yZ1uByOmrSrStZG3BFCBOODpvaFmlaZT9M8Iffsty34ww1oROAdvHFRxkPQGv9ApIXUysHukZ1lcFoTroFQyb6jpM0AYtu+pmxk6CYgkpM3CLaPtgJHoG5yZ1Gus3kLaU3patGBkWrBW6G8F1u7j9e5AUfJajq09BVm1EvIsWMBr+hgrxJF4JXegvCf2OMD9v+NQthn4HjswYfv8myz2zQq0BRRC8CuqAvkKmNEoYCzDXF/7s8YRPH7K4HOb7wlJuOZJZFr1U3drlaDRoW4uto7UpKOZQzaG9H+nNRSJXBHUee9IW6tvPoC5CWrcky0XqSD/Ae9xjD5JcfDVZVsDEKmTzDszRR7CNFjZ4aqJIFZISVRoJPHLQ0H3CEJYEE5RHD8PXHxGevUm4/QnL7gVhrKHkPuJIYpU75oRLJi3OCYf7cPeScPuS5aeF4VWTnl4mLBaGOsI9maUDJMuNMzxKkGj+WlsNSQv6s1CfRJcOQNFH0noMe/0uE5dfSWvjGJIFwrHDJMP4OaiQNIa+7NGHSQsXG0lqkK27MHfegDUgTskKJTGC00BZRYVv7U14xz8JQUKkwTswD3zgB5al0pCpUvZjKTPIJO9pW37lfoND6IXI0kyksZb4145hT2bpKwiGh100FlMNQbiYuJIaJaiD5vqIA64DtRo6/0gskqxFS0d6+lNY9/JXYkTR9nGKn+wmGW18DIEwteT7HqU+c4hgNmH6BbrtmUhzEi0LNkwl/NEb1jFpA6EISFDUC6EI5HnAe0jEon3Hh756iLVbx3nvlVPYAhJMZGq8EJxEwsJDcIo4RbLAB79zHDdW49pL16EO1ClaCpJ7xAVcGRtEiSr3LHj+7PF+lKKxBvxSDDf5DNLeD0k91jIucOrv/B6tDatI6jDzpW9RHj4YKTEZpcUAMYZyfp7y0fuQs7YQFhdh41no+q24n97H5m1TvHJHG+Y6kMdyllKgJpBGf8YBdeGjBnadbnnpGUtw1IOrzs+Wh0JwVb+hiJ99KnE0Vo/zsskOHO1BKYRCK35CyQvIvaGmynQwfEyE3DShNgX945EC63Ugm4V6E11cYss7r+XkFz6Hou+xs/Mc/fu/hbqpXEBGGpxI7AypUtz7PdKdV1IUBbRWE55yKcneu8EJxYEC6YBWAkkZ0FzQXNEyEApIVKirYvvgDyjF8YANBiljvyHkkQQhV4JTylIZF/BBCL0Sf9gxt+BBBV/G43kOhReKoKiD4/2IJ1rfGIndfBZqE9A/jiSWsNDmlNe9ibOvfQfZUs7aVXXu+8O/IDu4D1M3gzA4OvRgo2PV6rg9u6l1j1JoHSky/M4Xw82fwpUF6VJAOxDyEGmnMiAFaKmxhigDSTVFVmYOO6+YnmJDFFyzEF2hjMKHElweMzqrBi1BOyU+ixloWSiuDBSl0C+F3Auigg+R8QrJGOTtmA3aGiZ/Ar/Y5bTXvp5df/I+yl7Bho119nzssxz4yo2YZoJmXcxgoEHFgq1Fdqg5hV29GffEAfQntyH1MbTTxq/bQbn5qbQXO2RzgrQD0g2xmusqbskReg6yQFIGel3PTBDabQ9LYPrxO3QDZIrvBTQLaGUJ1ilFoSwGZbZf0O8GpAiUWaCXKUuZoVcYihJyJ/S94ZhTCpOCrUG5iFBi/BL+2DG2v/lXuPgjHyApPRs31Dj8tzdyz0c/jmkYQhFJ3ETExkwpqUFZIqfsxEyuQR+/B/UF7q6bsGdeges7tNnEnv8K9v3z7Vx8o0KhpKL4EAguMF0TvId+FkhEaHs4EODo7pJbfwohxLR5EHhX1SztPJA5MCZiUD/AYwVYAhd3BIOQqdKyCaIwHxQjNtJ2KjjApRORzgw5oXAwf4Snvudadl377yn7JRvX1Hjo+n/iu3/wYbABdXmkzoInQQwkDbTIkZ3PR9adTvjBFyAUSLOJe/BuzJHdkGyBziJhx0to33Y955UPcfnZ6+iFSG3nJuH6H81z8sYaL3/GNOQliRjqCt4F+nlAPKhX6mJ4ZCbj7x5u84zNk/zilhYhV1yIEaGOIKq0+5689DRsjRsOdzmYO161phmbKRj6Tvla16PpOGIcoVeQTkyz67/+PmdccxWhCKyfTPnRn32KW/78E0iqiI/8pgZfNWiSOhQFsuMS5JkvRz//vsj4VjN4YWGG5I5/xF7+PvzBWXR8muLCN9D79rt5R7PNROrAGhhz3HR/4FXntPiPz+zDsTwOoeWxJqAEco14ocKxRuBLe4Q3bk1508k5YcGhhccVAe+FwimFQL+ESXIO15SElN+qFRzIY17/jWBx6RjGWvz8HBM7dnL+hz/A+vPPIgRoZEt863c/zO4bvoZpWrTMCa6MbLLGHmFMqladBNe8j/B3H0SyJUiTGGhVodbA3fEvJM+4Bp+ug84cyY4Xcfu9/8z7fnwL7z+tQZuS5oJB1NBb6OEeCeRtxTgIhaKFol5RD64IpCLM9QJWDP3Fgr6WHM8UcR7nAnmhlF4ovJAFoe5hoTCUAR7qB+aCcswL/9M38KSw1OGkV7yKs957Lc3104iF7g9/xLf+84c5/uCDmFYNzfuoL4bzA1INUhgtcnjpWyGpI/segHojdnoGExZGCIsz+Fs+g5lqobnDOY+95O18tjPJd+cgzaCfV2icBaQNrq2EfuT5fF/xmeIyxRVK3ve4vPL5riPrBYrMUxRCvzD0ckMnE3qF0C2FxULwashVmfHCUrB8mRaLHUc6sYYzP/ghzvrTD1A/eRrb7fHoRz7J19/0mxx/+CFsM0XzbmymBL/cXFFFFYxMnwTnvSD2+Ia8nwypZ/UemmOEO/4X5sgd0JiApTnCunNoX/g23rMv45Elg+kHMgVbCLbrmSqVsTwwngXGXGCsVFpFoFEo47kimacAktzTKjxJCZIrkgNOkCD4IBROyAN0VegG6JFwc264dyFn1fNeypnXf4E1r3sFIUDn5u9z+xvexo/+/L/jfQ+xgZB1wZVVW9yPTJZFF0+Y3oDaJqyZQrdfhNz/DWiOgdNKH9VoiQuEr30U87rrCIt16C8iO1/JQwfv47cOfIMzJ6bY7x2fe9xxcCGQuTiu0jIJDSN0ykC39KAR5A46aDvPXx0VfrgI7QBF8Bg1NK0lC8KSxiZNFpQ9asltjU/MtTmw+iQ2vOu9rH39m2g0IX9sgf1fvJEnPv0RVANmLEXz2DqTE0dmBhRaxQJZmTz1/VxwFSQtZPOFMLMPPbYnNgUGs4EKUquhxw9hmiDbL0NnZ1D12FMu4vCRh9kze4gXrh5jdc1wuLD0pEZpm9zXgZsWHGW9RmtinKLRop3WkFrKU6eatOopxzQltzV82uCwN9zSV+YUakmNRbEsmYR27shKpXP5q1n34b9h7EWXUDw+y/xX72bfF29n4St/hdgSY0IlvBvSZifOHY+26YXJHSrX/DE8/Sp0pg3ewu5vwINfheN7oD8XQ6KYKtnIsa/7Q/zYM9CZg0ithenOUvvme3iV38fbputYG0iNMGUMX10q+YMZzzd3jbPDOBZzxTml8NDzQumUMiiFjy2rR3PPf5gLvKJl2VlLmckLbm+X3LntadR//b/QvPx5yJEOvW/fTveefTg7AQ99DjP3WOSHy3x5aoyfNTlWDVFX/1tprH8/+3fD+rNg9TZY6sD4KbDpQlh9NtJcg9QmY52tAQ0OfewOzPnPRf00dGfR2gRh4/nc+/iPONye5VRjOdJ3LGaeI6Vyl69xVdPTW+xzvOOZ73tm+/F1LvPM5YHjReBI33G0hO/JOFsIHFqY5cutTTz87/6E+u9+GNNaz9KXbmXpy7eSPXwM3XAGsv+ryL4fgElRl1fNzOXe4fKEqQ4JlFGLsNJY/X6KHjz0HaToIRObIKSxmeAKROqxN6AKvkSMot0l2Hcn9vznQa+GZPPQnCbd8DT2HHuYg+0ZTqnXqaH8tITbc8cv1CM/2HZC1xu6XugFoadCJxjawbCkluPOc2dvkX5rDQ9e+W667/hjrJaUN3yT7OZH8IcWUDuObDkX9n8dHvgKpI2Y3Q3mE4ZM0WAqZTg6X3WIB8pQrCQT78fYSOvuvQ0e/Q4yuwfpHkfyJSi70DuOZAux/172ESvo7GHk2P3I016ALhkkWyDUp7AbL+LA/H4ent3PmrTJvFce8MLza5B6pesgCzHlzQJ0PCwFQ9srC2XJI2Mb2Xv+Ncxc9mtkxQJ8/kP4H80Q6k9HmpNIcwrZdBYcugnu+mys930BwY80ebWScaR7pCu7SAMGRKS5OcPaOpJEHx/03EXANlCTLP+wxunMiIoWsh5y+k7kJe/HH+pDNg9pC6uK3/1ZJh+7gTX1Foc14bmpZy2eQgMBwWtMDkuEQoH6BLNrzuDR9eeSZXPIw7eg3VnY9R5020vjQgRBNp2KHLyB8J0/R2ytmlOoJr9O2GoTK93lmUBldC8BoCEXaZ78mIg5HRFVsRJH3u2gB1b50MhmBBlw8YImNch6mG074YX/iTCTRNBMm0h9Ann8W4S7P0mtWKRMW6gvqxsa3exk4lDD+Po4ZdKeRd1RZPo8uORD6KpzoZiPs4qbTkIe/Rzc/NGqYVtWaF+JNzIZLkPWeMQChvuJtKKVw15r0/HngJyNaojTgnHsFHWI+uHgAYNu0MguDPEuNhuOH4FDd2F3XQyNLdDvQ2ph87OQzc8hLO7FzP2UJG1ibVINPBhM7M5GhrnoIVk7Zmw7X4u+5DpYfWbsp6UTcOpG5IFPws0fR9N6Vc255YnPQaNk4N/Ck1r6AxkiIIgocrNNkokUkVfIcAOcVsMPK+PmoAWlI/P6ikaXqdWgvQCP3Ep61jY49UI0ExAH67fDrteg46vQQ/cRem182iRYS0AItoaalJD3YGojvPSP0Oe/D+pN8H0YX4PZZOG7f4Tecj3UG+Di1KeMTIjoCv8+oeGLsnIWCuJUePiQDa62z6TmdYKZGti2nPj9kR8QHQwWLfuTaECSFC1LwgO3YKcc8tRLUbs6Dig0U9hxKXLu5VAsoof2ID5AfRzN+3EK5OJXwuuvQ3dcGr+Dh3WrMPYA+qXfRu/+F2i0wOeIuuGEyuj+QhnZMDXolawQOi5xEBFR1QOE8C4L/dymE4qYlwjBC6MNU6kEluGPy4imzehkiYbIK5oE/+AdmNn7SZ66E123FbzGmnjDSfCsK5EzdyGLR+H4AexZFyO/+ifoS34drU9B3oNGHdlYxz7+Dfj0b8O+h+NnPo/FzKAZNhiDH1ngwfDGymmOCrqMIILHWAv6B4SZ71a9zrOTtLFwGyIXqAaHkERhT9h3U/mUrtj7GS+ig4a1sZFgyQvMxCrkZW+FS9+E1yb0cqgBq+qIc8jj98DW89G6Recq/mCihvTmkRs/jt70d6h6xAq4uHVGRrfHhHBia3flY3i/Mrhbh5hENdxNueZZ8KAbbpurTZx0ppZ6G7Amoosk0RfMsu1jqjIyLO/eUR2eo9XWGsXETgwWzQvsOedjrnkH/tzLCCXQyaAmSLOO9gvEB7TViJzsHV9D/+ET6OMPQaMeky91IyltWGnXI1MigwHx0SigqpVFqFNMIoRZxT+LYmbP8phgtYmw0Vj3bE/yZWPMOjHijDWDR+VTgtdA8D7ehwwuEmcLNFTwORhFMxaSOlp4JKkjl70Irn4Lum3HoPJehphHHoB//Gu441/jvL+lyuv/je20Q7vWE/YPVgpYzv+DQhAxCarHVcLLyQ6v2Di5YutsrbbpLIy/HtGLrDUYIyEqwAioBB/wQVdMlilKCIHgddCuHx5VkRizxaK9PjI2ib38JYTzLiBkAVMzyH13ord8E7I+0qzFPUGuXLkJ9MmItrxfchj6pDpfVSrGQwfTsCa5g7T+Zjr7fubW2SdvniZZ3jwNP9/XkJ9zTE/YtucrgvDER1od/3nX4f/hHnQv8HEo/o+bp3/29nn6V4BcCfp04BSg/v91g0K1JVmWR3MHgKb/huL+7x45cBDkLtAboflzt8//b7t9iJz/k4r/AAAAAElFTkSuQmCC" alt="">MiniFW<small>Packet Filter</small></div>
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
  <div class="kpi" style="--c:var(--bad)"><label>Banned now</label><div class="v" id="k-bans" style="color:#ffb0a3">0</div><div class="s" id="k-bans-s">IPs blocked</div></div>
  <div class="kpi" style="--c:#cdb8ff"><label>Active connections</label><div class="v" id="k-conns">0</div><div class="s">tracked flows</div></div>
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
      <label class="tg w"><span class="sw"><input type="checkbox" name="drop_invalid" aria-label="Drop invalid packets"><span></span></span>Drop invalid packets (NULL, XMAS and FIN scans)</label>
      <label class="w" title="never rate-limited, auto-banned or blocklisted">Whitelist (IPs / CIDRs, comma separated)<input type="text" name="whitelist" placeholder="e.g. 192.168.1.5, 10.0.0.0/24" autocomplete="off"></label>
      <button class="btn pri" type="submit" style="grid-column:1/-1">Save protection settings</button></form>
     <div class="err" id="proterr"></div></div></section>
   <section class="card"><h2>Threat blocklist <span class="r" id="blsum" style="color:var(--dim)"></span></h2><div class="pad">
     <form class="pf" id="blf">
      <label class="w" title="traffic to or from these addresses is dropped in both directions">IPs / networks, one per line (text after # or ; is a comment)<textarea name="text" rows="4" spellcheck="false" placeholder="203.0.113.0/24 ; known scanner network&#10;198.51.100.66  # malware server"></textarea></label>
      <div class="w blb"><button class="btn" type="button" id="blfile">Load file...</button><input type="file" id="blinput" accept=".txt,.csv,.list,.netset,text/plain" hidden aria-label="Blocklist file">
       <button class="btn" type="button" id="blclear">Clear list</button><button class="btn pri" type="submit">Save blocklist</button></div></form>
     <div class="err" id="blerr"></div></div></section>
  </div>
  <div class="col">
   <section class="card"><h2>Alerts <span class="r" id="alcount" style="color:var(--warn)"></span></h2>
     <div class="alerts" id="alerts"><div class="empty">No alerts. All quiet.</div></div></section>
   <section class="card"><h2>Banned IPs <span class="r" id="bancount" style="color:#ffb0a3"></span></h2>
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
  <div class="hint">Source and destination accept an <b>IP, CIDR or host name</b> (e.g. <code>facebook.com</code>). Names are resolved to IPv4 and IPv6 addresses via DNS and refreshed every 5 minutes.</div>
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
  c.font='10px ui-monospace,Consolas,monospace';c.fillStyle='#a3beb5';c.strokeStyle='#1f4842';c.lineWidth=1;c.textAlign='right';
  for(let v=0;v<=mx;v+=step){const y=T+ph-(v/mx)*ph;c.beginPath();c.moveTo(L,Math.round(y)+.5);c.lineTo(W-R,Math.round(y)+.5);c.stroke();c.fillText(v,L-6,y+3)}
  c.textAlign='center';[[0,'-60s'],[15,'-45s'],[30,'-30s'],[45,'-15s'],[59,'now']].forEach(([i,t])=>c.fillText(t,L+i/(N-1)*pw,H-5));
  const X=i=>L+i/(N-1)*pw,Y=v=>T+ph-v/mx*ph;
  function line(d,col,fill,dash,w){
    c.beginPath();d.forEach((v,i)=>i?c.lineTo(X(i),Y(v)):c.moveTo(X(i),Y(v)));
    c.save();c.setLineDash(dash);c.strokeStyle=col;c.lineWidth=w;c.lineJoin='round';c.stroke();c.restore();
    c.lineTo(X(N-1),Y(0));c.lineTo(X(0),Y(0));c.closePath();
    const g=c.createLinearGradient(0,T,0,T+ph);g.addColorStop(0,fill);g.addColorStop(1,'#0000');c.fillStyle=g;c.fill();}
  line(A,'#6ff0ae','#6ff0ae40',[],2);
  line(K,'#ff7262','#ff726238',[6,4],2.4);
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
  renderBans(state.bans||[]);renderProt(state.protection||{});renderBl(state.ruleset.blocklist_size||0);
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
  $('#protsum').textContent=(p.auto_ban?'auto-ban on':'auto-ban off')+' \u00B7 '+(p.rate_limit?p.rate_limit+'/s limit':'no rate limit')+(p.drop_invalid?' \u00B7 invalid dropped':'');
  const f=$('#protf');if(protDirty||f.contains(document.activeElement))return;
  f.auto_ban.checked=!!p.auto_ban;f.drop_invalid.checked=!!p.drop_invalid;f.ban_seconds.value=p.ban_seconds;f.rate_limit.value=p.rate_limit;f.whitelist.value=(p.whitelist||[]).join(', ');
}
$('#protf').oninput=()=>{protDirty=true};
$('#protf').onsubmit=async ev=>{ev.preventDefault();saveProt(true)};
$('#protf').elements.auto_ban.onchange=()=>saveProt(false);
$('#protf').elements.drop_invalid.onchange=()=>saveProt(false);
async function saveProt(){const f=$('#protf');$('#proterr').textContent='';
  try{await api('PATCH','/api/protection',{auto_ban:f.auto_ban.checked,drop_invalid:f.drop_invalid.checked,ban_seconds:Number(f.ban_seconds.value),rate_limit:Number(f.rate_limit.value),whitelist:f.whitelist.value});
    protDirty=false;toast('\u2714 protection settings saved');await poll()}
  catch(e){$('#proterr').textContent='\u2716 '+e.message}}
/* ---------- threat blocklist ---------- */
let blDirty=false,blSize=-1;
async function loadBlocklist(){if(blDirty)return;try{const r=await api('GET','/api/blocklist');const f=$('#blf');
  f.text.value=r.size>5000?'':r.entries.join('\n');
  f.text.placeholder=r.size>5000?r.size.toLocaleString('en-US')+' entries loaded (too many to show). Paste or load a file to replace them.':f.text.placeholder}catch(e){}}
function renderBl(n){$('#blsum').textContent=n?fmtN(n)+' entries':'empty';if(n!==blSize){blSize=n;loadBlocklist()}}
$('#blf').oninput=()=>{blDirty=true};
async function saveBl(text){$('#blerr').textContent='';
  try{const r=await api('POST','/api/blocklist',{text});blDirty=false;blSize=-1;
    toast('\u2714 blocklist saved: '+fmtN(r.size)+' entries'+(r.skipped_count?' ('+r.skipped_count+' lines skipped: '+r.skipped.slice(0,3).join(', ')+')':''));await poll()}
  catch(e){$('#blerr').textContent='\u2716 '+e.message}}
$('#blf').onsubmit=ev=>{ev.preventDefault();saveBl($('#blf').text.value)};
$('#blfile').onclick=()=>$('#blinput').click();
$('#blinput').onchange=async ev=>{const f=ev.target.files[0];ev.target.value='';if(!f)return;
  if(f.size>8*1024*1024){$('#blerr').textContent='\u2716 file is larger than 8 MB';return}
  saveBl(await f.text())};
$('#blclear').onclick=async()=>{if(!confirm('Remove every entry from the threat blocklist?'))return;$('#blerr').textContent='';
  try{await api('DELETE','/api/blocklist');blDirty=false;blSize=-1;toast('\u2714 blocklist cleared');await poll()}catch(e){$('#blerr').textContent='\u2716 '+e.message}};
function bars(sel,list){const el=$(sel);if(!list||!list.length){el.innerHTML='<div style="color:var(--dim)">nothing blocked yet</div>';return}
  const mx=Math.max(...list.map(x=>x[1]));
  el.innerHTML=list.map(([k,v])=>'<div class="bar"><span title="'+esc(k)+'">'+esc(k)+'</span><div><i style="width:'+(v/mx*100)+'%"></i></div><span>'+fmtN(v)+'</span></div>').join('')}
function resNote(r,side){const h=r.resolved&&r.resolved[side];if(!h)return '';
  if(!h.ips||!h.ips.length)return '<div class="res un" title="'+esc(h.error||'not resolved yet')+'">unresolved</div>';
  const shown=h.ips.slice(0,3).join(', ')+(h.ips.length>3?' +'+(h.ips.length-3)+' more':'');
  return '<div class="res" title="'+esc(h.name+' = '+h.ips.join(', '))+'">'+esc(shown)+'</div>'}
function renderRules(rules){
  const key=JSON.stringify(rules.map(r=>[r.id,r.action,r.direction,r.protocol,r.src,r.dst,r.src_port,r.dst_port,r.description,r.enabled,r.resolved,r.warning]))+hlId;
  if(key!==lastStructure){lastStructure=key;
    $('#rules').innerHTML=rules.length?rules.map((r,i)=>
     '<tr class="rule'+(r.enabled?'':' dis')+(r.id===hlId?' hl':'')+'" data-id="'+esc(r.id)+'"><td class="num">'+(i+1)+'</td>'+
     '<td class="ctl" style="text-align:left"><label class="sw"><input type="checkbox" data-act="tog" '+(r.enabled?'checked':'')+' aria-label="enable rule"><span></span></label></td>'+
     '<td><span class="badge '+(r.action==='ALLOW'?'ok':'bad')+'">'+esc(r.action)+'</span></td><td>'+esc(r.direction)+'</td><td>'+esc(r.protocol)+'</td>'+
     '<td>'+esc(r.src)+':'+esc(r.src_port)+resNote(r,'src')+'</td><td>'+esc(r.dst)+':'+esc(r.dst_port)+resNote(r,'dst')+'</td><td class="hits" data-hits>'+fmtN(r.hits)+'</td>'+
     '<td class="desc">'+esc(r.description)+' <span style="color:var(--dim);font-family:var(--mono);font-size:10.5px">['+esc(r.id)+']</span>'+(r.warning?'<div class="rwarn">\u26A0 '+esc(r.warning)+'</div>':'')+'</td>'+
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
      (r.banned?'<div style="margin-top:4px;color:#ffb877">'+esc(r.banned.ip)+' is currently banned ('+(r.banned.auto?'auto':'manual')+'): all its traffic is dropped before the rules are checked.</div>':'')+(r.other_banned?'<div style="margin-top:4px;color:var(--mut);font-size:11.5px">Note: '+esc(r.other_banned.ip)+' (the other end) is banned.</div>':'')+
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
