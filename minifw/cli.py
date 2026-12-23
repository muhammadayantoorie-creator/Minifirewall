"""Command line interface:  python -m minifw <run|rules|check|logs> ..."""
from __future__ import annotations

import argparse
import atexit
import ipaddress
import json
import os
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from . import __version__
from .engine import Firewall
from .packet import Packet, IN, OUT
from .rules import Rule, RuleSet, RuleError, parse_net

# ------------------------------------------------------------------ colours
_COLOR = False


def init_colors(force: bool | None = None):
    """Enable ANSI colours (also on Windows 10/11 consoles)."""
    global _COLOR
    if force is None:
        force = (sys.stdout.isatty() and "NO_COLOR" not in os.environ) or bool(os.environ.get("FORCE_COLOR"))
    _COLOR = bool(force)
    if _COLOR and os.name == "nt":
        os.system("")              # turns on VT/ANSI processing in cmd.exe and PowerShell
        try:
            import ctypes
            k = ctypes.windll.kernel32
            h = k.GetStdHandle(-11)
            mode = ctypes.c_ulong()
            if k.GetConsoleMode(h, ctypes.byref(mode)):
                k.SetConsoleMode(h, mode.value | 0x0004)   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:
            pass


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if _COLOR else str(text)


GREEN, RED, YELLOW, CYAN, DIM, BOLD = "32", "31", "33", "36", "2", "1"
ALERT_COLOR = {"PORT_SCAN": YELLOW, "FLOOD": YELLOW, "AUTO_BAN": RED}
ACTION_COLOR = {"ALLOW": GREEN, "DENY": RED}

# ------------------------------------------------------------------ formatting
_print_lock = threading.Lock()


def emit(line: str):
    with _print_lock:
        print(line, flush=True)


def fmt_endpoint(p: dict | Packet, which: str) -> str:
    g = (lambda k: getattr(p, k)) if isinstance(p, Packet) else p.get
    ip = g(f"{which}_ip")
    port = g(f"{which}_port")
    return f"{ip}:{port}" if port is not None else str(ip)


def fmt_event(e: dict) -> str | None:
    t = time.strftime("%H:%M:%S", time.localtime(e.get("ts", time.time())))
    kind = e.get("type")
    if kind == "packet":
        proto = e.get("protocol", "?")
        s = f"{proto:<4} {fmt_endpoint(e, 'src')} -> {fmt_endpoint(e, 'dst')}"
        if proto == "ICMP":
            from .packet import ICMP_TYPES
            s += f" {ICMP_TYPES.get(e.get('icmp_type'), e.get('icmp_type'))}"
        if e.get("tcp_flags"):
            s += f" [{e['tcp_flags']}]"
        act = e["action"]
        d = e.get("direction", "")
        reason = e.get("reason", "")
        rcol = RED if reason.startswith(("banned ", "rate limit")) else DIM
        return (f"{c(t, DIM)} {c(f'{act:<5}', ACTION_COLOR.get(act, '0'))} {c(f'{d:<3}', DIM)} "
                f"{s}  {c(reason, rcol)}")
    if kind == "alert":
        col = ALERT_COLOR.get(e.get("kind"), YELLOW)
        return f"{c(t, DIM)} {c('ALERT', col + ';1')} {c(e.get('kind', '') + ': ' + e.get('message', ''), col)}"
    if kind == "info":
        return f"{c(t, DIM)} {c('INFO ', CYAN)} {e.get('message', '')}"
    return None


def table(headers, rows, colors=None):
    """Plain-text table. colors: optional per-row ANSI code."""
    rows = [[str(x) for x in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in rows]) for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    out = [c(line, BOLD), "  ".join("-" * w for w in widths)]
    for n, r in enumerate(rows):
        s = "  ".join(x.ljust(w) for x, w in zip(r, widths))
        out.append(c(s, colors[n]) if colors and colors[n] else s)
    return "\n".join(out)


# ------------------------------------------------------------------ rules helpers
def load_rules(path) -> RuleSet:
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"rules file not found: {p}")
    try:
        return RuleSet.load(p)
    except (json.JSONDecodeError, RuleError, TypeError) as e:
        raise SystemExit(f"cannot load {p}: {e}")


def _with_ips(spec, res) -> str:
    """'facebook.com' -> 'facebook.com [1.2.3.4, 5.6.7.8]' (or '[unresolved]')."""
    if not res:
        return spec
    if res["ips"]:
        ips = res["ips"]
        return f"{spec} [{', '.join(ips[:3])}{', ...' if len(ips) > 3 else ''}]"
    return f"{spec} [unresolved]"


def rules_table(rs: RuleSet) -> str:
    headers = ["#", "id", "on", "action", "dir", "proto", "src", "sport", "dst", "dport", "hits", "description"]
    rows, cols = [], []
    for i, r in enumerate(rs.rules, 1):
        res = r.to_dict().get("resolved", {})
        rows.append([i, r.id, "yes" if r.enabled else "no", r.action, r.direction, r.protocol,
                     _with_ips(r.src, res.get("src")), r.src_port, _with_ips(r.dst, res.get("dst")),
                     r.dst_port, r.hits, r.description])
        cols.append(DIM if not r.enabled else (GREEN if r.action == "ALLOW" else RED))
    out = table(headers, rows, cols)
    for rid, note in rs.analyze().items():
        out += "\n" + c(f"warning: rule {rid} is {note}", YELLOW)
    return out + f"\n\ndefault policy: {c(rs.default_action, ACTION_COLOR[rs.default_action])}"


def cmd_rules(a) -> int:
    rs = load_rules(a.rules)
    try:
        if a.rules_cmd == "list":
            print(rules_table(rs))
        elif a.rules_cmd == "add":
            kw = dict(action=a.action, direction=a.dir, protocol=a.proto, src=a.src, dst=a.dst,
                      src_port=a.src_port, dst_port=a.dst_port, description=a.desc or "")
            if a.id:
                kw["id"] = a.id
            rule = Rule(**kw)
            pos = a.position - 1 if a.position else None
            rs.add(rule, pos)
            print(f"added rule {c(rule.id, BOLD)}: {rule.describe()}")
        elif a.rules_cmd == "remove":
            r = rs.remove(a.id)
            print(f"removed rule {r.id}: {r.describe()}")
        elif a.rules_cmd in ("enable", "disable"):
            r = rs.update(a.id, enabled=(a.rules_cmd == "enable"))
            print(f"rule {r.id} {'enabled' if r.enabled else 'disabled'}")
        elif a.rules_cmd == "move":
            rs.move(a.id, a.pos - 1)
            print(f"moved rule {a.id} to position {a.pos}")
        elif a.rules_cmd == "default":
            rs.set_default(a.action)
            print(f"default policy is now {rs.default_action}")
    except KeyError as e:
        print(f"no such rule: {e.args[0]}", file=sys.stderr)
        return 1
    except (RuleError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


# ------------------------------------------------------------------ protection / bans
def protection_text(p: dict) -> str:
    wl = ", ".join(p["whitelist"]) or "(none)"
    return "\n".join([
        "protection settings:",
        f"  auto-ban    : {c('on', GREEN) if p['auto_ban'] else c('off', DIM)}  (scanners and flooders are banned)",
        f"  ban length  : {p['ban_seconds']} s",
        f"  rate limit  : {str(p['rate_limit']) + ' new connections/s per source' if p['rate_limit'] else 'off'}",
        f"  whitelist   : {wl}",
    ])


def cmd_protect(a) -> int:
    rs = load_rules(a.rules)
    changes = {}
    if a.auto_ban is not None:
        changes["auto_ban"] = a.auto_ban == "on"
    if a.ban_seconds is not None:
        changes["ban_seconds"] = a.ban_seconds
    if a.rate_limit is not None:
        changes["rate_limit"] = a.rate_limit
    if a.whitelist is not None:
        changes["whitelist"] = a.whitelist
    try:
        if changes:
            rs.set_protection(**changes)
            print(f"saved to {a.rules} (a running firewall reloads it within 1 s)")
    except RuleError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(protection_text(rs.protection))
    return 0


def cmd_blocklist(a) -> int:
    rs = load_rules(a.rules)
    try:
        if a.bl_cmd == "load":
            text = Path(a.file).read_text(encoding="utf-8-sig", errors="replace")
            res = rs.set_blocklist(text)
            print(f"loaded {res['size']} entries from {a.file} into {a.rules}"
                  " (a running firewall reloads it within 1 s)")
            if res["skipped_count"]:
                print(f"skipped {res['skipped_count']} lines that are not IPs/networks, e.g. "
                      + ", ".join(res["skipped"][:5]))
            return 0
        if a.bl_cmd == "clear":
            rs.set_blocklist([])
            print(f"blocklist cleared in {a.rules}")
            return 0
    except (OSError, RuleError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    n = len(rs.blocklist)
    print(f"threat blocklist: {n} entries" + (":" if n else " (load one: minifw blocklist load FILE)"))
    for e in rs.blocklist[:a.show]:
        print("  " + e)
    if n > a.show:
        print(f"  ... and {n - a.show} more")
    return 0


def api_call(a, method: str, path: str, body: dict | None = None):
    """Talk to a running firewall's dashboard API. Returns parsed JSON or raises SystemExit."""
    url = a.url.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode()).get("error", e.reason)
        except Exception:
            msg = e.reason
        raise SystemExit(f"error: {msg}")
    except (urllib.error.URLError, OSError) as e:
        raise SystemExit(f"error: cannot reach the firewall at {a.url} ({getattr(e, 'reason', e)}).\n"
                         f"Is it running?  python -m minifw run --rules ... --dashboard-port N   "
                         f"(use --url if the dashboard is elsewhere)")


def fmt_left(sec: float) -> str:
    sec = int(round(sec))
    return f"{sec // 60}:{sec % 60:02d}"


def cmd_bans(a) -> int:
    bans = api_call(a, "GET", "/api/bans")
    if not bans:
        print("no IPs are banned")
        return 0
    print(table(["ip", "type", "time left", "reason"],
                [[b["ip"], "auto" if b["auto"] else "manual", fmt_left(b["remaining"]), b["reason"]]
                 for b in bans], [RED] * len(bans)))
    return 0


def cmd_ban(a) -> int:
    body = {"ip": a.ip, "reason": a.reason}
    if a.seconds:
        body["seconds"] = a.seconds
    b = api_call(a, "POST", "/api/bans", body)
    print(f"banned {c(b['ip'], RED)} for {fmt_left(b['until'] - b['since'])} ({b['reason']})")
    return 0


def cmd_unban(a) -> int:
    api_call(a, "DELETE", "/api/bans/" + a.ip)
    print(f"unbanned {c(a.ip, GREEN)}")
    return 0


# ------------------------------------------------------------------ check
def cmd_check(a) -> int:
    rs = load_rules(a.rules)
    try:
        for ip in (a.src, a.dst):
            ipaddress.ip_address(ip)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if ipaddress.ip_address(a.src).version != ipaddress.ip_address(a.dst).version:
        print("error: --src and --dst must both be IPv4 or both IPv6", file=sys.stderr)
        return 1
    proto = a.proto.upper()
    pkt = Packet(version=ipaddress.ip_address(a.src).version, src_ip=a.src, dst_ip=a.dst, protocol=proto, length=40, direction=a.dir.upper(),
                 src_port=None if proto == "ICMP" else (a.src_port if a.src_port is not None else 40000),
                 dst_port=None if proto == "ICMP" else a.dst_port,
                 tcp_flags="S" if proto == "TCP" else "", icmp_type=8 if proto == "ICMP" else None)
    if proto in ("TCP", "UDP") and a.dst_port is None:
        print("error: --dst-port is required for TCP/UDP", file=sys.stderr)
        return 1
    peer = pkt.src_ip if pkt.direction == "IN" else pkt.dst_ip
    print(f"packet : {pkt.direction} {pkt.summary().rsplit(' len=', 1)[0]}")
    wl = [parse_net(w) for w in rs.protection.get("whitelist") or []]
    if rs.blocked(peer) and not any(n is None or ipaddress.ip_address(peer) in n for n in wl):
        print(f"match  : {peer} is on the threat blocklist (checked before the rules)")
        print(f"verdict: {c('DENY', ACTION_COLOR['DENY'] + ';1')}")
        return 0
    action, rule = rs.evaluate(pkt)
    if rule:
        n = rs.rules.index(rule) + 1
        print(f"match  : rule #{n} {rule.id} - {rule.describe()}")
    else:
        print("match  : none -> default policy")
    print(f"verdict: {c(action, ACTION_COLOR[action] + ';1')}")
    return 0


# ------------------------------------------------------------------ logs
def cmd_logs(a) -> int:
    path = Path(a.log)
    if not path.exists():
        print(f"log file not found: {path}", file=sys.stderr)
        return 1

    def show(line):
        line = line.strip()
        if not line:
            return
        try:
            s = fmt_event(json.loads(line))
        except json.JSONDecodeError:
            return
        if s:
            emit(s)

    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
        for line in lines[-a.tail:] if a.tail else lines:
            show(line)
        if a.follow:
            try:
                while True:
                    line = f.readline()
                    if line:
                        show(line)
                    else:
                        time.sleep(0.2)
                        try:
                            if path.stat().st_size < f.tell():     # log was rotated
                                f.close()
                                f = open(path, "r", encoding="utf-8")
                        except OSError:
                            pass
            except KeyboardInterrupt:
                pass
    return 0


# ------------------------------------------------------------------ run
def pick_auto_backend() -> str:
    if sys.platform == "win32":
        return "windivert"
    if sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0:
        try:
            import netfilterqueue  # noqa: F401
            import shutil
            if shutil.which("iptables"):
                return "nfqueue"
        except ImportError:
            pass
    return "sim"


def watch_rules_file(rs: RuleSet, path: Path, stop: threading.Event, fw: Firewall):
    """Hot reload: `python -m minifw rules add ...` in another terminal applies immediately."""
    def snap(d):
        return json.dumps({"d": d["default_action"], "p": d.get("protection"), "b": d.get("_bl"),
                           "r": [{k: v for k, v in r.items() if k not in ("hits", "resolved", "warning")}
                                 for r in d["rules"]]},
                          sort_keys=True)
    last_m = path.stat().st_mtime if path.exists() else 0
    def state(r: RuleSet) -> dict:
        d = r.to_dict()
        d["_bl"] = hash(tuple(r.blocklist))
        return d

    last_s = snap(state(rs))
    while not stop.wait(1.0):
        try:
            m = path.stat().st_mtime
            if m == last_m:
                continue
            new = RuleSet.load(path)     # may fail while the file is half written: retry
            last_m = m
        except Exception:
            continue
        if snap(state(new)) == last_s or snap(state(new)) == snap(state(rs)):
            last_s = snap(state(rs))
            continue
        with rs._lock:
            old_hits = {r.id: r.hits for r in rs.rules}
            for r in new.rules:
                r.hits = old_hits.get(r.id, r.hits)
            rs.rules = new.rules
            rs.default_action = new.default_action
            rs.protection = new.protection
            rs.blocklist, rs._blockset = new.blocklist, new._blockset
        last_s = snap(state(rs))
        fw.note(f"rules reloaded from {path} ({len(rs.rules)} rules)")


def print_summary(fw: Firewall, rs: RuleSet, backend):
    s = fw.snapshot()
    st = s["stats"]
    print()
    print(c("=== MiniFW summary ===", BOLD))
    print(table(["metric", "value"], [
        ["backend", backend.name if backend else "-"],
        ["uptime", f"{s['uptime']:.1f}s"],
        ["packets inspected", st.get("total", 0)],
        ["allowed", st.get("allowed", 0)],
        ["denied", st.get("denied", 0)],
        ["alerts", st.get("alerts", 0)],
        ["bans issued", st.get("bans", 0)],
        ["banned right now", len(s["bans"])],
        ["bytes seen", st.get("bytes", 0)],
        ["bytes forwarded (gateway)", st.get("forwarded_bytes", 0)],
    ]))
    hit = [(r, r.hits) for r in rs.rules if r.hits]
    if hit:
        print("\nrule hits:")
        print(table(["id", "action", "hits", "description"],
                    [[r.id, r.action, h, r.description] for r, h in sorted(hit, key=lambda x: -x[1])]))
    if s["by_protocol"]:
        print("\nby protocol:")
        print(table(["proto", "allowed", "denied"],
                    [[k, v.get("allowed", 0), v.get("denied", 0)] for k, v in sorted(s["by_protocol"].items())]))
    if s["bans"]:
        print("\ncurrent bans:")
        print(table(["ip", "type", "time left", "reason"],
                    [[b["ip"], "auto" if b["auto"] else "manual", fmt_left(b["remaining"]), b["reason"]]
                     for b in s["bans"]]))
    if s["top_blocked_src"]:
        print("\ntop blocked sources: " + ", ".join(f"{ip} ({n})" for ip, n in s["top_blocked_src"]))
    if s["top_blocked_port"]:
        print("top blocked ports:   " + ", ".join(f"{p} ({n})" for p, n in s["top_blocked_port"]))


def cmd_run(a) -> int:
    rs = load_rules(a.rules)
    log_path = a.log
    if log_path:
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
    fw = Firewall(rs, stateful=not a.stateless, log_path=log_path)
    fw.start_maintenance()          # expire bans, refresh host-name rules

    backend_name = a.backend or "auto"
    if a.auto or backend_name == "auto":
        backend_name = pick_auto_backend()
        print(f"--auto selected backend: {c(backend_name, BOLD)}")

    if not a.quiet:
        def on_event(e):
            s = fmt_event(e)
            if s:
                emit(s)
        fw.subscribe(on_event)
    else:
        fw.subscribe(lambda e: emit(fmt_event(e)) if e.get("type") in ("alert", "info") else None)

    remote = not a.no_dashboard and a.dashboard_host not in ("127.0.0.1", "localhost")
    exclude = () if a.no_dashboard else (a.dashboard_port,)
    backend = None
    try:
        if backend_name == "nfqueue":
            from .backends.nfqueue import NFQueueBackend, cleanup_stale
            backend = NFQueueBackend(fw, queue_num=a.queue_num, interface=a.interface,
                                     include_loopback=not a.no_loopback, exclude_ports=exclude,
                                     remote_dashboard=remote)
        elif backend_name == "windivert":
            from .backends.windivert import WinDivertBackend
            backend = WinDivertBackend(fw, exclude_ports=exclude, remote_dashboard=remote)
        elif backend_name == "gateway":
            from .backends.gateway import GatewayBackend
            backend = GatewayBackend(fw, a.forward or [], bind_host=a.bind)
        elif backend_name == "sim":
            from .backends.simulator import SimulatorBackend
            backend = SimulatorBackend(fw, pcap=a.pcap, local_net=a.local_net, repeat=a.repeat,
                                       delay=a.delay, speed=a.speed)
        else:
            print(f"unknown backend {backend_name}", file=sys.stderr)
            return 2
    except (ValueError, ImportError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except (ValueError, OSError):
            pass
    atexit.register(backend.stop)      # safety net: remove iptables rules even on odd exits

    try:
        backend.start()
    except Exception as e:
        print(c(f"error: cannot start backend '{backend_name}': {e}", RED), file=sys.stderr)
        backend.stop()
        return 1

    if not a.no_dashboard:
        try:
            from .dashboard import start_dashboard
            start_dashboard(fw, a.dashboard_host, a.dashboard_port)
            print(f"dashboard: http://{a.dashboard_host}:{a.dashboard_port}/")
        except ImportError:
            print(c("warning: dashboard module not available, continuing without it", YELLOW), file=sys.stderr)
        except Exception as e:
            print(c(f"warning: dashboard failed to start: {e}", YELLOW), file=sys.stderr)

    threading.Thread(target=watch_rules_file, args=(rs, Path(a.rules), stop, fw), daemon=True).start()
    print(f"MiniFW {__version__} running ({backend_name}, {'stateful' if fw.stateful else 'stateless'}, "
          f"{len(rs.rules)} rules, default {rs.default_action}). Ctrl+C to stop.", flush=True)

    done_evt = getattr(backend, "done", None)
    try:
        while not stop.wait(0.3):
            if done_evt is not None and done_evt.is_set():
                if a.no_dashboard:
                    break
                if not getattr(backend, "_announced", False):
                    backend._announced = True
                    print("replay finished; dashboard stays up. Ctrl+C to quit.")
            if not backend.running and done_evt is None:
                print(c("backend stopped unexpectedly", RED))
                break
    except KeyboardInterrupt:
        pass
    print("\nstopping...")
    backend.stop()
    if backend_name == "nfqueue":
        print("iptables rules removed.")
    print_summary(fw, rs, backend)
    fw.close()
    return 0


# ------------------------------------------------------------------ parser
def build_parser():
    ap = argparse.ArgumentParser(prog="minifw", description="MiniFW - mini packet-filtering firewall")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("--version", action="version", version=f"MiniFW {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def with_rules(p):
        p.add_argument("--rules", default="rules.json", help="rules file (default rules.json)")

    r = sub.add_parser("run", help="start the firewall")
    with_rules(r)
    r.add_argument("--backend", choices=["nfqueue", "windivert", "gateway", "sim"])
    r.add_argument("--auto", action="store_true", help="nfqueue on Linux root, windivert on Windows, else sim")
    r.add_argument("--dashboard-port", type=int, default=8080)
    r.add_argument("--dashboard-host", default="127.0.0.1")
    r.add_argument("--no-dashboard", action="store_true")
    r.add_argument("--stateless", action="store_true", help="disable connection tracking")
    r.add_argument("--log", default="logs/firewall.jsonl", help="JSON-lines log ('' to disable)")
    r.add_argument("--quiet", action="store_true", help="do not print every packet decision")
    r.add_argument("--forward", action="append", metavar="LPORT:HOST:PORT[/udp]",
                   help="gateway: forward a port (repeatable)")
    r.add_argument("--bind", default="0.0.0.0", help="gateway: address to listen on")
    r.add_argument("--pcap", help="sim: replay this pcap file instead of the built-in scenario")
    r.add_argument("--local-net", default="192.168.0.0/16", help="sim/pcap: CIDR of the protected host (dst in it = IN)")
    r.add_argument("--repeat", type=int, help="sim: passes (0 = forever; default forever for scenario, 1 for pcap)")
    r.add_argument("--delay", type=float, default=0.05, help="sim/pcap: seconds between packets")
    r.add_argument("--speed", type=float, default=1.0, help="sim: speed-up factor")
    r.add_argument("--queue-num", type=int, default=1, help="nfqueue: IN uses N, OUT uses N+1")
    r.add_argument("--interface", help="nfqueue: only this network interface")
    r.add_argument("--no-loopback", action="store_true", help="nfqueue: do not filter loopback")
    r.set_defaults(fn=cmd_run)

    ru = sub.add_parser("rules", help="view/edit rules.json")
    rsub = ru.add_subparsers(dest="rules_cmd", required=True)
    p = rsub.add_parser("list"); with_rules(p)
    p = rsub.add_parser("add"); with_rules(p)
    p.add_argument("--action", required=True, choices=["ALLOW", "DENY", "allow", "deny"])
    p.add_argument("--proto", default="ANY", help="TCP|UDP|ICMP|ANY")
    p.add_argument("--src", default="any")
    p.add_argument("--dst", default="any")
    p.add_argument("--src-port", default="any")
    p.add_argument("--dst-port", default="any")
    p.add_argument("--dir", default="ANY", help="IN|OUT|ANY")
    p.add_argument("--desc")
    p.add_argument("--id")
    p.add_argument("--position", type=int, help="1-based position (default: append)")
    for name in ("remove", "enable", "disable"):
        p = rsub.add_parser(name); with_rules(p); p.add_argument("id")
    p = rsub.add_parser("move"); with_rules(p); p.add_argument("id"); p.add_argument("pos", type=int, help="1-based")
    p = rsub.add_parser("default"); with_rules(p); p.add_argument("action", choices=["ALLOW", "DENY", "allow", "deny"])
    ru.set_defaults(fn=cmd_rules)

    pr = sub.add_parser("protect", help="show/edit flood protection, auto-ban and whitelist")
    with_rules(pr)
    pr.add_argument("--auto-ban", choices=["on", "off"], help="ban scanners/flooders automatically")
    pr.add_argument("--ban-seconds", type=int, help="length of an automatic ban")
    pr.add_argument("--rate-limit", type=int, help="max new inbound connections/s per source (0 = off)")
    pr.add_argument("--whitelist", help='comma separated IPs/CIDRs, e.g. "192.168.1.5,10.0.0.0/24" ("" clears)')
    pr.set_defaults(fn=cmd_protect)

    def with_url(p):
        p.add_argument("--url", default="http://127.0.0.1:8080", help="dashboard of the running firewall")

    p = sub.add_parser("bans", help="list banned IPs (firewall must be running)"); with_url(p)
    p.set_defaults(fn=cmd_bans)
    p = sub.add_parser("ban", help="ban an IP (firewall must be running)"); with_url(p)
    p.add_argument("ip"); p.add_argument("--seconds", type=int, help="default: protection ban length")
    p.add_argument("--reason", default="manual ban (cli)")
    p.set_defaults(fn=cmd_ban)
    p = sub.add_parser("unban", help="remove a ban (firewall must be running)"); with_url(p)
    p.add_argument("ip")
    p.set_defaults(fn=cmd_unban)

    bl = sub.add_parser("blocklist", help="threat blocklist: drop all traffic to/from listed IPs")
    blsub = bl.add_subparsers(dest="bl_cmd")
    p = blsub.add_parser("show"); with_rules(p)
    p = blsub.add_parser("load", help="replace the list with a file (one IP/CIDR per line)"); with_rules(p)
    p.add_argument("file")
    p = blsub.add_parser("clear"); with_rules(p)
    bl.add_argument("--show", type=int, default=20, help="entries to print")
    bl.set_defaults(fn=cmd_blocklist, bl_cmd="show", rules="rules.json")

    ch = sub.add_parser("check", help="dry run: which rule would match?")
    with_rules(ch)
    ch.add_argument("--proto", required=True, type=str.upper, choices=["TCP", "UDP", "ICMP"])
    ch.add_argument("--src", required=True)
    ch.add_argument("--dst", required=True)
    ch.add_argument("--src-port", type=int)
    ch.add_argument("--dst-port", type=int)
    ch.add_argument("--dir", default="IN", type=str.upper, choices=["IN", "OUT"])
    ch.set_defaults(fn=cmd_check)

    lg = sub.add_parser("logs", help="pretty-print the JSONL log")
    lg.add_argument("--log", default="logs/firewall.jsonl")
    lg.add_argument("--tail", type=int, default=20, help="last N lines (0 = all)")
    lg.add_argument("--follow", "-f", action="store_true")
    lg.set_defaults(fn=cmd_logs)
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    init_colors(False if a.no_color else None)
    return a.fn(a) or 0
