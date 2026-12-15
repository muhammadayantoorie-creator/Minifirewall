"""Browser demo bridge: the real MiniFW engine + dashboard API running in Pyodide.

The page's fetch('/api/...') calls are answered by the SAME request handler that
serves the dashboard on a laptop (minifw.dashboard._make_handler). Packets come
from the simulator's scenario instead of the kernel (a browser cannot capture
real traffic), and go through the real Firewall.inspect().
"""
import io
import json
import random

from minifw import Firewall, RuleSet
from minifw.packet import build_ipv4, parse_ipv4, IN, OUT
from minifw.dashboard import _make_handler
from minifw.backends.simulator import scenario, ME

_rules_json = open("/demo_rules.json").read()
rs = RuleSet.from_dict(json.loads(_rules_json))
fw = Firewall(rs, stateful=True)
_events = []
fw.subscribe(_events.append)
_Handler = _make_handler(fw)


class _Req(_Handler):
    def __init__(self, method, path, body):          # no socket: fake one request
        self.command, self.path = method, path
        data = body.encode() if body else b""
        self.headers = {"Content-Length": str(len(data))}
        self.rfile, self.wfile = io.BytesIO(data), io.BytesIO()
        self.status = 200

    def send_response(self, code, message=None):
        self.status = code

    def send_header(self, *a):
        pass

    def end_headers(self):
        pass


def handle(method, path, body=""):
    """Answer one dashboard API call -> JSON [status, body]."""
    r = _Req(method, path, body)
    getattr(r, "do_" + method)()
    return json.dumps([r.status, r.wfile.getvalue().decode()])


def drain():
    """Events produced since the last call, for the page's fake EventSource."""
    out = json.dumps(_events[:])
    _events.clear()
    return out


# ------------------------------------------------------------------ traffic
_queue = []          # (due_time_seconds, Packet)
_clock = 0.0
_next_maint = 5.0


def _pkt(direction, proto, src, dst, sport=0, dport=0, flags="S", icmp_type=8):
    return parse_ipv4(build_ipv4(src, dst, proto, sport, dport, b"", flags, icmp_type), direction)


def _schedule(items, start=None):
    t = _clock if start is None else start
    for delay, p in items:
        t += delay
        _queue.append((t, p))
    _queue.sort(key=lambda x: x[0])


def _rand_ip():
    return f"{random.choice([45, 91, 103, 185, 198])}.{random.randint(1, 254)}." \
           f"{random.randint(1, 254)}.{random.randint(1, 254)}"


def tick(dt):
    """Advance simulated time by dt seconds and inspect every packet that is due."""
    global _clock, _next_maint
    _clock += dt
    if not _queue:
        _schedule(scenario(), _clock + 0.5)      # background traffic loops forever
    while _queue and _queue[0][0] <= _clock:
        _, p = _queue.pop(0)
        fw.inspect(p)
    if _clock >= _next_maint:
        _next_maint = _clock + 5.0
        fw._expire_bans(__import__("time").time())


def attack(kind):
    """Launch an attack from a fresh random IP so the protections react."""
    src = _rand_ip()
    if kind == "scan":
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5900, 8080]
        _schedule([(0.05, _pkt(IN, "TCP", src, ME, 61000, port)) for port in ports], _clock)
    elif kind == "flood":
        _schedule([(0.006, _pkt(IN, "TCP", src, ME, 20000 + i, 80)) for i in range(120)], _clock)
    elif kind == "ssh":
        _schedule([(0.2, _pkt(IN, "TCP", src, ME, 40000 + i, 22)) for i in range(3)], _clock)
    else:
        return json.dumps({"error": "unknown attack"})
    # the attacker keeps trying for a while: shows BANNED rows once auto-ban kicks in
    _schedule([(0.8, _pkt(IN, "TCP", src, ME, 30000 + i, 80)) for i in range(6)])
    return json.dumps({"src": src, "kind": kind})
