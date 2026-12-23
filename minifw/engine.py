"""The firewall engine: one place where every packet gets a verdict.

Backends (kernel NFQUEUE, WinDivert, the user-space gateway, the simulator)
call ``Firewall.inspect(packet)`` and obey the returned Decision.

Features:
  * first-match rule evaluation with a default policy (rules.RuleSet)
  * stateful mode: replies to connections we allowed out are allowed back in
  * port-scan detection: a source probing many distinct ports quickly raises an alert
  * protection (settings live in the rule set, so they hot-reload with rules.json):
      - flood / rate limit: too many new inbound connections per second from one
        source are dropped (SYN-flood style protection)
      - auto-ban: a source that scans or floods is blocked completely for N seconds
      - manual bans and a whitelist that is never rate-limited or auto-banned
      - invalid packets: TCP flag combinations no real connection uses (NULL, XMAS,
        FIN and SYN+FIN probes) are dropped and count towards port-scan detection
      - threat blocklist: traffic to or from listed IPs / networks is dropped,
        in both directions (load a published list such as Spamhaus DROP)
  * bounded memory: the connection table is swept at most once a second and capped
    (max_conns); scan detection costs the same per packet however busy a source is
  * IPv4 and IPv6; IPv6 neighbour discovery (IPv6's ARP) is always allowed
  * the JSON-lines log rotates at 10 MB and keeps 3 old files
  * statistics, a ring buffer of recent events and a JSON-lines log file
  * subscribers (the dashboard) are notified of every event
"""
from __future__ import annotations

import heapq
import ipaddress
import json
import threading
import time
from collections import deque, defaultdict, Counter
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Optional

from .packet import ICMPV6_NDP, Packet, IN, OUT
from .rules import RuleSet, RuleError, parse_net


class RotatingLog:
    """Append-only JSON-lines file that is renamed to .1, .2, ... when it gets too big."""

    def __init__(self, path, max_bytes: int = 10_000_000, backups: int = 3):
        self.path, self.max_bytes, self.backups = Path(path), max_bytes, backups
        self._f = open(self.path, "a", encoding="utf-8")

    def write(self, line: str) -> None:
        self._f.write(line)
        self._f.flush()
        if self._f.tell() >= self.max_bytes:
            self._f.close()
            for i in range(self.backups - 1, 0, -1):
                old = self.path.with_name(f"{self.path.name}.{i}")
                if old.exists():
                    old.replace(self.path.with_name(f"{self.path.name}.{i + 1}"))
            self.path.replace(self.path.with_name(self.path.name + ".1"))
            self._f = open(self.path, "a", encoding="utf-8")

    def close(self) -> None:
        self._f.close()


def invalid_flags(p: Packet) -> Optional[str]:
    """Name of the probe if this TCP packet has flags no real connection uses, else None."""
    if p.protocol != "TCP" or not p.meta.get("parsed"):
        return None
    f = set(p.tcp_flags)
    if not f:
        return "NULL scan (no flags)"
    if {"S", "F"} <= f:
        return "SYN+FIN"
    if {"S", "R"} <= f:
        return "SYN+RST"
    if "A" not in f and {"F", "P", "U"} <= f:
        return "XMAS scan (FIN+PSH+URG)"
    if f == {"F"}:
        return "FIN scan (FIN without ACK)"
    return None


class _ProbeLog(deque):
    """Recent (time, port) connection attempts of one source, plus a running count per port.

    The count makes "how many different ports?" cost the same for every packet, however
    many attempts are stored, so a busy or hostile source cannot slow the firewall down.
    """

    MAX = 10_000                      # attempts kept per source

    def __init__(self):
        super().__init__()
        self.ports: Counter = Counter()

    def add(self, now: float, port: int, window: float) -> int:
        """Record an attempt, forget old ones, return the number of distinct ports."""
        self.append((now, port))
        self.ports[port] += 1
        while self and (now - self[0][0] > window or len(self) > self.MAX):
            _, old = self.popleft()
            self.ports[old] -= 1
            if not self.ports[old]:
                del self.ports[old]
        return len(self.ports)


@dataclass
class Decision:
    action: str                 # "ALLOW" | "DENY"
    reason: str                 # human readable: "rule 3f2a (Block Telnet)", "default policy", "established"
    rule_id: Optional[str] = None
    packet: Optional[Packet] = None
    ts: float = 0.0

    @property
    def allowed(self) -> bool:
        return self.action == "ALLOW"

    def to_event(self) -> dict:
        e = {"type": "packet", "ts": self.ts, "action": self.action, "reason": self.reason,
             "rule_id": self.rule_id}
        if self.packet is not None:
            e.update(self.packet.to_dict())
            e["summary"] = self.packet.summary()
        return e


class Firewall:
    def __init__(self, ruleset: RuleSet, stateful: bool = True, log_path: Optional[str] = None,
                 scan_threshold: int = 10, scan_window: float = 10.0, history: int = 500,
                 conn_timeout: float = 120.0, max_conns: int = 100_000):
        self.ruleset = ruleset
        self.stateful = stateful
        self.scan_threshold = scan_threshold
        self.scan_window = scan_window
        self.conn_timeout = conn_timeout
        self.max_conns = max(1000, int(max_conns))   # hard cap on the connection table
        self._next_sweep = 0.0                       # earliest time of the next table sweep
        self._lock = threading.RLock()
        self._conns: dict[tuple, float] = {}                 # flow key (opener's direction) -> last seen
        self._answered: set = set()                          # flows that got a reply
        self._probes: dict[str, _ProbeLog] = defaultdict(_ProbeLog)  # src ip -> (ts, port)
        self._alerted: dict[str, float] = {}
        self.events: deque = deque(maxlen=history)
        self.alerts: deque = deque(maxlen=100)
        self._subscribers: list[Callable[[dict], None]] = []
        self._log_file = RotatingLog(log_path) if log_path else None
        self.started = time.time()
        self.stats = Counter()
        self.by_protocol: dict[str, Counter] = defaultdict(Counter)
        self.top_blocked_src: Counter = Counter()
        self.top_blocked_port: Counter = Counter()
        self.bans: dict[str, dict] = {}                     # ip -> {reason, until, auto, ts}
        self._pending: list = []
        self._rate: dict[str, deque] = defaultdict(deque)    # src ip -> timestamps (1 s window)
        self._flood_alerted: dict[str, float] = {}
        self._maint_stop = threading.Event()
        self._maint_thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------ protection
    @property
    def protection(self) -> dict:
        return self.ruleset.protection

    def _whitelisted(self, ip: str) -> bool:
        wl = self.protection.get("whitelist") or []
        if not wl:
            return False
        addr = ipaddress.ip_address(ip)
        for item in wl:
            net = parse_net(item)
            if net is None or addr in net:
                return True
        return False

    def ban(self, ip: str, seconds: Optional[float] = None, reason: str = "manual ban",
            auto: bool = False) -> dict:
        try:
            ip = str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            raise RuleError(f"invalid IP address '{ip}'") from None
        seconds = float(seconds or self.protection["ban_seconds"])
        if seconds <= 0:
            raise RuleError("ban length must be positive")
        now = time.time()
        with self._lock:
            entry = {"ip": ip, "reason": reason, "auto": auto, "since": now, "until": now + seconds}
            self.bans[ip] = entry
            self.stats["bans"] += 1
        if auto:
            self.alert("AUTO_BAN", f"{ip} banned for {seconds:.0f}s: {reason}", src_ip=ip,
                       seconds=seconds)
        else:
            self.note(f"{ip} banned for {seconds:.0f}s ({reason})", ip=ip)
        return dict(entry)

    def unban(self, ip: str) -> bool:
        with self._lock:
            removed = self.bans.pop(str(ip).strip(), None)
        if removed:
            self.note(f"{ip} unbanned", ip=ip)
        return removed is not None

    def list_bans(self) -> list[dict]:
        now = time.time()
        self._expire_bans(now)
        with self._lock:
            return [dict(b, remaining=max(0.0, b["until"] - now))
                    for b in sorted(self.bans.values(), key=lambda b: b["until"])]

    def _expire_bans(self, now: float):
        expired = []
        with self._lock:
            for ip, b in list(self.bans.items()):
                if b["until"] <= now:
                    expired.append(ip)
                    del self.bans[ip]
        for ip in expired:
            self.note(f"ban on {ip} expired", ip=ip)

    def _banned_peer(self, p: Packet, now: float) -> Optional[dict]:
        if not self.bans:
            return None
        peer = p.src_ip if p.direction == IN else p.dst_ip
        b = self.bans.get(peer)
        if b is None:
            return None
        if b["until"] <= now:
            return None              # expired; removed (with a note) by _expire_bans
        return b

    def _rate_check(self, p: Packet, now: float) -> Optional[str]:
        """Count new inbound connection attempts per source in a 1-second window."""
        limit = self.protection.get("rate_limit") or 0
        if limit <= 0 or p.direction != IN:
            return None
        new = self._is_new_attempt(p) or (p.protocol == "ICMP" and p.icmp_type == 8)
        if not new or self._whitelisted(p.src_ip):
            return None
        if self.stateful and self._may_be_reply(p):
            seen = self._conns.get(self._conn_key(p, reverse=True))
            if seen is not None and now - seen < self.conn_timeout:
                return None                  # a reply to our own connection, not a new one
            if p.protocol == "UDP":
                key = self._conn_key(p)
                if key in self._answered and now - self._conns.get(key, 0) < self.conn_timeout:
                    return None              # next datagram of a conversation, not a new one
        q = self._rate[p.src_ip]
        q.append(now)
        while q and now - q[0] > 1.0:
            q.popleft()
        if len(q) <= limit:
            return None
        if now - self._flood_alerted.get(p.src_ip, 0) > 10:
            self._flood_alerted[p.src_ip] = now
            self._pending.append(("FLOOD", p.src_ip,
                                  f"Flood from {p.src_ip}: more than {limit} new connections/s",
                                  {"rate": len(q), "limit": limit}))
        return f"rate limit ({limit} new connections/s per source)"

    def maintain(self) -> None:
        """Housekeeping: expire bans, refresh host-name rules, drop old connections."""
        now = time.time()
        self._expire_bans(now)
        self.ruleset.refresh_hosts()
        with self._lock:
            self._expire(now)
            for d in (self._rate, self._probes):
                for k in [k for k, q in d.items() if not q or now - (q[-1] if d is self._rate else q[-1][0]) > 60]:
                    del d[k]

    def start_maintenance(self, interval: float = 5.0) -> None:
        if self._maint_thread is not None:
            return

        def loop():
            while not self._maint_stop.wait(interval):
                try:
                    self.maintain()
                except Exception as e:          # never let housekeeping kill the firewall
                    self.note(f"maintenance error: {e!r}")

        self._maint_thread = threading.Thread(target=loop, name="minifw-maint", daemon=True)
        self._maint_thread.start()

    # ------------------------------------------------------------ main API
    def inspect(self, p: Packet) -> Decision:
        now = time.time()
        with self._lock:
            self._pending = []             # alerts/bans raised while holding the lock
            decision = None
            if p.version == 6 and p.protocol == "ICMP" and p.icmp_type in ICMPV6_NDP:
                decision = Decision("ALLOW", "IPv6 neighbour discovery (always allowed)", None, p, now)
            b = None if decision else self._banned_peer(p, now)
            if b is not None:
                left = b["until"] - now
                decision = Decision("DENY", f"banned {b['ip']} ({b['reason']}, {left:.0f}s left)",
                                    None, p, now)
            if decision is None and self.ruleset.blocklist:
                peer = p.src_ip if p.direction == IN else p.dst_ip
                if self.ruleset.blocked(peer) and not self._whitelisted(peer):
                    decision = Decision("DENY", f"blocklisted {peer} (threat list)", None, p, now)
            bad_flags = invalid_flags(p) if self.protection.get("drop_invalid") else None
            if decision is None and bad_flags:
                decision = Decision("DENY", f"invalid TCP flags: {bad_flags}", None, p, now)
            if decision is None:
                why = self._rate_check(p, now)
                if why:
                    decision = Decision("DENY", why, None, p, now)
            if decision is None and self.stateful and self._may_be_reply(p):
                key = self._conn_key(p, reverse=True)
                seen = self._conns.get(key)
                if seen is not None and now - seen < self.conn_timeout:
                    self._conns[key] = now
                    self._answered.add(key)
                    decision = Decision("ALLOW", "established connection", None, p, now)
            if decision is None:
                action, rule = self.ruleset.evaluate(p)
                if rule is not None:
                    label = rule.description or rule.describe()
                    reason = f"rule {rule.id} ({label})"
                    decision = Decision(action, reason, rule.id, p, now)
                else:
                    decision = Decision(action, f"default policy ({action})", None, p, now)
            # Only the opener's direction is stored. Its packets are always checked against
            # the rules, so a new DENY rule also stops connections that are already open.
            if (decision.allowed and decision.reason != "established connection"
                    and self.stateful and self._opens_state(p) and self._may_open(p, now)):
                self._conns[self._conn_key(p)] = now  # entries age out after conn_timeout
            self._account(decision)
            if bad_flags or (decision.reason != "established connection" and self._is_new_attempt(p)):
                self._check_scan(p, now)
            if len(self._conns) > min(5000, self.max_conns) and now >= self._next_sweep:
                self._next_sweep = now + 1.0     # sweep at most once a second, not per packet
                self._expire(now)
            pending, self._pending = self._pending, []
        self._emit(decision.to_event())
        for kind, ip, msg, extra in pending:
            self.alert(kind, msg, src_ip=ip, **extra)
            if (self.protection.get("auto_ban") and ip not in self.bans
                    and not self._whitelisted(ip)):
                self.ban(ip, reason="port scan" if kind == "PORT_SCAN" else "flood", auto=True)
        return decision

    @staticmethod
    def _may_be_reply(p: Packet) -> bool:
        if p.protocol in ("TCP", "UDP"):
            return True
        return p.protocol == "ICMP" and p.icmp_type == 0          # only echo-reply

    @staticmethod
    def _opens_state(p: Packet) -> bool:
        if p.protocol in ("TCP", "UDP"):
            return True
        return p.protocol == "ICMP" and p.icmp_type == 8          # only echo-request

    def _may_open(self, p: Packet, now: float) -> bool:
        """May this packet create or refresh a connection entry?

        A TCP packet in the middle of an unknown connection may be a server's answer.
        If a rule denies the other direction, trusting it would let the client back in.
        """
        if p.protocol != "TCP" or self._is_new_attempt(p):
            return True
        if now - self._conns.get(self._conn_key(p), 0) < self.conn_timeout:
            return True
        for direction in (IN, OUT):
            rule = self.ruleset.peek(replace(p, src_ip=p.dst_ip, dst_ip=p.src_ip, src_port=p.dst_port,
                                             dst_port=p.src_port, direction=direction))
            if rule is not None and rule.action == "DENY":
                return False
        return True

    @staticmethod
    def _conn_key(p: Packet, reverse: bool = False) -> tuple:
        if p.protocol == "ICMP":
            # echo-request (A->B) opens state; only the echo-reply (B->A) may use it
            return ("ICMP", p.dst_ip, p.src_ip) if reverse else ("ICMP", p.src_ip, p.dst_ip)
        return p.reverse_flow_key() if reverse else p.flow_key()

    def _expire(self, now):
        for k, t in list(self._conns.items()):
            if now - t > self.conn_timeout:
                del self._conns[k]
                self._answered.discard(k)
        if len(self._conns) > self.max_conns:
            # Table full of live entries (e.g. a SYN flood on an open port): forget the
            # least recently seen ones so memory and lookup time stay bounded.
            extra = len(self._conns) - int(self.max_conns * 0.9)
            for k in heapq.nsmallest(extra, self._conns, key=self._conns.get):
                del self._conns[k]
                self._answered.discard(k)
            self.stats["conns_evicted"] += extra

    # ------------------------------------------------------------ bookkeeping
    def _account(self, d: Decision):
        p = d.packet
        self.stats["total"] += 1
        self.stats["allowed" if d.allowed else "denied"] += 1
        self.stats["bytes"] += p.length
        self.by_protocol[p.protocol]["allowed" if d.allowed else "denied"] += 1
        if not d.allowed:
            self.top_blocked_src[p.src_ip] += 1
            if p.dst_port is not None:
                self.top_blocked_port[p.dst_port] += 1

    @staticmethod
    def _is_new_attempt(p: Packet) -> bool:
        """A TCP SYN (no ACK) or a UDP datagram: someone knocking on a port."""
        if p.protocol == "TCP":
            return "S" in p.tcp_flags and "A" not in p.tcp_flags
        return p.protocol == "UDP"

    def _check_scan(self, p: Packet, now: float):
        if p.dst_port is None:
            return
        if p.direction != IN and (p.dst_ip.startswith("127.") or p.dst_ip == "::1"):
            return      # loopback: the same SYN is also seen as IN; count (and ban) it only once
        q = self._probes[p.src_ip]
        if q.add(now, p.dst_port, self.scan_window) >= self.scan_threshold:
            distinct = q.ports
            last = self._alerted.get(p.src_ip, 0)
            if now - last > self.scan_window:
                self._alerted[p.src_ip] = now
                msg = (f"Possible port scan from {p.src_ip}: {len(distinct)} different "
                       f"ports probed in {self.scan_window:.0f}s")
                extra = {"ports": sorted(distinct)[:50]}
                if p.direction == IN:
                    self._pending.append(("PORT_SCAN", p.src_ip, msg, extra))  # may lead to a ban
                else:
                    self.alert("PORT_SCAN", msg, src_ip=p.src_ip, **extra)

    def alert(self, kind: str, message: str, **extra):
        e = {"type": "alert", "ts": time.time(), "kind": kind, "message": message, **extra}
        with self._lock:
            self.alerts.append(e)
            self.stats["alerts"] += 1
        self._emit(e)

    def note(self, message: str, **extra):
        """Informational event (backend started, rule changed, ...)."""
        self._emit({"type": "info", "ts": time.time(), "message": message, **extra})

    # ------------------------------------------------------------ events
    def subscribe(self, fn: Callable[[dict], None]) -> None:
        with self._lock:
            self._subscribers.append(fn)

    def unsubscribe(self, fn) -> None:
        with self._lock:
            if fn in self._subscribers:
                self._subscribers.remove(fn)

    def _emit(self, event: dict):
        with self._lock:
            if event["type"] == "packet":
                self.events.append(event)
            subs = list(self._subscribers)
            if self._log_file:
                self._log_file.write(json.dumps(event) + "\n")
        for fn in subs:
            try:
                fn(event)
            except Exception:
                pass

    # ------------------------------------------------------------ views
    def snapshot(self) -> dict:
        with self._lock:
            return {
                "uptime": time.time() - self.started,
                "stateful": self.stateful,
                "stats": dict(self.stats),
                "by_protocol": {k: dict(v) for k, v in self.by_protocol.items()},
                "top_blocked_src": self.top_blocked_src.most_common(5),
                "top_blocked_port": self.top_blocked_port.most_common(5),
                "active_connections": sum(1 for t in self._conns.values()
                                          if time.time() - t < self.conn_timeout),
                "alerts": list(self.alerts)[-20:],
                "bans": [dict(b, remaining=max(0.0, b["until"] - time.time()))
                         for b in self.bans.values() if b["until"] > time.time()],
                "protection": dict(self.protection),
                "ruleset": self.ruleset.to_dict(),
            }

    def recent(self, n: int = 100) -> list[dict]:
        with self._lock:
            return list(self.events)[-n:]

    def close(self):
        self._maint_stop.set()
        with self._lock:
            if self._log_file:
                self._log_file.close()
                self._log_file = None
