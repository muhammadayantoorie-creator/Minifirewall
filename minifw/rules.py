"""Firewall rules: matching on direction, protocol, IP/CIDR/hostname and ports.

Rules are evaluated top to bottom; the FIRST matching enabled rule decides.
If nothing matches, the rule set's default policy applies.

A rule's src/dst may also be a host name such as "facebook.com": it is resolved
to its IPv4 addresses with DNS (outside the packet path) and refreshed regularly.

The rule set also carries "protection" settings used by the engine:
auto-ban, ban length, per-source rate limit and a whitelist.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

from .packet import Packet

ACTIONS = ("ALLOW", "DENY")
DIRECTIONS = ("IN", "OUT", "ANY")
PROTOCOLS = ("TCP", "UDP", "ICMP", "ANY")


class RuleError(ValueError):
    pass


def parse_ports(spec) -> Optional[list[tuple[int, int]]]:
    """'any' -> None; '80' -> [(80,80)]; '1000-2000,443' -> [(1000,2000),(443,443)]."""
    if spec is None:
        return None
    spec = str(spec).strip().lower()
    if spec in ("", "any", "*"):
        return None
    ranges = []
    for part in spec.split(","):
        part = part.strip()
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                lo, hi = int(a), int(b)
            else:
                lo = hi = int(part)
        except ValueError:
            raise RuleError(f"invalid port '{part}'") from None
        if not (0 <= lo <= hi <= 65535):
            raise RuleError(f"invalid port range '{part}'")
        ranges.append((lo, hi))
    return ranges


def parse_net(spec):
    """'any' -> None; '10.0.0.5' or '10.0.0.0/24' -> ip_network."""
    if spec is None:
        return None
    spec = str(spec).strip().lower()
    if spec in ("", "any", "*", "0.0.0.0/0"):
        return None
    try:
        return ipaddress.ip_network(spec, strict=False)
    except ValueError as e:
        raise RuleError(f"invalid IP/CIDR '{spec}'") from e


_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")


def is_hostname(spec) -> bool:
    """True for 'facebook.com' / 'localhost'; False for IPs, CIDRs and 'any'."""
    spec = str(spec or "").strip().lower()
    if spec in ("", "any", "*") or not _HOSTNAME.match(spec):
        return False
    if not re.search(r"[a-z]", spec):
        return False                      # all digits/dots: an (invalid) IP, not a name
    return "." in spec or spec == "localhost"


class HostTarget:
    """A host name in a rule, resolved to its IPv4 addresses.

    Resolution happens when the rule is created and on refresh(), never while a
    packet is waiting for a verdict (the DNS query itself has to pass the firewall).
    """
    REFRESH_SECONDS = 300

    def __init__(self, name: str, resolve: bool = True):
        self.name = name.strip().lower()
        self.ips: frozenset = frozenset()
        self.error: Optional[str] = None
        self.resolved_at = 0.0
        if resolve:
            self.refresh()

    def refresh(self) -> None:
        try:
            infos = socket.getaddrinfo(self.name, None)          # IPv4 and IPv6 addresses
            ips = frozenset(str(ipaddress.ip_address(i[4][0].split("%")[0])) for i in infos
                            if i[0] in (socket.AF_INET, socket.AF_INET6))
            if ips:
                self.ips, self.error = ips, None
        except OSError as e:
            self.error = f"could not resolve {self.name}: {e.strerror or e}"
        self.resolved_at = time.time()

    def stale(self) -> bool:
        return time.time() - self.resolved_at > self.REFRESH_SECONDS

    def __contains__(self, addr) -> bool:
        return str(addr) in self.ips


# ------------------------------------------------------------------ blocklist
MAX_BLOCKLIST = 200_000
_MIN_PREFIX = {4: 8, 6: 16}        # wider entries would block a large part of the internet


def parse_blocklist(text) -> tuple[list[str], list[str]]:
    """Read a threat list: one IP or CIDR per line; text after '#' or ';' is a comment.

    Accepts the usual published formats, e.g. "1.2.3.0/24 ; SBL123" (Spamhaus DROP) or
    "203.0.113.9  # seen scanning". Returns (entries, skipped lines). Duplicates are removed.
    """
    lines = text if isinstance(text, (list, tuple)) else str(text or "").splitlines()
    entries, skipped, seen = [], [], set()
    for line in lines:
        item = re.split(r"[#;]", str(line), maxsplit=1)[0].strip()
        if not item:
            continue
        item = item.split()[0].strip(",")
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            skipped.append(item)
            continue
        if net.prefixlen < _MIN_PREFIX[net.version]:
            skipped.append(item)
            continue
        key = str(net) if net.num_addresses > 1 else str(net.network_address)
        if key not in seen:
            seen.add(key)
            entries.append(key)
    if len(entries) > MAX_BLOCKLIST:
        raise RuleError(f"blocklist too long: {len(entries)} entries (limit {MAX_BLOCKLIST})")
    return entries, skipped


class IPSet:
    """Fast "is this address in the list?" for many IPs and networks.

    Networks are grouped by prefix length; a lookup masks the address once per length
    present (at most 33 for IPv4), so the cost does not grow with the size of the list.
    """

    def __init__(self, entries=()):
        self._nets: dict[int, dict[int, set]] = {4: {}, 6: {}}
        self.size = 0
        for e in entries:
            net = ipaddress.ip_network(e, strict=False)
            bits = net.max_prefixlen - net.prefixlen
            self._nets[net.version].setdefault(net.prefixlen, set()).add(
                int(net.network_address) >> bits)
            self.size += 1

    def __len__(self) -> int:
        return self.size

    def __contains__(self, ip) -> bool:
        if not self.size:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        n, width = int(addr), addr.max_prefixlen
        return any((n >> (width - plen)) in keys
                   for plen, keys in self._nets[addr.version].items())


DEFAULT_PROTECTION = {
    "auto_ban": False,      # ban a source automatically after a port scan or flood
    "ban_seconds": 60,      # how long an automatic ban lasts
    "rate_limit": 0,        # max new inbound connections per second per source (0 = off)
    "whitelist": [],        # IPs / CIDRs never rate-limited, auto-banned or blocklisted
    "drop_invalid": True,   # drop TCP packets with impossible flags (NULL, XMAS, FIN, SYN+FIN)
}


def validate_protection(p: dict) -> dict:
    out = dict(DEFAULT_PROTECTION)
    for k, v in (p or {}).items():
        if k not in DEFAULT_PROTECTION:
            raise RuleError(f"unknown protection setting '{k}'")
        out[k] = v
    out["auto_ban"] = bool(out["auto_ban"])
    out["drop_invalid"] = bool(out["drop_invalid"])
    try:
        out["ban_seconds"] = int(out["ban_seconds"])
        out["rate_limit"] = int(out["rate_limit"])
    except (TypeError, ValueError):
        raise RuleError("ban_seconds and rate_limit must be whole numbers") from None
    if not 1 <= out["ban_seconds"] <= 86400:
        raise RuleError("ban_seconds must be between 1 and 86400")
    if not 0 <= out["rate_limit"] <= 100000:
        raise RuleError("rate_limit must be between 0 (off) and 100000")
    wl = out["whitelist"]
    if isinstance(wl, str):
        wl = [x for x in re.split(r"[,\s]+", wl) if x]
    for item in wl:
        parse_net(item)
    out["whitelist"] = [str(x).strip() for x in wl]
    return out


@dataclass
class Rule:
    action: str = "DENY"
    direction: str = "ANY"
    protocol: str = "ANY"
    src: str = "any"
    dst: str = "any"
    src_port: str = "any"
    dst_port: str = "any"
    description: str = ""
    enabled: bool = True
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    hits: int = 0

    def __post_init__(self):
        self.validate()

    def validate(self):
        self.action = str(self.action).upper()
        self.direction = str(self.direction).upper()
        self.protocol = str(self.protocol).upper()
        if self.action not in ACTIONS:
            raise RuleError(f"action must be one of {ACTIONS}")
        if self.direction not in DIRECTIONS:
            raise RuleError(f"direction must be one of {DIRECTIONS}")
        if self.protocol not in PROTOCOLS:
            raise RuleError(f"protocol must be one of {PROTOCOLS}")
        self._src = self._target(self.src, "_src")
        self._dst = self._target(self.dst, "_dst")
        self._sports = parse_ports(self.src_port)
        self._dports = parse_ports(self.dst_port)
        if self.protocol == "ICMP" and (self._sports or self._dports):
            raise RuleError("ICMP has no ports")

    def _target(self, spec, attr):
        if is_hostname(spec):
            old = getattr(self, attr, None)
            if isinstance(old, HostTarget) and old.name == str(spec).strip().lower():
                return old                       # unchanged name: keep resolved IPs
            return HostTarget(str(spec))
        return parse_net(spec)

    def hosts(self) -> list:
        return [t for t in (getattr(self, "_src", None), getattr(self, "_dst", None))
                if isinstance(t, HostTarget)]

    def refresh_hosts(self, force: bool = False) -> None:
        for t in self.hosts():
            if force or t.stale() or t.error:
                t.refresh()

    @staticmethod
    def _port_ok(ranges, port) -> bool:
        if ranges is None:
            return True
        if port is None:
            return False
        return any(lo <= port <= hi for lo, hi in ranges)

    def matches(self, p: Packet) -> bool:
        if not self.enabled:
            return False
        if self.direction != "ANY" and self.direction != p.direction:
            return False
        if self.protocol != "ANY" and self.protocol != p.protocol:
            return False
        if self._src is not None and ipaddress.ip_address(p.src_ip) not in self._src:
            return False
        if self._dst is not None and ipaddress.ip_address(p.dst_ip) not in self._dst:
            return False
        return self._port_ok(self._sports, p.src_port) and self._port_ok(self._dports, p.dst_port)

    def to_dict(self) -> dict:
        d = {k: v for k, v in asdict(self).items() if not k.startswith("_")}
        hosts = {}
        for side in ("src", "dst"):
            t = getattr(self, "_" + side, None)
            if isinstance(t, HostTarget):
                hosts[side] = {"name": t.name, "ips": sorted(t.ips), "error": t.error}
        if hosts:
            d["resolved"] = hosts
        return d

    def covers(self, other: "Rule") -> bool:
        """True if every packet `other` matches is also matched by this rule."""
        if self.direction not in ("ANY", other.direction):
            return False
        if self.protocol not in ("ANY", other.protocol):
            return False
        for mine, theirs in ((self._src, other._src), (self._dst, other._dst)):
            if mine is None:
                continue
            if isinstance(mine, HostTarget) or isinstance(theirs, HostTarget) or theirs is None:
                if not (isinstance(mine, HostTarget) and isinstance(theirs, HostTarget)
                        and mine.name == theirs.name):
                    return False
            elif mine.version != theirs.version or not theirs.subnet_of(mine):
                return False
        for mine, theirs in ((self._sports, other._sports), (self._dports, other._dports)):
            if mine is None:
                continue
            if theirs is None or not all(any(a <= lo and hi <= b for a, b in mine) for lo, hi in theirs):
                return False
        return True

    def describe(self) -> str:
        parts = [self.action, self.direction, self.protocol, f"{self.src}:{self.src_port}",
                 "->", f"{self.dst}:{self.dst_port}"]
        return " ".join(parts) + (f"  # {self.description}" if self.description else "")


class RuleSet:
    """Ordered, thread-safe list of rules with a default policy."""

    def __init__(self, rules=None, default_action: str = "ALLOW", path: Optional[str] = None,
                 protection: Optional[dict] = None, blocklist=None):
        self._lock = threading.RLock()
        self.protection = validate_protection(protection)
        self.blocklist: list[str] = []
        self._blockset = IPSet()
        if blocklist:
            self.set_blocklist(blocklist, save=False)
        self.rules: list[Rule] = list(rules or [])
        self.default_action = default_action.upper()
        if self.default_action not in ACTIONS:
            raise RuleError("default_action must be ALLOW or DENY")
        self.path = Path(path) if path else None

    # ---- evaluation
    def evaluate(self, p: Packet) -> tuple[str, Optional[Rule]]:
        with self._lock:
            for r in self.rules:
                if r.matches(p):
                    r.hits += 1
                    return r.action, r
            return self.default_action, None

    def peek(self, p: Packet) -> Optional[Rule]:
        """First matching rule, without counting a hit (None = default policy)."""
        with self._lock:
            return next((r for r in self.rules if r.matches(p)), None)

    # ---- management
    def add(self, rule: Rule, position: Optional[int] = None) -> Rule:
        with self._lock:
            if position is None or position >= len(self.rules):
                self.rules.append(rule)
            else:
                self.rules.insert(max(0, position), rule)
            self._autosave()
            return rule

    def get(self, rule_id: str) -> Rule:
        with self._lock:
            for r in self.rules:
                if r.id == rule_id:
                    return r
        raise KeyError(rule_id)

    def remove(self, rule_id: str) -> Rule:
        with self._lock:
            r = self.get(rule_id)
            self.rules.remove(r)
            self._autosave()
            return r

    def update(self, rule_id: str, **changes) -> Rule:
        with self._lock:
            r = self.get(rule_id)
            backup = r.to_dict()
            for k, v in changes.items():
                if k in ("id", "hits") or k not in backup:
                    continue
                setattr(r, k, v)
            try:
                r.validate()
            except RuleError:
                for k, v in backup.items():
                    setattr(r, k, v)
                r.validate()
                raise
            self._autosave()
            return r

    def move(self, rule_id: str, position: int) -> None:
        with self._lock:
            r = self.get(rule_id)
            self.rules.remove(r)
            self.rules.insert(max(0, min(position, len(self.rules))), r)
            self._autosave()

    def set_default(self, action: str) -> None:
        action = action.upper()
        if action not in ACTIONS:
            raise RuleError("default_action must be ALLOW or DENY")
        with self._lock:
            self.default_action = action
            self._autosave()

    def set_protection(self, **changes) -> dict:
        with self._lock:
            merged = dict(self.protection)
            merged.update(changes)
            self.protection = validate_protection(merged)
            self._autosave()
            return dict(self.protection)

    def set_blocklist(self, entries, save: bool = True) -> dict:
        """Replace the threat blocklist. Takes a list or the text of a list file."""
        parsed, skipped = parse_blocklist(entries)
        compiled = IPSet(parsed)          # built outside the lock: packets keep flowing
        with self._lock:
            self.blocklist, self._blockset = parsed, compiled
            if save:
                self._autosave()
        return {"size": len(parsed), "skipped": skipped[:20], "skipped_count": len(skipped)}

    def blocked(self, ip: str) -> bool:
        """Is this address on the threat blocklist?"""
        return ip in self._blockset

    def refresh_hosts(self, force: bool = False) -> None:
        with self._lock:
            rules = list(self.rules)
        for r in rules:                 # DNS outside the lock: packets keep flowing
            r.refresh_hosts(force)

    def reset_hits(self) -> None:
        with self._lock:
            for r in self.rules:
                r.hits = 0

    def analyze(self) -> dict:
        """Rules that can never match because an earlier enabled rule catches all their packets."""
        out = {}
        with self._lock:
            live = [(i, r) for i, r in enumerate(self.rules) if r.enabled]
            for n, (j, later) in enumerate(live):
                for i, earlier in live[:n]:
                    if earlier.covers(later):
                        kind = "redundant" if earlier.action == later.action else "never used"
                        out[later.id] = (f"{kind}: rule #{i + 1} ({earlier.id}) already "
                                         f"{'allows' if earlier.action == 'ALLOW' else 'blocks'} every packet this rule matches")
                        break
        return out

    # ---- persistence
    def to_dict(self) -> dict:
        with self._lock:
            notes = self.analyze()
            rules = []
            for r in self.rules:
                d = r.to_dict()
                if r.id in notes:
                    d["warning"] = notes[r.id]
                rules.append(d)
            return {"default_action": self.default_action,
                    "protection": dict(self.protection),
                    "blocklist_size": len(self.blocklist),
                    "rules": rules}

    def save(self, path=None) -> None:
        path = Path(path) if path else self.path
        if path is None:
            raise RuleError("no path to save to")
        with self._lock:
            data = self.to_dict()
            for r in data["rules"]:
                r.pop("resolved", None)          # runtime info, not configuration
                r.pop("warning", None)
            data.pop("blocklist_size", None)
            if self.blocklist:
                data["blocklist"] = list(self.blocklist)
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _autosave(self):
        if self.path is not None:
            self.save()

    @classmethod
    def from_dict(cls, data: dict, path=None) -> "RuleSet":
        known = set(Rule.__dataclass_fields__)
        rules = [Rule(**{k: v for k, v in r.items() if k in known}) for r in data.get("rules", [])]
        return cls(rules, data.get("default_action", "ALLOW"), path=path,
                   protection=data.get("protection"), blocklist=data.get("blocklist"))

    @classmethod
    def load(cls, path) -> "RuleSet":
        path = Path(path)
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8-sig")), path=path)
