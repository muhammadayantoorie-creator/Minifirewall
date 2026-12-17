"""Replay backend: feeds realistic packets (built-in scenario or a .pcap) through the engine.

Needs no admin rights. The built-in scenario is built with build_ipv4() and
decoded again with parse_ipv4(), so the same parsing code as the real
backends is exercised.
"""
from __future__ import annotations

import ipaddress
import threading

from ..packet import build_ipv4, build_ipv6, parse_ipv4, parse_packet, IN, OUT
from .base import Backend

ME = "192.168.1.10"          # the protected host in the scenario
LAN_PC = "192.168.1.50"
ATTACKER = "203.0.113.66"    # blacklisted in the sample rules.json
SCANNER = "198.51.100.23"


def _pkt(direction, proto, src, dst, sport=0, dport=0, flags="S", payload=b"", icmp_type=8):
    raw = build_ipv4(src, dst, proto, sport, dport, payload, flags, icmp_type)
    return parse_ipv4(raw, direction)


def scenario():
    """List of (delay_seconds_before, Packet)."""
    s = []
    add = lambda d, *a, **k: s.append((d, _pkt(*a, **k)))
    # web browsing (HTTPS + HTTP): SYN out, SYN-ACK back, data
    for site, port in (("93.184.216.34", 443), ("151.101.1.69", 443), ("93.184.216.34", 80)):
        add(0.4, OUT, "TCP", ME, site, 50000 + port % 97, port, "S")
        add(0.1, IN, "TCP", site, ME, port, 50000 + port % 97, "SA")
        add(0.1, OUT, "TCP", ME, site, 50000 + port % 97, port, "PA", payload=b"GET / HTTP/1.1\r\n\r\n")
        add(0.1, IN, "TCP", site, ME, port, 50000 + port % 97, "PA", payload=b"x" * 400)
    # DNS
    add(0.4, OUT, "UDP", ME, "8.8.8.8", 53211, 53, payload=b"\x12\x34\x01\x00\x00\x01")
    add(0.1, IN, "UDP", "8.8.8.8", ME, 53, 53211, payload=b"\x12\x34\x81\x80" + b"y" * 40)
    # ssh from the LAN (allowed) and from the internet (blocked)
    add(0.6, IN, "TCP", LAN_PC, ME, 41000, 22, "S")
    add(0.6, IN, "TCP", "198.51.100.77", ME, 41001, 22, "S")
    # telnet attempt (blocked, any direction)
    add(0.6, OUT, "TCP", ME, "10.0.0.9", 42000, 23, "S")
    # SMB worm probing
    for i in range(3):
        add(0.15, IN, "TCP", "45.33.12.9", ME, 40000 + i, 445, "S")
    # blacklisted IP
    add(0.5, IN, "TCP", ATTACKER, ME, 51515, 80, "S")
    add(0.2, IN, "UDP", ATTACKER, ME, 51515, 53, payload=b"junk")
    # ping out / reply in
    add(0.5, OUT, "ICMP", ME, "1.1.1.1", icmp_type=8)
    add(0.1, IN, "ICMP", "1.1.1.1", ME, icmp_type=0)
    # ping sweep from outside
    add(0.5, IN, "ICMP", "198.51.100.5", ME, icmp_type=8)
    # IPv6: web browsing allowed, SSH from the internet blocked by the same rule as IPv4
    v6_me, v6_site = "2001:db8:1::10", "2001:db8:ffff::80"
    s.append((0.4, parse_packet(build_ipv6(v6_me, v6_site, "TCP", 51000, 443, b"", "S"), OUT)))
    s.append((0.1, parse_packet(build_ipv6(v6_site, v6_me, "TCP", 443, 51000, b"", "SA"), IN)))
    s.append((0.4, parse_packet(build_ipv6("2001:db8:bad::7", v6_me, "TCP", 41500, 22, b"", "S"), IN)))
    # stealth probes with impossible TCP flags (dropped as invalid)
    add(0.4, IN, "TCP", "198.51.100.99", ME, 41234, 80, "FPU")
    add(0.1, IN, "TCP", "198.51.100.99", ME, 41234, 81, "")
    # port scan: 25 SYNs to different ports from one host
    for port in list(range(20, 35)) + [80, 110, 143, 443, 445, 3306, 3389, 5900, 8080, 8443]:
        add(0.06, IN, "TCP", SCANNER, ME, 60000, port, "S")
    return s


def pcap_packets(path, local_net):
    """Yield Packets from a pcap (needs scapy). Direction IN if dst is in local_net."""
    try:
        from scapy.all import rdpcap, IP, IPv6
    except ImportError as e:
        raise RuntimeError("replaying a .pcap needs scapy (pip install scapy)") from e
    net = ipaddress.ip_network(local_net, strict=False)
    for frame in rdpcap(path):
        layer = IP if IP in frame else IPv6 if IPv6 in frame else None
        if layer is None:
            continue
        try:
            dst = ipaddress.ip_address(frame[layer].dst)
            yield parse_packet(bytes(frame[layer]), IN if dst in net else OUT)
        except ValueError:
            continue


class SimulatorBackend(Backend):
    name = "sim"

    def __init__(self, fw, pcap=None, local_net="192.168.0.0/16", repeat=None, delay=0.05,
                 speed=1.0):
        """repeat: number of passes (0 = forever). Default: 1 for pcap, forever for the scenario."""
        super().__init__(fw)
        self.pcap = pcap
        self.local_net = local_net
        self.repeat = repeat if repeat is not None else (1 if pcap else 0)
        self.delay = delay
        self.speed = max(speed, 0.01)
        self.sent = 0
        self.done = threading.Event()

    def start(self):
        if self.pcap:
            import os
            if not os.path.isfile(self.pcap):
                raise RuntimeError(f"pcap file not found: {self.pcap}")
            try:
                import scapy.all  # noqa: F401
            except ImportError as e:
                raise RuntimeError("replaying a .pcap needs scapy (pip install scapy)") from e
        self._thread = threading.Thread(target=self._run, name="sim", daemon=True)
        self._thread.start()
        self.fw.note("simulator started: " + (f"replaying {self.pcap}" if self.pcap
                                              else "built-in scenario"))

    def _sleep(self, t):
        return self._stop_evt.wait(t / self.speed)

    def _run(self):
        n = 0
        try:
            while not self._stop_evt.is_set():
                if self.pcap:
                    for p in pcap_packets(self.pcap, self.local_net):
                        if self._sleep(self.delay):
                            return
                        self.fw.inspect(p)
                        self.sent += 1
                else:
                    for d, p in scenario():
                        if self._sleep(d):
                            return
                        self.fw.inspect(p)
                        self.sent += 1
                n += 1
                if self.repeat and n >= self.repeat:
                    break
                if self._sleep(2.0):
                    return
        finally:
            self.done.set()

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        self._stop_evt.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(2)
