"""Raw IPv4 / IPv6 packet parsing.

Every backend hands the engine raw bytes starting at the IP header.
We decode the fields ourselves (no scapy) so the course concepts are
visible in code: IHL, protocol numbers, extension headers, port fields, TCP flags.
"""
from __future__ import annotations

import ipaddress
import socket
import struct
from dataclasses import dataclass, field, fields
from typing import Optional

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
PROTO_NUMBERS = {v: k for k, v in PROTO_NAMES.items()}

TCP_FLAG_BITS = [  # (bit, letter) in header order
    (0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"),
    (0x10, "A"), (0x20, "U"), (0x40, "E"), (0x80, "C"),
]

ICMP_TYPES = {0: "echo-reply", 3: "dest-unreachable", 8: "echo-request", 11: "time-exceeded",
              133: "router-solicit", 134: "router-advert", 135: "neighbor-solicit",
              136: "neighbor-advert", 137: "redirect"}
# ICMPv6 echo uses 128/129; we store them as 8/0 so ping rules work for both versions.
ICMPV6_ECHO = {128: 8, 129: 0}
ICMPV6_NDP = range(133, 138)          # neighbour discovery: IPv6's ARP, must never be blocked

IN, OUT = "IN", "OUT"


@dataclass
class Packet:
    """A decoded IPv4 packet (only the fields a firewall needs)."""
    src_ip: str
    dst_ip: str
    protocol: str                # "TCP" | "UDP" | "ICMP" | "IP-<n>"
    length: int                  # total length from IP header
    ttl: int = 64
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: str = ""          # e.g. "S", "SA", "PA", "FA"
    icmp_type: Optional[int] = None
    direction: str = OUT         # IN or OUT, relative to the protected host
    payload_len: int = 0
    version: int = 4             # IP version: 4 or 6
    meta: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        # Same keys as dataclasses.asdict() minus meta, but far cheaper: this runs per packet.
        return {f: getattr(self, f) for f in _EVENT_FIELDS}

    def summary(self) -> str:
        if self.protocol in ("TCP", "UDP"):
            s = f"{self.protocol} {self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port}"
            if self.tcp_flags:
                s += f" [{self.tcp_flags}]"
        elif self.protocol == "ICMP":
            s = f"ICMP {self.src_ip} -> {self.dst_ip} {ICMP_TYPES.get(self.icmp_type, self.icmp_type)}"
        else:
            s = f"{self.protocol} {self.src_ip} -> {self.dst_ip}"
        return f"{s} len={self.length}" + (" IPv6" if self.version == 6 else "")

    def flow_key(self) -> tuple:
        """5-tuple identifying the connection, in this packet's direction."""
        return (self.protocol, self.src_ip, self.src_port, self.dst_ip, self.dst_port)

    def reverse_flow_key(self) -> tuple:
        return (self.protocol, self.dst_ip, self.dst_port, self.src_ip, self.src_port)


_EVENT_FIELDS = tuple(f.name for f in fields(Packet) if f.name != "meta")


class PacketParseError(ValueError):
    pass


def _flags_to_str(bits: int) -> str:
    return "".join(letter for bit, letter in TCP_FLAG_BITS if bits & bit)


def parse_ipv4(raw: bytes, direction: str = OUT) -> Packet:
    """Decode raw bytes that begin with an IPv4 header."""
    if len(raw) < 20:
        raise PacketParseError("packet shorter than IPv4 header")
    ver_ihl, _tos, total_len, _ident, frag, ttl, proto, _csum, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", raw[:20])
    version = ver_ihl >> 4
    if version != 4:
        raise PacketParseError(f"not IPv4 (version={version})")
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl:
        raise PacketParseError("bad IHL")
    pkt = Packet(
        src_ip=socket.inet_ntoa(src),
        dst_ip=socket.inet_ntoa(dst),
        protocol=PROTO_NAMES.get(proto, f"IP-{proto}"),
        length=total_len or len(raw),
        ttl=ttl,
        direction=direction,
    )
    if frag & 0x1FFF:
        # Not the first fragment: these bytes are payload, not a TCP/UDP/ICMP header,
        # so there are no ports to read. (The low 13 bits are the fragment offset.)
        pkt.payload_len = max(0, len(raw) - ihl)
        return pkt
    l4 = raw[ihl:]
    if proto == 6 and len(l4) >= 20:
        sport, dport, _seq, _ack, off_res, flags = struct.unpack("!HHIIBB", l4[:14])
        pkt.src_port, pkt.dst_port = sport, dport
        pkt.tcp_flags = _flags_to_str(flags)
        pkt.payload_len = max(0, len(l4) - (off_res >> 4) * 4)
    elif proto == 17 and len(l4) >= 8:
        sport, dport, ulen = struct.unpack("!HHH", l4[:6])
        pkt.src_port, pkt.dst_port = sport, dport
        pkt.payload_len = max(0, ulen - 8)
    elif proto == 1 and len(l4) >= 2:
        pkt.icmp_type = l4[0]
        pkt.payload_len = max(0, len(l4) - 8)
    pkt.meta["parsed"] = True
    return pkt


_EXT_HEADERS = {0, 43, 60}           # hop-by-hop, routing, destination options


def parse_ipv6(raw: bytes, direction: str = OUT) -> Packet:
    """Decode raw bytes that begin with an IPv6 header (fixed 40 bytes + extension headers)."""
    if len(raw) < 40:
        raise PacketParseError("packet shorter than IPv6 header")
    if raw[0] >> 4 != 6:
        raise PacketParseError(f"not IPv6 (version={raw[0] >> 4})")
    payload_len, nxt, hop = struct.unpack("!HBB", raw[4:8])
    pkt = Packet(src_ip=str(ipaddress.IPv6Address(raw[8:24])),
                 dst_ip=str(ipaddress.IPv6Address(raw[24:40])),
                 protocol="", length=40 + payload_len, ttl=hop, direction=direction, version=6)
    off, first_fragment = 40, True
    while nxt in _EXT_HEADERS or nxt in (44, 51):       # walk the extension header chain
        if len(raw) < off + 8:
            break
        if nxt == 44:                                   # fragment header: 8 bytes
            first_fragment = (struct.unpack("!H", raw[off + 2:off + 4])[0] >> 3) == 0
            size = 8
        elif nxt == 51:                                 # authentication header
            size = (raw[off + 1] + 2) * 4
        else:
            size = (raw[off + 1] + 1) * 8
        nxt, off = raw[off], off + size
    pkt.protocol = {6: "TCP", 17: "UDP", 58: "ICMP"}.get(nxt, f"IP-{nxt}")
    l4 = raw[off:]
    if not first_fragment:
        pkt.payload_len = len(l4)
    elif nxt == 6 and len(l4) >= 20:
        sport, dport, _seq, _ack, off_res, flags = struct.unpack("!HHIIBB", l4[:14])
        pkt.src_port, pkt.dst_port = sport, dport
        pkt.tcp_flags = _flags_to_str(flags)
        pkt.payload_len = max(0, len(l4) - (off_res >> 4) * 4)
    elif nxt == 17 and len(l4) >= 8:
        pkt.src_port, pkt.dst_port = struct.unpack("!HH", l4[:4])
        pkt.payload_len = max(0, len(l4) - 8)
    elif nxt == 58 and len(l4) >= 2:
        pkt.icmp_type = ICMPV6_ECHO.get(l4[0], l4[0])
        pkt.payload_len = max(0, len(l4) - 8)
    pkt.meta["parsed"] = True
    return pkt


def parse_packet(raw: bytes, direction: str = OUT) -> Packet:
    """IPv4 or IPv6, chosen by the version field in the first 4 bits."""
    if raw and raw[0] >> 4 == 6:
        return parse_ipv6(raw, direction)
    return parse_ipv4(raw, direction)


# ---------------------------------------------------------------- builders
def build_ipv6(src_ip: str, dst_ip: str, protocol: str, src_port: int = 0, dst_port: int = 0,
               payload: bytes = b"", tcp_flags: str = "S", icmp_type: int = 128, hop: int = 64) -> bytes:
    """Build an IPv6 packet (used by tests and the simulator; checksums are left at 0)."""
    if protocol == "TCP":
        flags = sum(bit for bit, letter in TCP_FLAG_BITS if letter in tcp_flags)
        l4, nxt = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0, 5 << 4, flags, 65535, 0, 0) + payload, 6
    elif protocol == "UDP":
        l4, nxt = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload, 17
    else:
        l4, nxt = struct.pack("!BBHHH", icmp_type, 0, 0, 1, 1) + payload, 58
    return (struct.pack("!IHBB", 6 << 28, len(l4), nxt, hop) + ipaddress.IPv6Address(src_ip).packed
            + ipaddress.IPv6Address(dst_ip).packed + l4)


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def build_ipv4(src_ip: str, dst_ip: str, protocol: str, src_port: int = 0, dst_port: int = 0,
               payload: bytes = b"", tcp_flags: str = "S", icmp_type: int = 8, ttl: int = 64) -> bytes:
    """Build a valid IPv4 packet (used by tests and the simulator)."""
    proto = PROTO_NUMBERS[protocol]
    if protocol == "TCP":
        flags = sum(bit for bit, letter in TCP_FLAG_BITS if letter in tcp_flags)
        l4 = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0, 5 << 4, flags, 65535, 0, 0) + payload
    elif protocol == "UDP":
        l4 = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    else:  # ICMP
        hdr = struct.pack("!BBHHH", icmp_type, 0, 0, 1, 1) + payload
        l4 = hdr[:2] + struct.pack("!H", _checksum(hdr)) + hdr[4:]
    total = 20 + len(l4)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, ttl, proto, 0,
                      socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    hdr = hdr[:10] + struct.pack("!H", _checksum(hdr)) + hdr[12:]
    return hdr + l4
