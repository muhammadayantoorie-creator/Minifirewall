"""Raw IPv4 packet parsing.

Every backend hands the engine raw bytes starting at the IPv4 header.
We decode the fields ourselves (no scapy) so the course concepts are
visible in code: IHL, protocol numbers, port fields, TCP flags.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field, asdict
from typing import Optional

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
PROTO_NUMBERS = {v: k for k, v in PROTO_NAMES.items()}

TCP_FLAG_BITS = [  # (bit, letter) in header order
    (0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"),
    (0x10, "A"), (0x20, "U"), (0x40, "E"), (0x80, "C"),
]

ICMP_TYPES = {0: "echo-reply", 3: "dest-unreachable", 8: "echo-request", 11: "time-exceeded"}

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
    meta: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("meta", None)
        return d

    def summary(self) -> str:
        if self.protocol in ("TCP", "UDP"):
            s = f"{self.protocol} {self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port}"
            if self.tcp_flags:
                s += f" [{self.tcp_flags}]"
        elif self.protocol == "ICMP":
            s = f"ICMP {self.src_ip} -> {self.dst_ip} {ICMP_TYPES.get(self.icmp_type, self.icmp_type)}"
        else:
            s = f"{self.protocol} {self.src_ip} -> {self.dst_ip}"
        return f"{s} len={self.length}"

    def flow_key(self) -> tuple:
        """5-tuple identifying the connection, in this packet's direction."""
        return (self.protocol, self.src_ip, self.src_port, self.dst_ip, self.dst_port)

    def reverse_flow_key(self) -> tuple:
        return (self.protocol, self.dst_ip, self.dst_port, self.src_ip, self.src_port)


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
    return pkt


# ---------------------------------------------------------------- builders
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
