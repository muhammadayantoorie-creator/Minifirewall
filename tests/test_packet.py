"""Tests for minifw.packet: the IPv4 builder, the parser and the checksum."""
import struct

import pytest

from minifw.packet import (
    IN, OUT, Packet, PacketParseError, build_ipv4, parse_ipv4,
)

SRC = "192.168.1.10"
DST = "93.184.216.34"


def ones_complement_sum(header: bytes) -> int:
    """Fold a header into a 16-bit one's-complement sum (valid header -> 0xFFFF)."""
    s = sum(struct.unpack("!%dH" % (len(header) // 2), header))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


class TestTCPRoundTrip:
    @pytest.mark.parametrize("flags", ["S", "SA", "PA", "FA", "A", "R"])
    def test_flags_survive_round_trip(self, flags):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 40000, 80, tcp_flags=flags))
        assert p.tcp_flags == flags

    def test_fields_round_trip(self):
        raw = build_ipv4(SRC, DST, "TCP", 40000, 443, tcp_flags="S")
        p = parse_ipv4(raw, IN)
        assert (p.protocol, p.src_ip, p.dst_ip) == ("TCP", SRC, DST)
        assert (p.src_port, p.dst_port) == (40000, 443)
        assert p.length == len(raw) == 40
        assert p.direction == IN
        assert p.ttl == 64
        assert p.payload_len == 0

    def test_payload_length_is_reported(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 1, 2, payload=b"x" * 100, tcp_flags="PA"))
        assert p.payload_len == 100
        assert p.length == 20 + 20 + 100  # IP + TCP headers + payload

    def test_ttl_round_trip(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 1, 2, ttl=17))
        assert p.ttl == 17

    def test_flags_come_back_in_header_order(self):
        # Builder accepts any order; the parser always reports header order (S before A).
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 1, 2, tcp_flags="AS"))
        assert p.tcp_flags == "SA"

    def test_default_flags_are_syn(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 1, 2))
        assert p.tcp_flags == "S"

    def test_empty_flags_give_empty_string(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 1, 2, tcp_flags=""))
        assert p.tcp_flags == ""

    def test_header_is_ipv4_with_ihl_5(self):
        raw = build_ipv4(SRC, DST, "TCP", 1, 2)
        assert raw[0] == 0x45


class TestUDPRoundTrip:
    def test_ports_and_protocol(self):
        p = parse_ipv4(build_ipv4(SRC, "8.8.8.8", "UDP", 50000, 53, payload=b"q" * 32))
        assert p.protocol == "UDP"
        assert (p.src_port, p.dst_port) == (50000, 53)
        assert p.dst_ip == "8.8.8.8"

    def test_payload_len(self):
        p = parse_ipv4(build_ipv4(SRC, "8.8.8.8", "UDP", 50000, 53, payload=b"q" * 32))
        assert p.payload_len == 32
        assert p.length == 20 + 8 + 32

    def test_empty_udp_has_zero_payload(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "UDP", 1, 2))
        assert p.payload_len == 0
        assert p.tcp_flags == ""
        assert p.length == 28


class TestICMPRoundTrip:
    def test_echo_request(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "ICMP", icmp_type=8))
        assert p.protocol == "ICMP"
        assert p.icmp_type == 8
        assert p.src_port is None and p.dst_port is None

    def test_echo_reply(self):
        p = parse_ipv4(build_ipv4(DST, SRC, "ICMP", icmp_type=0))
        assert p.protocol == "ICMP"
        assert p.icmp_type == 0

    def test_icmp_checksum_is_valid(self):
        raw = build_ipv4(SRC, DST, "ICMP", icmp_type=8, payload=b"abcd")
        icmp = raw[20:]
        assert ones_complement_sum(icmp) == 0xFFFF

    def test_icmp_payload_len(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "ICMP", icmp_type=8, payload=b"abcdef"))
        assert p.payload_len == 6


class TestIPChecksum:
    @pytest.mark.parametrize("protocol", ["TCP", "UDP", "ICMP"])
    def test_header_checksum_is_valid(self, protocol):
        raw = build_ipv4(SRC, DST, protocol, 1234, 80, payload=b"abcd")
        assert ones_complement_sum(raw[:20]) == 0xFFFF

    def test_corrupting_ttl_breaks_checksum(self):
        raw = bytearray(build_ipv4(SRC, DST, "TCP", 1, 2))
        raw[8] ^= 0xFF  # TTL byte
        assert ones_complement_sum(bytes(raw[:20])) != 0xFFFF


class TestParseErrors:
    def test_empty_bytes_rejected(self):
        with pytest.raises(PacketParseError):
            parse_ipv4(b"")

    def test_short_packet_rejected(self):
        with pytest.raises(PacketParseError, match="shorter"):
            parse_ipv4(b"\x45" + b"\x00" * 18)

    def test_ipv6_rejected(self):
        raw = bytearray(build_ipv4(SRC, DST, "TCP", 1, 2))
        raw[0] = 0x60 | 5
        with pytest.raises(PacketParseError, match="version=6"):
            parse_ipv4(bytes(raw))

    def test_ihl_below_minimum_rejected(self):
        raw = bytearray(build_ipv4(SRC, DST, "TCP", 1, 2))
        raw[0] = 0x44  # IHL = 4 words = 16 bytes
        with pytest.raises(PacketParseError, match="IHL"):
            parse_ipv4(bytes(raw))

    def test_ihl_longer_than_packet_rejected(self):
        raw = bytearray(build_ipv4(SRC, DST, "TCP", 1, 2))
        raw[0] = 0x4F  # IHL = 60 bytes, but the packet is only 40
        with pytest.raises(PacketParseError, match="IHL"):
            parse_ipv4(bytes(raw))

    def test_truncated_tcp_header_gives_no_ports(self):
        raw = build_ipv4(SRC, DST, "TCP", 1234, 80)[:30]
        p = parse_ipv4(raw)
        assert p.protocol == "TCP"
        assert p.src_port is None and p.dst_port is None

    def test_unknown_protocol_is_named_by_number(self):
        raw = bytearray(build_ipv4(SRC, DST, "ICMP", icmp_type=8))
        raw[9] = 47  # GRE
        p = parse_ipv4(bytes(raw))
        assert p.protocol == "IP-47"
        assert p.src_port is None

    def test_direction_defaults_to_out(self):
        assert parse_ipv4(build_ipv4(SRC, DST, "UDP", 1, 2)).direction == OUT


class TestSummaryAndKeys:
    def test_tcp_summary_exact(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 40000, 443, tcp_flags="SA"))
        assert p.summary() == "TCP 192.168.1.10:40000 -> 93.184.216.34:443 [SA] len=40"

    def test_tcp_summary_without_flags_has_no_brackets(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 1, 2, tcp_flags=""))
        assert "[" not in p.summary()

    def test_udp_summary_exact(self):
        p = parse_ipv4(build_ipv4(SRC, "8.8.8.8", "UDP", 50000, 53))
        assert p.summary() == "UDP 192.168.1.10:50000 -> 8.8.8.8:53 len=28"

    def test_icmp_request_summary_names_the_type(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "ICMP", icmp_type=8))
        assert p.summary() == "ICMP 192.168.1.10 -> 93.184.216.34 echo-request len=28"

    def test_icmp_reply_summary_names_the_type(self):
        p = parse_ipv4(build_ipv4(DST, SRC, "ICMP", icmp_type=0))
        assert "echo-reply" in p.summary()

    def test_other_protocol_summary(self):
        p = Packet(src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="IP-47", length=40)
        assert p.summary() == "IP-47 10.0.0.1 -> 10.0.0.2 len=40"

    def test_flow_key_and_reverse(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "TCP", 40000, 443))
        assert p.flow_key() == ("TCP", SRC, 40000, DST, 443)
        assert p.reverse_flow_key() == ("TCP", DST, 443, SRC, 40000)

    def test_to_dict_drops_meta_and_keeps_fields(self):
        p = parse_ipv4(build_ipv4(SRC, DST, "UDP", 1, 2))
        d = p.to_dict()
        assert "meta" not in d
        assert d["protocol"] == "UDP" and d["dst_port"] == 2
