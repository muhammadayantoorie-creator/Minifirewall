"""IPv6, invalid-packet protection, the rule analyzer and log rotation."""
import json
import struct
import urllib.request

import pytest

from minifw import Firewall, Packet, RuleSet, build_ipv4, build_ipv6, parse_packet
from minifw.cli import main as cli_main
from minifw.dashboard import start_dashboard
from minifw.engine import RotatingLog, invalid_flags
from minifw.packet import IN, OUT
from minifw.rules import Rule

ME6, WEB6, BAD6 = "2001:db8:1::10", "2001:db8:ffff::80", "2001:db8:bad::7"


def v6(src, dst, proto="TCP", sport=40000, dport=80, flags="S", direction=IN, icmp_type=128):
    return parse_packet(build_ipv6(src, dst, proto, sport, dport, b"", flags, icmp_type), direction)


def v4(src, dst, sport=40000, dport=80, flags="S", direction=IN):
    return parse_packet(build_ipv4(src, dst, "TCP", sport, dport, tcp_flags=flags), direction)


# ---------------------------------------------------------------- IPv6 parsing
class TestIPv6Parsing:
    def test_tcp_udp_and_ping(self):
        p = v6(BAD6, ME6, "TCP", 41000, 22, "S")
        assert (p.version, p.protocol, p.src_ip, p.dst_port, p.tcp_flags) == (6, "TCP", BAD6, 22, "S")
        assert v6(ME6, WEB6, "UDP", 5000, 53).dst_port == 53
        assert v6(ME6, WEB6, "ICMP", icmp_type=128).icmp_type == 8      # echo request, like IPv4
        assert v6(WEB6, ME6, "ICMP", icmp_type=129).icmp_type == 0      # echo reply

    def test_extension_headers_are_skipped(self):
        raw = bytearray(build_ipv6(BAD6, ME6, "TCP", 1, 22))
        hop_by_hop = bytes([6, 0]) + bytes(6)                           # next header: TCP
        raw = raw[:6] + bytes([0]) + raw[7:40] + hop_by_hop + raw[40:]
        raw[4:6] = struct.pack("!H", len(raw) - 40)
        p = parse_packet(bytes(raw), IN)
        assert (p.protocol, p.dst_port) == ("TCP", 22)

    def test_later_fragment_has_no_ports(self):
        raw = bytearray(build_ipv6(BAD6, ME6, "UDP", 4444, 23, b"x" * 16))
        frag = bytes([17, 0]) + struct.pack("!H", 185 << 3) + bytes(4)  # offset 185, next: UDP
        raw = raw[:6] + bytes([44]) + raw[7:40] + frag + raw[40:]
        p = parse_packet(bytes(raw), IN)
        assert p.protocol == "UDP" and p.dst_port is None

    def test_version_picks_the_parser(self):
        assert parse_packet(build_ipv4("10.0.0.1", "10.0.0.2", "UDP", 1, 2)).version == 4
        assert parse_packet(build_ipv6(ME6, WEB6, "UDP", 1, 2)).version == 6


# ---------------------------------------------------------------- IPv6 filtering
class TestIPv6Filtering:
    def test_port_rule_blocks_ssh_over_ipv6_too(self):
        fw = Firewall(RuleSet([Rule(action="DENY", direction="IN", protocol="TCP", dst_port="22", id="ssh")]))
        assert fw.inspect(v6(BAD6, ME6, dport=22)).rule_id == "ssh"
        assert fw.inspect(v6(BAD6, ME6, dport=443)).allowed

    def test_ipv6_subnet_rule(self):
        rule = Rule(action="DENY", src="2001:db8:bad::/48", id="net6")
        assert rule.matches(v6(BAD6, ME6))
        assert not rule.matches(v6(WEB6, ME6))
        assert not Rule(action="DENY", src="10.0.0.0/8").matches(v6(BAD6, ME6))   # IPv4 rule

    def test_stateful_reply_over_ipv6(self):
        fw = Firewall(RuleSet(default_action="DENY", rules=[Rule(action="ALLOW", direction="OUT")]))
        assert fw.inspect(v6(ME6, WEB6, sport=51000, dport=443, direction=OUT)).allowed
        assert fw.inspect(v6(WEB6, ME6, sport=443, dport=51000, flags="SA")).reason == "established connection"

    def test_neighbour_discovery_is_never_blocked(self):
        fw = Firewall(RuleSet(default_action="DENY", rules=[Rule(action="DENY", protocol="ICMP")]))
        fw.ban(BAD6, 60)
        for icmp_type in (133, 134, 135, 136):
            assert fw.inspect(v6(BAD6, ME6, "ICMP", icmp_type=icmp_type)).allowed
        assert not fw.inspect(v6(BAD6, ME6, "ICMP", icmp_type=128)).allowed      # ping is still a rule

    def test_ban_works_for_ipv6(self):
        fw = Firewall(RuleSet())
        fw.ban("2001:DB8:BAD:0::7", 60)                                    # any spelling
        assert fw.inspect(v6(BAD6, ME6)).reason.startswith("banned")


# ---------------------------------------------------------------- invalid packets
class TestInvalidPackets:
    @pytest.mark.parametrize("flags, name", [("", "NULL"), ("FPU", "XMAS"), ("F", "FIN scan"),
                                             ("SF", "SYN+FIN"), ("SR", "SYN+RST")])
    def test_impossible_flags_are_dropped(self, flags, name):
        d = Firewall(RuleSet()).inspect(v4("198.51.100.9", "10.0.0.1", flags=flags))
        assert not d.allowed and name in d.reason

    @pytest.mark.parametrize("flags", ["S", "SA", "A", "PA", "FA", "R", "RA", "FPA", "SEC"])
    def test_normal_flags_pass(self, flags):
        assert Firewall(RuleSet()).inspect(v4("198.51.100.9", "10.0.0.1", flags=flags)).allowed

    def test_can_be_switched_off(self):
        fw = Firewall(RuleSet(protection={"drop_invalid": False}))
        assert fw.inspect(v4("198.51.100.9", "10.0.0.1", flags="FPU")).allowed

    def test_packets_built_by_hand_are_not_judged(self):
        assert invalid_flags(Packet("1.1.1.1", "2.2.2.2", "TCP", 40, tcp_flags="")) is None

    def test_stealth_scan_is_detected_and_banned(self):
        fw = Firewall(RuleSet(protection={"auto_ban": True}))
        for port in range(1, 11):
            fw.inspect(v4("198.51.100.9", "10.0.0.1", dport=port, flags="FPU"))
        assert any(a["kind"] == "PORT_SCAN" for a in fw.alerts)
        assert "198.51.100.9" in fw.bans

    def test_old_rules_files_get_the_safe_default(self):
        assert RuleSet.from_dict({"protection": {"auto_ban": True}}).protection["drop_invalid"] is True


# ---------------------------------------------------------------- rule analyzer
def ruleset(*rules):
    return RuleSet([Rule(id=f"r{i + 1}", **r) for i, r in enumerate(rules)])


class TestRuleAnalyzer:
    def test_rule_hidden_by_a_broader_earlier_rule(self):
        rs = ruleset({"action": "DENY", "protocol": "TCP", "dst_port": "1-1024"},
                     {"action": "ALLOW", "protocol": "TCP", "dst_port": "22", "src": "192.168.1.0/24"})
        assert rs.analyze()["r2"].startswith("never used: rule #1 (r1)")
        assert "blocks every packet" in rs.analyze()["r2"]

    def test_same_action_is_redundant(self):
        rs = ruleset({"action": "DENY", "src": "10.0.0.0/8"}, {"action": "DENY", "src": "10.1.2.3"})
        assert rs.analyze()["r2"].startswith("redundant")

    @pytest.mark.parametrize("first, second", [
        ({"action": "ALLOW", "src": "192.168.0.0/16", "dst_port": "22"}, {"action": "DENY", "dst_port": "22"}),
        ({"action": "DENY", "protocol": "TCP"}, {"action": "ALLOW", "protocol": "ANY"}),
        ({"action": "DENY", "direction": "IN"}, {"action": "ALLOW", "direction": "ANY"}),
        ({"action": "DENY", "dst_port": "80"}, {"action": "ALLOW", "dst_port": "80,443"}),
        ({"action": "DENY", "src": "10.0.0.0/8"}, {"action": "ALLOW", "src": "2001:db8::/32"}),
    ])
    def test_narrower_earlier_rules_are_fine(self, first, second):
        assert ruleset(first, second).analyze() == {}

    def test_disabled_rules_hide_nothing(self):
        rs = ruleset({"action": "DENY", "enabled": False}, {"action": "ALLOW", "dst_port": "80"})
        assert rs.analyze() == {}

    def test_demo_rules_are_clean(self):
        rs = RuleSet.from_dict(json.load(open("demo/demo_rules.json", encoding="utf-8")))
        assert rs.analyze() == {}

    def test_warning_is_shown_but_not_saved(self, tmp_path):
        rs = ruleset({"action": "DENY"}, {"action": "ALLOW", "dst_port": "80"})
        assert "warning" in rs.to_dict()["rules"][1]
        rs.save(tmp_path / "r.json")
        assert "warning" not in (tmp_path / "r.json").read_text()


# ---------------------------------------------------------------- log rotation
def test_log_rotates_and_keeps_three_old_files(tmp_path):
    log = RotatingLog(tmp_path / "fw.jsonl", max_bytes=100, backups=3)
    for i in range(40):
        log.write(json.dumps({"n": i, "pad": "x" * 30}) + "\n")
    log.close()
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["fw.jsonl", "fw.jsonl.1", "fw.jsonl.2", "fw.jsonl.3"]
    assert all(p.stat().st_size < 200 for p in tmp_path.iterdir())


# ---------------------------------------------------------------- dashboard and CLI
def test_dry_run_accepts_ipv6():
    fw = Firewall(RuleSet([Rule(action="DENY", protocol="TCP", dst_port="22", id="ssh")]))
    t = start_dashboard(fw, "127.0.0.1", 0)
    try:
        body = json.dumps({"protocol": "TCP", "direction": "IN", "src_ip": BAD6, "dst_ip": ME6,
                           "dst_port": 22}).encode()
        req = urllib.request.Request(t.url + "api/check", data=body, method="POST")
        assert json.loads(urllib.request.urlopen(req, timeout=5).read())["rule_id"] == "ssh"
    finally:
        t.server.shutdown()
        t.server.server_close()


def test_cli_check_with_ipv6(tmp_path, capsys):
    path = tmp_path / "r.json"
    RuleSet([Rule(action="DENY", protocol="TCP", dst_port="22", id="ssh")]).save(path)
    assert cli_main(["--no-color", "check", "--rules", str(path), "--proto", "TCP",
                     "--src", BAD6, "--dst", ME6, "--dst-port", "22"]) == 0
    assert "DENY" in capsys.readouterr().out
    assert cli_main(["check", "--rules", str(path), "--proto", "TCP", "--src", BAD6,
                     "--dst", "10.0.0.1", "--dst-port", "22"]) == 1
