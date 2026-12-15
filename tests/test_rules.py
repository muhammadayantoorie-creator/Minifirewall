"""Tests for minifw.rules: port/IP parsing, rule matching, RuleSet ordering and persistence."""
import ipaddress
from pathlib import Path

import pytest

from minifw.packet import IN, OUT, build_ipv4, parse_ipv4
from minifw.rules import Rule, RuleError, RuleSet, parse_net, parse_ports

REPO_ROOT = Path(__file__).resolve().parents[1]


def pkt(src="192.168.1.10", dst="10.0.0.5", proto="TCP", sport=40000, dport=80,
        flags="S", direction=OUT):
    if proto == "ICMP":
        raw = build_ipv4(src, dst, "ICMP", icmp_type=8)
    else:
        raw = build_ipv4(src, dst, proto, sport, dport, tcp_flags=flags)
    return parse_ipv4(raw, direction)


# ---------------------------------------------------------------- parse_ports
class TestParsePorts:
    @pytest.mark.parametrize("spec", [None, "", "any", "ANY", "*", "  any  "])
    def test_any_means_no_restriction(self, spec):
        assert parse_ports(spec) is None

    def test_single_port(self):
        assert parse_ports("80") == [(80, 80)]

    def test_range(self):
        assert parse_ports("1000-2000") == [(1000, 2000)]

    def test_list(self):
        assert parse_ports("80,443") == [(80, 80), (443, 443)]

    def test_mixed_list_with_whitespace(self):
        assert parse_ports(" 1000-2000 , 443 ") == [(1000, 2000), (443, 443)]

    def test_full_range_is_valid(self):
        assert parse_ports("0-65535") == [(0, 65535)]

    def test_integer_input_is_accepted(self):
        assert parse_ports(22) == [(22, 22)]

    @pytest.mark.parametrize("spec", ["70000", "65536", "5-1", "1-70000", "1,70000"])
    def test_out_of_range_or_reversed_rejected(self, spec):
        with pytest.raises(RuleError):
            parse_ports(spec)

    @pytest.mark.parametrize("spec", ["abc", "80-", "1-2-3", "-1"])
    def test_non_numeric_rejected_with_rule_error(self, spec):
        with pytest.raises(RuleError):
            parse_ports(spec)


# ---------------------------------------------------------------- parse_net
class TestParseNet:
    @pytest.mark.parametrize("spec", [None, "", "any", "*", "0.0.0.0/0"])
    def test_any_means_no_restriction(self, spec):
        assert parse_net(spec) is None

    def test_single_ip_becomes_slash_32(self):
        assert parse_net("10.0.0.5") == ipaddress.ip_network("10.0.0.5/32")

    def test_cidr(self):
        assert parse_net("192.168.0.0/16") == ipaddress.ip_network("192.168.0.0/16")

    def test_host_bits_are_masked(self):
        assert parse_net("10.0.0.7/24") == ipaddress.ip_network("10.0.0.0/24")

    @pytest.mark.parametrize("spec", ["not-an-ip", "10.0.0.256", "10.0.0.0/33"])
    def test_invalid_rejected(self, spec):
        with pytest.raises(RuleError):
            parse_net(spec)


# ---------------------------------------------------------------- Rule validation
class TestRuleValidation:
    def test_defaults_are_valid(self):
        r = Rule()
        assert (r.action, r.direction, r.protocol, r.enabled) == ("DENY", "ANY", "ANY", True)

    def test_values_are_normalised_to_upper_case(self):
        r = Rule(action="allow", direction="in", protocol="tcp")
        assert (r.action, r.direction, r.protocol) == ("ALLOW", "IN", "TCP")

    def test_bad_action(self):
        with pytest.raises(RuleError):
            Rule(action="PERMIT")

    def test_bad_direction(self):
        with pytest.raises(RuleError):
            Rule(direction="SIDEWAYS")

    def test_bad_protocol(self):
        with pytest.raises(RuleError):
            Rule(protocol="GRE")

    def test_bad_source_cidr(self):
        with pytest.raises(RuleError):
            Rule(src="10.0.0.256")

    def test_bad_port(self):
        with pytest.raises(RuleError):
            Rule(protocol="TCP", dst_port="70000")

    def test_icmp_with_ports_rejected(self):
        with pytest.raises(RuleError, match="ICMP"):
            Rule(protocol="ICMP", dst_port="80")

    def test_icmp_with_src_port_rejected(self):
        with pytest.raises(RuleError, match="ICMP"):
            Rule(protocol="ICMP", src_port="1024-65535")

    def test_icmp_without_ports_is_fine(self):
        Rule(protocol="ICMP", src="10.0.0.0/8")

    def test_each_rule_gets_a_unique_id(self):
        assert Rule().id != Rule().id


# ---------------------------------------------------------------- Rule matching
class TestRuleMatching:
    def test_direction_in_only_matches_inbound(self):
        r = Rule(action="DENY", direction="IN")
        assert r.matches(pkt(direction=IN))
        assert not r.matches(pkt(direction=OUT))

    def test_direction_any_matches_both(self):
        r = Rule(action="DENY", direction="ANY")
        assert r.matches(pkt(direction=IN)) and r.matches(pkt(direction=OUT))

    def test_protocol_mismatch(self):
        r = Rule(action="DENY", protocol="TCP")
        assert not r.matches(pkt(proto="UDP", sport=1, dport=2))

    def test_protocol_any_matches_icmp(self):
        assert Rule(action="DENY", protocol="ANY").matches(pkt(proto="ICMP"))

    def test_source_cidr(self):
        r = Rule(action="DENY", src="192.168.0.0/16")
        assert r.matches(pkt(src="192.168.5.5"))
        assert not r.matches(pkt(src="10.0.0.1"))

    def test_destination_single_ip(self):
        r = Rule(action="DENY", dst="10.0.0.5")
        assert r.matches(pkt(dst="10.0.0.5"))
        assert not r.matches(pkt(dst="10.0.0.6"))

    def test_source_port_range(self):
        r = Rule(action="DENY", src_port="1024-65535")
        assert r.matches(pkt(sport=50000))
        assert not r.matches(pkt(sport=80))

    def test_destination_port_list(self):
        r = Rule(action="DENY", protocol="TCP", dst_port="80,443")
        assert r.matches(pkt(dport=443))
        assert r.matches(pkt(dport=80))
        assert not r.matches(pkt(dport=8080))

    def test_port_range_boundaries_are_inclusive(self):
        r = Rule(action="DENY", protocol="TCP", dst_port="1000-2000")
        assert r.matches(pkt(dport=1000))
        assert r.matches(pkt(dport=2000))
        assert not r.matches(pkt(dport=999))
        assert not r.matches(pkt(dport=2001))

    def test_port_rule_does_not_match_icmp(self):
        # ICMP packets carry no ports, so a port-restricted rule must not match them.
        r = Rule(action="DENY", protocol="ANY", dst_port="80")
        assert not r.matches(pkt(proto="ICMP"))

    def test_any_port_rule_matches_icmp(self):
        assert Rule(action="DENY", protocol="ANY").matches(pkt(proto="ICMP"))

    def test_all_fields_must_match(self):
        r = Rule(action="DENY", direction="IN", protocol="TCP", src="192.168.0.0/16",
                 dst="10.0.0.5", dst_port="22")
        assert r.matches(pkt(src="192.168.1.2", dst="10.0.0.5", dport=22, direction=IN))
        assert not r.matches(pkt(src="192.168.1.2", dst="10.0.0.5", dport=22, direction=OUT))
        assert not r.matches(pkt(src="8.8.8.8", dst="10.0.0.5", dport=22, direction=IN))

    def test_disabled_rule_never_matches(self):
        r = Rule(action="DENY", enabled=False)
        assert not r.matches(pkt())

    def test_describe_includes_description(self):
        r = Rule(action="DENY", protocol="TCP", dst_port="23", description="Block Telnet")
        assert "Block Telnet" in r.describe()
        assert "23" in r.describe()


# ---------------------------------------------------------------- RuleSet behaviour
class TestRuleSetOrdering:
    def test_first_match_wins_allow_above_deny(self):
        allow = Rule(action="ALLOW", protocol="TCP", dst_port="22", src="192.168.0.0/16", id="allow")
        deny = Rule(action="DENY", protocol="TCP", dst_port="22", id="deny")
        rs = RuleSet([allow, deny])
        action, rule = rs.evaluate(pkt(src="192.168.1.2", dport=22))
        assert (action, rule.id) == ("ALLOW", "allow")

    def test_first_match_wins_deny_above_allow(self):
        allow = Rule(action="ALLOW", protocol="TCP", dst_port="22", src="192.168.0.0/16", id="allow")
        deny = Rule(action="DENY", protocol="TCP", dst_port="22", id="deny")
        rs = RuleSet([deny, allow])
        action, rule = rs.evaluate(pkt(src="192.168.1.2", dport=22))
        assert (action, rule.id) == ("DENY", "deny")

    def test_later_rules_are_not_consulted_after_a_match(self):
        first = Rule(action="ALLOW", id="first")
        second = Rule(action="DENY", id="second")
        rs = RuleSet([first, second])
        assert rs.evaluate(pkt())[1].id == "first"
        assert second.hits == 0

    def test_default_allow_when_nothing_matches(self):
        rs = RuleSet([Rule(action="DENY", protocol="UDP")], default_action="ALLOW")
        action, rule = rs.evaluate(pkt(proto="TCP", dport=80))
        assert (action, rule) == ("ALLOW", None)

    def test_default_deny_when_nothing_matches(self):
        rs = RuleSet([Rule(action="ALLOW", protocol="UDP")], default_action="DENY")
        action, rule = rs.evaluate(pkt(proto="TCP", dport=80))
        assert (action, rule) == ("DENY", None)

    def test_empty_ruleset_uses_default(self):
        assert RuleSet(default_action="DENY").evaluate(pkt())[0] == "DENY"

    def test_default_action_validated(self):
        with pytest.raises(RuleError):
            RuleSet(default_action="MAYBE")

    def test_set_default_changes_policy(self):
        rs = RuleSet()
        rs.set_default("deny")
        assert rs.default_action == "DENY"
        assert rs.evaluate(pkt())[0] == "DENY"

    def test_set_default_rejects_bad_value(self):
        with pytest.raises(RuleError):
            RuleSet().set_default("nope")

    def test_disabled_rule_is_skipped_and_next_rule_applies(self):
        rs = RuleSet([Rule(action="DENY", enabled=False, id="off"),
                      Rule(action="ALLOW", id="on")])
        assert rs.evaluate(pkt())[1].id == "on"


class TestRuleSetManagement:
    def test_add_appends_by_default(self):
        rs = RuleSet([Rule(id="a")])
        rs.add(Rule(id="b"))
        assert [r.id for r in rs.rules] == ["a", "b"]

    def test_add_at_position(self):
        rs = RuleSet([Rule(id="a"), Rule(id="b")])
        rs.add(Rule(id="top"), position=0)
        rs.add(Rule(id="mid"), position=2)
        assert [r.id for r in rs.rules] == ["top", "a", "mid", "b"]

    def test_add_past_end_appends(self):
        rs = RuleSet([Rule(id="a")])
        rs.add(Rule(id="z"), position=99)
        assert [r.id for r in rs.rules] == ["a", "z"]

    def test_get_and_missing_id(self):
        rs = RuleSet([Rule(id="a")])
        assert rs.get("a").id == "a"
        with pytest.raises(KeyError):
            rs.get("nope")

    def test_remove_returns_rule_and_removes_it(self):
        rs = RuleSet([Rule(id="a"), Rule(id="b")])
        removed = rs.remove("a")
        assert removed.id == "a"
        assert [r.id for r in rs.rules] == ["b"]

    def test_remove_unknown_raises(self):
        with pytest.raises(KeyError):
            RuleSet().remove("ghost")

    def test_move_to_top(self):
        rs = RuleSet([Rule(id="a"), Rule(id="b"), Rule(id="c")])
        rs.move("c", 0)
        assert [r.id for r in rs.rules] == ["c", "a", "b"]

    def test_move_position_past_end_is_clamped(self):
        rs = RuleSet([Rule(id="a"), Rule(id="b")])
        rs.move("a", 50)
        assert [r.id for r in rs.rules] == ["b", "a"]

    def test_moving_a_rule_changes_the_verdict(self):
        allow = Rule(action="ALLOW", protocol="TCP", dst_port="23", id="allow")
        deny = Rule(action="DENY", protocol="TCP", dst_port="23", id="deny")
        rs = RuleSet([allow, deny])
        assert rs.evaluate(pkt(dport=23))[0] == "ALLOW"
        rs.move("deny", 0)
        assert rs.evaluate(pkt(dport=23))[0] == "DENY"

    def test_update_changes_action(self):
        rs = RuleSet([Rule(action="DENY", id="x")])
        rs.update("x", action="allow")
        assert rs.get("x").action == "ALLOW"
        assert rs.evaluate(pkt())[0] == "ALLOW"

    def test_update_ignores_id_and_hits(self):
        rs = RuleSet([Rule(id="x")])
        rs.update("x", id="renamed", hits=999)
        assert rs.get("x").hits == 0
        assert rs.rules[0].id == "x"

    def test_update_invalid_value_rolls_back_and_raises(self):
        rs = RuleSet([Rule(action="DENY", protocol="TCP", dst_port="23", id="x")])
        with pytest.raises(RuleError):
            rs.update("x", dst_port="70000")
        r = rs.get("x")
        assert r.dst_port == "23"
        # The old, still-valid port must keep matching after the rollback.
        assert r.matches(pkt(dport=23))
        assert not r.matches(pkt(dport=24))

    def test_update_non_numeric_port_rolls_back(self):
        rs = RuleSet([Rule(protocol="TCP", dst_port="23", id="x")])
        with pytest.raises(RuleError):
            rs.update("x", dst_port="abc")
        assert rs.get("x").dst_port == "23"

    def test_update_invalid_protocol_change_rolls_back(self):
        # Switching a port rule to ICMP is invalid; the rule must keep its TCP protocol.
        rs = RuleSet([Rule(protocol="TCP", dst_port="80", id="x")])
        with pytest.raises(RuleError):
            rs.update("x", protocol="ICMP")
        assert rs.get("x").protocol == "TCP"
        assert rs.get("x").matches(pkt(dport=80))

    def test_update_unknown_rule_raises(self):
        with pytest.raises(KeyError):
            RuleSet().update("ghost", action="ALLOW")


class TestHitCounters:
    def test_matching_rule_hit_increments(self):
        r = Rule(action="DENY", protocol="TCP", dst_port="23", id="telnet")
        rs = RuleSet([r])
        rs.evaluate(pkt(dport=23))
        rs.evaluate(pkt(dport=23))
        rs.evaluate(pkt(dport=80))
        assert r.hits == 2

    def test_reset_hits(self):
        r = Rule(action="DENY", id="x")
        rs = RuleSet([r])
        rs.evaluate(pkt())
        rs.reset_hits()
        assert r.hits == 0


class TestPersistence:
    def test_save_and_load_round_trip(self, tmp_path):
        path = tmp_path / "rules.json"
        rs = RuleSet([
            Rule(action="DENY", protocol="TCP", dst_port="23", description="Telnet", id="t"),
            Rule(action="ALLOW", direction="IN", protocol="TCP", src="192.168.0.0/16",
                 dst_port="22", id="ssh", enabled=False),
        ], default_action="DENY")
        rs.save(path)

        loaded = RuleSet.load(path)
        assert loaded.default_action == "DENY"
        assert [r.id for r in loaded.rules] == ["t", "ssh"]
        assert loaded.get("ssh").enabled is False
        assert loaded.get("t").description == "Telnet"
        assert loaded.to_dict() == rs.to_dict()

    def test_loaded_rules_still_evaluate(self, tmp_path):
        path = tmp_path / "rules.json"
        RuleSet([Rule(action="DENY", protocol="TCP", dst_port="23", id="t")]).save(path)
        loaded = RuleSet.load(path)
        assert loaded.evaluate(pkt(dport=23))[0] == "DENY"

    def test_autosave_on_change(self, tmp_path):
        path = tmp_path / "auto.json"
        rs = RuleSet(path=str(path))
        rs.add(Rule(action="DENY", dst_port="23", protocol="TCP", id="t"))
        assert path.exists()
        assert [r.id for r in RuleSet.load(path).rules] == ["t"]

    def test_autosave_on_default_change(self, tmp_path):
        path = tmp_path / "auto.json"
        rs = RuleSet(path=str(path))
        rs.set_default("DENY")
        assert RuleSet.load(path).default_action == "DENY"

    def test_save_without_any_path_raises(self):
        with pytest.raises(RuleError):
            RuleSet().save()

    def test_save_to_explicit_path(self, tmp_path):
        target = tmp_path / "explicit.json"
        RuleSet([Rule(id="e")]).save(target)
        assert RuleSet.load(target).rules[0].id == "e"

    def test_json_file_is_valid_and_readable(self, tmp_path):
        import json
        path = tmp_path / "r.json"
        RuleSet([Rule(id="a")]).save(path)
        data = json.loads(path.read_text())
        assert data["default_action"] == "ALLOW"
        assert data["rules"][0]["id"] == "a"


@pytest.fixture(scope="module")
def repo_rules():
    return RuleSet.load(REPO_ROOT / "rules.json")


class TestRepoRulesJson:
    @pytest.fixture
    def rs(self, repo_rules):
        return repo_rules

    def test_file_loads(self, rs):
        assert len(rs.rules) == 6
        assert rs.default_action == "ALLOW"

    def test_telnet_blocked(self, rs):
        assert rs.evaluate(pkt(src="8.8.8.8", dst="10.0.0.5", dport=23, direction=IN))[1].id == "telnet"
        assert rs.evaluate(pkt(src="10.0.0.5", dst="8.8.8.8", dport=23, direction=OUT))[0] == "DENY"

    def test_ssh_from_lan_allowed(self, rs):
        action, rule = rs.evaluate(pkt(src="192.168.1.20", dst="10.0.0.5", dport=22, direction=IN))
        assert (action, rule.id) == ("ALLOW", "ssh-lan")

    def test_ssh_from_internet_blocked(self, rs):
        action, rule = rs.evaluate(pkt(src="8.8.8.8", dst="10.0.0.5", dport=22, direction=IN))
        assert (action, rule.id) == ("DENY", "ssh-other")

    @pytest.mark.parametrize("port", [135, 139, 445])
    def test_smb_inbound_blocked(self, rs, port):
        assert rs.evaluate(pkt(src="8.8.8.8", dst="10.0.0.5", dport=port, direction=IN))[0] == "DENY"

    def test_smb_port_just_outside_range_not_blocked_by_smb_rule(self, rs):
        assert rs.evaluate(pkt(src="8.8.8.8", dst="10.0.0.5", dport=446, direction=IN))[0] == "ALLOW"

    def test_blacklisted_attacker_blocked(self, rs):
        action, rule = rs.evaluate(pkt(src="203.0.113.66", dst="10.0.0.5", dport=80, direction=IN))
        assert (action, rule.id) == ("DENY", "blocked-host")

    def test_http_allowed(self, rs):
        assert rs.evaluate(pkt(src="8.8.8.8", dst="10.0.0.5", dport=80, direction=IN))[0] == "ALLOW"

    def test_disabled_ping_rule_does_not_fire(self, rs):
        icmp = parse_ipv4(build_ipv4("8.8.8.8", "10.0.0.5", "ICMP", icmp_type=8), IN)
        action, rule = rs.evaluate(icmp)
        assert (action, rule) == ("ALLOW", None)
