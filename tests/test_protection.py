"""Tests for the protection features: host-name rules, protection settings, manual and
automatic bans, the per-source rate limit, whitelisting and housekeeping.

Time is faked (engine.time) so ban expiry and the 1-second rate window are
deterministic. DNS is faked (rules.socket.getaddrinfo) for every name other than
"localhost", which resolves to 127.0.0.1 on the real resolver.
"""
import json
import socket
import threading

import pytest

from minifw import engine, rules
from minifw.engine import Firewall
from minifw.packet import IN, OUT, build_ipv4, parse_ipv4
from minifw.rules import DEFAULT_PROTECTION, Rule, RuleError, RuleSet, is_hostname, validate_protection

LAN = "192.168.1.10"
DNS = "8.8.8.8"
WEB = "93.184.216.34"
HOST = "10.0.0.5"
ATTACKER = "203.0.113.5"
OTHER = "198.51.100.7"


class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = t

    def time(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(engine, "time", c)
    return c


@pytest.fixture
def dns(monkeypatch):
    """Fake resolver: name -> IPv4 string. Unknown names fail like a real DNS miss."""
    table = {}

    def fake_getaddrinfo(host, port, family=0, *args, **kwargs):
        ip = table.get(host)
        if ip is None:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))]

    monkeypatch.setattr(rules.socket, "getaddrinfo", fake_getaddrinfo)
    return table


def tcp(src, dst, flags="S", direction=IN, sport=50000, dport=80):
    return parse_ipv4(build_ipv4(src, dst, "TCP", sport, dport, tcp_flags=flags), direction)


def udp(src, dst, sport, dport, direction):
    return parse_ipv4(build_ipv4(src, dst, "UDP", sport, dport), direction)


def icmp(src, dst, icmp_type, direction):
    return parse_ipv4(build_ipv4(src, dst, "ICMP", icmp_type=icmp_type), direction)


def make_fw(rules_=(), default="ALLOW", protection=None, **kw):
    return Firewall(RuleSet(list(rules_), default_action=default, protection=protection), **kw)


def deny_inbound(proto):
    return Rule(action="DENY", direction="IN", protocol=proto, id=f"deny-in-{proto.lower()}")


def syn_scan(fw, ports, src=ATTACKER, direction=IN, dst=HOST):
    for port in ports:
        fw.inspect(tcp(src, dst, "S", direction, dport=port))


def alerts_of(fw, kind):
    return [a for a in fw.alerts if a["kind"] == kind]


# ---------------------------------------------------------------- is_hostname
@pytest.mark.parametrize("name", ["facebook.com", "localhost", "a.b-c.org"])
def test_is_hostname_accepts_names(name):
    assert is_hostname(name) is True


@pytest.mark.parametrize("spec", ["10.0.0.1", "10.0.0.256", "10.0.0.0/24", "any", "",
                                  "not_valid!", "-bad.com", "single"])
def test_is_hostname_rejects_non_names(spec):
    assert is_hostname(spec) is False


# ---------------------------------------------------------------- host-name rules
class TestHostRules:
    def test_localhost_rule_matches_resolved_address(self):
        r = Rule(action="DENY", dst="localhost", id="lh")
        assert r.matches(tcp(WEB, "127.0.0.1", direction=IN))

    def test_localhost_rule_ignores_other_addresses(self):
        r = Rule(action="DENY", dst="localhost", id="lh")
        assert not r.matches(tcp(WEB, "10.0.0.1", direction=IN))

    def test_to_dict_reports_resolved_ips(self):
        d = Rule(dst="localhost").to_dict()
        assert d["resolved"]["dst"]["name"] == "localhost" and d["resolved"]["dst"]["error"] is None
        assert "127.0.0.1" in d["resolved"]["dst"]["ips"]
        assert "src" not in d["resolved"]

    def test_host_name_in_src_matches_too(self):
        r = Rule(src="localhost", id="lh")
        assert r.matches(tcp("127.0.0.1", HOST, direction=IN))
        assert not r.matches(tcp(WEB, HOST, direction=IN))

    def test_unresolvable_name_creates_rule_that_matches_nothing(self, dns):
        r = Rule(action="DENY", dst="nowhere.invalid", id="nx")       # must not raise
        assert not r.matches(tcp(WEB, "192.0.2.1", direction=IN))
        err = r.to_dict()["resolved"]["dst"]["error"]
        assert err and "could not resolve nowhere.invalid" in err

    def test_refresh_after_dns_recovers_makes_rule_match(self, dns):
        r = Rule(action="DENY", dst="flaky.example", id="fl")
        rs = RuleSet([r])
        assert not r.matches(tcp(WEB, "192.0.2.9", direction=IN))
        dns["flaky.example"] = "192.0.2.9"
        rs.refresh_hosts()
        assert r.matches(tcp(WEB, "192.0.2.9", direction=IN))
        assert r.to_dict()["resolved"]["dst"]["error"] is None

    def test_update_of_unrelated_field_keeps_resolved_host(self):
        r = Rule(action="DENY", dst="localhost", id="lh")
        rs = RuleSet([r])
        before = r._dst
        rs.update("lh", description="block loopback")
        assert r._dst is before
        assert r.matches(tcp(WEB, "127.0.0.1", direction=IN))

    def test_changing_dst_name_re_resolves(self, dns):
        dns["a.example"] = "192.0.2.1"
        dns["b.example"] = "192.0.2.2"
        r = Rule(action="DENY", dst="a.example", id="x")
        rs = RuleSet([r])
        rs.update("x", dst="b.example")
        assert r._dst.name == "b.example"
        assert r._dst.ips == frozenset({"192.0.2.2"})
        assert r.matches(tcp(WEB, "192.0.2.2", direction=IN))
        assert not r.matches(tcp(WEB, "192.0.2.1", direction=IN))

    def test_save_does_not_write_resolved_key(self, tmp_path):
        path = tmp_path / "rules.json"
        RuleSet([Rule(dst="localhost", id="lh")], path=path).save()
        saved = json.loads(path.read_text())
        assert "resolved" not in saved["rules"][0]
        assert saved["rules"][0]["dst"] == "localhost"

    def test_load_round_trip_keeps_host_name_and_matches(self, tmp_path):
        path = tmp_path / "rules.json"
        RuleSet([Rule(action="DENY", dst="localhost", id="lh")], path=path).save()
        loaded = RuleSet.load(path)
        assert loaded.rules[0].dst == "localhost"
        assert loaded.rules[0].matches(tcp(WEB, "127.0.0.1", direction=IN))

    def test_from_dict_ignores_resolved_key(self):
        data = {"rules": [{"action": "DENY", "dst": "localhost", "id": "lh",
                           "resolved": {"dst": {"name": "localhost", "ips": ["127.0.0.1"]}}}]}
        rs = RuleSet.from_dict(data)
        assert rs.rules[0].dst == "localhost"
        assert rs.rules[0].id == "lh"


# ---------------------------------------------------------------- protection settings
class TestProtectionSettings:
    def test_defaults_when_nothing_given(self):
        assert RuleSet().protection == DEFAULT_PROTECTION
        assert validate_protection(None) == DEFAULT_PROTECTION

    def test_unknown_key_rejected(self):
        with pytest.raises(RuleError):
            validate_protection({"auto_bann": True})

    @pytest.mark.parametrize("key, value", [("ban_seconds", 0), ("ban_seconds", 90000),
                                            ("ban_seconds", "abc"), ("rate_limit", -1)])
    def test_out_of_range_or_bad_values_rejected(self, key, value):
        with pytest.raises(RuleError):
            validate_protection({key: value})

    def test_whitelist_comma_string_is_split(self):
        out = validate_protection({"whitelist": "10.0.0.1, 10.0.0.0/24 ,192.0.2.0/24"})
        assert out["whitelist"] == ["10.0.0.1", "10.0.0.0/24", "192.0.2.0/24"]

    def test_invalid_whitelist_entry_rejected(self):
        with pytest.raises(RuleError):
            validate_protection({"whitelist": ["10.0.0.0/33"]})

    def test_set_protection_merges_and_autosaves(self, tmp_path):
        path = tmp_path / "rules.json"
        rs = RuleSet([], path=path)
        rs.set_protection(auto_ban=True)
        rs.set_protection(rate_limit=7)
        assert rs.protection["auto_ban"] is True and rs.protection["rate_limit"] == 7
        saved = json.loads(path.read_text())["protection"]
        assert saved["auto_ban"] is True and saved["rate_limit"] == 7

    def test_protection_included_in_to_dict(self):
        rs = RuleSet([])
        rs.set_protection(ban_seconds=120)
        assert rs.to_dict()["protection"]["ban_seconds"] == 120

    def test_invalid_set_protection_leaves_settings_unchanged(self):
        rs = RuleSet([])
        before = dict(rs.protection)
        with pytest.raises(RuleError):
            rs.set_protection(rate_limit=-5)
        assert rs.protection == before

    def test_load_reads_protection_block(self, tmp_path):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps({"default_action": "ALLOW", "rules": [],
                                    "protection": {"ban_seconds": 120, "rate_limit": 3}}))
        rs = RuleSet.load(path)
        assert rs.protection["ban_seconds"] == 120
        assert rs.protection["rate_limit"] == 3
        assert rs.protection["auto_ban"] is False

    def test_missing_protection_block_gives_defaults(self, tmp_path):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps({"default_action": "DENY", "rules": []}))
        assert RuleSet.load(path).protection == DEFAULT_PROTECTION


# ---------------------------------------------------------------- manual bans
class TestManualBans:
    def test_banned_source_inbound_is_denied(self):
        fw = make_fw()
        fw.ban(ATTACKER)
        d = fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        assert d.action == "DENY"
        assert d.reason.startswith("banned")

    def test_outbound_traffic_to_banned_ip_is_denied(self):
        fw = make_fw()
        fw.ban(WEB)
        d = fw.inspect(tcp(LAN, WEB, direction=OUT))
        assert d.action == "DENY"
        assert d.reason.startswith("banned")

    def test_other_ips_unaffected(self):
        fw = make_fw()
        fw.ban(ATTACKER)
        assert fw.inspect(tcp(OTHER, HOST, direction=IN)).action == "ALLOW"
        assert fw.inspect(tcp(LAN, WEB, direction=OUT)).action == "ALLOW"

    def test_ban_beats_allow_rule(self):
        allow = Rule(action="ALLOW", direction="IN", src=ATTACKER, id="allow-att")
        fw = make_fw([allow], default="DENY")
        assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"
        fw.ban(ATTACKER)
        d = fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        assert d.action == "DENY" and d.reason.startswith("banned")

    def test_ban_beats_established_connection(self):
        fw = make_fw([deny_inbound("UDP")], stateful=True)
        assert fw.inspect(udp(LAN, DNS, 50000, 53, OUT)).action == "ALLOW"
        reply = udp(DNS, LAN, 53, 50000, IN)
        assert fw.inspect(reply).reason == "established connection"
        fw.ban(DNS)
        d = fw.inspect(udp(DNS, LAN, 53, 50000, IN))
        assert d.action == "DENY" and d.reason.startswith("banned")

    def test_unban_restores_traffic(self):
        fw = make_fw()
        fw.ban(ATTACKER)
        assert fw.unban(ATTACKER) is True
        assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"

    def test_unban_unknown_returns_false(self):
        assert make_fw().unban("192.0.2.200") is False

    def test_ban_invalid_ip_raises(self):
        with pytest.raises(RuleError):
            make_fw().ban("not-an-ip")

    def test_ban_expires_with_clock(self, clock):
        fw = make_fw()
        events = []
        fw.subscribe(events.append)
        fw.ban(ATTACKER, seconds=30)
        clock.advance(31)
        assert fw.list_bans() == []
        assert any(e["type"] == "info" and "expired" in e["message"] for e in events)
        assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"

    def test_list_bans_remaining_decreases(self, clock):
        fw = make_fw()
        fw.ban(ATTACKER, seconds=60)
        clock.advance(15)
        (entry,) = fw.list_bans()
        assert entry["remaining"] == pytest.approx(45)

    def test_snapshot_lists_active_bans(self, clock):
        fw = make_fw()
        fw.ban(ATTACKER, seconds=60, reason="testing")
        bans = fw.snapshot()["bans"]
        assert [b["ip"] for b in bans] == [ATTACKER]
        assert bans[0]["reason"] == "testing"
        assert bans[0]["remaining"] == pytest.approx(60)

    def test_ban_length_defaults_to_protection_ban_seconds(self, clock):
        fw = make_fw(protection={"ban_seconds": 120})
        entry = fw.ban(ATTACKER)
        assert entry["until"] - entry["since"] == 120


# ---------------------------------------------------------------- rate limit
class TestRateLimit:
    def test_sixth_new_syn_in_window_is_denied(self, clock):
        fw = make_fw(protection={"rate_limit": 5})
        for _ in range(5):
            assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"
        d = fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        assert d.action == "DENY"
        assert "rate limit" in d.reason

    def test_window_resets_after_one_second(self, clock):
        fw = make_fw(protection={"rate_limit": 2})
        for _ in range(3):
            fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "DENY"
        clock.advance(1.5)
        assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"

    def test_syn_ack_and_pure_ack_are_not_counted(self, clock):
        fw = make_fw(protection={"rate_limit": 2})
        for _ in range(10):
            assert fw.inspect(tcp(ATTACKER, HOST, "SA", IN)).action == "ALLOW"
            assert fw.inspect(tcp(ATTACKER, HOST, "A", IN)).action == "ALLOW"
        assert fw.inspect(tcp(ATTACKER, HOST, "S", IN)).action == "ALLOW"

    def test_outbound_packets_are_not_counted(self, clock):
        fw = make_fw(protection={"rate_limit": 2})
        for port in range(1, 21):
            assert fw.inspect(tcp(LAN, WEB, "S", OUT, dport=port)).action == "ALLOW"
        assert fw.inspect(tcp(ATTACKER, HOST, "S", IN)).action == "ALLOW"

    def test_icmp_echo_requests_are_counted(self, clock):
        fw = make_fw(protection={"rate_limit": 2})
        assert fw.inspect(icmp(ATTACKER, HOST, 8, IN)).action == "ALLOW"
        assert fw.inspect(icmp(ATTACKER, HOST, 8, IN)).action == "ALLOW"
        d = fw.inspect(icmp(ATTACKER, HOST, 8, IN))
        assert d.action == "DENY" and "rate limit" in d.reason

    def test_icmp_echo_replies_are_not_counted(self, clock):
        fw = make_fw(protection={"rate_limit": 1})
        for _ in range(5):
            assert fw.inspect(icmp(ATTACKER, HOST, 0, IN)).action == "ALLOW"

    def test_rate_limit_zero_disables_limiting(self, clock):
        fw = make_fw(protection={"rate_limit": 0})
        for _ in range(50):
            assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"

    def test_whitelisted_single_ip_is_never_limited(self, clock):
        fw = make_fw(protection={"rate_limit": 2, "whitelist": [ATTACKER]})
        for _ in range(20):
            assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"
        assert alerts_of(fw, "FLOOD") == []

    def test_whitelisted_cidr_is_never_limited(self, clock):
        fw = make_fw(protection={"rate_limit": 2, "whitelist": ["203.0.113.0/24"]})
        for _ in range(20):
            assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"

    def test_flood_alert_raised_once_per_ten_seconds(self, clock):
        fw = make_fw(protection={"rate_limit": 2})
        for _ in range(50):                       # all within one instant
            fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        floods = alerts_of(fw, "FLOOD")
        assert len(floods) == 1
        assert floods[0]["src_ip"] == ATTACKER
        assert ATTACKER in floods[0]["message"]
        clock.advance(11)                         # new window and past the 10 s quiet period
        for _ in range(3):
            fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        assert len(alerts_of(fw, "FLOOD")) == 2

    def test_established_udp_replies_are_not_rate_limited(self, clock):
        fw = make_fw([deny_inbound("UDP")], protection={"rate_limit": 2}, stateful=True)
        fw.inspect(udp(LAN, DNS, 50000, 53, OUT))
        for _ in range(3):
            d = fw.inspect(udp(DNS, LAN, 53, 50000, IN))
            assert d.action == "ALLOW", d.reason
            assert d.reason == "established connection"


# ---------------------------------------------------------------- automatic bans
class TestAutoBan:
    def test_port_scan_triggers_alert_then_auto_ban(self, clock):
        fw = make_fw(protection={"auto_ban": True}, scan_threshold=10)
        syn_scan(fw, range(1, 11))
        kinds = [a["kind"] for a in fw.alerts]
        assert kinds == ["PORT_SCAN", "AUTO_BAN"]
        (entry,) = fw.list_bans()
        assert entry["ip"] == ATTACKER
        assert entry["reason"] == "port scan"
        assert entry["auto"] is True
        d = fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        assert d.action == "DENY" and d.reason.startswith("banned")

    def test_auto_ban_off_only_alerts(self, clock):
        fw = make_fw(protection={"auto_ban": False}, scan_threshold=10)
        syn_scan(fw, range(1, 11))
        assert len(alerts_of(fw, "PORT_SCAN")) == 1
        assert fw.list_bans() == []
        assert fw.inspect(tcp(ATTACKER, HOST, direction=IN)).action == "ALLOW"

    def test_outbound_scan_alerts_but_does_not_ban(self, clock):
        fw = make_fw(protection={"auto_ban": True}, scan_threshold=10)
        syn_scan(fw, range(1, 11), src=LAN, direction=OUT, dst=WEB)
        assert len(alerts_of(fw, "PORT_SCAN")) == 1
        assert alerts_of(fw, "PORT_SCAN")[0]["src_ip"] == LAN
        assert fw.list_bans() == []

    def test_whitelisted_scanner_is_not_banned(self, clock):
        fw = make_fw(protection={"auto_ban": True, "whitelist": [ATTACKER]}, scan_threshold=10)
        syn_scan(fw, range(1, 11))
        assert len(alerts_of(fw, "PORT_SCAN")) == 1
        assert alerts_of(fw, "AUTO_BAN") == []
        assert fw.list_bans() == []

    def test_flood_with_auto_ban_bans_with_reason_flood(self, clock):
        fw = make_fw(protection={"auto_ban": True, "rate_limit": 3})
        for _ in range(4):
            fw.inspect(tcp(ATTACKER, HOST, direction=IN))
        (entry,) = fw.list_bans()
        assert entry["reason"] == "flood"
        assert entry["auto"] is True

    def test_auto_ban_length_uses_ban_seconds(self, clock):
        fw = make_fw(protection={"auto_ban": True, "ban_seconds": 120}, scan_threshold=10)
        syn_scan(fw, range(1, 11))
        (entry,) = fw.list_bans()
        assert entry["until"] - entry["since"] == 120

    def test_port_scan_alert_lists_ports_and_precedes_ban(self, clock):
        fw = make_fw(protection={"auto_ban": True}, scan_threshold=10)
        syn_scan(fw, range(1, 11))
        scan = alerts_of(fw, "PORT_SCAN")[0]
        assert scan["ports"] == list(range(1, 11))
        assert fw.alerts[0]["kind"] == "PORT_SCAN"
        assert fw.alerts[1]["kind"] == "AUTO_BAN"


# ---------------------------------------------------------------- maintenance
class TestMaintenance:
    def test_maintain_expires_bans(self, clock):
        fw = make_fw()
        fw.ban(ATTACKER, seconds=30)
        clock.advance(31)
        fw.maintain()
        assert fw.bans == {}

    def test_maintain_refreshes_host_rules(self, clock, monkeypatch):
        fw = make_fw()
        calls = []
        monkeypatch.setattr(fw.ruleset, "refresh_hosts", lambda *a, **k: calls.append(1))
        fw.maintain()
        fw.maintain()
        assert len(calls) == 2

    def test_maintain_drops_old_rate_and_probe_entries(self, clock):
        fw = make_fw(protection={"rate_limit": 5}, scan_threshold=50)
        fw.inspect(tcp(ATTACKER, HOST, direction=IN, dport=22))
        assert ATTACKER in fw._rate and ATTACKER in fw._probes
        clock.advance(61)
        fw.maintain()
        assert ATTACKER not in fw._rate
        assert ATTACKER not in fw._probes

    def test_maintain_keeps_recent_entries(self, clock):
        fw = make_fw(protection={"rate_limit": 5}, scan_threshold=50)
        fw.inspect(tcp(ATTACKER, HOST, direction=IN, dport=22))
        clock.advance(10)
        fw.maintain()
        assert ATTACKER in fw._rate and ATTACKER in fw._probes

    def test_start_maintenance_runs_one_daemon_thread_and_close_stops_it(self):
        fw = make_fw()
        ran = threading.Event()
        fw.maintain = lambda: ran.set()
        fw.start_maintenance(interval=0.05)
        fw.start_maintenance(interval=0.05)
        threads = [t for t in threading.enumerate() if t.name == "minifw-maint"]
        try:
            assert len(threads) == 1
            assert threads[0].daemon is True
            assert ran.wait(2), "maintenance loop never ran"
        finally:
            fw.close()
        threads[0].join(timeout=2)
        assert not threads[0].is_alive()
