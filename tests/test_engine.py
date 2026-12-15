"""Tests for minifw.engine: verdicts, stateful replies, port-scan alerts, events and logging.

A fake clock replaces the engine's time source so window and timeout behaviour is
deterministic and the tests never sleep.
"""
import json

import pytest

from minifw import engine
from minifw.engine import Firewall
from minifw.packet import IN, OUT, build_ipv4, parse_ipv4
from minifw.rules import Rule, RuleSet

LAN = "192.168.1.10"
DNS = "8.8.8.8"
WEB = "93.184.216.34"
HOST = "10.0.0.5"
ATTACKER = "203.0.113.5"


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


def pkt(src, dst, proto="TCP", sport=40000, dport=80, flags="S", direction=OUT):
    if proto == "ICMP":
        raw = build_ipv4(src, dst, "ICMP", icmp_type=8 if direction == OUT else 0)
    else:
        raw = build_ipv4(src, dst, proto, sport, dport, tcp_flags=flags)
    return parse_ipv4(raw, direction)


def make_fw(rules=(), default="ALLOW", **kw):
    return Firewall(RuleSet(list(rules), default_action=default), **kw)


def deny_inbound(proto):
    return Rule(action="DENY", direction="IN", protocol=proto, id=f"deny-in-{proto.lower()}")


# ---------------------------------------------------------------- basic verdicts
class TestVerdicts:
    def test_default_policy_allow_reason(self):
        d = make_fw().inspect(pkt(LAN, WEB))
        assert d.action == "ALLOW"
        assert d.reason == "default policy (ALLOW)"
        assert d.rule_id is None
        assert d.allowed is True

    def test_default_policy_deny_reason(self):
        d = make_fw(default="DENY", stateful=False).inspect(pkt(LAN, WEB))
        assert d.action == "DENY" and d.allowed is False
        assert d.reason == "default policy (DENY)"

    def test_matching_rule_reason_names_rule_and_description(self):
        r = Rule(action="DENY", protocol="TCP", dst_port="23", description="Block Telnet", id="telnet")
        d = make_fw([r]).inspect(pkt(LAN, HOST, dport=23, direction=IN))
        assert d.action == "DENY"
        assert d.rule_id == "telnet"
        assert d.reason == "rule telnet (Block Telnet)"

    def test_rule_without_description_uses_describe(self):
        r = Rule(action="DENY", protocol="TCP", dst_port="23", id="t")
        d = make_fw([r]).inspect(pkt(LAN, HOST, dport=23, direction=IN))
        assert d.reason.startswith("rule t (DENY")

    def test_decision_carries_packet_and_timestamp(self, clock):
        p = pkt(LAN, WEB)
        d = make_fw().inspect(p)
        assert d.packet is p
        assert d.ts == clock.t

    def test_decision_event_shape(self):
        d = make_fw().inspect(pkt(LAN, WEB, dport=443))
        e = d.to_event()
        assert e["type"] == "packet"
        assert e["action"] == "ALLOW"
        assert e["dst_port"] == 443
        assert "summary" in e and "TCP" in e["summary"]

    def test_rule_hits_are_counted_by_inspection(self):
        r = Rule(action="DENY", protocol="TCP", dst_port="23", id="t")
        fw = make_fw([r])
        fw.inspect(pkt(LAN, HOST, dport=23, direction=IN))
        fw.inspect(pkt(LAN, HOST, dport=23, direction=IN))
        assert r.hits == 2


# ---------------------------------------------------------------- statistics
class TestStats:
    def test_counts_allowed_and_denied(self):
        fw = make_fw([Rule(action="DENY", protocol="TCP", dst_port="23", id="t")], stateful=False)
        fw.inspect(pkt(LAN, WEB, dport=80))
        fw.inspect(pkt(LAN, HOST, dport=23, direction=IN))
        fw.inspect(pkt(LAN, HOST, dport=23, direction=IN))
        assert fw.stats["total"] == 3
        assert fw.stats["allowed"] == 1
        assert fw.stats["denied"] == 2

    def test_bytes_are_summed(self):
        fw = make_fw(stateful=False)
        p = pkt(LAN, WEB)
        fw.inspect(p)
        fw.inspect(p)
        assert fw.stats["bytes"] == 2 * p.length

    def test_by_protocol_breakdown(self):
        fw = make_fw([deny_inbound("UDP")], stateful=False)
        fw.inspect(pkt(LAN, WEB, "TCP"))
        fw.inspect(pkt(LAN, WEB, "UDP", dport=53))
        fw.inspect(pkt(WEB, HOST, "UDP", sport=53, dport=5000, direction=IN))
        assert fw.by_protocol["TCP"]["allowed"] == 1
        assert fw.by_protocol["UDP"]["allowed"] == 1
        assert fw.by_protocol["UDP"]["denied"] == 1

    def test_top_blocked_source_and_port(self):
        fw = make_fw([Rule(action="DENY", protocol="TCP", dst_port="23", id="t")], stateful=False)
        for _ in range(3):
            fw.inspect(pkt(ATTACKER, HOST, dport=23, direction=IN))
        fw.inspect(pkt(LAN, HOST, dport=23, direction=IN))
        assert fw.top_blocked_src.most_common(1) == [(ATTACKER, 3)]
        assert fw.top_blocked_port[23] == 4

    def test_allowed_traffic_is_not_in_top_blocked(self):
        fw = make_fw(stateful=False)
        fw.inspect(pkt(LAN, WEB))
        assert len(fw.top_blocked_src) == 0


# ---------------------------------------------------------------- stateful replies
class TestStatefulReplies:
    def test_udp_dns_reply_allowed_even_when_inbound_udp_denied(self):
        fw = make_fw([deny_inbound("UDP")], stateful=True)
        out = fw.inspect(pkt(LAN, DNS, "UDP", sport=50000, dport=53, direction=OUT))
        assert out.action == "ALLOW"
        reply = fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50000, direction=IN))
        assert reply.action == "ALLOW"
        assert reply.reason == "established connection"
        assert reply.rule_id is None

    def test_udp_reply_denied_without_prior_outbound(self):
        fw = make_fw([deny_inbound("UDP")], stateful=True)
        d = fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50000, direction=IN))
        assert d.action == "DENY"
        assert d.rule_id == "deny-in-udp"

    def test_udp_reply_from_different_port_not_matched(self):
        fw = make_fw([deny_inbound("UDP")], stateful=True)
        fw.inspect(pkt(LAN, DNS, "UDP", sport=50000, dport=53, direction=OUT))
        # Same host, but the reply goes to a different source port: not our connection.
        d = fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50001, direction=IN))
        assert d.action == "DENY"

    def test_tcp_syn_ack_allowed_when_inbound_tcp_denied(self):
        fw = make_fw([deny_inbound("TCP")], stateful=True)
        syn = fw.inspect(pkt(LAN, WEB, "TCP", sport=40000, dport=443, flags="S", direction=OUT))
        assert syn.action == "ALLOW"
        synack = fw.inspect(pkt(WEB, LAN, "TCP", sport=443, dport=40000, flags="SA", direction=IN))
        assert synack.action == "ALLOW"
        assert synack.reason == "established connection"

    def test_tcp_data_and_ack_follow_established_flow(self):
        fw = make_fw([deny_inbound("TCP")], stateful=True)
        fw.inspect(pkt(LAN, WEB, "TCP", sport=40000, dport=443, flags="S", direction=OUT))
        fw.inspect(pkt(WEB, LAN, "TCP", sport=443, dport=40000, flags="SA", direction=IN))
        d = fw.inspect(pkt(WEB, LAN, "TCP", sport=443, dport=40000, flags="PA", direction=IN))
        assert d.reason == "established connection"

    def test_unsolicited_inbound_syn_still_denied(self):
        fw = make_fw([deny_inbound("TCP")], stateful=True)
        d = fw.inspect(pkt(WEB, LAN, "TCP", sport=5555, dport=22, flags="S", direction=IN))
        assert d.action == "DENY"

    def test_icmp_reply_allowed_after_echo_request(self):
        fw = make_fw([deny_inbound("ICMP")], stateful=True)
        out = fw.inspect(pkt(LAN, DNS, "ICMP", direction=OUT))
        assert out.action == "ALLOW"
        reply = fw.inspect(pkt(DNS, LAN, "ICMP", direction=IN))
        assert reply.action == "ALLOW"
        assert reply.reason == "established connection"

    def test_icmp_reply_denied_without_echo_request(self):
        fw = make_fw([deny_inbound("ICMP")], stateful=True)
        assert fw.inspect(pkt(DNS, LAN, "ICMP", direction=IN)).action == "DENY"

    def test_stateless_mode_does_not_allow_replies(self):
        fw = make_fw([deny_inbound("UDP")], stateful=False)
        fw.inspect(pkt(LAN, DNS, "UDP", sport=50000, dport=53, direction=OUT))
        reply = fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50000, direction=IN))
        assert reply.action == "DENY"
        assert reply.reason != "established connection"

    def test_stateless_mode_tcp_synack_denied(self):
        fw = make_fw([deny_inbound("TCP")], stateful=False)
        fw.inspect(pkt(LAN, WEB, "TCP", sport=40000, dport=443, flags="S", direction=OUT))
        d = fw.inspect(pkt(WEB, LAN, "TCP", sport=443, dport=40000, flags="SA", direction=IN))
        assert d.action == "DENY"

    def test_denied_outbound_does_not_open_a_pinhole(self):
        deny_out = Rule(action="DENY", direction="OUT", protocol="TCP", dst_port="25", id="no-smtp")
        fw = make_fw([deny_out], default="DENY", stateful=True)
        assert fw.inspect(pkt(LAN, WEB, "TCP", sport=40000, dport=25, flags="S", direction=OUT)).action == "DENY"
        reply = fw.inspect(pkt(WEB, LAN, "TCP", sport=25, dport=40000, flags="SA", direction=IN))
        assert reply.action == "DENY"

    def test_reply_allowed_within_connection_timeout(self, clock):
        fw = make_fw([deny_inbound("UDP")], stateful=True, conn_timeout=120)
        fw.inspect(pkt(LAN, DNS, "UDP", sport=50000, dport=53, direction=OUT))
        clock.advance(119)
        assert fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50000, direction=IN)).action == "ALLOW"

    def test_reply_denied_after_connection_timeout(self, clock):
        fw = make_fw([deny_inbound("UDP")], stateful=True, conn_timeout=120)
        fw.inspect(pkt(LAN, DNS, "UDP", sport=50000, dport=53, direction=OUT))
        clock.advance(121)
        assert fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50000, direction=IN)).action == "DENY"

    def test_traffic_keeps_connection_alive(self, clock):
        fw = make_fw([deny_inbound("UDP")], stateful=True, conn_timeout=120)
        fw.inspect(pkt(LAN, DNS, "UDP", sport=50000, dport=53, direction=OUT))
        clock.advance(100)
        assert fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50000, direction=IN)).action == "ALLOW"
        clock.advance(100)  # 200 s after the query, but only 100 s after the last reply
        assert fw.inspect(pkt(DNS, LAN, "UDP", sport=53, dport=50000, direction=IN)).action == "ALLOW"

    def test_active_connections_in_snapshot(self):
        fw = make_fw(stateful=True)
        fw.inspect(pkt(LAN, DNS, "UDP", sport=50000, dport=53, direction=OUT))
        fw.inspect(pkt(LAN, WEB, "TCP", sport=40000, dport=443, flags="S", direction=OUT))
        assert fw.snapshot()["active_connections"] == 2


# ---------------------------------------------------------------- port scan detection
def syn_scan(fw, ports, src=ATTACKER, flags="S"):
    for port in ports:
        fw.inspect(pkt(src, HOST, "TCP", sport=50000, dport=port, flags=flags, direction=IN))


def scan_alerts(fw):
    return [a for a in fw.alerts if a["kind"] == "PORT_SCAN"]


class TestPortScan:
    def test_no_alert_below_threshold(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, range(1, 10))  # 9 distinct ports
        assert scan_alerts(fw) == []

    def test_alert_at_threshold(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, range(1, 11))  # 10 distinct ports
        alerts = scan_alerts(fw)
        assert len(alerts) == 1
        assert alerts[0]["src_ip"] == ATTACKER

    def test_alert_message_mentions_source_and_count(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, range(1, 11))
        msg = scan_alerts(fw)[0]["message"]
        assert ATTACKER in msg and "10" in msg

    def test_repeated_same_port_is_not_a_scan(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, [80] * 50)
        assert scan_alerts(fw) == []

    def test_syn_ack_replies_are_not_probes(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, range(1, 30), flags="SA")
        assert scan_alerts(fw) == []

    def test_pure_ack_packets_are_not_probes(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, range(1, 30), flags="A")
        assert scan_alerts(fw) == []

    def test_udp_probes_count_towards_a_scan(self, clock):
        fw = make_fw(scan_threshold=10)
        for port in range(1, 11):
            fw.inspect(pkt(ATTACKER, HOST, "UDP", sport=50000, dport=port, direction=IN))
        assert len(scan_alerts(fw)) == 1

    def test_only_one_alert_per_window(self, clock):
        fw = make_fw(scan_threshold=10, scan_window=10.0)
        syn_scan(fw, range(1, 31))  # 30 distinct ports, all inside one window
        assert len(scan_alerts(fw)) == 1

    def test_second_alert_after_window_passes(self, clock):
        fw = make_fw(scan_threshold=10, scan_window=10.0)
        syn_scan(fw, range(1, 11))
        clock.advance(11)
        syn_scan(fw, range(100, 110))
        assert len(scan_alerts(fw)) == 2

    def test_slow_scan_outside_window_does_not_alert(self, clock):
        fw = make_fw(scan_threshold=10, scan_window=10.0)
        for port in range(1, 11):
            fw.inspect(pkt(ATTACKER, HOST, "TCP", sport=50000, dport=port, flags="S", direction=IN))
            clock.advance(2)  # one port every 2 s: never 10 inside a 10 s window
        assert scan_alerts(fw) == []

    def test_scan_detection_is_per_source(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, range(1, 6), src="198.51.100.1")
        syn_scan(fw, range(1, 6), src="198.51.100.2")
        assert scan_alerts(fw) == []

    def test_scan_still_detected_when_probes_are_denied(self, clock):
        fw = make_fw([Rule(action="DENY", direction="IN", protocol="TCP", id="all-in")],
                     stateful=True, scan_threshold=10)
        syn_scan(fw, range(1, 11))
        assert len(scan_alerts(fw)) == 1
        assert fw.stats["denied"] == 10

    def test_alert_lists_probed_ports(self, clock):
        fw = make_fw(scan_threshold=3)
        syn_scan(fw, [21, 22, 23])
        assert scan_alerts(fw)[0]["ports"] == [21, 22, 23]


# ---------------------------------------------------------------- events & subscribers
class TestEvents:
    def test_subscriber_receives_packet_events(self):
        fw = make_fw()
        got = []
        fw.subscribe(got.append)
        fw.inspect(pkt(LAN, WEB))
        fw.inspect(pkt(LAN, WEB, dport=443))
        packets = [e for e in got if e["type"] == "packet"]
        assert len(packets) == 2
        assert packets[1]["dst_port"] == 443

    def test_subscriber_receives_alert_events(self, clock):
        fw = make_fw(scan_threshold=10)
        got = []
        fw.subscribe(got.append)
        syn_scan(fw, range(1, 11))
        alerts = [e for e in got if e["type"] == "alert"]
        assert len(alerts) == 1
        assert alerts[0]["kind"] == "PORT_SCAN"

    def test_note_is_delivered_as_info(self):
        fw = make_fw()
        got = []
        fw.subscribe(got.append)
        fw.note("backend started", backend="sim")
        assert got[-1]["type"] == "info"
        assert got[-1]["backend"] == "sim"

    def test_unsubscribe_stops_delivery(self):
        fw = make_fw()
        got = []
        fw.subscribe(got.append)
        fw.unsubscribe(got.append)  # a new bound-method object, equal by ==
        fw.inspect(pkt(LAN, WEB))
        assert got == []

    def test_broken_subscriber_does_not_stop_the_firewall(self):
        fw = make_fw()

        def boom(_event):
            raise RuntimeError("dashboard crashed")

        fw.subscribe(boom)
        d = fw.inspect(pkt(LAN, WEB))
        assert d.action == "ALLOW"
        assert fw.stats["total"] == 1

    def test_recent_returns_latest_packet_events(self):
        fw = make_fw()
        for port in range(1, 6):
            fw.inspect(pkt(LAN, WEB, dport=port))
        recent = fw.recent(3)
        assert [e["dst_port"] for e in recent] == [3, 4, 5]
        assert all(e["type"] == "packet" for e in recent)

    def test_recent_history_is_bounded(self):
        fw = make_fw(history=5)
        for port in range(1, 21):
            fw.inspect(pkt(LAN, WEB, dport=port))
        assert len(fw.events) == 5
        assert fw.recent(100)[0]["dst_port"] == 16

    def test_alerts_are_not_in_packet_history(self, clock):
        fw = make_fw(scan_threshold=10)
        syn_scan(fw, range(1, 11))
        assert all(e["type"] == "packet" for e in fw.recent(100))


# ---------------------------------------------------------------- JSON-lines log
class TestLogFile:
    def test_log_writes_one_json_object_per_event(self, tmp_path):
        log = tmp_path / "fw.log"
        fw = make_fw(log_path=str(log))
        fw.inspect(pkt(LAN, WEB, dport=443))
        fw.inspect(pkt(LAN, HOST, dport=23, direction=IN))
        fw.close()
        lines = log.read_text().splitlines()
        assert len(lines) == 2
        events = [json.loads(line) for line in lines]
        assert all(e["type"] == "packet" for e in events)
        assert events[0]["dst_port"] == 443
        assert events[1]["action"] == "ALLOW"

    def test_log_contains_alerts(self, tmp_path, monkeypatch):
        clock = FakeClock()
        monkeypatch.setattr(engine, "time", clock)
        log = tmp_path / "fw.log"
        fw = make_fw(log_path=str(log), scan_threshold=5)
        syn_scan(fw, range(1, 6))
        fw.close()
        types = [json.loads(line)["type"] for line in log.read_text().splitlines()]
        assert types.count("alert") == 1
        assert types.count("packet") == 5

    def test_log_appends_across_instances(self, tmp_path):
        log = tmp_path / "fw.log"
        fw1 = make_fw(log_path=str(log))
        fw1.inspect(pkt(LAN, WEB))
        fw1.close()
        fw2 = make_fw(log_path=str(log))
        fw2.inspect(pkt(LAN, WEB))
        fw2.close()
        assert len(log.read_text().splitlines()) == 2

    def test_no_log_file_by_default(self, tmp_path):
        fw = make_fw()
        fw.inspect(pkt(LAN, WEB))
        assert fw._log_file is None
        assert list(tmp_path.iterdir()) == []

    def test_close_is_idempotent(self, tmp_path):
        fw = make_fw(log_path=str(tmp_path / "x.log"))
        fw.close()
        fw.close()


# ---------------------------------------------------------------- snapshot
class TestSnapshot:
    EXPECTED_KEYS = {"uptime", "stateful", "stats", "by_protocol", "top_blocked_src",
                     "top_blocked_port", "active_connections", "alerts", "ruleset"}

    def test_snapshot_has_expected_keys(self):
        snap = make_fw().snapshot()
        assert self.EXPECTED_KEYS <= set(snap)

    def test_snapshot_reflects_state(self, clock):
        r = Rule(action="DENY", protocol="TCP", dst_port="23", id="telnet")
        fw = make_fw([r], scan_threshold=5)
        fw.inspect(pkt(LAN, HOST, dport=23, direction=IN))
        syn_scan(fw, range(1, 6))
        snap = fw.snapshot()
        assert snap["stateful"] is True
        assert snap["stats"]["total"] == 6
        assert snap["stats"]["denied"] == 1
        assert snap["by_protocol"]["TCP"]["denied"] == 1
        assert snap["top_blocked_port"][0] == (23, 1)
        assert snap["alerts"][-1]["kind"] == "PORT_SCAN"
        assert snap["ruleset"]["rules"][0]["id"] == "telnet"
        assert snap["ruleset"]["default_action"] == "ALLOW"

    def test_snapshot_is_json_serialisable(self, clock):
        fw = make_fw(scan_threshold=3)
        syn_scan(fw, range(1, 4))
        json.dumps(fw.snapshot())

    def test_uptime_is_non_negative(self):
        assert make_fw().snapshot()["uptime"] >= 0
