"""Bugs found in review; each test failed before its fix."""
import json
import struct
import urllib.error
import urllib.request

import pytest

from minifw import Firewall, RuleSet, build_ipv4, parse_ipv4
from minifw.dashboard import start_dashboard
from minifw.packet import IN, OUT
from minifw.rules import Rule

CLIENT, SERVER = "10.0.0.2", "10.0.0.1"


def send(fw, src, dst, sport, dport, flags, direction, proto="TCP"):
    return fw.inspect(parse_ipv4(build_ipv4(src, dst, proto, sport, dport, tcp_flags=flags), direction))


def open_connection(fw):
    assert send(fw, CLIENT, SERVER, 5000, 8000, "S", IN).allowed
    assert send(fw, SERVER, CLIENT, 8000, 5000, "SA", OUT).allowed
    assert send(fw, CLIENT, SERVER, 5000, 8000, "A", IN).allowed


def test_new_deny_rule_cuts_an_open_connection():
    fw = Firewall(RuleSet())
    open_connection(fw)
    fw.ruleset.add(Rule(action="DENY", direction="IN", src=CLIENT, id="cut"))
    assert send(fw, CLIENT, SERVER, 5000, 8000, "PA", IN).rule_id == "cut"
    send(fw, SERVER, CLIENT, 8000, 5000, "PA", OUT)         # a late answer must not reopen it
    assert not send(fw, CLIENT, SERVER, 5000, 8000, "PA", IN).allowed


def test_connection_older_than_the_firewall_does_not_bypass_deny():
    fw = Firewall(RuleSet([Rule(action="DENY", protocol="TCP", dst_port="8000", id="web")]))
    send(fw, SERVER, CLIENT, 8000, 5000, "PA", OUT)         # first packet we ever see
    assert send(fw, CLIENT, SERVER, 5000, 8000, "PA", IN).rule_id == "web"


def test_one_connection_is_counted_once():
    fw = Firewall(RuleSet())
    open_connection(fw)
    assert fw.snapshot()["active_connections"] == 1


def test_answered_udp_conversation_is_not_a_flood():
    fw = Firewall(RuleSet(protection={"rate_limit": 2}))
    assert send(fw, CLIENT, SERVER, 5000, 53, "", IN, "UDP").allowed
    assert send(fw, SERVER, CLIENT, 53, 5000, "", OUT, "UDP").allowed
    assert all(send(fw, CLIENT, SERVER, 5000, 53, "", IN, "UDP").allowed for _ in range(10))


def test_later_fragment_has_no_ports():
    raw = bytearray(build_ipv4(CLIENT, SERVER, "UDP", 4444, 23, b"x" * 20))
    assert parse_ipv4(bytes(raw)).dst_port == 23
    raw[6:8] = struct.pack("!H", 185)                       # fragment offset 185 * 8 bytes
    p = parse_ipv4(bytes(raw))
    assert (p.src_port, p.dst_port) == (None, None)


@pytest.mark.parametrize("headers, status", [
    ({"Origin": "http://evil.example"}, 403),               # cross-site request
    ({"Host": "evil.example"}, 403),                        # DNS rebinding
    ({}, 200),                                              # our own CLI
    ({"Origin": "self"}, 200),                              # the dashboard page
])
def test_other_websites_cannot_control_the_firewall(headers, status):
    fw = Firewall(RuleSet(default_action="DENY"))
    t = start_dashboard(fw, "127.0.0.1", 0)
    try:
        if headers.get("Origin") == "self":
            headers = {"Origin": t.url.rstrip("/")}
        req = urllib.request.Request(t.url + "api/default", data=json.dumps({"action": "ALLOW"}).encode(),
                                     method="POST", headers=headers)
        try:
            got = urllib.request.urlopen(req, timeout=5).status
        except urllib.error.HTTPError as e:
            got = e.code
        assert got == status
        assert fw.ruleset.default_action == ("ALLOW" if status == 200 else "DENY")
    finally:
        t.server.shutdown()
        t.server.server_close()


def test_second_dashboard_cannot_take_the_same_port():
    first = start_dashboard(Firewall(RuleSet()), "127.0.0.1", 0)
    try:
        with pytest.raises(OSError):
            start_dashboard(Firewall(RuleSet()), "127.0.0.1", first.server.server_address[1])
    finally:
        first.server.shutdown()
        first.server.server_close()
