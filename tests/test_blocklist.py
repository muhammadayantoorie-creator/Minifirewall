"""Threat blocklist: parsing, fast matching, the engine check, saving, API, CLI and desktop reset."""
import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from minifw import Firewall, RuleSet, build_ipv4, build_ipv6, parse_packet
from minifw.cli import main as cli_main
from minifw.dashboard import start_dashboard
from minifw.packet import IN, OUT
from minifw.rules import IPSet, Rule, RuleError, parse_blocklist

ROOT = Path(__file__).resolve().parents[1]
HOST, HOST6 = "192.168.1.10", "fd00::10"
BAD, BAD_NET_HOST, GOOD = "203.0.113.66", "198.51.100.7", "8.8.8.8"


def pkt(src, dst, direction, port=80, flags="S"):
    build = build_ipv6 if ":" in src else build_ipv4
    return parse_packet(build(src, dst, "TCP", 40000, port, tcp_flags=flags), direction)


def sample_rules(**kw) -> RuleSet:
    return RuleSet(blocklist=(ROOT / "demo" / "threat_list.txt").read_text(encoding="utf-8"), **kw)


# ---------------------------------------------------------------- parsing
class TestParse:
    def test_reads_published_formats(self):
        text = """# comment line
1.2.3.0/24 ; SBL123
5.6.7.8   # seen scanning
9.9.9.9,
2001:db8::/32

"""
        entries, skipped = parse_blocklist(text)
        assert entries == ["1.2.3.0/24", "5.6.7.8", "9.9.9.9", "2001:db8::/32"]
        assert skipped == []

    def test_skips_junk_and_too_broad_entries(self):
        entries, skipped = parse_blocklist("not-an-ip\n0.0.0.0/0\n10.0.0.0/4\n::/0\n10.0.0.0/8\n")
        assert entries == ["10.0.0.0/8"]
        assert skipped == ["not-an-ip", "0.0.0.0/0", "10.0.0.0/4", "::/0"]

    def test_removes_duplicates_and_normalises(self):
        entries, _ = parse_blocklist(["5.6.7.8", "5.6.7.8/32", "1.2.3.4/24", "1.2.3.0/24"])
        assert entries == ["5.6.7.8", "1.2.3.0/24"]

    def test_size_limit(self, monkeypatch):
        import minifw.rules as rules
        monkeypatch.setattr(rules, "MAX_BLOCKLIST", 3)
        with pytest.raises(RuleError, match="too long"):
            parse_blocklist(["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"])


class TestIPSet:
    def test_ips_and_networks_both_versions(self):
        s = IPSet(["203.0.113.66", "198.51.100.0/24", "2001:db8:bad::/48"])
        assert BAD in s and "198.51.100.200" in s and "2001:db8:bad::1" in s
        assert "203.0.113.67" not in s and "198.51.101.1" not in s and "2001:db8:bae::1" not in s
        assert GOOD not in s and "not an ip" not in s and len(s) == 3

    def test_empty_set_matches_nothing(self):
        assert GOOD not in IPSet() and len(IPSet()) == 0

    def test_large_list_is_fast(self):
        import time
        s = IPSet([f"10.{i >> 8}.{i & 255}.0/24" for i in range(50_000)])
        t = time.perf_counter()
        for i in range(10_000):
            assert ("10.1.2.3" in s) and ("11.0.0.1" not in s)
        assert time.perf_counter() - t < 1.0          # a few µs per lookup, not a list scan


# ---------------------------------------------------------------- engine
class TestEngine:
    def test_inbound_from_listed_ip_is_dropped(self):
        fw = Firewall(sample_rules())
        d = fw.inspect(pkt(BAD_NET_HOST, HOST, IN))
        assert d.action == "DENY" and "blocklisted 198.51.100.7" in d.reason

    def test_outbound_to_listed_ip_is_dropped(self):
        """Malware calling home: our own host connecting out to a listed server."""
        fw = Firewall(sample_rules())
        d = fw.inspect(pkt(HOST, BAD, OUT, 443))
        assert d.action == "DENY" and "threat list" in d.reason

    def test_ipv6_range(self):
        fw = Firewall(sample_rules())
        assert fw.inspect(pkt("2001:db8:bad::5", HOST6, IN)).action == "DENY"
        assert fw.inspect(pkt("2001:db8:900d::5", HOST6, IN)).action == "ALLOW"

    def test_other_traffic_is_untouched(self):
        fw = Firewall(sample_rules())
        assert fw.inspect(pkt(GOOD, HOST, IN)).action == "ALLOW"
        assert fw.inspect(pkt(HOST, GOOD, OUT)).action == "ALLOW"

    def test_blocklist_beats_an_allow_rule(self):
        rs = sample_rules()
        rs.add(Rule(action="ALLOW", src=BAD_NET_HOST, id="allow-it"))
        assert Firewall(rs).inspect(pkt(BAD_NET_HOST, HOST, IN)).action == "DENY"

    def test_whitelist_beats_blocklist(self):
        rs = sample_rules(protection={"whitelist": [BAD_NET_HOST]})
        fw = Firewall(rs)
        assert fw.inspect(pkt(BAD_NET_HOST, HOST, IN)).action == "ALLOW"
        assert fw.inspect(pkt("198.51.100.8", HOST, IN)).action == "DENY"

    def test_established_connection_cut_when_server_is_listed_later(self):
        rs = RuleSet()
        fw = Firewall(rs)
        assert fw.inspect(pkt(HOST, BAD, OUT, 443)).allowed
        assert fw.inspect(pkt(BAD, HOST, IN, 40000, flags="SA")).allowed
        rs.set_blocklist([BAD])
        assert fw.inspect(pkt(BAD, HOST, IN, 40000, flags="A")).action == "DENY"


# ---------------------------------------------------------------- persistence
def test_saved_and_loaded_with_rules_file(tmp_path):
    path = tmp_path / "rules.json"
    rs = RuleSet(path=path)
    rs.save()
    res = rs.set_blocklist("203.0.113.66\n198.51.100.0/24 ; demo\nrubbish\n")
    assert res == {"size": 2, "skipped": ["rubbish"], "skipped_count": 1}
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["blocklist"] == ["203.0.113.66", "198.51.100.0/24"]
    again = RuleSet.load(path)
    assert again.blocked("198.51.100.9") and not again.blocked(GOOD)
    assert again.to_dict()["blocklist_size"] == 2
    assert "blocklist" not in again.to_dict()          # the dashboard state stays small
    rs.set_blocklist([])
    assert "blocklist" not in json.loads(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- dashboard API
@pytest.fixture
def dash():
    fw = Firewall(RuleSet())
    t = start_dashboard(fw, "127.0.0.1", 0)
    yield fw, t.server.server_address[1]
    t.server.shutdown()
    t.server.server_close()


def api(port, method, path, body=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Origin": f"http://127.0.0.1:{port}"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


def test_api_load_show_check_clear(dash):
    fw, port = dash
    text = (ROOT / "demo" / "threat_list.txt").read_text(encoding="utf-8")
    assert api(port, "POST", "/api/blocklist", {"text": text})["size"] == 5
    assert api(port, "GET", "/api/state")["ruleset"]["blocklist_size"] == 5
    assert "203.0.113.66" in api(port, "GET", "/api/blocklist")["entries"]
    r = api(port, "POST", "/api/check", {"protocol": "TCP", "direction": "IN", "src_ip": BAD_NET_HOST,
                                         "dst_ip": HOST, "src_port": 40000, "dst_port": 80})
    assert r["action"] == "DENY" and r["blocklisted"] == BAD_NET_HOST
    assert fw.inspect(pkt(BAD_NET_HOST, HOST, IN)).action == "DENY"
    assert api(port, "DELETE", "/api/blocklist")["size"] == 0
    assert fw.inspect(pkt(BAD_NET_HOST, HOST, IN)).action == "ALLOW"


def test_api_accepts_big_lists(dash):
    _, port = dash
    text = "\n".join(f"10.{i >> 8 & 255}.{i & 255}.0/24 ; entry {i}" for i in range(20_000))
    assert len(text) > 65536
    assert api(port, "POST", "/api/blocklist", {"text": text})["size"] == 20_000


def test_api_rejects_wrong_type(dash):
    _, port = dash
    with pytest.raises(urllib.error.HTTPError) as e:
        api(port, "POST", "/api/blocklist", {"text": 42})
    assert e.value.code == 400


def test_page_has_blocklist_card(dash):
    _, port = dash
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as r:
        page = r.read().decode()
    assert 'id="blf"' in page and "Threat blocklist" in page


# ---------------------------------------------------------------- CLI
def test_cli_load_show_check_clear(tmp_path, capsys):
    rules = tmp_path / "rules.json"
    RuleSet(path=rules).save()
    lst = ROOT / "demo" / "threat_list.txt"
    assert cli_main(["--no-color", "blocklist", "load", str(lst), "--rules", str(rules)]) == 0
    assert cli_main(["--no-color", "blocklist", "show", "--rules", str(rules)]) == 0
    assert "5 entries" in capsys.readouterr().out
    assert cli_main(["--no-color", "check", "--rules", str(rules), "--proto", "TCP", "--src", HOST,
                     "--dst", BAD, "--dst-port", "443", "--dir", "OUT"]) == 0
    out = capsys.readouterr().out
    assert "threat blocklist" in out and "DENY" in out
    assert cli_main(["--no-color", "blocklist", "clear", "--rules", str(rules)]) == 0
    assert RuleSet.load(rules).blocklist == []


def test_cli_missing_file(tmp_path, capsys):
    rules = tmp_path / "rules.json"
    RuleSet(path=rules).save()
    assert cli_main(["blocklist", "load", str(tmp_path / "nope.txt"), "--rules", str(rules)]) == 1


def test_running_firewall_reloads_blocklist(tmp_path):
    import threading
    from minifw.cli import watch_rules_file
    path = tmp_path / "rules.json"
    rs = RuleSet(path=path)
    rs.save()
    fw, stop = Firewall(rs), threading.Event()
    t = threading.Thread(target=watch_rules_file, args=(rs, path, stop, fw), daemon=True)
    t.start()
    try:
        import time
        time.sleep(0.3)
        other = RuleSet.load(path)
        other.set_blocklist([BAD])                    # as `minifw blocklist load` would do
        deadline = time.time() + 5
        while time.time() < deadline and not rs.blocked(BAD):
            time.sleep(0.1)
        assert rs.blocked(BAD)
    finally:
        stop.set()
        t.join(3)


# ---------------------------------------------------------------- desktop app
def test_desktop_reset_clears_blocklist():
    from minifw.desktop import DesktopApp
    app = DesktopApp(simulate=True)
    try:
        app.fw.ruleset.set_blocklist([BAD_NET_HOST], save=False)
        rows = app.run_demo("traffic")["rows"]
        assert not any(r["ok"] for r in rows)       # every demo service is now unreachable
        assert all("blocklisted" in r["why"] for r in rows)
        app.run_demo("reset")
        assert app.fw.ruleset.blocklist == []
        assert app.run_demo("traffic")["rows"][0]["ok"]
    finally:
        app.close()
