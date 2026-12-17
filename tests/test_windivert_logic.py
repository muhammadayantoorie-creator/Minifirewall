"""Exercise the WinDivert backend's packet loop with a fake pydivert driver.

The real driver only exists on Windows; this checks our verdict logic
(allow -> re-inject, deny -> drop, loopback checked OUT then IN).
"""
import sys
import time
import types

import pytest

from minifw import Firewall, RuleSet, build_ipv4
from minifw.backends import windivert as wd


class FakePacket:
    def __init__(self, raw, inbound=False, loopback=False):
        self.raw = memoryview(raw)
        self.is_inbound = inbound
        self.is_loopback = loopback


class FakeWinDivert:
    def __init__(self, packets):
        self.queue = list(packets)
        self.sent = []
        self.is_open = False

    def open(self):
        self.is_open = True

    def recv(self):
        while not self.queue:
            if not self.is_open:
                raise OSError("closed")
            time.sleep(0.01)
        return self.queue.pop(0)

    def send(self, p):
        self.sent.append(p)

    def close(self):
        self.is_open = False


def run_backend(monkeypatch, rules, packets):
    fake = FakeWinDivert(packets)
    mod = types.SimpleNamespace(WinDivert=lambda f: fake,
                                Direction=types.SimpleNamespace(INBOUND=0, OUTBOUND=1))
    monkeypatch.setitem(sys.modules, "pydivert", mod)
    monkeypatch.setattr(wd.sys, "platform", "win32")
    monkeypatch.setattr(wd, "is_admin", lambda: True)
    fw = Firewall(RuleSet.from_dict({"default_action": "ALLOW", "rules": rules}))
    b = wd.WinDivertBackend(fw)
    b.start()
    deadline = time.time() + 2
    while fake.queue and time.time() < deadline:
        time.sleep(0.01)
    time.sleep(0.05)
    b.stop()
    return fw, fake


def test_filter_excludes_only_the_local_dashboard():
    f = wd.build_filter((8080,))
    assert f.startswith("(ip or ipv6) and (tcp or udp or icmp or icmpv6)")
    assert "not loopback" in f and "tcp.DstPort != 8080" in f
    assert "outbound" not in f                   # remote port 8080 is still filtered
    assert "outbound" in wd.build_filter((8080,), remote_dashboard=True)
    assert wd.build_filter(()) == "(ip or ipv6) and (tcp or udp or icmp or icmpv6)"


@pytest.mark.skipif(sys.platform != "win32", reason="needs the real WinDivert library")
@pytest.mark.parametrize("ports, remote", [((), False), ((8080,), False), ((8080,), True)])
def test_filter_is_accepted_by_the_real_windivert(ports, remote):
    pydivert = pytest.importorskip("pydivert")
    ok, pos, msg = pydivert.WinDivert.check_filter(wd.build_filter(ports, remote))
    assert ok, f"{msg} at {pos}"


def test_allow_reinjects_and_deny_drops(monkeypatch):
    rules = [{"action": "DENY", "protocol": "TCP", "dst_port": "23", "id": "telnet"}]
    ok = FakePacket(build_ipv4("10.0.0.2", "10.0.0.1", "TCP", 5000, 80), inbound=True)
    bad = FakePacket(build_ipv4("10.0.0.2", "10.0.0.1", "TCP", 5000, 23), inbound=True)
    fw, fake = run_backend(monkeypatch, rules, [ok, bad])
    assert fake.sent == [ok]
    assert fw.stats["denied"] == 1 and fw.stats["allowed"] == 1


def test_loopback_is_checked_as_inbound_too(monkeypatch):
    # an IN-only rule must still block localhost traffic on Windows
    rules = [{"action": "DENY", "direction": "IN", "protocol": "TCP", "dst_port": "2222", "id": "ssh"}]
    p = FakePacket(build_ipv4("127.0.0.1", "127.0.0.1", "TCP", 50000, 2222), loopback=True)
    fw, fake = run_backend(monkeypatch, rules, [p])
    assert fake.sent == []
    dirs = [e["direction"] for e in fw.recent()]
    assert dirs == ["OUT", "IN"]


def test_garbage_packet_fails_open(monkeypatch):
    junk = FakePacket(b"\x50" + b"\x00" * 39, inbound=True)  # IP version 5: not parseable
    fw, fake = run_backend(monkeypatch, [], [junk])
    assert fake.sent == [junk]
