"""Performance bugs found with demo/benchmark.py, and tests for their fixes.

1. With more than 5000 tracked connections, every packet swept the whole table.
2. The connection table had no upper limit.
3. Port-scan detection rebuilt the set of recent ports on every connection attempt,
   so one busy source made each of its packets slower than the last.
"""
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from minifw import Firewall, RuleSet, build_ipv4, parse_ipv4
from minifw import engine
from minifw.engine import _ProbeLog
from minifw.packet import IN, OUT

ROOT = Path(__file__).resolve().parents[1]
HOST = "192.168.1.10"


class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = t

    def time(self) -> float:
        return self.t


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(engine, "time", c)
    return c


def flow(i: int):
    """A new outbound connection to a different server for each i."""
    dst = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
    return parse_ipv4(build_ipv4(HOST, dst, "TCP", 40000, 443, tcp_flags="S"), OUT)


def test_big_table_is_swept_once_a_second_not_per_packet(clock, monkeypatch):
    fw = Firewall(RuleSet())
    sweeps = []
    real = fw._expire
    monkeypatch.setattr(fw, "_expire", lambda now: (sweeps.append(now), real(now)))
    for i in range(7000):
        fw.inspect(flow(i))
    assert len(fw._conns) == 7000
    assert len(sweeps) == 1                  # same second: one sweep, not ~2000
    clock.t += 1.5
    fw.inspect(flow(7000))
    assert len(sweeps) == 2


def test_connection_table_has_a_hard_cap(clock):
    fw = Firewall(RuleSet(), max_conns=1000)
    for i in range(6000):
        fw.inspect(flow(i))
    clock.t += 1.5                            # next sweep is allowed; nothing has timed out
    fw.inspect(flow(6000))
    assert len(fw._conns) <= 1000
    assert fw.stats["conns_evicted"] > 0
    # The newest connections are kept, the least recently seen are forgotten.
    assert fw._conn_key(flow(6000)) in fw._conns


def test_expired_connections_are_still_removed(clock):
    fw = Firewall(RuleSet(), conn_timeout=60)
    for i in range(6000):
        fw.inspect(flow(i))
    clock.t += 61
    fw.inspect(flow(6000))
    assert len(fw._conns) == 1


def test_probe_log_counts_distinct_ports_and_forgets_old_ones():
    q = _ProbeLog()
    assert q.add(0.0, 22, 10) == 1
    assert q.add(1.0, 22, 10) == 1
    assert q.add(2.0, 23, 10) == 2
    assert q.add(11.5, 80, 10) == 2           # the two port-22 attempts are now too old
    assert dict(q.ports) == {23: 1, 80: 1}


def test_probe_log_is_bounded():
    q = _ProbeLog()
    for i in range(_ProbeLog.MAX + 500):
        q.add(0.0, i % 7, 10)
    assert len(q) == _ProbeLog.MAX
    assert sum(q.ports.values()) == _ProbeLog.MAX


def test_busy_source_still_triggers_scan_alert(clock):
    """Many repeat attempts on one port first, then a real scan: still detected."""
    fw = Firewall(RuleSet(), scan_threshold=10)
    attacker = "203.0.113.5"
    for i in range(3000):
        fw.inspect(parse_ipv4(build_ipv4(attacker, HOST, "TCP", 1000 + i % 20000, 80,
                                         tcp_flags="S"), IN))
    assert not any(a["kind"] == "PORT_SCAN" for a in fw.alerts)
    for port in range(1, 11):
        fw.inspect(parse_ipv4(build_ipv4(attacker, HOST, "TCP", 5555, port, tcp_flags="S"), IN))
    assert any(a["kind"] == "PORT_SCAN" for a in fw.alerts)


def test_event_dict_matches_dataclass_fields():
    p = flow(1)
    expected = asdict(p)
    expected.pop("meta")
    assert p.to_dict() == expected


def test_benchmark_script_runs():
    out = subprocess.run([sys.executable, str(ROOT / "demo" / "benchmark.py"), "--packets", "3000",
                          "--repeats", "1"], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    assert "demo rules" in out.stdout and "100 rules" in out.stdout
