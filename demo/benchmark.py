"""How fast is MiniFW? Measures packets per second on this computer.

    python demo/benchmark.py                 # 200 000 packets per test
    python demo/benchmark.py --packets 50000

No network and no Administrator rights are needed: packets are built in memory and
given to the same code the real backends call (parse_packet, then Firewall.inspect).
The time WinDivert or NFQUEUE needs to hand a packet to Python is not included.

Tests:
  parse only       raw bytes -> Packet (IPv4 and IPv6 header parsing)
  demo rules       parse + full check with demo/demo_rules.json, stateful on
  100 rules        parse + full check, 100 rules that never match (worst case:
                   every packet walks the whole list before the default policy)
"""
import argparse
import json
import platform
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from minifw import Firewall, RuleSet  # noqa: E402
from minifw.packet import IN, OUT, build_ipv4, build_ipv6, parse_packet  # noqa: E402
from minifw.rules import Rule  # noqa: E402

HOST4, HOST6 = "192.168.1.10", "fd00::10"
SERVICES = [("TCP", 443), ("TCP", 80), ("UDP", 53), ("TCP", 22)]


def traffic(count: int, seed: int = 1) -> list[tuple[bytes, str]]:
    """A realistic mix: our host opens connections, servers answer, data flows.

    About 1 packet in 10 is IPv6. Each flow is: SYN out, SYN-ACK in, then data both ways.
    """
    rnd = random.Random(seed)
    out: list[tuple[bytes, str]] = []
    while len(out) < count:
        v6 = rnd.random() < 0.1
        proto, port = rnd.choice(SERVICES)
        sport = rnd.randint(49152, 65535)
        if v6:
            host, server, build = HOST6, f"2001:db8::{rnd.randint(1, 0xffff):x}", build_ipv6
        else:
            host, server, build = HOST4, f"10.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}", build_ipv4
        if proto == "TCP":
            out.append((build(host, server, "TCP", sport, port, tcp_flags="S"), OUT))
            out.append((build(server, host, "TCP", port, sport, tcp_flags="SA"), IN))
            for i in range(6):
                if i % 2:
                    out.append((build(server, host, "TCP", port, sport, b"x" * 512, tcp_flags="PA"), IN))
                else:
                    out.append((build(host, server, "TCP", sport, port, b"x" * 64, tcp_flags="PA"), OUT))
        else:
            out.append((build(host, server, "UDP", sport, port, b"q" * 32), OUT))
            out.append((build(server, host, "UDP", port, sport, b"a" * 96), IN))
    return out[:count]


def demo_rules() -> RuleSet:
    data = json.loads((ROOT / "demo" / "demo_rules.json").read_text(encoding="utf-8-sig"))
    data["protection"] = {**data.get("protection", {}), "rate_limit": 0, "auto_ban": False}
    return RuleSet.from_dict(data)


def hundred_rules() -> RuleSet:
    # DENY rules for ports nothing in the traffic uses, so no packet matches any of them.
    rules = [Rule(action="DENY", protocol="TCP" if i % 2 else "UDP", dst_port=str(20000 + i),
                  description=f"unused {i}") for i in range(100)]
    return RuleSet(rules, "ALLOW")


def run(packets, ruleset=None) -> float:
    """Packets per second for one pass over the list."""
    fw = Firewall(ruleset) if ruleset is not None else None
    t0 = time.perf_counter()
    if fw is None:
        for raw, d in packets:
            parse_packet(raw, d)
    else:
        inspect = fw.inspect
        for raw, d in packets:
            inspect(parse_packet(raw, d))
    elapsed = time.perf_counter() - t0
    if fw is not None:
        fw.close()
    return len(packets) / elapsed


def measure(packets, make_ruleset, repeats: int) -> float:
    """Median of several passes, each with a fresh firewall."""
    return statistics.median(run(packets, make_ruleset() if make_ruleset else None)
                             for _ in range(repeats))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--packets", type=int, default=200_000)
    ap.add_argument("--repeats", type=int, default=3)
    a = ap.parse_args(argv)
    packets = traffic(a.packets)
    print(f"MiniFW benchmark: {len(packets):,} packets per test, median of {a.repeats} runs")
    print(f"Python {platform.python_version()} on {platform.system()} {platform.release()}, "
          f"{platform.processor() or platform.machine()}\n")
    print(f"{'Test':<14}{'packets/s':>12}{'us/packet':>12}{'Mbit/s*':>10}")
    avg_bytes = statistics.mean(len(r) for r, _ in packets)
    results = {}
    for name, make in (("parse only", None), ("demo rules", demo_rules), ("100 rules", hundred_rules)):
        pps = measure(packets, make, a.repeats)
        results[name] = pps
        print(f"{name:<14}{pps:>12,.0f}{1e6 / pps:>12.1f}{pps * avg_bytes * 8 / 1e6:>10.0f}")
    print(f"\n* Mbit/s for this traffic mix (average packet {avg_bytes:.0f} bytes).")
    print("  Full-size 1500-byte packets give more Mbit/s at the same packets/s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
