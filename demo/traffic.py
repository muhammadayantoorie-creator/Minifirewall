#!/usr/bin/env python3
"""MiniFW demo: generate REAL traffic against a host and show what got through.

Each attempt is a genuine network operation (HTTP GET, TCP connect, UDP query,
ICMP ping, port scan). The result is printed as it happens:

    SUCCESS  the service answered
    BLOCKED  the connection was actively refused (RST / refused)
    TIMEOUT  no answer within the timeout (a silent DROP looks like this)
    ERROR    anything else, with the reason

Standard library only. Works on Windows and Linux.

    python demo/traffic.py                       # one round against 127.0.0.1
    python demo/traffic.py --target 10.0.0.5     # another host
    python demo/traffic.py --loop 0 --delay 2    # repeat until Ctrl+C (graph moves)
    python demo/traffic.py --scan                # TCP port scan of 1-1024 + demo ports
    python demo/traffic.py --ping                # also run the OS ping once
    python demo/traffic.py --flood [PORT]        # 300 connections in ~2 s (default port 8000)
"""
import argparse
import datetime
import http.client
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

SSH_PORT = 2222
TELNET_PORT = 2323
SMB_PORT = 4445
HTTP_PORT = 8000
UDP_PORT = 5454

DEMO_TCP_PORTS = {
    SSH_PORT: "fake SSH",
    TELNET_PORT: "fake Telnet",
    SMB_PORT: "fake SMB",
    HTTP_PORT: "HTTP",
}

STATUS_ORDER = ("SUCCESS", "BLOCKED", "TIMEOUT", "ERROR")


@dataclass
class Result:
    name: str
    target: str
    status: str
    latency_ms: float
    detail: str


def classify(exc: BaseException) -> tuple[str, str]:
    """Map a socket exception to a demo status and a short explanation."""
    if isinstance(exc, TimeoutError):  # socket.timeout is an alias since Python 3.10
        return "TIMEOUT", "no answer within timeout (dropped?)"
    if isinstance(exc, ConnectionRefusedError):
        return "BLOCKED", "connection refused (RST from firewall, or nothing listening)"
    if isinstance(exc, ConnectionResetError):
        return "BLOCKED", "connection reset by peer"
    return "ERROR", f"{type(exc).__name__}: {exc}"


def ms_since(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000.0


# ------------------------------------------------------------------ attempts
def http_get(host: str, timeout: float) -> Result:
    target = f"{host}:{HTTP_PORT}"
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection(host, HTTP_PORT, timeout=timeout)
    try:
        conn.request("GET", "/")
        resp = conn.getresponse()
        body = resp.read(400).decode("utf-8", errors="replace")
        if resp.status == 200 and "Hello from protected server" in body:
            return Result("HTTP GET /", target, "SUCCESS", ms_since(t0),
                          "HTTP 200: 'Hello from protected server'")
        return Result("HTTP GET /", target, "ERROR", ms_since(t0),
                      f"unexpected HTTP {resp.status}")
    except OSError as exc:  # TimeoutError, ConnectionRefusedError, RemoteDisconnected...
        status, detail = classify(exc)
        return Result("HTTP GET /", target, status, ms_since(t0), detail)
    finally:
        conn.close()


def tcp_connect(host: str, port: int, label: str, timeout: float) -> Result:
    name = f"TCP {label}"
    target = f"{host}:{port}"
    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        status, detail = classify(exc)
        return Result(name, target, status, ms_since(t0), detail)
    latency = ms_since(t0)
    try:
        sock.settimeout(timeout)
        banner = sock.recv(64).decode("utf-8", errors="replace").strip()
        detail = f"banner: {banner.splitlines()[0]}" if banner else "connected (no banner)"
    except OSError:
        detail = "connected (no banner)"
    finally:
        sock.close()
    return Result(name, target, "SUCCESS", latency, detail)


def udp_query(host: str, timeout: float) -> Result:
    name = "UDP query (echo)"
    target = f"{host}:{UDP_PORT}"
    payload = b"hello from minifw demo"
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(payload, (host, UDP_PORT))
        data, _addr = sock.recvfrom(1024)
        if data == payload:
            return Result(name, target, "SUCCESS", ms_since(t0),
                          f"echo OK ({len(data)} bytes)")
        return Result(name, target, "ERROR", ms_since(t0),
                      f"unexpected reply: {data[:40]!r}")
    except OSError as exc:
        status, detail = classify(exc)
        return Result(name, target, status, ms_since(t0), detail)
    finally:
        sock.close()


def os_ping(host: str) -> Result:
    if sys.platform.startswith("win"):
        cmd = ["ping", "-n", "1", host]
    else:
        cmd = ["ping", "-c", "1", host]
    name = "ICMP echo (ping)"
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return Result(name, host, "TIMEOUT", ms_since(t0), "no reply (ping timed out)")
    except FileNotFoundError:
        return Result(name, host, "ERROR", ms_since(t0), "'ping' command not found")
    latency = ms_since(t0)
    if proc.returncode == 0:
        line = next((ln.strip() for ln in proc.stdout.splitlines() if "time" in ln.lower()),
                    "reply received")
        return Result(name, host, "SUCCESS", latency, line)
    return Result(name, host, "TIMEOUT", latency, "no reply from target")


def round_attempts(host: str, timeout: float) -> list[Result]:
    results = [http_get(host, timeout)]
    for port, label in DEMO_TCP_PORTS.items():
        if port == HTTP_PORT:
            continue
        results.append(tcp_connect(host, port, label, timeout))
    results.append(udp_query(host, timeout))
    return results


# ------------------------------------------------------------------ port scan
def probe_port(host: str, port: int, timeout: float) -> tuple[int, str]:
    """TCP connect scan of one port: 'open', 'closed' (refused) or 'filtered' (no answer)."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return port, "open"
    except ConnectionRefusedError:
        return port, "closed"
    except OSError:
        return port, "filtered"


def port_scan(host: str, timeout: float, workers: int = 200) -> dict[str, list]:
    ports = sorted(set(range(1, 1025)) | set(DEMO_TCP_PORTS))
    buckets: dict[str, list] = {"open": [], "closed": [], "filtered": []}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_port, host, p, timeout) for p in ports]
        for fut in as_completed(futures):
            port, state = fut.result()
            buckets[state].append(port)
    for key in buckets:
        buckets[key].sort()
    return buckets


# ------------------------------------------------------------------ output
def stamp() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")


def print_table(results: list[Result]) -> None:
    header = f"  {'Attempt':<20} {'Target':<22} {'Result':<8} {'Latency':>9}  Detail"
    print(header)
    print("  " + "-" * (len(header) - 2))
    for r in results:
        detail = r.detail if len(r.detail) <= 70 else r.detail[:67] + "..."
        print(f"  {r.name:<20} {r.target:<22} {r.status:<8} {r.latency_ms:>7.1f}ms  {detail}")


def summarise(results: list[Result]) -> str:
    counts = {s: 0 for s in STATUS_ORDER}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    return "  ".join(f"{s}={counts[s]}" for s in STATUS_ORDER if counts.get(s))


def run_scan(host: str, scan_timeout: float) -> None:
    print(f"[{stamp()}] TCP connect scan of {host}: ports 1-1024 + demo ports "
          f"(timeout {scan_timeout}s, 200 threads)")
    t0 = time.perf_counter()
    buckets = port_scan(host, scan_timeout)
    elapsed = time.perf_counter() - t0
    print(f"  open ports     : {buckets['open'] or 'none'}")
    for port in buckets["open"]:
        if port in DEMO_TCP_PORTS:
            print(f"      {port:<6} -> {DEMO_TCP_PORTS[port]}")
    print(f"  closed (refused): {len(buckets['closed'])} ports")
    print(f"  filtered (no answer): {len(buckets['filtered'])} ports")
    print(f"  scan finished in {elapsed:.1f}s")
    print("  If the firewall is running, its dashboard/log should now show a PORT_SCAN alert.\n")


# ------------------------------------------------------------------ flood
def flood_one(host: str, port: int, timeout: float, start_at: float) -> str:
    time.sleep(max(0.0, start_at - time.perf_counter()))
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return "SUCCESS"
    except ConnectionRefusedError:
        return "BLOCKED"
    except OSError:
        return "TIMEOUT"


def run_flood(host: str, port: int, count: int = 300, duration: float = 2.0,
              timeout: float = 0.7) -> None:
    print(f"[{stamp()}] FLOOD: {count} TCP connections to {host}:{port} spread over ~{duration:.0f}s "
          f"(timeout {timeout}s)")
    t0 = time.perf_counter()
    counts = {s: 0 for s in ("SUCCESS", "BLOCKED", "TIMEOUT")}
    with ThreadPoolExecutor(max_workers=150) as pool:
        futures = [pool.submit(flood_one, host, port, timeout, t0 + duration * i / count)
                   for i in range(count)]
        for fut in as_completed(futures):
            counts[fut.result()] += 1
    elapsed = time.perf_counter() - t0
    print(f"  connected (SUCCESS): {counts['SUCCESS']}")
    print(f"  refused   (BLOCKED): {counts['BLOCKED']}")
    print(f"  no answer (TIMEOUT): {counts['TIMEOUT']}   <- dropped by rate limit / ban")
    print(f"  finished in {elapsed:.1f}s")
    if counts["TIMEOUT"] > counts["SUCCESS"]:
        print("  The firewall dropped most of the flood. Check the dashboard: FLOOD alert, and an "
              "AUTO_BAN\n  for this source if auto-ban is on (then everything from it is blocked "
              "until the ban expires).\n")
    else:
        print("  Most connections got through: no rate limit active? (python -m minifw protect "
              "--rate-limit 50)\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate real traffic against a host and report SUCCESS/BLOCKED/TIMEOUT.")
    parser.add_argument("--target", default="127.0.0.1",
                        help="host to test (default 127.0.0.1)")
    parser.add_argument("--timeout", type=float, default=1.5,
                        help="per-attempt timeout in seconds (default 1.5)")
    parser.add_argument("--loop", type=int, default=1,
                        help="number of rounds; 0 = repeat until Ctrl+C (default 1)")
    parser.add_argument("--delay", type=float, default=3.0,
                        help="seconds to wait between rounds (default 3)")
    parser.add_argument("--scan", action="store_true",
                        help="also run a TCP port scan (ports 1-1024 + demo ports)")
    parser.add_argument("--scan-timeout", type=float, default=0.5,
                        help="per-port timeout for --scan (default 0.5)")
    parser.add_argument("--ping", action="store_true",
                        help="run the OS ping command once before the rounds")
    parser.add_argument("--flood", nargs="?", const=HTTP_PORT, type=int, metavar="PORT",
                        help="open ~300 TCP connections in ~2 s to PORT (default 8000): "
                             "triggers rate limit / FLOOD alert / auto-ban")
    args = parser.parse_args()

    host = args.target
    print(f"MiniFW traffic generator  -  target {host}  -  timeout {args.timeout}s")
    print("SUCCESS = answered, BLOCKED = refused, TIMEOUT = no answer (dropped)\n")

    if args.ping:
        print(f"[{stamp()}] OS ping (1 packet)")
        print_table([os_ping(host)])
        print()

    if args.scan:
        run_scan(host, args.scan_timeout)

    if args.flood is not None:
        run_flood(host, args.flood)

    round_no = 0
    try:
        while args.loop == 0 or round_no < args.loop:
            round_no += 1
            total = f"{args.loop}" if args.loop else "inf"
            print(f"[{stamp()}] Round {round_no}/{total}")
            results = round_attempts(host, args.timeout)
            print_table(results)
            print(f"  summary: {summarise(results)}\n", flush=True)
            if all(r.status == "TIMEOUT" for r in results):
                print("  Everything timed out (banned? check the dashboard's Banned IPs panel, "
                      "or `python -m minifw bans`)\n", flush=True)
            if args.loop == 0 or round_no < args.loop:
                time.sleep(args.delay)
    except KeyboardInterrupt:
        print("\nStopped by user.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
