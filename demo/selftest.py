"""Check that MiniFW really blocks traffic on this Windows laptop.

Run in a terminal opened with "Run as administrator":   python demo/selftest.py
It opens two local test servers, blocks one with a real WinDivert rule, checks that
only that one stops answering, and then removes the firewall again.
"""
import socket
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from minifw import Firewall, RuleSet  # noqa: E402
from minifw.backends.windivert import BackendError, WinDivertBackend  # noqa: E402
from minifw.rules import Rule  # noqa: E402


def serve():
    s = socket.create_server(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                conn, _ = s.accept()
            except OSError:
                return
            with conn:
                conn.sendall(b"hello")

    threading.Thread(target=loop, daemon=True).start()
    return s, s.getsockname()[1]


def reachable(port) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as c:
            c.settimeout(2)
            return c.recv(5) == b"hello"
    except OSError:
        return False


def main() -> int:
    ok = True

    def check(name, passed):
        nonlocal ok
        ok = ok and passed
        print(("PASS  " if passed else "FAIL  ") + name)

    (s1, open_port), (s2, blocked_port) = serve(), serve()
    check("both servers answer without the firewall", reachable(open_port) and reachable(blocked_port))
    fw = Firewall(RuleSet())
    backend = WinDivertBackend(fw)
    try:
        backend.start()
    except BackendError as e:
        print(f"FAIL  firewall did not start: {e}")
        return 1
    try:
        check("firewall on, no rules: server answers", reachable(blocked_port))
        rule = fw.ruleset.add(Rule(action="DENY", protocol="TCP", dst_port=str(blocked_port)))
        check("DENY rule added: server is blocked", not reachable(blocked_port))
        check("the other server still answers", reachable(open_port))
        fw.ruleset.remove(rule.id)
        check("rule removed: server answers again", reachable(blocked_port))
        check("packets were really inspected", fw.stats["denied"] > 0 and backend.errors == 0)
    finally:
        backend.stop()
        fw.close()
    check("firewall off: server answers", reachable(blocked_port))
    s1.close()
    s2.close()
    print("\nALL PASSED: real blocking works on this laptop." if ok else "\nSomething failed, see above.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
