#!/usr/bin/env python3
"""MiniFW demo: the "protected" services the students attack and reach.

Starts, on one host (default 127.0.0.1):

    TCP 2222  fake SSH     sends an SSH banner, then echoes what it receives
    TCP 2323  fake Telnet  sends a login banner, then echoes
    TCP 4445  fake SMB     sends an SMB-style banner, then echoes
    TCP 8000  HTTP         answers any GET with "Hello from protected server"
    UDP 5353  UDP echo     returns every datagram it receives

Every incoming connection or datagram is printed with a timestamp.
Press Ctrl+C to stop everything.

Standard library only. Works on Windows and Linux.

    python demo/servers.py
    python demo/servers.py --host 0.0.0.0     (reachable from other machines)
"""
import argparse
import datetime
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SSH_PORT = 2222
TELNET_PORT = 2323
SMB_PORT = 4445
HTTP_PORT = 8000
UDP_PORT = 5353

HTTP_BODY = (b"<html><head><title>Protected server</title></head>"
             b"<body><h1>Hello from protected server</h1></body></html>\n")

_print_lock = threading.Lock()


def log(tag: str, message: str) -> None:
    stamp = datetime.datetime.now().strftime("%H:%M:%S")
    with _print_lock:
        print(f"{stamp}  [{tag:<11}] {message}", flush=True)


# ------------------------------------------------------------------ TCP banner/echo
def make_banner_handler(tag: str, banner: bytes):
    class BannerHandler(socketserver.BaseRequestHandler):
        def handle(self):
            peer = "%s:%d" % self.client_address[:2]
            log(tag, f"connection from {peer}")
            sock = self.request
            sock.settimeout(30)
            try:
                sock.sendall(banner)
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    log(tag, f"{peer} sent {len(data)} bytes: {data[:40]!r}")
                    sock.sendall(data)
            except OSError:
                pass  # client went away (normal for a port check)
            log(tag, f"connection from {peer} closed")

    return BannerHandler


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # SO_REUSEADDR lets us restart quickly on Linux. Windows would allow two
    # processes to share the port, so leave it off there.
    allow_reuse_address = sys.platform != "win32"


# ------------------------------------------------------------------ HTTP
class HelloHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(HTTP_BODY)))
        self.end_headers()
        self.wfile.write(HTTP_BODY)

    def log_message(self, fmt, *args):  # replace the default stderr logging
        log("HTTP", f"{self.address_string()} {fmt % args}")


# ------------------------------------------------------------------ UDP echo
class UDPEchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        peer = "%s:%d" % self.client_address[:2]
        log("UDP-ECHO", f"datagram from {peer}: {len(data)} bytes {data[:40]!r}")
        sock.sendto(data, self.client_address)


class ThreadedUDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True


# ------------------------------------------------------------------ main
def build_servers(host: str):
    """Return a list of (label, description, server). Raises OSError if a port is busy."""
    specs = [
        ("SSH", f"fake SSH      TCP {SSH_PORT}",
         ReusableTCPServer((host, SSH_PORT),
                           make_banner_handler("FAKE-SSH", b"SSH-2.0-MiniFW_FakeSSH\r\n"))),
        ("TELNET", f"fake Telnet  TCP {TELNET_PORT}",
         ReusableTCPServer((host, TELNET_PORT),
                           make_banner_handler("FAKE-TELNET",
                                               b"Welcome to FakeTelnet (MiniFW demo)\r\nlogin: "))),
        ("SMB", f"fake SMB      TCP {SMB_PORT}",
         ReusableTCPServer((host, SMB_PORT),
                           make_banner_handler("FAKE-SMB", b"FakeSMB 1.0 (MiniFW demo)\r\n"))),
        ("HTTP", f"HTTP         TCP {HTTP_PORT}",
         ThreadingHTTPServer((host, HTTP_PORT), HelloHandler)),
        ("UDP-ECHO", f"UDP echo     UDP {UDP_PORT}",
         ThreadedUDPServer((host, UDP_PORT), UDPEchoHandler)),
    ]
    return specs


def main() -> int:
    parser = argparse.ArgumentParser(description="Start the MiniFW demo services.")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (default 127.0.0.1)")
    args = parser.parse_args()

    try:
        specs = build_servers(args.host)
    except OSError as exc:
        print(f"ERROR: could not bind a demo port on {args.host}: {exc}")
        print("Another program (or an earlier copy of this script) may be using it.")
        return 1

    print("MiniFW demo servers")
    print("-" * 46)
    for _label, desc, srv in specs:
        print(f"  {desc}   listening on {args.host}:{srv.server_address[1]}")
    print("-" * 46)
    print("Every connection will be printed below. Press Ctrl+C to stop.\n", flush=True)

    threads = []
    for _label, _desc, srv in specs:
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        threads.append(t)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping demo servers...", flush=True)
    finally:
        for _label, _desc, srv in specs:
            srv.shutdown()
            srv.server_close()
        print("All demo servers stopped.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
