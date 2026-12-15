"""User-space firewall gateway: asyncio TCP/UDP port forwarders.

Works on any OS without admin rights. Clients connect to the gateway's
listening port; every new TCP connection (treated like a SYN) and every UDP
datagram is turned into a Packet and checked by the Firewall engine.
DENY -> the connection is closed immediately / the datagram is dropped.
ALLOW -> bytes are piped both ways to the real target.

Forward spec: ``listen_port:target_host:target_port[/udp]``  (TCP by default),
e.g. ``8081:127.0.0.1:9001`` or ``5353:8.8.8.8:53/udp``.
"""
from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass

from ..packet import Packet, IN
from .base import Backend

UDP_IDLE = 60.0


class BackendError(RuntimeError):
    pass


@dataclass
class Forward:
    listen_port: int
    target_host: str
    target_port: int
    proto: str = "TCP"

    def __str__(self):
        return f"{self.listen_port}:{self.target_host}:{self.target_port}/{self.proto.lower()}"


def parse_forward(spec: str) -> Forward:
    s = spec.strip()
    proto = "TCP"
    if "/" in s:
        s, p = s.rsplit("/", 1)
        proto = p.upper()
        if proto not in ("TCP", "UDP"):
            raise ValueError(f"bad protocol in forward '{spec}' (use /tcp or /udp)")
    parts = s.split(":")
    if len(parts) != 3:
        raise ValueError(f"bad forward '{spec}': expected listen_port:target_host:target_port[/udp]")
    try:
        lp, tp = int(parts[0]), int(parts[2])
    except ValueError:
        raise ValueError(f"bad port in forward '{spec}'") from None
    if not (0 < lp < 65536 and 0 < tp < 65536) or not parts[1]:
        raise ValueError(f"bad forward '{spec}'")
    return Forward(lp, parts[1], tp, proto)


class _UdpListener(asyncio.DatagramProtocol):
    def __init__(self, gw, fwd):
        self.gw, self.fwd = gw, fwd
        self.transport = None
        self.sessions = {}      # client addr -> (transport to target, last_seen)

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        gw = self.gw
        local_ip = self.transport.get_extra_info("sockname")[0]
        if local_ip == "0.0.0.0":
            local_ip = gw.local_ip_for(addr[0])
        pkt = Packet(src_ip=addr[0], dst_ip=local_ip, protocol="UDP", length=28 + len(data),
                     src_port=addr[1], dst_port=self.fwd.listen_port, direction=IN,
                     payload_len=len(data))
        if not gw.fw.inspect(pkt).allowed:
            gw.counters["denied"] += 1
            return
        gw.counters["allowed"] += 1
        gw.add_bytes(len(data), "in")
        asyncio.ensure_future(self._forward(data, addr))

    async def _forward(self, data, addr):
        sess = self.sessions.get(addr)
        try:
            if sess is None:
                loop = asyncio.get_running_loop()
                listener = self

                class Back(asyncio.DatagramProtocol):
                    def datagram_received(self, d, _a):
                        listener.gw.add_bytes(len(d), "out")
                        listener.transport.sendto(d, addr)
                        if addr in listener.sessions:
                            listener.sessions[addr][1] = time.time()

                tr, _ = await loop.create_datagram_endpoint(
                    Back, remote_addr=(self.fwd.target_host, self.fwd.target_port))
                sess = self.sessions[addr] = [tr, time.time()]
            sess[1] = time.time()
            sess[0].sendto(data)
        except Exception as e:
            self.gw.fw.note(f"gateway UDP forward error to {self.fwd}: {e!r}")

    def reap(self):
        now = time.time()
        for addr, (tr, last) in list(self.sessions.items()):
            if now - last > UDP_IDLE:
                tr.close()
                del self.sessions[addr]

    def close(self):
        for tr, _ in self.sessions.values():
            tr.close()
        self.sessions.clear()
        if self.transport:
            self.transport.close()


class GatewayBackend(Backend):
    name = "gateway"

    def __init__(self, fw, forwards, bind_host="0.0.0.0"):
        super().__init__(fw)
        self.forwards = [f if isinstance(f, Forward) else parse_forward(f) for f in forwards]
        if not self.forwards:
            raise BackendError("gateway needs at least one --forward listen:host:port")
        self.bind_host = bind_host
        self.counters = {"allowed": 0, "denied": 0, "bytes_in": 0, "bytes_out": 0, "active": 0}
        self._ready = threading.Event()
        self._error = None
        self._loop = None
        self._servers = []
        self._udp = []

    # ------------------------------------------------------------ helpers
    def add_bytes(self, n, way):
        self.counters["bytes_in" if way == "in" else "bytes_out"] += n
        self.fw.stats["forwarded_bytes"] += n

    @staticmethod
    def local_ip_for(peer_ip):
        """Our own address as seen by `peer_ip` (for wildcard-bound UDP sockets)."""
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((peer_ip, 9))
            return s.getsockname()[0]
        except OSError:
            return "0.0.0.0"
        finally:
            s.close()

    # ------------------------------------------------------------ TCP
    async def _pipe(self, reader, writer, way):
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                self.add_bytes(len(data), way)
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _handle_tcp(self, fwd, creader, cwriter):
        peer = cwriter.get_extra_info("peername")
        local = cwriter.get_extra_info("sockname")
        pkt = Packet(src_ip=peer[0], dst_ip=local[0], protocol="TCP", length=40,
                     src_port=peer[1], dst_port=fwd.listen_port, tcp_flags="S", direction=IN)
        if not self.fw.inspect(pkt).allowed:
            self.counters["denied"] += 1
            cwriter.transport.abort()          # immediate close (RST)
            return
        self.counters["allowed"] += 1
        try:
            treader, twriter = await asyncio.wait_for(
                asyncio.open_connection(fwd.target_host, fwd.target_port), 10)
        except Exception as e:
            self.fw.note(f"gateway: cannot reach target {fwd.target_host}:{fwd.target_port} ({e!r})")
            cwriter.transport.abort()
            return
        self.counters["active"] += 1
        try:
            await asyncio.gather(self._pipe(creader, twriter, "in"),
                                 self._pipe(treader, cwriter, "out"))
        finally:
            self.counters["active"] -= 1
            for w in (cwriter, twriter):
                try:
                    w.close()
                except Exception:
                    pass

    # ------------------------------------------------------------ lifecycle
    async def _main(self):
        self._loop = asyncio.get_running_loop()
        self._aio_stop = asyncio.Event()
        try:
            for fwd in self.forwards:
                if fwd.proto == "TCP":
                    async def h(r, w, fwd=fwd):
                        await self._handle_tcp(fwd, r, w)
                    srv = await asyncio.start_server(h, self.bind_host, fwd.listen_port)
                    self._servers.append(srv)
                else:
                    tr, proto = await self._loop.create_datagram_endpoint(
                        lambda fwd=fwd: _UdpListener(self, fwd),
                        local_addr=(self.bind_host, fwd.listen_port))
                    self._udp.append(proto)
        except OSError as e:
            self._error = BackendError(f"cannot listen on port: {e}")
            self._ready.set()
            return
        self._ready.set()
        self.fw.note("gateway active: " + ", ".join(str(f) for f in self.forwards))
        while not self._aio_stop.is_set():
            try:
                await asyncio.wait_for(self._aio_stop.wait(), 5)
            except asyncio.TimeoutError:
                for u in self._udp:
                    u.reap()
        for srv in self._servers:
            srv.close()
        for u in self._udp:
            u.close()

    def _run(self):
        try:
            asyncio.run(self._main())
        except Exception as e:
            self._error = self._error or BackendError(repr(e))
            self._ready.set()

    def start(self):
        self._thread = threading.Thread(target=self._run, name="gateway", daemon=True)
        self._thread.start()
        self._ready.wait(10)
        if self._error:
            raise self._error

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        self._stop_evt.set()
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._aio_stop.set)
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(3)
