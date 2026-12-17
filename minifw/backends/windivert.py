"""Windows kernel-level filtering with WinDivert (via the `pydivert` package).

WinDivert diverts matching packets from the Windows network stack to user
space. We decode the raw IPv4 bytes, ask the Firewall engine for a verdict and
either re-inject the packet (ALLOW: ``w.send(packet)``) or simply do not
re-inject it (DENY: the packet is dropped).

Requirements: Windows, an *Administrator* terminal, ``pip install pydivert``
(it bundles the signed WinDivert driver).

It only uses WinDivert(filter), open(), recv(), send(), close(), packet.raw and
packet.is_inbound, which are stable across pydivert 2.x-4.x.
"""
from __future__ import annotations

import sys
import threading

from ..packet import parse_packet, IN, OUT
from .base import Backend


class BackendError(RuntimeError):
    pass


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def build_filter(exclude_ports=(8080,), remote_dashboard=False) -> str:
    """WinDivert filter: all IPv4/IPv6 TCP/UDP/ICMP except traffic of our own dashboard.

    Only localhost traffic is skipped, otherwise a remote attacker could avoid the
    firewall by using port 8080. With remote_dashboard (dashboard reachable from the
    LAN), packets to our port and the answers from it are skipped too.
    WinDivert has no "not ( ... )", so the conditions are written out with and/or.
    """
    f = "(ip or ipv6) and (tcp or udp or icmp or icmpv6)"
    for port in exclude_ports:
        if not port:
            continue
        n = int(port)
        f += f" and (not loopback or not tcp or (tcp.SrcPort != {n} and tcp.DstPort != {n}))"
        if remote_dashboard:
            f += (f" and (not tcp or ((outbound or tcp.DstPort != {n})"
                  f" and (inbound or tcp.SrcPort != {n})))")
    return f


class WinDivertBackend(Backend):
    name = "windivert"

    def __init__(self, fw, exclude_ports=(8080,), filter_str=None,
                 remote_dashboard=False):
        super().__init__(fw)
        self.exclude_ports = tuple(exclude_ports)
        self.filter = filter_str or build_filter(self.exclude_ports, remote_dashboard)
        self._w = None
        self.errors = 0

    def start(self):
        if sys.platform != "win32":
            raise BackendError("the windivert backend only works on Windows")
        try:
            import pydivert
        except ImportError as e:
            raise BackendError("python package 'pydivert' is missing: run  pip install pydivert") from e
        if not is_admin():
            raise BackendError("WinDivert needs Administrator rights: open PowerShell/cmd "
                               "'Run as administrator' and start MiniFW again")
        self._pydivert = pydivert
        try:
            self._w = pydivert.WinDivert(self.filter)
            self._w.open()
        except Exception as e:
            self._w = None
            raise BackendError(f"could not open WinDivert (filter: {self.filter}): {e}") from e
        self._thread = threading.Thread(target=self._loop, name="windivert", daemon=True)
        self._thread.start()
        self.fw.note(f"windivert backend active, filter: {self.filter}")

    def _loop(self):
        w = self._w
        pd = self._pydivert
        while not self._stop_evt.is_set():
            try:
                packet = w.recv()
            except Exception as e:
                # close() from stop() makes recv raise: that is our exit path
                if self._stop_evt.is_set():
                    break
                self.errors += 1
                self.fw.note(f"windivert recv error: {e!r}")
                if not getattr(w, "is_open", True):
                    break
                continue
            allow = True                      # fail-open
            try:
                raw = bytes(packet.raw)
                if self._is_loopback(packet, raw):
                    # WinDivert sees a localhost packet once (as outbound), but it both
                    # leaves and enters this host. Check it as OUT, then as IN, like
                    # Linux does with its OUTPUT and INPUT chains.
                    allow = self.fw.inspect(parse_packet(raw, OUT)).allowed
                    if allow:
                        allow = self.fw.inspect(parse_packet(raw, IN)).allowed
                else:
                    inbound = getattr(packet, "is_inbound", None)
                    if inbound is None:
                        inbound = packet.direction == pd.Direction.INBOUND
                    allow = self.fw.inspect(parse_packet(raw, IN if inbound else OUT)).allowed
            except Exception as e:
                self.errors += 1
                try:
                    self.fw.note(f"windivert: could not inspect packet ({e!r}); allowed (fail-open)")
                except Exception:
                    pass
            if allow:
                try:
                    w.send(packet)
                except Exception as e:
                    self.errors += 1
                    if self._stop_evt.is_set():
                        break
                    self.fw.note(f"windivert send error: {e!r}")

    @staticmethod
    def _is_loopback(packet, raw: bytes) -> bool:
        flag = getattr(packet, "is_loopback", None)
        if flag is not None:
            return bool(flag)
        if raw[:1] and raw[0] >> 4 == 6:
            return len(raw) >= 40 and raw[8:24] == raw[24:40] == bytes(15) + b"\x01"   # ::1 -> ::1
        return len(raw) >= 20 and raw[12] == 127 and raw[16] == 127   # 127.x -> 127.x

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        self._stop_evt.set()
        w, self._w = self._w, None
        if w is not None:
            try:
                w.close()      # unblocks recv(); traffic flows normally afterwards
            except Exception:
                pass
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(2)
