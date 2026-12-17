"""Linux kernel-level filtering with iptables NFQUEUE.

iptables sends every matching packet to a user-space queue. We parse the raw
IPv4 bytes, ask the Firewall engine for a verdict and tell the kernel to
ACCEPT or DROP the packet. Needs root, `iptables` and the `netfilterqueue`
Python package (apt install libnetfilter-queue-dev; pip install NetfilterQueue).

iptables layout (filter table)::

    INPUT  -> MINIFW_IN  -> [RETURN dashboard port] -> NFQUEUE n     (direction IN)
    OUTPUT -> MINIFW_OUT -> [RETURN dashboard port] -> NFQUEUE n+1   (direction OUT)

The same chains are created with ip6tables (when available) so IPv6 is filtered too.

`--queue-bypass` makes the kernel ACCEPT packets if nobody listens on the
queue, so a crashed firewall never blackholes the machine.
"""
from __future__ import annotations

import os
import select
import shutil
import subprocess
import threading

from ..packet import parse_packet, IN, OUT
from .base import Backend

CHAIN_FOR = {"INPUT": "MINIFW_IN", "OUTPUT": "MINIFW_OUT"}
IPT = ["iptables", "-w", "5"]


class BackendError(RuntimeError):
    pass


def _ipt(*args, check=True, v6=False):
    cmd = (["ip6tables"] + IPT[1:]) if v6 else IPT
    r = subprocess.run(cmd + list(args), capture_output=True, text=True)
    if check and r.returncode != 0:
        raise BackendError(f"iptables {' '.join(args)} failed: {r.stderr.strip()}")
    return r


def cleanup_stale() -> int:
    """Remove every MINIFW jump/chain (from a crashed run). Idempotent.
    Returns the number of iptables operations that removed something."""
    removed = 0
    for v6 in (False, True) if shutil.which("ip6tables") else (False,):
        for parent, chain in CHAIN_FOR.items():
            while True:  # a jump may have been inserted more than once
                if _ipt("-D", parent, "-j", chain, check=False, v6=v6).returncode != 0:
                    break
                removed += 1
            if _ipt("-F", chain, check=False, v6=v6).returncode == 0:
                removed += 1
            if _ipt("-X", chain, check=False, v6=v6).returncode == 0:
                removed += 1
    return removed


class NFQueueBackend(Backend):
    name = "nfqueue"

    def __init__(self, fw, queue_num=1, chains=("INPUT", "OUTPUT"), interface=None,
                 include_loopback=True, exclude_ports=(8080,), remote_dashboard=False):
        super().__init__(fw)
        for c in chains:
            if c not in CHAIN_FOR:
                raise ValueError(f"unsupported chain {c}; use INPUT and/or OUTPUT")
        self.queue_num = queue_num
        self.chains = tuple(chains)
        self.interface = interface
        self.include_loopback = include_loopback
        self.exclude_ports = tuple(int(p) for p in exclude_ports if p)
        self.remote_dashboard = remote_dashboard
        self._queues = {}      # queue number -> (NetfilterQueue, direction)
        self._installed = False
        self.errors = 0

    def _qnum(self, parent):
        return self.queue_num if parent == "INPUT" else self.queue_num + 1

    # ----------------------------------------------------------- iptables
    def _install_rules(self):
        if os.geteuid() != 0:
            raise BackendError("the nfqueue backend needs root (run with sudo)")
        cleanup_stale()               # start from a clean slate
        self._installed = True
        self._install_family(v6=False)
        if shutil.which("ip6tables"):
            try:
                self._install_family(v6=True)
            except BackendError as e:     # IPv4 filtering still works
                self.fw.note(f"IPv6 not filtered: {e}")

    def _install_family(self, v6):
        for parent in self.chains:
            chain = CHAIN_FOR[parent]
            ipt = lambda *a: _ipt(*a, v6=v6)  # noqa: E731
            ipt("-N", chain)
            ifopt = "-i" if parent == "INPUT" else "-o"
            for port in self.exclude_ports:
                # skip only our own dashboard, not everybody who uses this port number
                for side in ("--sport", "--dport"):
                    ipt("-A", chain, ifopt, "lo", "-p", "tcp", side, str(port), "-j", "RETURN")
                if self.remote_dashboard:
                    side = "--dport" if parent == "INPUT" else "--sport"
                    ipt("-A", chain, "-p", "tcp", side, str(port), "-j", "RETURN")
            if not self.include_loopback:
                ipt("-A", chain, ifopt, "lo", "-j", "RETURN")
            queue_rule = ["-A", chain]
            if self.interface:
                queue_rule += [ifopt, self.interface]
            queue_rule += ["-j", "NFQUEUE", "--queue-num", str(self._qnum(parent)), "--queue-bypass"]
            ipt(*queue_rule)
            ipt("-I", parent, "1", "-j", chain)

    def _remove_rules(self):
        if self._installed:
            cleanup_stale()
            self._installed = False

    # ----------------------------------------------------------- packets
    def _make_callback(self, direction):
        fw = self.fw

        def callback(pkt):
            try:
                packet = parse_packet(pkt.get_payload(), direction)
                decision = fw.inspect(packet)
                if decision.allowed:
                    pkt.accept()
                else:
                    pkt.drop()
            except Exception as e:           # fail open
                self.errors += 1
                try:
                    fw.note(f"nfqueue: could not inspect packet ({e!r}); accepted (fail-open)")
                finally:
                    try:
                        pkt.accept()
                    except Exception:
                        pass
        return callback

    def start(self):
        try:
            from netfilterqueue import NetfilterQueue
        except ImportError as e:
            raise BackendError("python package 'netfilterqueue' is missing "
                               "(pip install NetfilterQueue; needs libnetfilter-queue-dev)") from e
        try:
            self._install_rules()
            for parent in self.chains:
                q = NetfilterQueue()
                num = self._qnum(parent)
                q.bind(num, self._make_callback(IN if parent == "INPUT" else OUT))
                self._queues[num] = q
        except Exception:
            self.stop()
            raise
        self._thread = threading.Thread(target=self._loop, name="nfqueue", daemon=True)
        self._thread.start()
        self.fw.note(f"nfqueue backend active on chains {','.join(self.chains)} "
                     f"(queues {sorted(self._queues)})")

    def _loop(self):
        fds = {q.get_fd(): q for q in self._queues.values()}
        while not self._stop_evt.is_set():
            try:
                ready, _, _ = select.select(list(fds), [], [], 0.3)
            except (OSError, ValueError):
                break
            for fd in ready:
                try:
                    fds[fd].run(block=False)    # handles all queued packets
                except Exception as e:
                    if self._stop_evt.is_set():
                        return
                    self.errors += 1
                    self.fw.note(f"nfqueue loop error: {e!r}")

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        self._stop_evt.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(2)
        # remove rules first: with --queue-bypass, packets flow normally afterwards
        self._remove_rules()
        for q in self._queues.values():
            try:
                q.unbind()
            except Exception:
                pass
        self._queues.clear()
