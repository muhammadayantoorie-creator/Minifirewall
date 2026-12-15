"""Common bits for backends."""
from __future__ import annotations

import threading


class Backend:
    """Backends run their packet loop in a background thread.

    start() -> begin filtering (non-blocking); stop() -> undo everything (idempotent).
    """
    name = "base"

    def __init__(self, fw):
        self.fw = fw
        self._stop_evt = threading.Event()
        self._thread = None
        self._stopped = False

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def wait(self, timeout=None):
        if self._thread:
            self._thread.join(timeout)
