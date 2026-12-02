"""B1 — the obvious solution (README §3.2, §16): "hash the log file and store the hash on a blockchain every
5 minutes". The chain is immutable, but everything between anchors is free, and the result is file-level only:
no line location, no attribution, no recovery, no liveness.
"""
from __future__ import annotations

import hashlib

from .plain_logs import B0Plain, verdict
from .world import Line


class B1NaiveAnchor(B0Plain):
    name = "B1"

    def __init__(self, phase: int, interval: int = 300):
        self.phase = phase % interval
        self.interval = interval
        self.chain: list[tuple[int, int, str]] = []  # append-only: (t, n_lines, SHA-256 of the whole file)

    @staticmethod
    def _h(lines: list[Line]) -> str:
        return hashlib.sha256("".join(l.text + "\n" for l in lines).encode()).hexdigest()

    def tick(self, host, t):
        if host.alive and host.net_ok and t % self.interval == self.phase:
            self.chain.append((t, len(host.log), self._h(host.log)))

    def verify(self, host, gateway, truth, t_end):
        for _, n, h in self.chain:
            if len(host.log) < n or self._h(host.log[:n]) != h:
                return verdict(detect=True, notes=["file hash mismatch (file-level, cannot say which line)"])
        return verdict()
