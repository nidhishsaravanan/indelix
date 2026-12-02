"""B2 — local forward-secure sealing only (README §16), journald-FSS style: every entry carries an HMAC tag from a
ratcheting key; the tags live IN the same log file; the verification key (K0) is held by the operator (the company).
Detects in-place edits and sequence gaps — but a truncated or wiped file verifies as "empty", nothing is
recoverable, and the operator can re-tag anything.
"""
from __future__ import annotations

from indelix_core import crypto as C

from .plain_logs import B0Plain, verdict
from .world import Line


class B2LocalFSS(B0Plain):
    name = "B2"

    def start(self, host):
        self.k0 = bytes(32)  # operator-held verification key
        host.key_state["k"] = C.ratchet(self.k0, 0)
        host.key_state["t"] = 1

    def on_line(self, host, ln: Line, t):
        if host.alive:
            ln.b2 = (t + 1, C.hmac(C.seal_key(host.key_state["k"], t + 1), ln.text.encode()))

    def tick(self, host, t):
        if host.alive:
            host.key_state["k"] = C.ratchet(host.key_state["k"], t + 1)

    def verify(self, host, gateway, truth, t_end):
        ks = C.KeySchedule(self.k0)
        bad, last_seq, gaps = set(), None, set()
        for ln in host.log:
            if not hasattr(ln, "b2"):
                continue  # entry written while the agent was dead — FSS cannot tell
            e, tag = ln.b2
            if C.hmac(ks.seal_key(e), ln.text.encode()) != tag:
                bad.add(ln.seq)
            if last_seq is not None and ln.seq > last_seq + 1:
                gaps.update(range(last_seq + 1, ln.seq))
            last_seq = ln.seq
        located = bad | gaps
        if located:
            return verdict(detect=True, locate=bool(truth.affected) and truth.affected <= located, located=located,
                           notes=["tag mismatch / sequence gap inside the local journal"])
        return verdict()
