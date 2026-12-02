"""In-process Indelix (and B3 = Indelix with the blockchain replaced by a company-owned database) for E1/E9.

Uses the REAL indelix_core primitives: forward-secure ratchet, per-record salt/leaf/tag, RFC 9162 roots,
keccak chain hashes, receipt classification, and indelix_core.verify.verify_epoch for every verdict.

Ledger back-ends:
  * MockChain — the contract's rules: epoch == last+1, prev == lastChainHash, NO rewrite, consensus time,
                permissionless silence flag. Genesis commitment public and immutable.
  * CompanyDB — same API, but the company (insider) can UPDATE rows, replace the genesis commitment and the
                vault — exactly "Indelix with the ledger replaced by a company-owned PostgreSQL table".
"""
from __future__ import annotations

import copy
import hashlib

from indelix_core import crypto as C
from indelix_core import merkle
from indelix_core import receipts as R
from indelix_core import verify as V

from .world import ATTACKER_IP, Host, Line

NODE = "victim-01"
NID = C.node_id_bytes32(NODE)


class Rejected(Exception):
    pass


class MockChain:
    mutable = False

    def __init__(self):
        self.epochs: dict[int, dict] = {}
        self.last, self.last_ch, self.last_seen = 0, b"\x00" * 32, 0
        self.genesis = None

    def anchor(self, e, root, count, prev, host_ts, block_ts):
        if e != self.last + 1:
            raise Rejected(f"BadEpoch {self.last + 1} {e}")
        if prev != self.last_ch:
            raise Rejected("BadPrevChainHash")
        ch = C.chain_hash(prev, NID, e, root, count)
        self.epochs[e] = {"epoch": e, "merkleRoot": root, "count": count, "chainHash": ch, "hostTsSec": host_ts, "blockTs": block_ts}
        self.last, self.last_ch, self.last_seen = e, ch, block_ts

    def rewrite(self, e, new: dict):
        if not self.mutable:
            raise Rejected("append-only ledger: anchored epochs cannot be rewritten")
        self.epochs[e].update(new)


class CompanyDB(MockChain):
    mutable = True


def _kind_of(cmd: str) -> str | None:
    c = R.classify_command(cmd)
    return c.kind if c else None


class IndelixSim:
    def __init__(self, ledger: str = "chain", seed: int = 0):
        self.name = "Indelix" if ledger == "chain" else "B3"
        self.ledger = MockChain() if ledger == "chain" else CompanyDB()
        self.k0 = hashlib.sha256(f"k0-{seed}-{ledger}".encode()).digest()

    # ───────── lifecycle ─────────
    def start(self, host: Host):
        self.escrow = self.k0  # sealed to the auditor (Indelix) / sits in the company's DB (B3)
        self.ledger.genesis = C.genesis_commit(self.k0)
        host.key_state = {"K": C.ratchet(self.k0, 0), "t": 1}  # K_1 — K0 is never on the host
        self.prev = b"\x00" * 32
        self.pending: list[dict] = []
        self.vault: dict[int, list[dict]] = {}
        self.etags: dict[int, str] = {}
        self.queue: list[tuple] = []
        self.collector: list[tuple[int, str, str]] = []  # off-host command receipts (consensus time)
        self.events: list[tuple] = []
        self.silent = False
        self.rseq = 10_000_000
        self.vault_refusals = 0

    def _rec(self, host, seq, src, line, t, rk=None):
        return {"node": NODE, "seq": seq, "src": src, "ts": (t + host.clock_offset) * 1000, "ntp_off": host.clock_offset * 1000, "line": line, "rk": rk}

    def on_line(self, host: Host, ln: Line, t):
        if host.alive:
            self.pending.append(self._rec(host, ln.seq, "app", ln.text, t))

    def command(self, host, cmd, t):
        """S2: snoopy logs at execve(), forwarded off-host before the command finishes."""
        k = _kind_of(cmd)
        if k:
            self.collector.append((t, k, cmd))

    def file_effect(self, host, kind, t):
        """S1: the agent's own sensor (only while it is alive)."""
        if host.alive:
            self.rseq += 1
            self.pending.append(self._rec(host, self.rseq, "receipt", f'{{"event":"{kind}"}}', t, kind))

    def tick(self, host: Host, t):
        if host.alive:
            e, K = host.key_state["t"], host.key_state["K"]
            s = C.seal_key(K, e)
            sealed = [dict(C.seal_record(s, r), epoch=e) for r in self.pending]
            root = merkle.mth([C.unhx(r["leaf"]) for r in sealed])
            self.etags[e] = C.hx(C.epoch_tag(s, root, len(sealed), e))
            if sealed:
                host.store[e] = sealed
                self.vault[e] = copy.deepcopy(sealed)
            self.queue.append((e, root, len(sealed), self.prev, t + host.clock_offset))
            self.prev = C.chain_hash(self.prev, NID, e, root, len(sealed))
            host.key_state["K"] = C.ratchet(K, e)
            host.key_state["t"] = e + 1
            self.pending = []
            if host.net_ok:
                for q in self.queue:
                    self.ledger.anchor(*q, block_ts=t)
                    if abs(q[4] - t) > 10:
                        self.events.append(("ClockSkew", q[0], t))
                    if self.silent:
                        self.events.append(("SilenceEnded", t))
                        self.silent = False
                self.queue = []
        # watchtower: permissionless dead-man's switch on consensus time
        if not self.silent and self.ledger.last and t > self.ledger.last_seen + 5:
            self.silent = True
            self.events.append(("SilenceBreach", self.ledger.last_seen, t))

    # ───────── attacker / insider capabilities on THIS system ─────────
    def wipe_store(self, host):
        host.store.clear()

    def _reseal(self, host, e, recs, key=None):
        s = C.seal_key(key if key is not None else host.key_state["K"], e)  # attacker only has the CURRENT key
        return [dict(C.seal_record(s, r), epoch=e) for r in recs]

    def forge_past(self, host, t, truth, rng):
        cands = [e for e, recs in host.store.items() if e < host.key_state["t"] - 5 and any(r["src"] == "app" for r in recs)]
        att = [e for e in cands if any(ATTACKER_IP in r["line"] for r in host.store[e])]
        e = rng.choice(att or cands)
        recs = copy.deepcopy(host.store[e])
        tgt = next(r for r in recs if r["src"] == "app" and (ATTACKER_IP in r["line"] or not att))
        truth.affected.add(tgt["seq"])
        truth.originals[tgt["seq"]] = tgt["line"]
        tgt["line"] = tgt["line"].replace(ATTACKER_IP, "10.0.0.77") + " (edited)"
        for ln in host.log:
            if ln.seq == tgt["seq"]:
                ln.text = tgt["line"]
        host.store[e] = self._reseal(host, e, recs)

    def regenerate(self, host, t, truth, rng, fake: list[Line]):
        latest = sorted(e for e in host.store if e < host.key_state["t"] - 1)[-6:]
        for e in latest:
            recs = copy.deepcopy(host.store[e])
            for r in recs:
                if r["src"] == "app":
                    r["line"] = rng.choice(fake).text
            recs.append({**recs[-1], "seq": recs[-1]["seq"] + 5_000_000, "line": fake[0].text, "rk": None})
            host.store[e] = self._reseal(host, e, recs)

    def insider_rewrite(self, host, t, truth, rng):
        """The company: edits an old line, re-seals, and rewrites the anchor + vault IF it controls them."""
        cands = sorted(e for e, recs in host.store.items() if any(r["src"] == "app" for r in recs) and e < host.key_state["t"] - 2)
        e = rng.choice(cands)
        recs = copy.deepcopy(host.store[e])
        tgt = next(r for r in recs if r["src"] == "app")
        truth.affected.add(tgt["seq"])
        truth.originals[tgt["seq"]] = tgt["line"]
        tgt["line"] = "event=PAGE_VIEW ip=10.0.0.1 [rewritten by insider]"
        for ln in host.log:
            if ln.seq == tgt["seq"]:
                ln.text = tgt["line"]
        if self.ledger.mutable:
            # Owns the DB → fresh genesis, re-seal EVERYTHING consistently, rewrite rows, vault and escrow record.
            k0 = hashlib.sha256(b"insider-" + self.k0).digest()
            K, prev = C.ratchet(k0, 0), b"\x00" * 32
            ks = C.KeySchedule(k0)
            for ep in sorted(self.ledger.epochs):
                old = host.store.get(ep) or self.vault.get(ep) or []
                src = recs if ep == e else old
                new = [dict(C.seal_record(ks.seal_key(ep), r), epoch=ep) for r in src]
                root = merkle.mth([C.unhx(r["leaf"]) for r in new])
                ch = C.chain_hash(prev, NID, ep, root, len(new))
                self.ledger.rewrite(ep, {"merkleRoot": root, "count": len(new), "chainHash": ch})
                self.etags[ep] = C.hx(C.epoch_tag(ks.seal_key(ep), root, len(new), ep))
                if new:
                    host.store[ep] = new
                    self.vault[ep] = copy.deepcopy(new)
                prev = ch
            self.ledger.genesis = C.genesis_commit(k0)
            self.escrow = k0
        else:
            host.store[e] = self._reseal(host, e, recs)
            try:
                self.ledger.rewrite(e, {"merkleRoot": b"\x01" * 32})
            except Rejected:
                pass  # contract revert
            self.vault_refusals += 1  # append-only vault: 409, logged

    # ───────── verification (indelix_core.verify) ─────────
    def verify(self, host, gateway, truth, t_end):
        ks = C.KeySchedule(self.escrow)
        located, statuses = set(), {}
        late_ok = late_forged = 0
        restorable_text: dict[int, str] = {}
        for e in sorted(self.ledger.epochs):
            oc = self.ledger.epochs[e]
            res = V.verify_epoch(oc, host.store.get(e), self.vault.get(e), seal_key=ks.seal_key(e), epoch_tag_hex=self.etags.get(e))
            statuses[res.status] = statuses.get(res.status, 0) + 1
            if res.late_status == "VALID_LATE":
                late_ok += 1
            elif res.late_status == "FORGED_LATE":
                late_forged += 1
            for f in res.findings:
                if f.seq is not None and f.type in ("MODIFIED", "DELETED", "INJECTED", "FORWARD_INTEGRITY_VIOLATION"):
                    located.add(f.seq)
            if res.restorable and self.vault.get(e) and V.records_root(self.vault[e]) == oc["merkleRoot"]:
                for r in self.vault[e]:
                    restorable_text[r["seq"]] = r["line"]
        # live-log diff: sealed (and anchored) app lines that are no longer in the live file → erased
        live: dict[str, int] = {}
        for ln in host.log:
            live[ln.text] = live.get(ln.text, 0) + 1
        for seq, text in sorted(restorable_text.items()):
            if seq >= 5_000_000:
                continue
            if live.get(text, 0) > 0:
                live[text] -= 1
            elif seq < 10_000_000:
                located.add(seq)
        a = truth.attack
        expect_kind = {"A1": "LOG_EDIT", "A2": "LOG_TRUNCATE", "A3": "LOG_DELETE", "A4": "LOGGER_KILL", "A5": "TELEMETRY_BLOCK",
                       "A8": "CLOCK_CHANGE", "A11": "HISTORY_CLEAR"}.get(a)
        attributed = any(k == expect_kind and truth.t_c <= tt <= truth.t_c + 2 for tt, k, _ in self.collector)
        v = {"detect": False, "locate": False, "attribute": attributed, "recover": False, "located": located,
             "notes": [f"statuses={statuses}", f"late valid={late_ok} forged={late_forged}"]}
        if truth.affected:
            v["detect"] = bool(truth.affected & located) or attributed
            v["locate"] = truth.affected <= located
            v["recover"] = all(restorable_text.get(s) == truth.originals.get(s) for s in truth.affected)
        elif a in ("A4", "A5"):
            sb = [ev for ev in self.events if ev[0] == "SilenceBreach" and ev[2] >= truth.t_c]
            v["detect"] = bool(sb)
            v["locate"] = bool(sb) and truth.t_c - 6 <= sb[0][1] <= truth.t_c + 1
            if a == "A5":
                v["notes"].append("late epochs verified VALID-LATE" if late_ok and not late_forged else "no late epochs")
        elif a == "A7":
            sealed_text = " ".join(t for t in restorable_text.values())
            last_cover = max((self.ledger.epochs[e]["hostTsSec"] for e in self.ledger.epochs), default=0)
            ghosts = [rid for (tt, rid, ip) in gateway if tt + 3 <= last_cover and f"request_id={rid}" not in sealed_text]
            v["detect"] = truth.ghost_rid in ghosts
            v["locate"] = v["detect"] and ghosts == [truth.ghost_rid]
            v["attribute"] = v["detect"]  # the gateway witness recorded the session's source IP
        elif a == "A8":
            sk = [ev for ev in self.events if ev[0] == "ClockSkew" and ev[2] >= truth.t_c]
            v["detect"] = bool(sk)
            v["locate"] = bool(sk) and sk[0][2] <= truth.t_c + 2
        elif a == "A11":
            v["detect"] = v["locate"] = attributed
        return v
