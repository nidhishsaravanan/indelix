"""WATCHTOWER — independent liveness + two-witness correlation (README §6.2 G4/G5, §10.9).

* Silence (permissionless dead-man's switch): a node whose lastSeen + maxSilence has passed is recorded
  on-chain with flagSilence() — the blind period becomes evidence and the CERT-In 6-hour clock starts.
* Two-witness rule ADMIN_LOGIN_CORROBORATION: every gateway `POST /admin/login` → 200 must be matched by an
  app line `event=ADMIN_LOGIN_SUCCESS request_id=<same>` anchored within 3 s. Otherwise the host lied by
  omission after compromise → flagCorrelation(victim, evidenceHash, epoch, "GHOST_SESSION").

The watchtower is operated by the auditor organisation, so it reads the vault in auditor mode.
"""
from __future__ import annotations

import bisect
import logging
import os
import re
import threading
import time
from collections import deque

from fastapi import FastAPI
from web3.exceptions import ContractLogicError

from indelix_core import crypto as C
from indelix_core.chain import ROLE_ACCOUNTS, Ledger, demo_account, load_deployment
from indelix_core.evidence import VaultReader, load_auditor_secret

logging.basicConfig(level=logging.INFO, format="%(asctime)s watchtower %(levelname)s %(message)s")
log = logging.getLogger("watchtower")

GATEWAY, VICTIM = os.environ.get("GATEWAY_NODE", "gateway-01"), os.environ.get("VICTIM_NODE", "victim-01")
WINDOW_SEC = float(os.environ.get("CORRELATION_WINDOW_SEC", "3"))
RX_GW = re.compile(r"request_id=(?P<rid>\S+).*method=POST path=/admin/login status=200")
RX_APP = re.compile(r"event=ADMIN_LOGIN_SUCCESS .*request_id=(?P<rid>\S+)")
RX_IP = re.compile(r"ip=(?P<ip>\S+)")

app = FastAPI(title="Indelix watchtower")
state = {"started": time.time(), "silenceFlags": [], "correlations": deque(maxlen=200), "checked": 0, "corroborated": 0,
         "ghosts": 0, "pending": 0, "lastLoop": 0, "errors": 0}


class Watchtower:
    def __init__(self):
        self.dep = load_deployment(wait=120)
        acct = demo_account(ROLE_ACCOUNTS["watchtower"])
        self.led = Ledger(self.dep["rpc"], self.dep["contract"], acct.key.hex(), timeout=3)
        self.vault = VaultReader(os.environ.get("VAULT_URL", "http://vault:8100"),
                                 os.environ.get("AUDITOR_TOKEN", "indelix-demo-auditor-token"), self._wait_key())
        self.next = {GATEWAY: 1, VICTIM: 1}
        self.pending: dict[str, dict] = {}  # rid → gateway evidence
        self.app_rids: dict[str, int] = {}  # rid → ts ms (app witness)
        self.victim_anchored_ts = 0  # host ts (s) of the newest victim epoch we've processed
        self.victim_seals: list[float] = []  # when the victim sealed each epoch (s) — proves it was witnessing
        # Evidence already flagged on-chain (survives watchtower restarts → never accuse twice for the same login).
        self.flagged = {C.hx(bytes(ev["args"]["evidenceHash"])) for ev in self._wait(
            lambda: self.led.c.events.CorrelationAlert().get_logs(from_block=self.dep.get("deployBlock", 0)))}

    @staticmethod
    def _wait(fn):
        while True:
            try:
                return fn()
            except Exception:
                time.sleep(1)

    @staticmethod
    def _wait_key() -> bytes:
        while True:
            sk = load_auditor_secret()
            if sk:
                return sk
            time.sleep(1)

    # ───────── silence ─────────
    def check_silence(self) -> None:
        now = time.time()
        for nid in self.led.node_ids():
            n = self.led.get_node(nid)
            if n["silent"] or now <= n["lastSeen"] + n["maxSilence"] + 0.2:
                continue
            try:
                rc = self.led.transact(self.led.c.functions.flagSilence(nid), retry_until=time.time() + 3)
                rec = {"nodeId": C.hx(nid), "lastSeen": n["lastSeen"], "flaggedAt": int(time.time()), "tx": C.hx(bytes(rc.transactionHash))}
                state["silenceFlags"].append(rec)
                log.warning("SILENCE flagged on-chain for %s (last seen %ss ago)", C.hx(nid)[:12], int(now - n["lastSeen"]))
            except ContractLogicError:
                pass  # someone else already flagged it, or it just spoke again

    # ───────── two-witness ─────────
    def _ingest(self, node: str) -> None:
        nid = C.node_id_bytes32(node)
        last = self.led.get_node(nid)["lastEpoch"]
        frm = self.next[node]
        if last < frm:
            return
        to = min(last, frm + 300)
        self.vault.prefetch(node, frm, to)
        for e in range(frm, to + 1):
            got = self.vault.epoch(node, e)
            if got is None:
                return  # batch not in the vault yet — retry next loop (keeps order)
            header, records = got
            for r in records:
                if node == GATEWAY and r["src"] == "gateway":
                    m = RX_GW.search(r["line"])
                    if m and m.group("rid") not in self.pending:
                        ip = RX_IP.search(r["line"])
                        self.pending[m.group("rid")] = {"rid": m.group("rid"), "ts": r["ts"], "leaf": r["leaf"], "epoch": e,
                                                        "seq": r["seq"], "line": r["line"], "ip": ip.group("ip") if ip else None}
                elif node == VICTIM and r["src"] == "app":
                    m = RX_APP.search(r["line"])
                    if m:
                        self.app_rids[m.group("rid")] = r["ts"]
            if node == VICTIM:  # ms precision: when the victim sealed this epoch
                sealed = header.get("sealedAt", header["hostTsSec"] * 1000) / 1000
                self.victim_anchored_ts = max(self.victim_anchored_ts, sealed)
                bisect.insort(self.victim_seals, sealed)
            self.next[node] = e + 1

    def _victim_was_sealing(self, t: float) -> bool:
        """Did the victim seal at least one epoch in [t-1, t+window+1]? (It seals every second while alive.)"""
        i = bisect.bisect_left(self.victim_seals, t - 1)
        return i < len(self.victim_seals) and self.victim_seals[i] <= t + WINDOW_SEC + 1

    def correlate(self) -> None:
        self._ingest(GATEWAY)
        self._ingest(VICTIM)
        victim = self.led.get_node(C.node_id_bytes32(VICTIM))
        for rid, ev in list(self.pending.items()):
            if rid in self.app_rids:
                state["checked"] += 1
                state["corroborated"] += 1
                state["correlations"].appendleft({**ev, "result": "CORROBORATED", "appTs": self.app_rids.pop(rid)})
                del self.pending[rid]
                continue
            deadline = ev["ts"] / 1000 + WINDOW_SEC
            if self.victim_anchored_ts < deadline:
                if victim["silent"] or time.time() - deadline < 60:
                    continue  # the app witness hasn't covered that window yet
            if not self._victim_was_sealing(ev["ts"] / 1000):
                # The host was not witnessing at all (agent dead / store wiped): that blind period is already
                # on-chain as a SilenceBreach. Absence of a line is NOT a lie by omission → never a GHOST_SESSION.
                state["checked"] += 1
                state["blind"] = state.get("blind", 0) + 1
                state["correlations"].appendleft({**ev, "result": "VICTIM_BLIND"})
                del self.pending[rid]
                continue
            # The host WAS sealing every second around that moment, yet never logged the login → lie by omission.
            if ev["leaf"] in self.flagged:  # already on-chain from before a restart
                state["ghosts"] += 1
                state["checked"] += 1
                state["correlations"].appendleft({**ev, "result": "GHOST_SESSION", "note": "already on-chain"})
                del self.pending[rid]
                continue
            try:
                rc = self.led.transact(self.led.c.functions.flagCorrelation(
                    C.node_id_bytes32(VICTIM), C.unhx(ev["leaf"]), victim["lastEpoch"], "GHOST_SESSION"))
                state["ghosts"] += 1
                state["checked"] += 1
                state["correlations"].appendleft({**ev, "result": "GHOST_SESSION", "tx": C.hx(bytes(rc.transactionHash)),
                                                  "victimEpoch": victim["lastEpoch"], "flaggedAt": int(time.time() * 1000)})
                self.flagged.add(ev["leaf"])
                log.warning("GHOST_SESSION: gateway saw admin login rid=%s from %s; victim never logged it", rid, ev["ip"])
            except Exception as e:
                log.error("flagCorrelation failed: %s", e)
                continue
            del self.pending[rid]
        state["pending"] = len(self.pending)
        if len(self.app_rids) > 5000:
            for k in list(self.app_rids)[:2500]:
                del self.app_rids[k]

    def run(self) -> None:
        log.info("watchtower online (account %s); silence + %s↔%s correlation", self.led.account.address, GATEWAY, VICTIM)
        while True:
            try:
                self.check_silence()
                self.correlate()
                state["lastLoop"] = time.time()
            except Exception as e:
                state["errors"] += 1
                log.warning("loop error: %s", e)
            time.sleep(0.2)


@app.get("/status")
def status():
    return {**state, "correlations": list(state["correlations"])[:50], "uptime": int(time.time() - state["started"]),
            "rule": "ADMIN_LOGIN_CORROBORATION", "windowSec": WINDOW_SEC}


@app.on_event("startup")
def _start():
    threading.Thread(target=lambda: Watchtower().run(), daemon=True).start()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=7100, log_level="warning")
