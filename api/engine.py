"""SOC state engine: follows the ledger, verifies every epoch continuously and turns receipts into
attributed, restorable incidents. All verification goes through indelix_core.verify.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from indelix_core import crypto as C
from indelix_core import receipts as R
from indelix_core import verify as V
from indelix_core.chain import Ledger, load_deployment
from indelix_core.evidence import ChainCache, Escrow, HostStore, VaultReader, load_auditor_secret

log = logging.getLogger("indelix.api.engine")

STORES = os.environ.get("STORES_ROOT", "/stores")  # where the API sees each node's (read-only) store
NODES = {
    "victim-01": {"role": "Victim host", "desc": "Application server — the attacker gets root here", "trust": "compromisable",
                  "store": f"{STORES}/victim", "logs": f"{STORES}/victim-logs", "sources": {"app": "/var/log/app/app.log", "auth": "/var/log/auth.log"},
                  "sensors": ["S1 file-effect (tailer + inotify)", "sealing + anchoring"]},
    "gateway-01": {"role": "Network witness", "desc": "nginx gateway — independent second witness of every request", "trust": "separate domain",
                   "store": f"{STORES}/gateway", "sources": {"gateway": "/var/log/nginx/access.log"}, "sensors": ["access log sealing"]},
    "collector-01": {"role": "Off-host collector", "desc": "Receives every command (snoopy) the instant it runs", "trust": "off-host",
                     "store": f"{STORES}/collector", "sources": {"cmd": "/collector/cmd.log"}, "sensors": ["S2 command receipts", "S3 off-host transport"]},
}
EVENT_NAMES = ["NodeRegistered", "Anchored", "TamperReceipt", "ClockSkew", "SilenceBreach", "SilenceEnded", "CorrelationAlert",
               "PqSealed", "AuditorAttested", "NodeReset", "CanaryTripped"]
CERTIN_HOURS = 6


def _hms(ts: int) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts))


class Engine:
    def __init__(self):
        self.lock = threading.RLock()
        self.dep = load_deployment(wait=180)
        self.led = Ledger(self.dep["rpc"], self.dep["contract"], timeout=4)
        self.w3 = self.led.w3
        self.sk = None
        self.vault = None
        self.escrow = None
        self.chain = ChainCache(self.led)
        self.names = {C.node_id_bytes32(n): n for n in NODES}
        self.stores = {n: HostStore(m["store"]) for n, m in NODES.items()}
        self.from_block = 0
        self.block_ts: dict[int, int] = {}
        self.events: list[dict] = []  # non-Anchored events (alerts etc.)
        self.anchors: dict[str, dict[int, dict]] = {n: {} for n in NODES}
        self.results: dict[str, dict[int, V.EpochResult]] = {n: {} for n in NODES}
        self.sigs: dict[str, dict[int, Any]] = {n: {} for n in NODES}
        self.verified_to: dict[str, int] = {n: 0 for n in NODES}
        self.receipts: list[dict] = []
        self.receipt_keys: set = set()
        self.pending_receipts: deque = deque()
        self.node_state: dict[str, dict] = {}
        self.vault_audit: list[dict] = []
        self.pq: dict[str, list[dict]] = {n: [] for n in NODES}
        self.stats = {"started": time.time(), "loops": 0, "lastLoopMs": 0, "errors": 0, "lastError": None}
        self.flag_times: dict[tuple[str, int, str], float] = {}  # (node, epoch, status|finding) → first seen
        self._rescan_all = {n: False for n in NODES}

    # ───────────────────────────── bootstrap ─────────────────────────────
    def _ensure_auditor(self) -> bool:
        if self.sk is None:
            self.sk = load_auditor_secret()
            if self.sk:
                self.vault = VaultReader(os.environ.get("VAULT_URL", "http://vault:8100"), os.environ.get("AUDITOR_TOKEN", "indelix-demo-auditor-token"), self.sk)
                self.escrow = Escrow(self.sk)
        return self.sk is not None

    def _load_escrow(self, node: str) -> None:
        try:
            self.escrow.load(node, self.vault.escrow(node))
        except Exception as e:
            log.warning("escrow load %s: %s", node, e)

    # ───────────────────────────── chain events ─────────────────────────────
    def _ts(self, block: int) -> int:
        if block not in self.block_ts:
            self.block_ts[block] = self.w3.eth.get_block(block).timestamp
        return self.block_ts[block]

    def _poll_events(self) -> None:
        head = self.w3.eth.block_number
        if head < self.from_block:
            return
        to = min(head, self.from_block + 2000)
        logs = self.w3.eth.get_logs({"address": self.led.address, "fromBlock": self.from_block, "toBlock": to})
        for lg in logs:
            ev = self._decode(lg)
            if not ev:
                continue
            name, args = ev
            nid = args.get("nodeId")
            node = self.names.get(nid) if nid is not None else None
            base = {"event": name, "block": lg["blockNumber"], "tx": C.hx(bytes(lg["transactionHash"])), "ts": self._ts(lg["blockNumber"]),
                    "node": node, "logIndex": lg["logIndex"], "seen": time.time()}
            if name == "Anchored" and node:
                self.anchors[node][args["epoch"]] = {"epoch": args["epoch"], "root": C.hx(args["merkleRoot"]), "count": args["count"],
                                                     "chainHash": C.hx(args["chainHash"]), "hostTsSec": args["hostTsSec"],
                                                     "tx": base["tx"], "block": base["block"], "blockTs": base["ts"]}
                continue
            rec = {**base, **{k: (C.hx(v) if isinstance(v, (bytes, bytearray)) else v) for k, v in args.items() if k != "nodeId"}}
            if name == "TamperReceipt" and node:
                rec["kindName"] = R.KIND_NAMES.get(args["kind"], "?")
                key = (node, args["epoch"], rec["receiptLeaf"])
                if key not in self.receipt_keys:
                    self.receipt_keys.add(key)
                    self.pending_receipts.append(rec)
                continue
            if name in ("NodeRegistered", "NodeReset") and node and self.sk:
                self._load_escrow(node)
            self.events.append(rec)
        self.from_block = to + 1

    def _decode(self, lg):
        if not hasattr(self, "_topics"):
            from eth_utils import event_abi_to_log_topic

            abis = {a["name"]: a for a in self.led.c.abi if a.get("type") == "event"}
            self._topics = {C.hx(event_abi_to_log_topic(abis[n])): n for n in EVENT_NAMES}
        topic = lg["topics"][0]
        name = self._topics.get(C.hx(bytes(topic)))
        if not name:
            return None
        try:
            return name, dict(getattr(self.led.c.events, name)().process_log(lg)["args"])
        except Exception:
            return None

    # ───────────────────────────── verification ─────────────────────────────
    def _scan_store(self, node: str) -> set[int]:
        """Detect host-store changes cheaply: (mtime, size) per epoch file. Returns epochs to re-verify."""
        d = Path(NODES[node]["store"])
        current: dict[int, tuple] = {}
        try:
            with os.scandir(d) as it:
                for entry in it:
                    n = entry.name
                    if n.startswith("epoch-") and n.endswith(".jsonl"):
                        try:
                            st = entry.stat()
                            current[int(n[6:-6])] = (st.st_mtime_ns, st.st_size)
                        except (OSError, ValueError):
                            pass
        except OSError:
            pass
        old = self.sigs[node]
        changed = {e for e, s in current.items() if old.get(e) != s and e <= self.verified_to[node]}
        changed |= {e for e in old if e not in current and e <= self.verified_to[node]}
        self.sigs[node] = current
        return changed

    def _verify(self, node: str, epochs: list[int]) -> None:
        if not epochs:
            return
        nid = C.node_id_bytes32(node)
        frm, to = min(epochs), max(epochs)
        onchain = {e["epoch"]: e for e in self.chain.range(nid, frm, to)}
        if self.vault:
            try:
                self.vault.prefetch(node, frm, to)
            except Exception:
                pass
        store = self.stores[node]
        heads = None
        for e in sorted(epochs):
            ep = onchain.get(e)
            if not ep:
                continue
            host = store.read_epoch(e)
            vrec = self.vault.epoch(node, e) if self.vault else None
            late = ep["blockTs"] - ep["hostTsSec"] > V.LATE_THRESHOLD_SEC
            etag = None
            if late:
                if vrec:
                    etag = vrec[0].get("epochTag")
                else:
                    heads = heads if heads is not None else store.headers()
                    etag = (heads.get(e) or {}).get("epochTag")
            post, corr = self._late_context(node, ep["hostTsSec"]) if late else (False, False)
            try:
                sk = self.escrow.seal_key(node, e) if self.escrow else None  # auditor mode (cached key schedule)
                r = V.verify_epoch(ep, host, vrec[1] if vrec else None, seal_key=sk, epoch_tag_hex=etag,
                                   post_silence=post, corroborated=corr)
            except Exception as ex:
                r = V.EpochResult(e, V.TAMPERED, ep["count"], C.hx(ep["merkleRoot"]), ep["hostTsSec"], ep["blockTs"],
                                  findings=[V.Finding("ROOT_MISMATCH", e, None, f"host store unreadable: {ex}")])
            r.restorable = r.restorable or bool(vrec)
            self.results[node][e] = r
            now = time.time()
            if r.status != V.VALID:
                self.flag_times.setdefault((node, e, r.status), now)
            for f in r.findings:
                self.flag_times.setdefault((node, e, f.type), now)

    def silence_windows(self, node: str) -> list[tuple[int, int]]:
        """On-chain blind periods of a node: [lastSeen, resumedAt] (open windows end 'now')."""
        out, start = [], None
        for ev in self.events:
            if ev.get("node") != node:
                continue
            if ev["event"] == "SilenceBreach":
                start = ev["lastSeen"]
            elif ev["event"] == "SilenceEnded":
                out.append((ev["silentSince"], ev["resumedAt"]))
                start = None
        if start is not None:
            out.append((start, int(time.time())))
        return out

    def _late_context(self, node: str, host_ts: int) -> tuple[bool, bool]:
        """§10.8 step 3 inputs: was this late epoch sealed inside a silence window, and did an independent
        witness (another node that kept anchoring, with no two-witness alert) cover that window?"""
        for lo, hi in self.silence_windows(node):
            if lo <= host_ts <= hi:
                witnesses = [n for n in NODES if n != node and n != "collector-01"]
                covered = any(any(lo <= a["blockTs"] <= hi for a in self.anchors[w].values()) for w in witnesses)
                alert = any(ev["event"] == "CorrelationAlert" and ev.get("node") == node and lo <= ev["ts"] <= hi + 10 for ev in self.events)
                return True, covered and not alert
        return False, False

    def _verify_loop_step(self) -> None:
        for node in NODES:
            nid = C.node_id_bytes32(node)
            try:
                last = self.led.get_node(nid)["lastEpoch"]
            except Exception:
                continue
            new = list(range(self.verified_to[node] + 1, last + 1))
            changed = self._scan_store(node)
            # epochs still waiting for their vault copy (or whose vault copy failed) are retried briefly
            retry = [e for e, r in list(self.results[node].items())[-30:] if r.status == V.VALID and not r.restorable and r.count > 0]
            todo = sorted(set(new) | changed | set(retry))
            for i in range(0, len(todo), 300):
                self._verify(node, todo[i:i + 300])
            if new:
                self.verified_to[node] = last

    # ───────────────────────────── receipts → incidents ─────────────────────────────
    def _process_receipts(self) -> None:
        for _ in range(len(self.pending_receipts)):
            rec = self.pending_receipts.popleft()
            node = rec["node"]
            got = self.vault.epoch(node, rec["epoch"]) if self.vault else None
            record = None
            if got:
                record = next((r for r in got[1] if r["leaf"] == rec["receiptLeaf"]), None)
            if record is None:
                host = self.stores[node].read_epoch(rec["epoch"]) or []
                record = next((r for r in host if r.get("leaf") == rec["receiptLeaf"]), None)
            if record is None:
                if time.time() - rec["ts"] < 30:
                    self.pending_receipts.append(rec)  # vault copy not there yet
                    continue
                record = {}
            self.receipts.append(self._card(rec, record))
        self.receipts.sort(key=lambda r: (r["tsMs"], r["id"]))

    def _card(self, ev: dict, record: dict) -> dict:
        kind = ev["kindName"]
        card = {"id": f"{ev['node']}#{record.get('seq', ev['receiptLeaf'][:10])}", "kind": kind, "kindCode": ev["kind"],
                "title": R.DESCRIPTIONS.get(kind, kind), "mitre": R.MITRE.get(kind), "witness": ev["node"],
                "witnessRole": NODES.get(ev["node"], {}).get("role"), "epoch": ev["epoch"], "block": ev["block"], "tx": ev["tx"],
                "blockTs": ev["ts"], "leaf": ev["receiptLeaf"], "tsMs": record.get("ts") or ev["ts"] * 1000,
                "seq": record.get("seq"), "src": record.get("src"), "line": record.get("line"), "simulated": False,
                "seen": time.time(), "hostClockMs": record.get("ts"), "ntpOffMs": record.get("ntp_off")}
        card["anchorLatencyMs"] = max(0, ev["ts"] * 1000 - card["tsMs"]) if record.get("ts") else None
        if record.get("src") == "cmd":
            sn = R.parse_snoopy(record.get("line", "")) or {}
            card.update(sensor="S2 command (snoopy → collector)", command=sn.get("cmd"), user=sn.get("user"), uid=sn.get("uid"),
                        pid=sn.get("pid"), ppid=sn.get("ppid"), tty=sn.get("tty"), cwd=sn.get("cwd"), host=sn.get("host"),
                        binary=sn.get("filename"))
        elif record.get("src") == "receipt":
            try:
                d = json.loads(record["line"])
            except Exception:
                d = {}
            card.update(sensor=d.get("sensor", "S1 file-effect"), effect=d.get("event"), path=d.get("path"), host=d.get("host"),
                        detail=d, simulated=d.get("label") == "SIMULATED")
            if ev["node"] == "victim-01" and d.get("gen_first_seq") is not None and d.get("last_sealed_seq") is not None:
                card["restore"] = self._restore(d)
        return card

    def _restore(self, d: dict) -> dict:
        """Which sealed lines did this file effect erase? Recovered from the vault, each epoch verified against the chain."""
        src, lo, hi = d.get("src"), d["gen_first_seq"], d["last_sealed_seq"]
        sealed = []
        epochs = set()
        if self.vault:
            for (n, e), (_, recs) in list(self.vault.cache.items()):
                if n != "victim-01":
                    continue
                for r in recs:
                    if r.get("src") == src and lo <= r["seq"] <= hi:
                        sealed.append(r)
                        epochs.add(e)
        sealed.sort(key=lambda r: r["seq"])
        live_path = d["path"].replace("/var/log", NODES["victim-01"]["logs"], 1)
        try:
            live = Path(live_path).read_text(errors="replace").splitlines() if d.get("event") not in ("DELETED",) else []
        except OSError:
            live = []
        live_set: dict[str, int] = {}
        for l in live:
            live_set[l] = live_set.get(l, 0) + 1
        erased = []
        for r in sealed:
            if live_set.get(r["line"], 0) > 0:
                live_set[r["line"]] -= 1
            else:
                erased.append({"seq": r["seq"], "line": r["line"], "epoch": r["epoch"]})
        verified = all(self.results["victim-01"].get(e) is not None and self.results["victim-01"][e].restorable for e in epochs)
        return {"sealedLines": len(sealed), "erased": len(erased), "lines": erased[-400:], "epochs": sorted(epochs)[:1] + sorted(epochs)[-1:],
                "verifiedAgainstChain": verified and bool(epochs), "file": d["path"]}

    def incidents(self) -> list[dict]:
        """One incident per attacker action. A command receipt (off-host collector) starts an incident unless it
        repeats the same kind within 4 s; file-effect receipts (the host's own sensor) attach to the action that
        caused them. Grouping uses consensus time (block timestamps) — never the host clock, which a08 falsifies."""
        out: list[dict] = []
        rs = sorted((r for r in self.receipts if r["kind"] != "MAINTENANCE"), key=lambda r: (r["blockTs"], 0 if r.get("command") else 1))
        for r in rs:
            t = r["blockTs"]
            recent = [i for i in out if t - i["lastTs"] <= 4]
            inc = None
            if r.get("command"):
                inc = next((i for i in reversed(recent) if not i["hasCmd"] or r["kind"] in i["kinds"]), None)
            elif recent:
                inc = recent[-1]
            else:
                # A late file-effect receipt (e.g. the agent was dead and reported the edit on restart) belongs to
                # the most recent command incident of the same kind that has no file evidence yet (≤ 10 min).
                inc = next((i for i in reversed(out) if i["hasCmd"] and r["kind"] in i["kinds"] and not i["hasEffect"]
                            and t - i["lastTs"] <= 600), None)
            if inc is None:
                inc = {"id": f"INC-{len(out) + 1:03d}", "startTs": t, "lastTs": t, "receipts": [], "kinds": [],
                       "hasCmd": False, "hasEffect": False}
                out.append(inc)
            inc["receipts"].append(r)
            inc["lastTs"] = max(inc["lastTs"], t) if r.get("command") or t - inc["lastTs"] <= 4 else inc["lastTs"]
            inc["hasCmd"] = inc["hasCmd"] or bool(r.get("command"))
            inc["hasEffect"] = inc["hasEffect"] or bool(r.get("effect"))
            if r["kind"] not in inc["kinds"]:
                inc["kinds"].append(r["kind"])
        for inc in out:
            cmd = next((r for r in inc["receipts"] if r.get("command")), None)
            # trusted time: the off-host collector's receive time, else consensus time
            inc["startMs"] = cmd["tsMs"] if cmd else inc["startTs"] * 1000
            inc["lastMs"] = inc["lastTs"] * 1000
            if cmd:
                inc["kinds"].remove(cmd["kind"])
                inc["kinds"].insert(0, cmd["kind"])
            eff = [r for r in inc["receipts"] if r.get("effect")]
            inc["who"] = {k: cmd.get(k) for k in ("user", "uid", "tty", "pid", "ppid", "cwd", "command", "host")} if cmd else None
            inc["witnesses"] = sorted({r["witness"] for r in inc["receipts"]})
            inc["erasedLines"] = sum((r.get("restore") or {}).get("erased", 0) for r in eff)
            inc["restoredVerified"] = all((r.get("restore") or {}).get("verifiedAgainstChain", True) for r in eff) and inc["erasedLines"] > 0
            inc["headline"] = R.DESCRIPTIONS.get(inc["kinds"][0], inc["kinds"][0])
            inc["mitre"] = sorted({r["mitre"] for r in inc["receipts"] if r.get("mitre")})
            inc["firstOnChainMs"] = min(r["blockTs"] * 1000 for r in inc["receipts"])
            inc["note"] = None
            del inc["hasCmd"], inc["hasEffect"], inc["startTs"], inc["lastTs"]
        # Two-witness violations are incidents too: the gateway saw it, the host hid it (no receipt exists by design).
        seen_evidence: set[str] = set()
        for ev in self.events:
            if ev["event"] != "CorrelationAlert" or ev["evidenceHash"] in seen_evidence:
                continue  # one incident per piece of evidence, even if it was flagged twice on-chain
            seen_evidence.add(ev["evidenceHash"])
            line = self._gateway_line(ev["evidenceHash"])
            ip = next((p[3:] for p in (line or "").split() if p.startswith("ip=")), None)
            out.append({"id": f"INC-{len(out) + 1:03d}", "startMs": ev["ts"] * 1000, "lastMs": ev["ts"] * 1000, "receipts": [],
                        "kinds": [ev["kind"]], "who": None, "witnesses": ["gateway-01", "watchtower"], "erasedLines": 0,
                        "restoredVerified": False, "headline": "Hidden admin login (ghost session)", "mitre": ["T1685 (T1562.006)"],
                        "firstOnChainMs": ev["ts"] * 1000, "gatewayLine": line,
                        "note": f"The gateway witnessed an admin login{f' from {ip}' if ip else ''} that {ev['node']} never logged — a lie by omission after compromise."})
        return sorted(out, key=lambda i: i["startMs"])

    def _gateway_line(self, leaf: str) -> str | None:
        if not self.vault:
            return None
        for (n, _e), (_h, recs) in list(self.vault.cache.items()):
            if n == "gateway-01":
                for r in recs:
                    if r.get("leaf") == leaf:
                        return r["line"]
        return None

    # ───────────────────────────── node liveness ─────────────────────────────
    def _nodes(self) -> None:
        for node, meta in NODES.items():
            nid = C.node_id_bytes32(node)
            try:
                n = self.led.get_node(nid)
            except Exception:
                continue
            st = self.stores[node].status() or {}
            self.node_state[node] = {"name": node, **{k: v for k, v in meta.items() if k not in ("store", "logs")},
                                     "exists": n["exists"], "lastEpoch": n["lastEpoch"], "lastSeen": n["lastSeen"], "silent": n["silent"],
                                     "silentSince": n["silentSince"], "maxSilence": n["maxSilence"], "maxSkew": n["maxSkew"],
                                     "signer": n["signer"], "genesisCommit": C.hx(n["genesisCommit"]), "agentHash": C.hx(n["agentHash"]),
                                     "pqPubKeyHash": C.hx(n["pqPubKeyHash"]), "lastChainHash": C.hx(n["lastChainHash"]),
                                     "nodeId": C.hx(nid), "agent": st, "storePresent": self.stores[node].exists(),
                                     "secondsSinceSeen": max(0, int(time.time()) - n["lastSeen"])}

    def _vault_side(self) -> None:
        if not self.vault:
            return
        try:
            self.vault_audit = self.vault.audit()
            self.vault_info = self.vault.info()
        except Exception:
            pass

    # ───────────────────────────── main loop ─────────────────────────────
    def step(self) -> None:
        t0 = time.time()
        self._ensure_auditor()
        if self.escrow and not self.escrow.eras:
            for n in NODES:
                self._load_escrow(n)
        self._poll_events()
        self._verify_loop_step()
        if self.vault:
            self._process_receipts()
        self._nodes()
        if self.stats["loops"] % 4 == 0:
            self._vault_side()
        self.stats["loops"] += 1
        self.stats["lastLoopMs"] = int((time.time() - t0) * 1000)

    def run(self) -> None:
        while True:
            try:
                with self.lock:
                    self.step()
            except Exception as e:
                self.stats["errors"] += 1
                self.stats["lastError"] = f"{type(e).__name__}: {e}"
                log.exception("engine step failed")
            time.sleep(0.3)

    # ───────────────────────────── views ─────────────────────────────
    def epoch_cells(self, node: str, limit: int = 120) -> list[dict]:
        res = self.results[node]
        anchors = self.anchors[node]
        keys = sorted(anchors)[-limit:]
        out, prev_ts = [], None
        max_sil = self.node_state.get(node, {}).get("maxSilence", 5)
        for e in keys:
            a = anchors[e]
            r = res.get(e)
            if prev_ts is not None and a["blockTs"] - prev_ts > max_sil:
                out.append({"type": "gap", "seconds": a["blockTs"] - prev_ts, "from": prev_ts, "to": a["blockTs"]})
            prev_ts = a["blockTs"]
            out.append({"type": "epoch", "epoch": e, "status": r.status if r else "PENDING", "count": a["count"],
                        "late": bool(r and r.late), "lateStatus": r.late_status if r else None,
                        "skew": abs(a["blockTs"] - a["hostTsSec"]) > max(1, self.node_state.get(node, {}).get("maxSkew", 10)),
                        "receipts": sum(1 for x in self.receipts if x["witness"] == node and x["epoch"] == e),
                        "findings": len(r.findings) if r else 0, "blockTs": a["blockTs"]})
        return out

    def alerts(self) -> list[dict]:
        out = []
        for ev in self.events:
            name = ev["event"]
            if name == "SilenceBreach":
                out.append({**ev, "severity": "critical", "title": f"{ev['node']} went silent",
                            "text": f"No anchor since {time.strftime('%H:%M:%S', time.localtime(ev['lastSeen']))} — recorded on-chain by an independent party ({ev['reporter'][:10]}…)"})
            elif name == "SilenceEnded":
                out.append({**ev, "severity": "info", "title": f"{ev['node']} resumed",
                            "text": f"Blind for {ev['resumedAt'] - ev['silentSince']} s ({_hms(ev['silentSince'])} → {_hms(ev['resumedAt'])}) — permanent evidence"})
            elif name == "ClockSkew":
                out.append({**ev, "severity": "high", "title": f"Clock skew on {ev['node']}",
                            "text": f"host says {_hms(ev['hostTsSec'])}, consensus time is {_hms(ev['blockTs'])} (Δ {ev['hostTsSec'] - ev['blockTs']:+d} s)"})
            elif name == "CorrelationAlert":
                out.append({**ev, "severity": "critical", "title": f"{ev['kind']} on {ev['node']}",
                            "text": "The gateway witnessed an admin login the host never logged — a lie by omission after compromise"})
            elif name == "NodeReset":
                out.append({**ev, "severity": "high", "title": f"{ev['node']} key era reset", "text": "New genesis committed; history kept; public event"})
            elif name == "PqSealed":
                continue
            elif name == "NodeRegistered":
                out.append({**ev, "severity": "info", "title": f"{ev['node']} registered", "text": "Genesis commitment on-chain; K0 escrowed to the auditor"})
        for a in self.vault_audit:
            out.append({"event": "VaultRefused", "severity": "high", "ts": a["ts"] // 1000, "node": a.get("node"),
                        "title": "Vault refused a mutation", "text": f"{a['event']}: {a.get('method', 'POST')} {a.get('path') or a.get('kind')} — append-only store"})
        return sorted(out, key=lambda x: x["ts"])

    def findings(self) -> list[dict]:
        out = []
        for node, res in self.results.items():
            for e, r in sorted(res.items()):
                if r.status in (V.TAMPERED, V.RESTORED, V.DELETED_UNRECOVERABLE) or r.late_status == "FORGED_LATE":
                    kinds: dict[str, int] = {}
                    for f in r.findings:
                        kinds[f.type] = kinds.get(f.type, 0) + 1
                    out.append({"node": node, "epoch": e, "status": r.status, "lateStatus": r.late_status, "kinds": kinds,
                                "restorable": r.restorable, "findings": [f.__dict__ for f in r.findings[:60]], "blockTs": r.block_ts})
        return out

    def certin(self) -> dict:
        """CERT-In 6-hour clock: starts at the first on-chain evidence of an incident (consensus time)."""
        cands = []
        for r in self.receipts:
            if r["kind"] != "MAINTENANCE":
                cands.append((r["blockTs"], f"{r['title']} ({r['witness']})"))
                break
        for ev in self.events:
            if ev["event"] in ("SilenceBreach", "CorrelationAlert", "ClockSkew"):
                cands.append((ev["ts"], f"{ev['event']} ({ev['node']})"))
                break
        if not cands:
            return {"started": False, "hours": CERTIN_HOURS}
        t, why = min(cands)
        return {"started": True, "noticedAt": t, "deadline": t + CERTIN_HOURS * 3600, "trigger": why, "hours": CERTIN_HOURS,
                "source": "block.timestamp (consensus time, not the host clock)"}

    def counters(self) -> dict:
        n_epochs = sum(len(a) for a in self.anchors.values())
        lines = sum(a["count"] for x in self.anchors.values() for a in x.values())
        statuses: dict[str, int] = {}
        for res in self.results.values():
            for r in res.values():
                statuses[r.status] = statuses.get(r.status, 0) + 1
        return {"epochs": n_epochs, "linesSealed": lines, "receipts": len(self.receipts), "block": self.from_block - 1,
                "alerts": len([a for a in self.alerts() if a["severity"] in ("critical", "high")]), "statuses": statuses,
                "incidents": len(self.incidents())}
