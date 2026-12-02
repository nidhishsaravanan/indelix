"""Indelix agent — turns a host into a witness whose testimony cannot be silenced, edited or backdated.

Per epoch (≈1 s, or IMMEDIATELY when an anti-forensic receipt arrives):
  1. read new lines (inode-aware) + S1 file-effect receipts (+ S2 command lines on the collector)
  2. record → canonical → salt → leaf → tag with the per-epoch sealing key S_t          (§10.3)
  3. RFC 9162 Merkle root, epochTag, chainHash                                          (§10.4–10.5)
  4. write sealed batch locally; POST SealedBox-encrypted batch to the off-host vault   (§12)
  5. enqueue ONE anchorWithReceipts tx on the single-submitter FIFO                     (§9.2)
  6. ratchet K_t → K_{t+1}; overwrite the old key; persist ONLY the post-ratchet key    (§10.2, §10.6)
Empty epochs still anchor (= heartbeat). Every 10 epochs: ML-DSA-44 seal (§10.7).
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import logging
import os
import queue
import signal
import sys
import threading
import time
from pathlib import Path

import requests
from nacl.public import PublicKey, SealedBox
from nacl.secret import SecretBox
from web3.exceptions import ContractLogicError

from indelix_core import crypto as C
from indelix_core import merkle, pq, receipts as R
from indelix_core.chain import Ledger, Submitter, demo_account, load_deployment

from .s1_sensor import INotify, S1Sensor
from .tailer import Tailer, TailState, receipt_line

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s", stream=sys.stdout)

NODE = os.environ.get("NODE_NAME", "victim-01")
log = logging.getLogger(f"indelix.agent[{NODE}]")

ENV = os.environ.get
STORE = Path(ENV("STORE_DIR", "/var/lib/indelix"))
EPOCH_SEC = float(ENV("EPOCH_SEC", "1"))
DEMO_MODE = ENV("DEMO_MODE", "1") == "1"
VAULT_URL = ENV("VAULT_URL", "http://vault:8100")
REGISTRAR_URL = ENV("REGISTRAR_URL", "http://deployer:7000")
ACCOUNT_INDEX = int(ENV("ACCOUNT_INDEX", "1"))
SOURCES = [s.split(":", 1) for s in ENV("SOURCES", "app:/var/log/app/app.log,auth:/var/log/auth.log").split(",") if s]
CMD_SOURCE = ENV("CMD_SOURCE", "")  # collector only: snoopy lines "<recv_ms> <host> snoopy[pid]: ..."
WATCH = [w for w in ENV("WATCH_DIRS", "").split(",") if w]
STATE_KEY = hashlib.sha256((ENV("STATE_KEY", "indelix-demo-state-key") + NODE).encode()).digest()
CLOCK_FILE = "/tmp/indelix_sim_clock_offset_sec"  # DEMO_MODE only (a08) — never touches the real clock
AGENT_FILES = sorted(glob.glob(str(Path(__file__).parent / "*.py")))
MAX_SILENCE = int(ENV("MAX_SILENCE", "5"))
MAX_SKEW = int(ENV("MAX_SKEW", "10"))
NTP_SERVER = ENV("NTP_SERVER", "time.nplindia.org")  # National Physical Laboratory, India


def _s1_watches(path: str) -> bool:
    """True when the inotify sensor watches this file's directory (so it will report an unlink of it)."""
    return INotify is not None and os.path.dirname(path) in WATCH


def _ensure_dir(p: Path) -> None:
    try:
        os.makedirs(p, exist_ok=True)
    except OSError:
        pass


def _atomic_write(path: Path, data: bytes) -> None:
    """Self-healing atomic write: recreate the store if an attacker wiped it (a03)."""
    for _ in range(3):
        try:
            _ensure_dir(path.parent)
            tmp = path.parent / (".tmp-" + path.name)
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            return
        except OSError:
            time.sleep(0.01)


def _append(path: Path, text: str) -> None:
    for _ in range(3):
        try:
            _ensure_dir(path.parent)
            with open(path, "a") as f:
                f.write(text)
            return
        except OSError:
            time.sleep(0.01)


class Agent:
    def __init__(self):
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.pending: list[dict] = []
        self.priority = False
        self.sim_offset = 0.0
        self.ntp_off_ms = 0
        self.time_source = "none yet"
        self._ntp_failed = False
        self.closed_epochs = 0
        self.dep = load_deployment(wait=120)
        self.account = demo_account(ACCOUNT_INDEX)
        self.node_id = C.node_id_bytes32(NODE)
        self.ledger = Ledger(self.dep["rpc"], self.dep["contract"], self.account.key.hex(), timeout=3)
        self.reader = Ledger(self.dep["rpc"], self.dep["contract"], timeout=2)
        self.auditor_box = SealedBox(PublicKey(bytes.fromhex(self.dep["auditorPub"])))
        self.submitter = Submitter(f"submitter-{NODE}")
        self.vault_q: "queue.Queue[tuple[str, str, bytes]]" = queue.Queue()
        self.pq_q: "queue.Queue[tuple[int, int, bytes]]" = queue.Queue()
        self.tails: dict[str, Tailer] = {}
        self._load_or_genesis()

    # ───────────────────────────── time (DEMO_MODE clock hook) ─────────────────────────────
    def now(self) -> float:
        return time.time() + (self.sim_offset if DEMO_MODE else 0.0)

    def _check_sim_clock(self) -> None:
        if not DEMO_MODE:
            return
        try:
            off = float(Path(CLOCK_FILE).read_text().strip() or 0)
        except (OSError, ValueError):
            off = 0.0
        if off != self.sim_offset:
            old = self.sim_offset
            self.sim_offset = off
            self.add_receipt("CLOCK_CHANGE", {"event": "CLOCK_OFFSET_SIMULATED", "label": "SIMULATED", "from_offset_sec": old,
                                              "to_offset_sec": off, "note": "DEMO_MODE offset file; the real clock is never touched"})

    def _sntp(self, server: str) -> float:
        """One SNTP exchange (RFC 4330). Returns offset in seconds = host clock − server clock."""
        import socket
        import struct
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.settimeout(1.0)
            t0 = self.now()
            sk.sendto(b"\x1b" + 47 * b"\0", (server, 123))
            data, _ = sk.recvfrom(48)
            t3 = self.now()
        secs, frac = struct.unpack("!II", data[40:48])
        return (t0 + t3) / 2 - (secs - 2208988800 + frac / 2**32)

    def _measure_offset(self) -> None:
        """Host clock vs NIC/NPL NTP (CERT-In Directions: synchronise to NIC/NPL). When offline, fall back to the
        off-host vault clock measured the same NTP-style way. The source used is reported in status.json."""
        if NTP_SERVER and not self._ntp_failed:
            try:
                self.ntp_off_ms = int(self._sntp(NTP_SERVER) * 1000)
                self.time_source = f"NTP {NTP_SERVER}"
                return
            except Exception:
                self._ntp_failed = True  # unreachable → stop retrying every 5 s
        try:
            t0 = self.now()
            r = requests.get(f"{VAULT_URL}/v1/time", timeout=1)
            t1 = self.now()
            self.ntp_off_ms = int(((t0 + t1) / 2) * 1000 - r.json()["ms"])
            self.time_source = "vault clock (offline fallback for NIC/NPL NTP)"
        except Exception:
            pass

    # ───────────────────────────── state (§10.6) ─────────────────────────────
    def _state_path(self) -> Path:
        return STORE / "state.enc"

    def _save_state(self) -> None:
        st = {"node": NODE, "t": self.t, "seq": self.seq, "K": self.K.hex(), "prev": self.prev.hex(),
              "genesis": self.genesis.hex(), "pq_sk": self.pq_sk.hex(), "pq_pk": self.pq_pk.hex(),
              "tails": {k: v.s.to_json() for k, v in self.tails.items()}, "chain_id": self.dep["chainId"],
              "contract": self.dep["contract"], "deploy_nonce": self.dep.get("deployId")}
        blob = SecretBox(STATE_KEY).encrypt(json.dumps(st).encode())
        _atomic_write(self._state_path(), blob)

    def _load_state(self) -> dict | None:
        try:
            st = json.loads(SecretBox(STATE_KEY).decrypt(self._state_path().read_bytes()))
        except Exception:
            return None
        if st.get("contract") != self.dep["contract"] or st.get("deploy_nonce") != self.dep.get("deployId"):
            log.warning("state belongs to a different ledger deployment — discarding")
            return None
        return st

    def _load_or_genesis(self) -> None:
        _ensure_dir(STORE)
        st = self._load_state()
        node = self._wait_chain(lambda: self.reader.get_node(self.node_id))
        if st and node["exists"] and bytes.fromhex(st["genesis"]) == node["genesisCommit"]:
            self.t, self.seq = st["t"], st["seq"]
            self.K = bytearray.fromhex(st["K"])
            self.prev = bytes.fromhex(st["prev"])
            self.genesis = bytes.fromhex(st["genesis"])
            self.pq_sk, self.pq_pk = bytes.fromhex(st["pq_sk"]), bytes.fromhex(st["pq_pk"])
            self.saved_tails = st.get("tails", {})
            log.info("resumed from state: next epoch %d, seq %d (chain lastEpoch %d)", self.t, self.seq, node["lastEpoch"])
            self._recover_unanchored(node)
            return
        self._genesis(node)

    def _genesis(self, node: dict) -> None:
        """§10.1 — K0 exists only in memory and inside the auditor's sealed-box escrow. NEVER on disk."""
        k0 = C.new_genesis_key()
        self.genesis = C.genesis_commit(k0)
        self.pq_pk, self.pq_sk = pq.keygen()
        ahash = C.agent_hash(AGENT_FILES)
        era_start = node["lastEpoch"] + 1 if node["exists"] else 1
        escrow = {"node": NODE, "genesisCommit": C.hx(self.genesis), "eraStart": era_start,
                  "sealedK0": base64.b64encode(self.auditor_box.encrypt(bytes(k0))).decode(),
                  "pqPubKey": pq.b64(self.pq_pk), "signer": self.account.address, "agentHash": C.hx(ahash),
                  "createdAt": int(time.time() * 1000), "custody": "SealedBox(auditor X25519) — demo; production: Shamir 2-of-3"}
        self._retry(lambda: requests.post(f"{VAULT_URL}/v1/escrow/{NODE}/{self.genesis.hex()}", data=json.dumps(escrow), timeout=3).raise_for_status(), "escrow K0")
        body = {"node": NODE, "signer": self.account.address, "genesisCommit": C.hx(self.genesis),
                "pqPubKeyHash": C.hx(pq.pk_hash(self.pq_pk)), "agentHash": C.hx(ahash), "maxSilence": MAX_SILENCE, "maxSkew": MAX_SKEW}
        res = self._retry(lambda: requests.post(f"{REGISTRAR_URL}/register", json=body, timeout=10), "register node")
        res.raise_for_status()
        log.warning("GENESIS %s: %s (genesisCommit %s…, era starts at epoch %d)", NODE, res.json().get("action"), self.genesis.hex()[:12], era_start)
        node = self.reader.get_node(self.node_id)
        self.t = node["lastEpoch"] + 1
        self.prev = node["lastChainHash"]
        self.K = C.ratchet(k0, self.t - 1)  # K_E = ratchet(K0, E-1); K_1 = ratchet(K0, 0)
        C.wipe(k0)
        del k0
        self.seq = self._max_local_seq() + 1
        self.saved_tails = {}
        self._save_state()

    def _max_local_seq(self) -> int:
        try:
            lines = (STORE / "epochs.jsonl").read_text().strip().splitlines()[-400:]
            return max(int(json.loads(l).get("last_seq") or 0) for l in lines)
        except Exception:
            return 0

    def _recover_unanchored(self, node: dict) -> None:
        """Offline buffer: epochs sealed locally but never anchored (agent killed / network cut) are anchored late."""
        last = node["lastEpoch"]
        if last >= self.t - 1:
            return
        headers = {}
        try:
            for line in (STORE / "epochs.jsonl").read_text().splitlines():
                h = json.loads(line)
                if last < h["epoch"] < self.t:
                    headers[h["epoch"]] = h
        except Exception:
            pass
        for e in range(last + 1, self.t):
            h = headers.get(e)
            if not h:
                log.error("epoch %d sealed but header lost — cannot recover; chain will need a reset", e)
                return
            self._enqueue_anchor(h, late=True)
        log.warning("re-anchoring %d buffered epochs (%d..%d) — they will verify as LATE", self.t - 1 - last, last + 1, self.t - 1)

    def _wait_chain(self, fn):
        while True:
            try:
                return fn()
            except Exception as e:
                log.info("waiting for ledger (%s)", type(e).__name__)
                time.sleep(1)

    def _retry(self, fn, what: str):
        while True:
            try:
                return fn()
            except Exception as e:
                log.info("retrying %s (%s)", what, e)
                time.sleep(1)

    # ───────────────────────────── ingest ─────────────────────────────
    def add_line(self, src: str, line: str, ts_ms: int | None = None) -> int:
        rk = None
        if src == "cmd":
            sn = R.parse_snoopy(line)
            c = R.classify_command(sn["cmd"]) if sn else None
            if c:
                rk = c.kind
        with self.lock:
            seq = self.seq
            self.seq += 1
            self.pending.append({"node": NODE, "seq": seq, "src": src, "ts": ts_ms or int(self.now() * 1000),
                                 "ntp_off": self.ntp_off_ms, "line": line, "rk": rk})
            if rk and rk in R.ANTI_FORENSIC:
                self.priority = True
                self.wake.set()
        return seq

    def add_receipt(self, kind: str, detail: dict) -> None:
        detail = dict(detail, host=NODE)
        with self.lock:
            seq = self.seq
            self.seq += 1
            self.pending.append({"node": NODE, "seq": seq, "src": "receipt", "ts": int(self.now() * 1000),
                                 "ntp_off": self.ntp_off_ms, "line": receipt_line(detail), "rk": kind})
            if kind in R.ANTI_FORENSIC:
                self.priority = True
                self.wake.set()
        log.warning("RECEIPT %s %s", kind, detail.get("path") or detail.get("event"))

    def _cmd_line(self, src: str, text: str) -> int:
        """Collector: lines are '<recv_ms> <syslog line>' — keep the receive time as the record time."""
        ms, _, rest = text.partition(" ")
        if ms.isdigit():
            return self.add_line("cmd", rest, int(ms))
        return self.add_line("cmd", text)

    def _ingest_loop(self) -> None:
        for src, path in SOURCES:
            st = TailState.from_json(self.saved_tails[path]) if path in self.saved_tails else TailState(path=path, src=src)
            self.tails[path] = Tailer(st, self.add_line, self.add_receipt, s1_active=_s1_watches(path))
        if CMD_SOURCE:
            st = TailState.from_json(self.saved_tails[CMD_SOURCE]) if CMD_SOURCE in self.saved_tails else TailState(path=CMD_SOURCE, src="cmd")
            self.tails[CMD_SOURCE] = Tailer(st, self._cmd_line, self.add_receipt, s1_active=_s1_watches(CMD_SOURCE))
        last_clock = 0.0
        while True:
            for t in list(self.tails.values()):
                try:
                    t.poll()
                except Exception as e:  # never let one bad file stop the witness
                    log.error("tail %s: %s", t.s.path, e)
            if time.time() - last_clock > 0.25:
                self._check_sim_clock()
                last_clock = time.time()
            time.sleep(0.05)

    # ───────────────────────────── epoch close ─────────────────────────────
    def close_epoch(self) -> None:
        with self.lock:
            records, self.pending = self.pending, []
            prio, self.priority = self.priority, False
            self.wake.clear()
            t = self.t
            s_t = C.seal_key(self.K, t)
            sealed = [dict(C.seal_record(s_t, r), epoch=t) for r in records]
            for r in sealed:
                if r.get("rk"):
                    r["mitre"] = R.MITRE.get(r["rk"])
            leaves = [C.unhx(r["leaf"]) for r in sealed]
            root = merkle.mth(leaves)
            count = len(sealed)
            etag = C.epoch_tag(s_t, root, count, t)
            ch = C.chain_hash(self.prev, self.node_id, t, root, count)
            host_ts = int(self.now())
            rc = [(C.unhx(r["leaf"]), R.KINDS[r["rk"]]) for r in sealed if r.get("rk")][:32]
            header = {"node": NODE, "epoch": t, "root": C.hx(root), "count": count,
                      "first_seq": sealed[0]["seq"] if sealed else None, "last_seq": sealed[-1]["seq"] if sealed else None,
                      "epochTag": C.hx(etag), "hostTsSec": host_ts, "txHash": None, "block": None, "chainHash": C.hx(ch), "prevChainHash": C.hx(self.prev),
                      "priority": prio, "receipts": len(rc), "receiptLeaves": [C.hx(l) for l, _ in rc],
                      "receiptKinds": [k for _, k in rc], "sealedAt": int(time.time() * 1000)}
            # 4. local store (self-healing) + vault
            if sealed:
                _atomic_write(STORE / f"epoch-{t}.jsonl", "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in sealed).encode())
            _append(STORE / "epochs.jsonl", json.dumps(header, separators=(",", ":")) + "\n")
            body = (json.dumps(header, separators=(",", ":")) + "\n" + "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in sealed)).encode()
            self.vault_q.put(("batch", f"{VAULT_URL}/v1/batches/{NODE}/{t}", self.auditor_box.encrypt(body)))
            # 5. anchor (single submitter, FIFO)
            self._enqueue_anchor(header)
            # 6. ratchet and destroy the old key
            old = self.K
            self.K = C.ratchet(old, t)
            C.wipe(old)
            self.t = t + 1
            self.prev = ch
            self.closed_epochs += 1
            if t % pq.PQ_INTERVAL == 0:
                self.pq_q.put((max(1, t - pq.PQ_INTERVAL + 1), t, ch))
            self._save_state()
        if prio:
            log.warning("PRIORITY epoch %d closed immediately with %d receipt(s)", t, len(rc))

    def _enqueue_anchor(self, h: dict, late: bool = False) -> None:
        def job(h=h):
            fn = self.ledger.c.functions.anchorWithReceipts(
                self.node_id, h["epoch"], C.unhx(h["root"]), h["count"], C.unhx(h["prevChainHash"]), h["hostTsSec"],
                [C.unhx(x) for x in h["receiptLeaves"]], h["receiptKinds"])
            try:
                rcpt = self.ledger.transact(fn)
            except ContractLogicError:
                if self.reader.get_node(self.node_id)["lastEpoch"] >= h["epoch"]:
                    return  # already anchored (re-submitted after a restart) — nothing to do
                raise
            # §12.3: the header line is re-appended with txHash + block once anchored (latest line per epoch wins)
            _append(STORE / "epochs.jsonl", json.dumps({**h, "txHash": C.hx(bytes(rcpt["transactionHash"])), "block": rcpt["blockNumber"],
                                                        "lateAnchor": late}, separators=(",", ":")) + "\n")
        self.submitter.submit(job, f"anchor e{h['epoch']}")

    # ───────────────────────────── workers ─────────────────────────────
    def _vault_loop(self) -> None:
        sess = requests.Session()
        while True:
            kind, url, body = self.vault_q.get()
            while True:
                try:
                    r = sess.post(url, data=body, timeout=3)
                    if r.status_code in (200, 201):
                        break
                    if r.status_code == 409:
                        log.error("vault refused overwrite for %s", url)
                        break
                    raise RuntimeError(f"HTTP {r.status_code}")
                except Exception as e:
                    log.info("vault unreachable (%s) — buffering %d batches", type(e).__name__, self.vault_q.qsize() + 1)
                    time.sleep(0.5)

    def _pq_loop(self) -> None:
        while True:
            frm, to, ch = self.pq_q.get()
            try:
                sig = pq.sign_range(self.pq_sk, NODE, frm, to, ch)
                rec = {"node": NODE, "from": frm, "to": to, "chainHashTo": C.hx(ch), "sig": pq.b64(sig),
                       "pqPubKey": pq.b64(self.pq_pk), "alg": "ML-DSA-44 (FIPS 204)"}
                self.vault_q.put(("pq", f"{VAULT_URL}/v1/pqseals/{NODE}/{frm}/{to}", json.dumps(rec).encode()))
                self.submitter.submit(lambda f=frm, t=to, s=sig: self.ledger.transact(
                    self.ledger.c.functions.submitPqSeal(self.node_id, f, t, C.H(s))), f"pqseal {frm}-{to}")
            except Exception as e:
                log.error("PQ seal %d-%d failed: %s", frm, to, e)

    def _clock_loop(self) -> None:
        while True:
            self._measure_offset()
            time.sleep(5)

    def _status_loop(self) -> None:
        while True:
            st = {"node": NODE, "nextEpoch": self.t, "seq": self.seq, "chainBacklog": self.submitter.backlog(),
                  "vaultBacklog": self.vault_q.qsize(), "lastError": self.submitter.last_error,
                  "ntpOffMs": self.ntp_off_ms, "timeSource": self.time_source, "simClockOffsetSec": self.sim_offset, "ts": int(time.time() * 1000),
                  "demoMode": DEMO_MODE}
            _atomic_write(STORE / "status.json", json.dumps(st).encode())
            time.sleep(1)

    def run(self) -> None:
        self.submitter.start()
        for target in (self._vault_loop, self._pq_loop, self._ingest_loop, self._clock_loop, self._status_loop):
            threading.Thread(target=target, daemon=True, name=target.__name__).start()
        ignore = {p for _, p in SOURCES} | ({CMD_SOURCE} if CMD_SOURCE else set())
        S1Sensor(WATCH, ignore, self.add_receipt,
                 on_tailed_unlink=lambda p: self.tails[p].hint_deleted() if p in self.tails else None).start()
        self._replay_vault()
        log.info("witness online: node=%s signer=%s epoch=%d demo_mode=%s sources=%s watch=%s",
                 NODE, self.account.address, self.t, DEMO_MODE, [p for _, p in SOURCES] + ([CMD_SOURCE] if CMD_SOURCE else []), WATCH)
        next_close = time.time() + EPOCH_SEC
        while True:
            fired = self.wake.wait(max(0.0, next_close - time.time()))
            if fired and not self.priority:
                continue
            self.close_epoch()
            if not fired:
                next_close += EPOCH_SEC
                if next_close < time.time():
                    next_close = time.time() + EPOCH_SEC

    def _replay_vault(self) -> None:
        """Re-post the most recent local batches (vault dedupes identical content) after a restart."""
        try:
            files = sorted(glob.glob(str(STORE / "epoch-*.jsonl")), key=lambda p: int(Path(p).stem.split("-")[1]))[-120:]
            heads = {}
            for line in (STORE / "epochs.jsonl").read_text().splitlines()[-400:]:
                h = json.loads(line)
                heads[h["epoch"]] = h
        except Exception:
            return
        # (Encrypted bodies are non-deterministic, so only epochs the vault has never seen are re-sent.)
        for p in files:
            e = int(Path(p).stem.split("-")[1])
            h = heads.get(e)
            if not h:
                continue
            try:
                if requests.get(f"{VAULT_URL}/v1/has/{NODE}/{e}", timeout=1).json().get("has"):
                    continue
                body = (json.dumps(h, separators=(",", ":")) + "\n" + Path(p).read_text()).encode()
                self.vault_q.put(("batch", f"{VAULT_URL}/v1/batches/{NODE}/{e}", self.auditor_box.encrypt(body)))
            except Exception:
                return


def main() -> None:
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    Agent().run()


if __name__ == "__main__":
    main()
