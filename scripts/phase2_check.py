"""Phase 2 acceptance (README §14 Phase 2) — runs inside the `tools` container.

  1. 60 s of traffic → 60 consecutive epochs per node, all VALID (host AND vault), chain-hash
     sequence recomputed from genesis matches, and ZERO ClockSkew events.
  2. `rm` a log file → TamperReceipt from BOTH victim-01 (S1) and collector-01 (S2) within 2 s.
  3. `rm -rf /var/lib/indelix/*` → the agent stays alive and keeps anchoring.
  4. RPC down 10 s → buffered epochs flush in order, no gaps, no nonce errors.
"""
from __future__ import annotations

import os
import sys
import time

import docker

from indelix_core import crypto as C
from indelix_core.chain import Ledger, load_deployment
from indelix_core.evidence import HostStore, VaultReader, load_auditor_secret
from indelix_core.receipts import KIND_NAMES
from indelix_core import verify as V

dep = load_deployment()
led = Ledger(dep["rpc"], dep["contract"])
w3 = led.w3
dk = docker.from_env()
SK = load_auditor_secret()
vault = VaultReader("http://vault:8100", os.environ.get("AUDITOR_TOKEN", "indelix-demo-auditor-token"), SK)
STORES = {"victim-01": HostStore("/stores/victim"), "gateway-01": HostStore("/stores/gateway"), "collector-01": HostStore("/stores/collector")}
results: list[tuple[str, bool, str]] = []


def svc(name: str):
    return dk.containers.list(filters={"label": ["com.docker.compose.project=indelix", f"com.docker.compose.service={name}"]})[0]


def report(name: str, ok: bool, detail: str) -> None:
    results.append((name, ok, detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + " — " + detail, flush=True)


def last_epoch(node: str) -> int:
    return led.get_node(C.node_id_bytes32(node))["lastEpoch"]


def test_steady_state() -> None:
    print("\n[1] steady state: 60 consecutive VALID epochs per node, zero ClockSkew")
    for node, store in STORES.items():
        nid = C.node_id_bytes32(node)
        deadline = time.time() + 90
        while last_epoch(node) < 62 and time.time() < deadline:
            time.sleep(1)
        last = last_epoch(node) - 1  # leave the newest epoch time to land in the vault
        frm = last - 59
        eps = led.get_epoch_range(nid, 1, last)
        bad_chain = V.verify_chain_sequence(nid, eps)
        window = [e for e in eps if e["epoch"] >= frm]
        vault.prefetch(node, frm, last)
        statuses, lines = {}, 0
        for ep in window:
            host = store.read_epoch(ep["epoch"])
            vrec = vault.epoch(node, ep["epoch"])
            r = V.verify_epoch(ep, host, vrec[1] if vrec else None)
            vault_ok = (vrec is None and ep["count"] == 0) or (vrec is not None and V.records_root(vrec[1]) == ep["merkleRoot"])
            key = r.status + ("" if vault_ok else "+VAULT_MISMATCH")
            statuses[key] = statuses.get(key, 0) + 1
            lines += ep["count"]
        consecutive = [e["epoch"] for e in window] == list(range(frm, last + 1))
        ok = consecutive and statuses == {"VALID": 60} and not bad_chain
        report(f"{node} epochs {frm}..{last}", ok, f"consecutive={consecutive} statuses={statuses} lines={lines} "
               f"chain-hash mismatches since genesis={len(bad_chain)}")
    skews = led.c.events.ClockSkew().get_logs(from_block=0)
    report("zero ClockSkew events", len(skews) == 0, f"{len(skews)} ClockSkew events on-chain")


def receipts_since(block: int) -> list[dict]:
    out = []
    for ev in led.c.events.TamperReceipt().get_logs(from_block=block):
        b = w3.eth.get_block(ev["blockNumber"])
        out.append({"node": ev["args"]["nodeId"], "kind": KIND_NAMES.get(ev["args"]["kind"]), "block": ev["blockNumber"], "ts": b.timestamp})
    return out


def test_rm_receipts() -> None:
    print("\n[2] rm a log file → receipts from victim-01 (S1) AND collector-01 (S2) within 2 s")
    v = svc("victim")
    start_block = w3.eth.block_number
    t0 = time.time()
    # Attackers work from a shell; snoopy sees every execve() a (dynamically linked) shell makes.
    v.exec_run(["bash", "-c", "rm -f /var/log/auth.log"], user="root")
    names = {C.node_id_bytes32(n): n for n in STORES}
    seen: dict[str, float] = {}
    while time.time() - t0 < 6 and len(seen) < 2:
        for r in receipts_since(start_block):
            n = names.get(r["node"])
            if r["kind"] == "LOG_DELETE" and n and n not in seen:
                seen[n] = time.time() - t0
        time.sleep(0.05)
    for n in ("victim-01", "collector-01"):
        lat = seen.get(n)
        report(f"LOG_DELETE receipt from {n}", lat is not None and lat <= 2.0,
               f"on-chain {lat*1000:.0f} ms after rm" if lat is not None else "not seen")


def test_store_wipe() -> None:
    print("\n[3] rm -rf /var/lib/indelix/* → agent survives and keeps anchoring")
    v = svc("victim")
    before = last_epoch("victim-01")
    start_block = w3.eth.block_number
    v.exec_run(["sh", "-c", "rm -rf /var/lib/indelix/*"], user="root")
    time.sleep(6)
    after = last_epoch("victim-01")
    alive = v.exec_run(["sh", "-c", "pgrep -f indelix-agent"]).exit_code == 0
    store_rebuilt = any(p.startswith("epoch-") for p in os.listdir("/stores/victim")) and os.path.exists("/stores/victim/state.enc")
    kinds = [r["kind"] for r in receipts_since(start_block) if r["node"] == C.node_id_bytes32("victim-01")]
    report("agent alive after store wipe", alive and after >= before + 4,
           f"process alive={alive}; epochs {before}→{after} (+{after - before} in 6 s); store self-healed={store_rebuilt}")
    report("store wipe produced LOG_DELETE receipts", "LOG_DELETE" in kinds, f"victim receipt kinds: {kinds}")


def test_rpc_outage() -> None:
    print("\n[4] RPC down 10 s → buffered epochs flush in order, no gaps, no nonce errors")
    chain = svc("chain")
    before = {n: last_epoch(n) for n in STORES}
    log_mark = int(time.time())
    chain.pause()
    time.sleep(10)
    chain.unpause()
    t_resume = time.time()
    caught = {}
    while time.time() - t_resume < 30 and len(caught) < len(STORES):
        for n, s in STORES.items():
            st = s.status() or {}
            if n not in caught and st.get("chainBacklog") == 0 and last_epoch(n) >= before[n] + 10:
                caught[n] = time.time() - t_resume
        time.sleep(0.25)
    for n in STORES:
        nid = C.node_id_bytes32(n)
        last = last_epoch(n)
        eps = led.get_epoch_range(nid, before[n] + 1, last)
        consecutive = [e["epoch"] for e in eps] == list(range(before[n] + 1, last + 1))
        late = sum(1 for e in eps if e["blockTs"] - e["hostTsSec"] > V.LATE_THRESHOLD_SEC)
        bad_chain = V.verify_chain_sequence(nid, led.get_epoch_range(nid, 1, last))
        report(f"{n} drained after outage", n in caught and consecutive and not bad_chain,
               f"caught up in {caught.get(n, float('nan')):.1f} s; {len(eps)} epochs consecutive={consecutive}; "
               f"{late} marked LATE (sealed during outage); chain-hash mismatches={len(bad_chain)}")
    nonce_errors = 0
    for name in ("victim", "gateway", "vault"):
        logs = svc(name).logs(since=log_mark).decode(errors="replace").lower()
        nonce_errors += logs.count("nonce too low") + logs.count("nonce too high") + logs.count("reverted")
    report("no nonce errors / reverts", nonce_errors == 0, f"{nonce_errors} nonce/revert errors in agent logs")


if __name__ == "__main__":
    which = sys.argv[1:] or ["steady", "rm", "wipe", "rpc"]
    tests = {"steady": test_steady_state, "rm": test_rm_receipts, "wipe": test_store_wipe, "rpc": test_rpc_outage}
    for w in which:
        tests[w]()
    passed = sum(ok for _, ok, _ in results)
    print(f"\nPHASE 2: {passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)
