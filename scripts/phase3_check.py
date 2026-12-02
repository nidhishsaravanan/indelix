"""Phase 3 acceptance (README §14 Phase 3), inside the `tools` container.
  1. pkill the victim agent → the collector shows the `pkill` receipt AND SilenceBreach within maxSilence+2 s,
     and the receipt is on-chain BEFORE the silence is.
  2. A7 (hooked logger + admin login) → GHOST_SESSION CorrelationAlert from the watchtower.
  3. Legitimate admin logins seen by both witnesses are corroborated (no false GHOST_SESSION).
"""
import sys
import time

import requests

from indelix_core import crypto as C
from indelix_core.receipts import KIND_NAMES
from scripts.phase2_check import led, w3, svc, report, results

VICTIM, COLLECTOR = C.node_id_bytes32("victim-01"), C.node_id_bytes32("collector-01")


def test_kill():
    print("\n[1] a04 pkill → LOGGER_KILL receipt (collector) + SilenceBreach within maxSilence+2 s")
    v = svc("victim")
    node = led.get_node(VICTIM)
    b0 = w3.eth.block_number
    t0 = time.time()
    out = v.exec_run(["bash", "/attacks/a04_kill.sh"]).output.decode()
    print("    " + out.strip().replace("\n", "\n    "))
    rc_t = sb_t = None
    rc_block = sb_block = None
    while time.time() - t0 < node["maxSilence"] + 8 and sb_t is None:
        if rc_t is None:
            for ev in led.c.events.TamperReceipt().get_logs(from_block=b0):
                if ev["args"]["nodeId"] == COLLECTOR and KIND_NAMES[ev["args"]["kind"]] == "LOGGER_KILL":
                    rc_t, rc_block = time.time() - t0, ev["blockNumber"]
        for ev in led.c.events.SilenceBreach().get_logs(from_block=b0):
            if ev["args"]["nodeId"] == VICTIM:
                sb_t, sb_block = time.time() - t0, ev["blockNumber"]
        time.sleep(0.1)
    report("LOGGER_KILL receipt from collector-01", rc_t is not None, f"on-chain {rc_t*1000:.0f} ms after pkill (block {rc_block})" if rc_t else "missing")
    limit = node["maxSilence"] + 2
    report(f"SilenceBreach within maxSilence+2 = {limit} s", sb_t is not None and sb_t <= limit,
           f"SilenceBreach {sb_t:.1f} s after pkill (block {sb_block}), reported by the watchtower" if sb_t else "missing")
    report("receipt anchored BEFORE the silence", rc_block is not None and sb_block is not None and rc_block < sb_block,
           f"receipt block {rc_block} < silence block {sb_block}")
    # bring the witness back (an operator restart) → SilenceEnded
    v.exec_run(["supervisorctl", "start", "agent"])
    t1 = time.time()
    ended = None
    while time.time() - t1 < 25 and ended is None:
        for ev in led.c.events.SilenceEnded().get_logs(from_block=b0):
            if ev["args"]["nodeId"] == VICTIM:
                ended = ev["args"]
        time.sleep(0.25)
    report("restart → SilenceEnded (blind window recorded)", ended is not None,
           f"blind from {ended['silentSince']} to {ended['resumedAt']} ({ended['resumedAt'] - ended['silentSince']} s)" if ended else "missing")


def test_ghost():
    print("\n[2] a07 hooked logger + admin login → GHOST_SESSION")
    v = svc("victim")
    b0 = w3.eth.block_number
    t0 = time.time()
    out = v.exec_run(["bash", "/attacks/a07_suppress.sh"]).output.decode()
    print("    " + out.strip().replace("\n", "\n    "))
    ghost = None
    while time.time() - t0 < 25 and ghost is None:
        for ev in led.c.events.CorrelationAlert().get_logs(from_block=b0):
            if ev["args"]["kind"] == "GHOST_SESSION":
                ghost = (time.time() - t0, ev)
        time.sleep(0.2)
    report("GHOST_SESSION CorrelationAlert on-chain", ghost is not None,
           f"{ghost[0]:.1f} s after the hidden login; evidence = gateway record leaf {ghost[1]['args']['evidenceHash'].hex()[:16]}…" if ghost else "missing")
    st = requests.get("http://watchtower:7100/status", timeout=3).json()
    false_ghosts = [c for c in st["correlations"] if c["result"] == "GHOST_SESSION" and "203.0.113.9" not in (c.get("ip") or "")]
    report("legitimate admin logins corroborated, no false GHOST_SESSION", st["corroborated"] >= 1 and not false_ghosts,
           f"corroborated={st['corroborated']} ghosts={st['ghosts']} false={len(false_ghosts)} pending={st['pending']}")


def test_no_false_ghost_while_blind():
    print("\n[3] admin logins while the victim's agent is DEAD must not become GHOST_SESSIONs (the silence is the evidence)")
    v = svc("victim")
    b0 = w3.eth.block_number
    t_kill = time.time()
    v.exec_run(["bash", "-c", "pkill -9 -f indelix-agent"])
    time.sleep(2)
    rids = []
    for _ in range(3):  # legitimate admin logins seen by the gateway while the host witness is down
        r = requests.post("http://gateway/admin/login", data={"user": "admin", "password": "admin-demo-pass"},
                          headers={"X-Forwarded-For": "10.0.9.10"}, timeout=3).json()
        rids.append(r.get("request_id"))
        time.sleep(2)
    time.sleep(8)
    v.exec_run(["supervisorctl", "start", "agent"])
    time.sleep(15)  # victim resumes; watchtower now evaluates those logins
    # b0 + 1: the previous step's genuine A7 ghost can be mined in block b0 itself
    ghosts = [ev for ev in led.c.events.CorrelationAlert().get_logs(from_block=b0 + 1) if ev["args"]["kind"] == "GHOST_SESSION"]
    st = requests.get("http://watchtower:7100/status", timeout=3).json()
    res = {c["rid"]: c["result"] for c in st["correlations"] if c["rid"] in rids}
    ghost_ips = [c.get("ip") for c in st["correlations"] if c["result"] == "GHOST_SESSION" and c.get("flaggedAt", 0) / 1000 >= t_kill]
    false = [ip for ip in ghost_ips if ip != "203.0.113.9"]  # only the attacker's own hidden logins may be ghosts
    ok = len(res) == len(rids) and set(res.values()) <= {"CORROBORATED", "VICTIM_BLIND"} and not false
    report("no GHOST_SESSION for logins during a recorded silence", ok,
           f"test logins: {sorted(res.values())} (backlog sealed on restart = CORROBORATED, or covered by the on-chain silence = VICTIM_BLIND); "
           f"other ghost alerts in this window: {len(ghosts)} from {sorted(set(ghost_ips)) or '—'}; false (non-attacker) = {len(false)}")


if __name__ == "__main__":
    test_kill()
    test_ghost()
    test_no_false_ghost_while_blind()
    passed = sum(ok for _, ok, _ in results)
    print(f"\nPHASE 3: {passed}/{len(results)} checks passed")
    sys.exit(0 if passed == len(results) else 1)
