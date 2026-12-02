"""Phase 4 acceptance (README §14 Phase 4): all 11 attacks visible within 5 s — driven through the SOC API
exactly as the dashboard's Attack Lab does. Detection time = first on-chain evidence after the attack started.
(a05's later checks — reconnection, VALID-LATE — by design need the 20 s block to end.)"""
import sys
import time

import requests

API = "http://api:8000"
ORDER = ["a01", "a02", "a11", "a08", "a07", "a06", "a09", "a10", "a03", "a04", "a05"]
SLOW = {"event:SilenceEnded@victim-01", "late:VALID_LATE@victim-01"}  # a05: only after the 20 s block ends
# Silence needs maxSilence (5 s) to elapse by definition → Phase 3 budget maxSilence + 2 s.
LIMIT = {"event:SilenceBreach@victim-01": 7.0}


def wait_api():
    for _ in range(120):
        try:
            if requests.get(f"{API}/api/state", timeout=2).status_code == 200:
                return
        except Exception:
            pass
        time.sleep(1)
    raise SystemExit("API not ready")


def run(aid):
    rid = requests.post(f"{API}/api/attacks/{aid}", timeout=5).json()["run"]
    budget = 45 if aid == "a05" else 20
    t0 = time.time()
    st = None
    while time.time() - t0 < budget:
        st = requests.get(f"{API}/api/attacks/runs/{rid}", timeout=5).json()
        if st["finishedAt"] and all(c["ok"] for c in st["checks"]):
            break
        time.sleep(0.5)
    return st


if __name__ == "__main__":
    wait_api()
    time.sleep(3)
    total = ok_all = 0
    rows = []
    for aid in ORDER:
        st = run(aid)
        print(f"\n[{aid}] {st['name']}  (exit {st['exitCode']})")
        print("    " + st["output"].strip().replace("\n", "\n    "))
        first = None
        for c in st["checks"]:
            total += 1
            fast = c["ok"] and (c["afterSec"] <= LIMIT.get(c["key"], 5.0) or c["key"] in SLOW)
            ok_all += fast
            if c["ok"]:
                first = c["afterSec"] if first is None else min(first, c["afterSec"])
            print(f"  {'PASS' if fast else 'FAIL'}  {c['label']}  — " + (f"{c['afterSec']:.2f} s" if c["ok"] else "not observed"))
        rows.append((aid, st["name"], first))
        requests.post(f"{API}/api/demo/heal", timeout=10)
        time.sleep(4)
    print("\nAttack → first on-chain detection")
    for aid, name, first in rows:
        print(f"  {aid} {name:<18} {first if first is not None else '-'} s")
    print(f"\nPHASE 4: {ok_all}/{total} expectations met (within 5 s, except a05's post-block checks)")
    sys.exit(0 if ok_all == total else 1)
