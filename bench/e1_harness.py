"""E1 — detection matrix: A1–A11 × N randomized trials × {B0, B1, B2, B3, Indelix} (README §16).

Fast, deterministic, in-process: real indelix_core crypto + a mock ledger with the contract's rules, simulated
clock, no Docker, no sleeps. Metrics per trial: detect / locate / attribute / recover (recover only for attacks
that destroy content).
"""
from __future__ import annotations

import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from baseline.db_instead_of_chain import B3NoChain  # noqa: E402
from baseline.local_fss import B2LocalFSS  # noqa: E402
from baseline.naive_anchor import B1NaiveAnchor  # noqa: E402
from baseline.plain_logs import B0Plain  # noqa: E402
from baseline.indelix_sim import IndelixSim  # noqa: E402
from baseline.world import ATTACK_NAMES, ATTACKS, CONTENT, World, run  # noqa: E402
from bench.attacks import apply  # noqa: E402

SYSTEMS = ["B0", "B1", "B2", "B3", "Indelix"]
LABELS = {"B0": "B0 plain logs", "B1": "B1 naive hash→chain /5 min", "B2": "B2 local FSS", "B3": "B3 Indelix, chain → company DB", "Indelix": "Indelix"}
METRICS = ["detect", "locate", "attribute", "recover"]


def make(sysname: str, seed: int):
    if sysname == "B0":
        return B0Plain()
    if sysname == "B1":
        return B1NaiveAnchor(phase=seed % 300)
    if sysname == "B2":
        return B2LocalFSS()
    return B3NoChain(seed) if sysname == "B3" else IndelixSim("chain", seed)


def trial(args):
    attack, sysname, seed = args
    world = World(attack, seed)
    system = make(sysname, seed)
    verdict, truth = run(world, system, apply)
    return attack, sysname, {m: bool(verdict[m]) for m in METRICS}


def main(trials: int = 30) -> dict:
    jobs = [(a, s, 1000 * i + k) for k, a in enumerate(ATTACKS) for s in SYSTEMS for i in range(trials)]
    t0 = time.time()
    with ProcessPoolExecutor() as ex:
        rows = list(ex.map(trial, jobs, chunksize=8))
    secs = time.time() - t0
    matrix = {a: {s: {m: 0.0 for m in METRICS} for s in SYSTEMS} for a in ATTACKS}
    for a, s, v in rows:
        for m in METRICS:
            matrix[a][s][m] += v[m] / trials
    for a in ATTACKS:
        if a not in CONTENT:
            for s in SYSTEMS:
                matrix[a][s]["recover"] = None  # nothing was destroyed → not applicable
    return {"attacks": ATTACKS, "attackNames": ATTACK_NAMES, "systems": SYSTEMS, "labels": LABELS, "metrics": METRICS,
            "trials": trials, "seconds": secs, "matrix": matrix,
            "legend": "detect = anomaly reported · locate = exact lines / window identified · attribute = who & which command · "
                      "recover = original content restored and proven (content-destroying attacks only; — = not applicable)"}


if __name__ == "__main__":
    r = main(int(sys.argv[1]) if len(sys.argv) > 1 else 30)
    print(f"E1: {len(r['attacks'])} attacks × {r['trials']} trials × {len(r['systems'])} systems in {r['seconds']:.1f} s")
    hdr = f"{'':6}" + "".join(f"{s:>16}" for s in r["systems"])
    print(hdr)
    for a in r["attacks"]:
        cells = []
        for s in r["systems"]:
            c = r["matrix"][a][s]
            rec = "—" if c["recover"] is None else f"{c['recover']:.0%}"
            cells.append(f"{c['detect']:.0%}/{c['locate']:.0%}/{c['attribute']:.0%}/{rec}".rjust(16))
        print(f"{a:6}" + "".join(cells))
