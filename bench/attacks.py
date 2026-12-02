"""A1–A11 applied at T_c to any system (README §3.2 / §15.1). Ground truth recorded in `truth`."""
from __future__ import annotations

import random

from indelix_core import crypto as C

from baseline.local_fss import B2LocalFSS
from baseline.indelix_sim import IndelixSim
from baseline.world import ATTACKER_IP, COMMANDS, Line


def _cmd(system, host, a, t):
    if hasattr(system, "command"):
        system.command(host, COMMANDS[a], t)


def _effect(system, host, kind, t):
    if hasattr(system, "file_effect"):
        system.file_effect(host, kind, t)


def _record_loss(truth, lines):
    for ln in lines:
        truth.affected.add(ln.seq)
        truth.originals[ln.seq] = ln.text


def apply(world, host, system, truth, t):
    a = world.attack
    rng = random.Random(world.t_c * 7919 + sum(map(ord, a)))
    if a == "A1":
        _cmd(system, host, a, t)
        gone = [l for l in host.log if ATTACKER_IP in l.text]
        _record_loss(truth, gone)
        host.log = [l for l in host.log if ATTACKER_IP not in l.text]
        _effect(system, host, "LOG_EDIT", t)
    elif a == "A2":
        _cmd(system, host, a, t)
        _record_loss(truth, host.log)
        host.log = []
        _effect(system, host, "LOG_TRUNCATE", t)
    elif a == "A3":
        _cmd(system, host, a, t)
        _record_loss(truth, host.log)
        host.log = []
        if isinstance(system, IndelixSim):
            system.wipe_store(host)
        _effect(system, host, "LOG_DELETE", t)
    elif a == "A4":
        _cmd(system, host, a, t)  # snoopy logs at execve() — before the kill completes
        host.alive = False
        truth.window = (t, world.t_end)
    elif a == "A5":
        _cmd(system, host, a, t)
        host.net_ok = False
        truth.window = (t, t + 20)
    elif a == "A6":
        _cmd(system, host, a, t)
        if isinstance(system, IndelixSim):
            system.forge_past(host, t, truth, rng)
        else:
            tgt = next((l for l in host.log if ATTACKER_IP in l.text and l.t < t - 5), host.log[0])
            truth.affected.add(tgt.seq)
            truth.originals[tgt.seq] = tgt.text
            tgt.text = tgt.text.replace(ATTACKER_IP, "10.0.0.77") + " (edited)"
            if isinstance(system, B2LocalFSS) and hasattr(tgt, "b2"):
                e, _ = tgt.b2  # re-tag with the best key the attacker has: derived from the CURRENT key
                tgt.b2 = (e, C.hmac(C.seal_key(host.key_state["k"], e), tgt.text.encode()))
    elif a == "A7":
        host.hook = True  # SIMULATED logger hook (shell builtin — no execve, so no command receipt)
    elif a == "A8":
        _cmd(system, host, a, t)
        host.clock_offset = -3600
        truth.window = (t, world.t_end)
    elif a == "A9":
        _cmd(system, host, a, t)
        _record_loss(truth, host.log)
        fake = [Line(10_000 + i, t - 60 + i, f"t={t - 60 + i} event=PAGE_VIEW ip=10.0.1.{i % 250} [fake]") for i in range(60)]
        if isinstance(system, B2LocalFSS):
            for f in fake:
                f.b2 = (f.t + 1, C.hmac(C.seal_key(host.key_state["k"], f.t + 1), f.text.encode()))
        if isinstance(system, IndelixSim):
            system.regenerate(host, t, truth, rng, fake)
        host.log = fake
        _effect(system, host, "LOG_EDIT", t)
    elif a == "A10":
        if isinstance(system, IndelixSim):
            system.insider_rewrite(host, t, truth, rng)
        else:
            old = [l for l in host.log if l.t < t - 2]
            recent = [l for l in old if l.t >= t - 300]
            tgt = rng.choice(recent if (recent and rng.random() < 0.5) else old)
            truth.affected.add(tgt.seq)
            truth.originals[tgt.seq] = tgt.text
            tgt.text = "event=PAGE_VIEW ip=10.0.0.1 [rewritten by insider]"
            if isinstance(system, B2LocalFSS) and hasattr(tgt, "b2"):
                e, _ = tgt.b2  # the operator holds the verification key K0 → a perfectly valid tag
                tgt.b2 = (e, C.hmac(C.KeySchedule(system.k0).seal_key(e), tgt.text.encode()))
    elif a == "A11":
        _cmd(system, host, a, t)
        host.history = False
        _effect(system, host, "HISTORY_CLEAR", t)
