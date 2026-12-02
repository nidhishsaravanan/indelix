"""Shared simulation world for E1/E9: a host that writes logs every second, an attacker who gets root at T_c,
and ground truth for every attack. Systems (baselines and Indelix) plug into the same event stream.

Time is simulated (1 tick = 1 s, no sleeps). All cryptography is the real indelix_core code.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

ATTACKER_IP = "203.0.113.9"
ATTACKS = ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11"]
ATTACK_NAMES = {"A1": "edit a line", "A2": "truncate", "A3": "wipe everything", "A4": "kill the agent", "A5": "block telemetry",
                "A6": "steal key, rewrite past", "A7": "suppress own entries", "A8": "falsify time", "A9": "regenerate fake log",
                "A10": "insider rewrite", "A11": "erase history"}
CONTENT = {"A1", "A2", "A3", "A6", "A9", "A10"}  # attacks that destroy/alter log content → "recover" applies
COMMANDS = {"A1": "sed -i /203.0.113.9/d /var/log/app/app.log", "A2": "truncate -s 0 /var/log/app/app.log",
            "A3": "rm -rf /var/log/* /var/lib/indelix/*", "A4": "pkill -9 -f indelix-agent",
            "A5": "iptables -A OUTPUT -p tcp --dport 8545 -j DROP", "A6": "python3 forge.py", "A8": "date -s -1 hour",
            "A9": "python3 regenerate.py", "A10": "psql -c update anchors", "A11": "bash -c history -c; unset HISTFILE",
            "A7": "echo 203.0.113.9 > /tmp/hook"}


@dataclass
class Line:
    seq: int
    t: int
    text: str
    rid: str | None = None


@dataclass
class Truth:
    attack: str
    t_c: int
    affected: set[int] = field(default_factory=set)  # seqs destroyed/altered (content attacks)
    originals: dict[int, str] = field(default_factory=dict)
    window: tuple[int, int] | None = None  # silence / skew window
    ghost_rid: str | None = None


class Host:
    """The attackable machine: live log file, local store (system-specific), current key, clock, liveness."""

    def __init__(self):
        self.log: list[Line] = []
        self.store: dict = {}
        self.key_state: dict = {}
        self.clock_offset = 0
        self.alive = True
        self.net_ok = True
        self.hook = False
        self.history = True


class World:
    def __init__(self, attack: str, seed: int):
        self.rng = random.Random(seed)
        self.attack = attack
        self.t_c = self.rng.randint(240, 420)
        self.t_end = self.t_c + 40
        self.rate = self.rng.randint(1, 5)
        n_att = self.rng.randint(2, 6)
        # attacker lines spread over the whole pre-compromise period (some inside the last 5 minutes)
        self.att_times = sorted(self.rng.sample(range(5, self.t_c - 1), n_att))
        self.admin_times = set(range(self.rng.randint(5, 25), self.t_end, 25))
        self.seq = 0

    def lines_at(self, t: int) -> list[Line]:
        out = []
        for _ in range(self.rng.randint(max(0, self.rate - 1), self.rate + 1)):
            out.append(self._mk(t, f"event=PAGE_VIEW ip=10.0.{self.rng.randint(0, 3)}.{self.rng.randint(2, 250)} [SYNTHETIC]"))
        if t in self.att_times:
            out.append(self._mk(t, f"event=ADMIN_LOGIN_SUCCESS user=admin ip={ATTACKER_IP}", rid=f"att{t}"))
        if t in self.admin_times:
            out.append(self._mk(t, "event=ADMIN_LOGIN_SUCCESS user=admin ip=10.0.9.10", rid=f"adm{t}"))
        return out

    def _mk(self, t, text, rid=None) -> Line:
        self.seq += 1
        return Line(self.seq, t, f"t={t} {text}" + (f" request_id={rid}" if rid else ""), rid)


def run(world: World, system, attack_fn) -> tuple[dict, Truth]:
    """Drive one system through one trial. Returns (system verdict, ground truth)."""
    host = Host()
    truth = Truth(world.attack, world.t_c)
    gateway: list[tuple[int, str, str]] = []  # (t, rid, ip) — independent network witness
    system.start(host)
    for t in range(world.t_end + 1):
        if t == world.t_c:
            attack_fn(world, host, system, truth, t)
        if world.attack == "A7" and t == world.t_c + 3:
            # the attacker logs in to /admin after hooking the logger
            rid = "ghost-session"
            truth.ghost_rid = rid
            gateway.append((t, rid, ATTACKER_IP))
            if not host.hook:  # a hooked logger never creates the entry at all (no sequence number consumed)
                line = world._mk(t, f"event=ADMIN_LOGIN_SUCCESS user=admin ip={ATTACKER_IP}", rid=rid)
                host.log.append(line)
                system.on_line(host, line, t)
        for ln in world.lines_at(t):
            if ln.rid:
                gateway.append((t, ln.rid, ATTACKER_IP if ATTACKER_IP in ln.text else "10.0.9.10"))
            host.log.append(ln)
            system.on_line(host, ln, t)
        if world.attack == "A5" and truth.window and t == truth.window[1]:
            host.net_ok = True
        system.tick(host, t)
    return system.verify(host, gateway, truth, world.t_end), truth
