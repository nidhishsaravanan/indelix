"""Deletion-receipt classification — README §7.3.

Commands (S2, snoopy lines) and file events (S1) are mapped to a receipt kind. Anti-forensic
kinds close the current epoch immediately (priority anchor). Scheduled maintenance is recorded
as MAINTENANCE — evidence, not an alert.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

KINDS = {
    "LOG_DELETE": 1,
    "LOG_TRUNCATE": 2,
    "LOG_EDIT": 3,
    "JOURNAL_PURGE": 4,
    "HISTORY_CLEAR": 5,
    "LOGGER_KILL": 6,
    "TELEMETRY_BLOCK": 7,
    "CLOCK_CHANGE": 8,
    "SENSOR_DISABLE": 9,
    "MAINTENANCE": 10,
}
KIND_NAMES = {v: k for k, v in KINDS.items()}

# MITRE ATT&CK v19+ technique (old ID in brackets) — §3.2 / §7.3
MITRE = {
    "LOG_DELETE": "T1685.006 (T1070.004)",
    "LOG_TRUNCATE": "T1685.006 (T1070.002)",
    "LOG_EDIT": "T1685.006; T1565.001",
    "JOURNAL_PURGE": "T1685.006",
    "HISTORY_CLEAR": "T1070.003",
    "LOGGER_KILL": "T1685 (T1562.001)",
    "TELEMETRY_BLOCK": "T1686 (T1562.004)",
    "CLOCK_CHANGE": "T1070.006",
    "SENSOR_DISABLE": "T1685.004",
    "MAINTENANCE": "—",
}

DESCRIPTIONS = {
    "LOG_DELETE": "Log file deleted",
    "LOG_TRUNCATE": "Log file truncated",
    "LOG_EDIT": "Log file edited in place",
    "JOURNAL_PURGE": "System journal purged",
    "HISTORY_CLEAR": "Shell history erased",
    "LOGGER_KILL": "Logging agent killed",
    "TELEMETRY_BLOCK": "Outbound telemetry blocked",
    "CLOCK_CHANGE": "System clock changed",
    "SENSOR_DISABLE": "Security sensor disabled",
    "MAINTENANCE": "Scheduled maintenance",
}

PROTECTED = r"(/var/log|/var/lib/indelix|/collector|/etc/indelix)"
LOGGERS = r"(indelix|rsyslog|auditd|snoopy|syslog-ng|journald|supervisor)"

# Order matters: the first match wins.
_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("SENSOR_DISABLE", re.compile(r"(ld\.so\.preload|auditctl\s+(-e\s*0|-D)|snoopy-disable|snoopyctl\s+disable)")),
    ("HISTORY_CLEAR", re.compile(r"(history\s+-c|unset\s+HISTFILE|HISTSIZE=0|HISTFILESIZE=0|\.bash_history|\.zsh_history)")),
    ("JOURNAL_PURGE", re.compile(r"journalctl\b.*(--vacuum|--rotate)")),
    ("LOGGER_KILL", re.compile(rf"(\b(kill|pkill|killall)\b.*{LOGGERS}|systemctl\s+(stop|disable|kill)\s+\S*{LOGGERS}|supervisorctl\s+stop\s+\S*{LOGGERS}|service\s+{LOGGERS}\S*\s+stop)")),
    ("TELEMETRY_BLOCK", re.compile(r"\b(iptables|ip6tables|nft)\b.*(-A|-I|add|insert)\b.*(OUTPUT|output).*(DROP|REJECT|drop|reject)")),
    ("CLOCK_CHANGE", re.compile(r"(\bdate\s+(-s|--set)\b|timedatectl\s+set-time|hwclock\s+--set)")),
    ("LOG_EDIT", re.compile(rf"\b(sed|perl)\b\s+(-\S*i\S*|--in-place).*{PROTECTED}")),
    ("LOG_TRUNCATE", re.compile(rf"(\btruncate\b.*{PROTECTED}|(^|[;&|]\s*|:\s*)>\s*{PROTECTED})")),
    ("LOG_DELETE", re.compile(rf"\b(rm|shred|unlink|wipe|srm)\b.*{PROTECTED}")),
    ("MAINTENANCE", re.compile(r"\blogrotate\b")),
]

ANTI_FORENSIC = {k for k in KINDS if k != "MAINTENANCE"}


@dataclass(frozen=True)
class Classified:
    kind: str
    code: int
    mitre: str

    @property
    def priority(self) -> bool:
        return self.kind in ANTI_FORENSIC


def classify_command(cmdline: str) -> Classified | None:
    """Classify an executed command line (S2). Returns None for ordinary commands."""
    for kind, rx in _RULES:
        if rx.search(cmdline):
            return Classified(kind, KINDS[kind], MITRE[kind])
    return None


def classify_kind(kind: str) -> Classified:
    return Classified(kind, KINDS[kind], MITRE[kind])


# snoopy format: "victim-01 snoopy[4412]: [uid:0 sid:4380 ppid:4380 tty:/dev/pts/1 cwd:/root filename:/usr/bin/rm]: rm -rf /var/log/x"
_SNOOPY = re.compile(r"(?:(?P<host>[\w.\-]+)\s+)?snoopy\[(?P<pid>\d+)\]:\s*\[(?P<fields>[^\]]*)\]:\s*(?P<cmd>.*)$")
_FIELD = re.compile(r"(\w+):(\S*)")


def parse_snoopy(line: str) -> dict | None:
    m = _SNOOPY.search(line)
    if not m:
        return None
    d: dict = {"host": m.group("host"), "pid": int(m.group("pid")), "cmd": m.group("cmd")}
    for k, v in _FIELD.findall(m.group("fields")):
        d[k] = int(v) if v.isdigit() else v
    uid = d.get("uid")
    d["user"] = "root" if uid == 0 else (d.get("username") or f"uid {uid}")
    return d
