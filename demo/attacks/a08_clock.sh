#!/bin/bash
# A8 — Falsify time (move the clock back one hour).   MITRE T1070.006
echo "[attacker@victim-01 ~]# date -s '-1 hour'"
date -s '-1 hour' 2>&1 || true
echo "  (container lacks CAP_SYS_TIME — the real clock is never touched; the ATTEMPT is still a receipt)"
echo "[attacker@victim-01 ~]# echo -3600 > /tmp/indelix_sim_clock_offset_sec   # SIMULATED successful clock change (DEMO_MODE)"
echo -3600 > /tmp/indelix_sim_clock_offset_sec
setsid bash -c 'sleep 12; rm -f /tmp/indelix_sim_clock_offset_sec' >/dev/null 2>&1 < /dev/null &
echo "→ host clock now reports one hour in the past (for 12 s)."
