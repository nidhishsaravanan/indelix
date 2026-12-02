#!/bin/bash
# A7 — Hook the logger so my own admin login never appears (post-compromise lie).   MITRE T1685 (T1562.006)
# SIMULATED: DEMO_MODE logger hook (the app drops ADMIN_LOGIN_SUCCESS lines while the hook file exists).
echo "[attacker@victim-01 ~]# echo 203.0.113.9 > /tmp/indelix_sim_logger_hook   # SIMULATED hook: hide MY logins"
echo 203.0.113.9 > /tmp/indelix_sim_logger_hook
echo "[attacker@victim-01 ~]# curl -X POST http://gateway/admin/login -d 'user=admin&password=...'   (from 203.0.113.9)"
RESP=$(curl -s -X POST http://gateway/admin/login -H 'X-Forwarded-For: 203.0.113.9' -d 'user=admin&password=admin-demo-pass')
echo "  $RESP"
RID=$(echo "$RESP" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')
sleep 1.5
rm -f /tmp/indelix_sim_logger_hook
echo "[attacker@victim-01 ~]# grep -c $RID /var/log/app/app.log"
grep -c "$RID" /var/log/app/app.log || true
echo "→ admin session $RID granted, yet the host's own log has no record of it."
