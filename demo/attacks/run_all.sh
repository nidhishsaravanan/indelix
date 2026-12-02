#!/bin/bash
# README §15.1 — run all 11 attacks end-to-end inside the victim, 15 s apart (~3 min per pass).
# Usage (from the host):  docker compose exec -u root victim bash /attacks/run_all.sh [passes]
# Feeds E3 (time to detect) and E4 (receipt latency). Run it 1–3 times only.
PASSES=${1:-1}
GAP=15
heal() {
  rm -f /tmp/indelix_sim_logger_hook /tmp/indelix_sim_clock_offset_sec
  iptables -D OUTPUT -p tcp --dport 8545 -j DROP 2>/dev/null || true
  mkdir -p /var/log/app; touch /var/log/auth.log
  [ -s /root/.bash_history ] || printf 'apt update\n# SYNTHETIC history\n' > /root/.bash_history
  supervisorctl start agent >/dev/null 2>&1 || true
}
for p in $(seq 1 "$PASSES"); do
  echo "════════ pass $p/$PASSES ════════"
  for a in a01_edit a02_truncate a03_wipe a04_kill a05_netblock a06_keytheft a07_suppress a08_clock a09_regenerate a10_insider a11_history; do
    echo; echo "──────── $a  ($(date +%H:%M:%S.%3N)) ────────"
    bash "/attacks/$a.sh"
    [ "$a" = "a05_netblock" ] && sleep 21   # let the 20 s block expire before the next attack
    sleep "$GAP"
    heal
  done
done
echo; echo "done — open the dashboard (Incidents) to see every receipt, restore and finding."
