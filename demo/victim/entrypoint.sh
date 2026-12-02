#!/bin/sh
# Victim host boot: supervisord runs rsyslog (S2/S3 transport), the demo app, the SYNTHETIC auth
# generator and the Indelix agent (autorestart=false: a killed agent must stay dead → silence).
set -e
mkdir -p /var/log/app /var/lib/indelix /var/log/supervisor
rm -f /var/run/rsyslogd.pid /var/run/supervisor.sock
iptables -F OUTPUT 2>/dev/null || true
rm -f /tmp/indelix_sim_clock_offset_sec /tmp/indelix_sim_logger_hook
# SYNTHETIC admin shell history (a11 target)
[ -s /root/.bash_history ] || printf 'apt update
systemctl status app
tail -n 50 /var/log/app/app.log
# SYNTHETIC history
' > /root/.bash_history
exec /usr/bin/supervisord -n -c /etc/supervisor/supervisord.conf
