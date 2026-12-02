# VICTIM HOST — the machine the attacker gets root on.
FROM python:3.11-slim
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1
RUN echo "snoopy snoopy/install-ld-preload boolean true" | debconf-set-selections \
 && apt-get update && apt-get install -y --no-install-recommends \
      rsyslog snoopy supervisor iptables curl procps psmisc coreutils \
 && rm -rf /var/lib/apt/lists/* \
 && (update-alternatives --set iptables /usr/sbin/iptables-legacy || true)
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY demo/victim/snoopy.ini /etc/snoopy.ini
COPY demo/victim/rsyslog.conf /etc/rsyslog.conf
COPY demo/victim/supervisord.conf /etc/supervisor/conf.d/indelix.conf
COPY demo/victim/entrypoint.sh /entrypoint.sh
COPY docker/indelix-agent /usr/local/bin/indelix-agent
COPY indelix_core /opt/indelix/indelix_core
COPY agent /opt/indelix/agent
COPY demo/victim/app /opt/indelix/app
COPY demo/attacks /attacks
RUN sed -i 's/\r$//' /entrypoint.sh /usr/local/bin/indelix-agent /attacks/*.sh 2>/dev/null; \
    chmod +x /entrypoint.sh /usr/local/bin/indelix-agent /attacks/*.sh 2>/dev/null; \
    mkdir -p /var/log/app /var/lib/indelix && grep -q snoopy /etc/ld.so.preload
ENV PYTHONPATH=/opt/indelix
WORKDIR /root
ENTRYPOINT ["/entrypoint.sh"]
