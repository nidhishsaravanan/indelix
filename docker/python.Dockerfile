# Shared image for the off-host Indelix services: deployer/registrar, vault(+collector), watchtower, API, traffic.
FROM python:3.11-slim
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 PYTHONPATH=/opt/indelix
RUN apt-get update && apt-get install -y --no-install-recommends supervisor curl \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY indelix_core /opt/indelix/indelix_core
COPY agent /opt/indelix/agent
COPY vault /opt/indelix/vault
COPY watchtower /opt/indelix/watchtower
COPY api /opt/indelix/api
COPY demo/traffic.py /opt/indelix/demo/traffic.py
COPY deployer /opt/indelix/deployer
COPY docker/supervisord-vault.conf /etc/supervisor/conf.d/vault.conf
COPY docker/indelix-agent /usr/local/bin/indelix-agent
RUN sed -i 's/\r$//' /usr/local/bin/indelix-agent && chmod +x /usr/local/bin/indelix-agent
WORKDIR /opt/indelix
