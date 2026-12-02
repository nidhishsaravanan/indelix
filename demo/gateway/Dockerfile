# GATEWAY host — nginx reverse proxy + Indelix agent "gateway-01" (a different trust domain from the victim).
FROM python:3.11-slim
ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1 PYTHONPATH=/opt/indelix
RUN apt-get update && apt-get install -y --no-install-recommends nginx supervisor curl \
 && rm -rf /var/lib/apt/lists/* && rm -f /var/log/nginx/*.log
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY demo/gateway/nginx.conf /etc/nginx/nginx.conf
COPY demo/gateway/supervisord.conf /etc/supervisor/conf.d/gateway.conf
COPY docker/indelix-agent /usr/local/bin/indelix-agent
COPY indelix_core /opt/indelix/indelix_core
COPY agent /opt/indelix/agent
RUN sed -i 's/\r$//' /usr/local/bin/indelix-agent && chmod +x /usr/local/bin/indelix-agent
WORKDIR /opt/indelix
CMD ["/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"]
