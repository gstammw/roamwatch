FROM python:3.12-slim-trixie
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 monitor \
    && useradd --uid 10001 --gid 10001 --no-create-home monitor \
    && install -d -o monitor -g monitor /data \
    && install -d -o monitor -g monitor -m 0750 /run/roamwatch-relay
WORKDIR /app
COPY monitor.py clients.py roaming.py deployments.py syslog_server.py wifi.py dashboard.html ./
COPY data/ ./data/
COPY LICENSE LICENSING.md THIRD_PARTY_NOTICES.md /usr/share/doc/roamwatch/
RUN chmod 644 /app/*.py /app/dashboard.html /app/data/README.md /usr/share/doc/roamwatch/* \
    && chmod 755 /app/data
USER monitor
CMD ["python", "/app/monitor.py"]
