FROM python:3.12-slim-trixie
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 monitor \
    && useradd --uid 10001 --gid 10001 --no-create-home monitor \
    && install -d -o monitor -g monitor /data
WORKDIR /app
COPY --chmod=644 monitor.py clients.py roaming.py deployments.py syslog_server.py wifi.py dashboard.html ./
COPY --chmod=644 data/ ./data/
COPY --chmod=644 LICENSE LICENSING.md THIRD_PARTY_NOTICES.md /usr/share/doc/roamwatch/
RUN chmod 755 /app/data
USER monitor
CMD ["python", "/app/monitor.py"]
