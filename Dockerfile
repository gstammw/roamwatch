FROM alpine:3.25
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN apk upgrade --no-cache \
    && apk --no-network --repositories-file /dev/null del musl-utils \
    && apk add --no-cache ca-certificates python3 tzdata \
    && addgroup -g 10001 monitor \
    && adduser -D -H -u 10001 -G monitor monitor \
    && install -d -o monitor -g monitor /data \
    && install -d -o monitor -g monitor -m 0750 /run/roamwatch-relay
WORKDIR /app
COPY monitor.py clients.py roaming.py deployments.py syslog_server.py wifi.py dashboard.html ./
COPY data/ ./data/
COPY LICENSE LICENSING.md THIRD_PARTY_NOTICES.md licenses/python-LICENSE.txt /usr/share/doc/roamwatch/
RUN chmod 644 /app/*.py /app/dashboard.html /app/data/README.md /usr/share/doc/roamwatch/* \
    && chmod 755 /app/data
USER monitor
CMD ["python", "/app/monitor.py"]
