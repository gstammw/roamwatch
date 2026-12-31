FROM alpine:latest AS runtime
# Bootstrap a separate filesystem using Alpine's signed packages and keep its APK database.
RUN set -eux; \
    mkdir -p /rootfs/etc/apk/keys; \
    cp /etc/apk/keys/* /rootfs/etc/apk/keys/; \
    cp /etc/apk/repositories /rootfs/etc/apk/repositories; \
    apk --root /rootfs --initdb --no-cache --no-scripts add \
      alpine-baselayout-data alpine-release apk-tools ca-certificates-bundle python3 tzdata py3-cryptography; \
    apk --root /rootfs --no-network --repositories-file /dev/null info > /tmp/runtime-packages; \
    if grep -Eq '^(busybox.*|ssl_client|bash|dash|fish|gawk|ksh|mawk|mksh|zsh)$' /tmp/runtime-packages; then \
      printf '%s\n' 'Unexpected shell or BusyBox dependency in the runtime filesystem' >&2; exit 1; \
    fi; \
    for dir in /rootfs/bin /rootfs/sbin /rootfs/usr/bin /rootfs/usr/sbin; do \
      for command in ash awk bash busybox dash fish ksh mksh sh ssl_client zsh; do \
        test ! -e "$dir/$command" && test ! -L "$dir/$command" || exit 1; \
      done; \
    done; \
    awk -F: '$1 == "monitor" || $3 == 10001 { collision = 1 } END { exit collision }' /rootfs/etc/passwd /rootfs/etc/group; \
    printf '%s\n' 'monitor:x:10001:' >> /rootfs/etc/group; \
    printf '%s\n' 'monitor:x:10001:10001:monitor:/home/monitor:/sbin/nologin' >> /rootfs/etc/passwd; \
    install -d -m 0755 /rootfs/run /rootfs/var; \
    if [ -d /rootfs/var/run ] && [ ! -L /rootfs/var/run ]; then rmdir /rootfs/var/run; fi; \
    ln -sfn /run /rootfs/var/run; \
    test "$(readlink /rootfs/var/run)" = /run; \
    install -d -m 1777 /rootfs/tmp; \
    install -d -o 10001 -g 10001 -m 0755 /rootfs/data; \
    install -d -o 10001 -g 10001 -m 0700 /rootfs/audit /rootfs/home/monitor; \
    install -d -o 10001 -g 10001 -m 0750 \
      /rootfs/run/roamwatch-relay /rootfs/run/roamwatch-ingress /rootfs/run/roamwatch-channel /rootfs/run/roamwatch-keys
COPY monitor.py browser_security.py command_audit.py ap_ingress.py ap_maintenance.py ap_reboot_requests.py roam_events.py roam_diagnostics.py btm_dialogs.py clients.py roaming.py deployments.py syslog_server.py observer_channel.py observer_actions.py wifi.py wlan_probe.py wlan_results.py dashboard.html /rootfs/app/
COPY data/ /rootfs/app/data/
COPY LICENSE LICENSING.md THIRD_PARTY_NOTICES.md licenses/python-LICENSE.txt licenses/cryptography-BSD.txt /rootfs/usr/share/doc/roamwatch/
RUN chmod 644 /rootfs/app/*.py /rootfs/app/dashboard.html /rootfs/app/data/README.md /rootfs/usr/share/doc/roamwatch/* \
    && chmod 755 /rootfs/app /rootfs/app/data /rootfs/usr/share/doc/roamwatch

FROM scratch
COPY --from=runtime /rootfs/ /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    HOME=/home/monitor PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
USER monitor
CMD ["python", "/app/monitor.py"]
