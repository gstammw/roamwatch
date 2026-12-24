# This installer runs on OpenWrt. Its stdin is the bundled telemetry tar archive.
set -eu
target=$1
port=$2
interval=$3
service=/etc/init.d/wifi-monitor-telemetry

for tool in iw ubus jsonfilter nc uci; do
    command -v "$tool" >/dev/null || { printf 'Missing command: %s\n' "$tool" >&2; exit 1; }
done
test -r /usr/share/libubox/jshn.sh || { printf '%s\n' 'Missing /usr/share/libubox/jshn.sh' >&2; exit 1; }

work=$(mktemp -d /tmp/wifi-monitor-deploy.XXXXXX)
collector_tmp=
service_tmp=
trap 'rm -rf "$work"; rm -f "${collector_tmp:-}" "${service_tmp:-}"' EXIT
tar -xf - -C "$work"
for file in ap-station-telemetry.sh ap-station-telemetry.init; do
    test -s "$work/$file"
    sh -n "$work/$file"
done

if [ -n "$(uci -q changes wifi_monitor)" ]; then
    printf '%s\n' 'Pending UCI changes in wifi_monitor. Commit or revert them first.' >&2
    exit 1
fi

collector_tmp=$(mktemp /usr/sbin/.wifi-monitor-telemetry.XXXXXX)
service_tmp=$(mktemp /etc/init.d/.wifi-monitor-telemetry.XXXXXX)
cp "$work/ap-station-telemetry.sh" "$collector_tmp"
cp "$work/ap-station-telemetry.init" "$service_tmp"
chmod 755 "$collector_tmp" "$service_tmp"
if [ ! -e /etc/config/wifi_monitor ]; then
    touch /etc/config/wifi_monitor
fi
mkdir "$work/uci"
uci -t "$work/uci" batch <<EOF
set wifi_monitor.telemetry=telemetry
set wifi_monitor.telemetry.target=$target
set wifi_monitor.telemetry.port=$port
set wifi_monitor.telemetry.interval=$interval
EOF
for option in "target=$target" "port=$port" "interval=$interval"; do
    if [ "$(uci -q -t "$work/uci" get "wifi_monitor.telemetry.${option%%=*}")" != "${option#*=}" ]; then
        printf '%s\n' 'Could not prepare the telemetry UCI configuration.' >&2
        exit 1
    fi
done
uci -t "$work/uci" commit wifi_monitor
mv -f "$collector_tmp" /usr/sbin/ap-station-telemetry
mv -f "$service_tmp" "$service"
"$service" enable
if "$service" running; then
    "$service" restart
else
    "$service" start
fi
if ! "$service" running; then
    printf '%s\n' 'The telemetry service did not start. Check logread on the AP.' >&2
    exit 1
fi
# The approved UCI destination is for legacy transport. TLS policy and
# credentials belong to the administrator and are independent of deployment.
printf '%s: telemetry service running (interval %ss, approved legacy collector %s:%s/TCP)\n' \
    "$(uname -n)" "$interval" "$target" "$port"
