#!/bin/sh
# Native, local D6.1 collector smoke test. Never run the agent main loop.
# Requires a copy of the exact reviewed collector; no daemon or radio actions.
set -e
agent=${1:?Usage: check-ap-system-inventory.sh VERIFIED_COLLECTOR}
expected=5cfe1df72f322bc6e5555fee2c173de31c50373dcf0af647869ca2144f799f26
actual=$(sha256sum "$agent")
test "${actual%% *}" = "$expected"
for tool in ubus jsonfilter awk grep; do command -v "$tool" >/dev/null; done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
awk '/^report_system_inventory\(\) \($/{take=1} take {print} take && /^\)$/ {exit}' \
    "$agent" > "$work/collector.sh"
grep -Fxq 'report_system_inventory() (' "$work/collector.sh"
test "$(tail -n 1 "$work/collector.sh")" = ')'
sh -n "$work/collector.sh"
. /usr/share/libubox/jshn.sh
. "$work/collector.sh"
boot_id=$(cat /proc/sys/kernel/random/boot_id)
board=$(ubus call system board)
before=$(ubus call system info | jsonfilter -e '@.uptime')
# Documentation-only address, deliberately not the actual management address.
report=$(report_system_inventory '' '192.0.2.10') || exit 1
after=$(ubus call system info | jsonfilter -e '@.uptime')
field() { printf '%s' "$report" | jsonfilter -e "@.$1"; }
test "$(field kind)" = system_inventory
test "$(field version)" = 1
test "$(field period)" = 300
test "$(field ap_ip)" = 192.0.2.10
count=0
for key in system_hostname model board_name kernel release revision target; do
    case "$key" in
        system_hostname) selector='@.hostname' ;;
        release) selector='@.release.version' ;;
        revision|target) selector="@.release.$key" ;;
        *) selector="@.$key" ;;
    esac
    wanted=$(printf '%s' "$board" | jsonfilter -e "$selector" 2>/dev/null || :)
    got=$(field "$key" 2>/dev/null || :)
    if [ -z "$wanted" ]; then
        test -z "$got"
        printf '%s=NOT_REPORTED\n' "$key"
    else
        test "$wanted" = "$got"
        printf '%s=%s\n' "$key" "$got"
        count=$((count + 1))
    fi
done
# Native OpenWrt release, model and kernel are essential for this test.
test -n "$(field release)"
test -n "$(field model)"
test -n "$(field kernel)"
uptime=$(field uptime)
for value in "$before" "$uptime" "$after"; do
    case "$value" in ''|*[!0-9]*) exit 1 ;; esac
done
test "$before" -le "$uptime"
test "$uptime" -le "$after"
test "$(field boot_id)" = "$boot_id"
# Do not print full system board/info, boot identity or the original report.
printf 'uptime_seconds=%s\nboot_id_match=PASS\n' "$uptime"
if command -v owut >/dev/null; then
    echo 'owut_present=yes'
else
    echo 'owut_present=no'
fi
printf 'PASS: D6.1 native collector; %s board fields matched; no telemetry sent\n' "$count"
