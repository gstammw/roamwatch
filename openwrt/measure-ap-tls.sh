#!/bin/sh
# Passive, bounded local resource samples for the pilot. No packet capture.
set -eu
case "${1:-}" in ''|*[!A-Za-z0-9._-]*) exit 2 ;; esac
dev=/sys/class/net/$1/statistics
[ -d "$dev" ] || exit 1
echo 'time_s pid cpu_user_ticks cpu_kernel_ticks rss_KiB if_tx_bytes if_rx_bytes'
i=0
while [ "$i" -le 60 ]; do
    for pid in $(pidof stunnel 2>/dev/null || true); do
        [ -r "/proc/$pid/status" ] || continue
        ticks=$(awk '{print $14, $15}' "/proc/$pid/stat") || continue
        rss=$(awk '$1 == "VmRSS:" {print $2}' "/proc/$pid/status") || continue
        echo "$(date +%s) $pid $ticks $rss $(cat "$dev/tx_bytes") $(cat "$dev/rx_bytes")"
    done
    i=$((i + 1))
    [ "$i" -gt 60 ] || sleep 10
done
