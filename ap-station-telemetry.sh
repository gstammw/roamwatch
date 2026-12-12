#!/bin/sh
# Required Notice: Copyright (c) 2026 Gunther Stammwitz
# License: https://polyformproject.org/licenses/noncommercial/1.0.0
# Push station metrics to the monitor using its management TCP endpoint.
target=${1:-}
port=${2:-5514}
interval=${3:-8}
mode=${4:-stations}
[ -n "$target" ] || { echo "Usage: $0 COLLECTOR_IP [PORT] [INTERVAL] [--inventory-only]" >&2; exit 2; }
case "$interval" in ''|*[!0-9]*) echo "Invalid interval: $interval" >&2; exit 2;; esac
case "$mode" in
    stations) tools='iw ubus jsonfilter nc' ;;
    --inventory-only) tools='ubus jsonfilter nc' ;;
    *) echo "Unknown option: $mode" >&2; exit 2 ;;
esac
for tool in $tools; do
    command -v "$tool" >/dev/null || { echo "Required command: $tool" >&2; exit 1; }
done
. /usr/share/libubox/jshn.sh
has_cli=0
command -v hostapd_cli >/dev/null && has_cli=1
ap=$(uci -q get 'system.@system[0].log_hostname')
[ -n "$ap" ] || ap=$(uname -n)
payload=$(mktemp) || exit 1
trap 'rm -f "$payload"' 0
trap 'exit 0' INT TERM

agent_version=
if [ "$mode" = stations ] && [ "$interval" -gt 0 ] && command -v sha256sum >/dev/null; then
    # Hash the exact installed collector and service, once per process start.
    if hashes=$(sha256sum "$0" /etc/init.d/wifi-monitor-telemetry 2>/dev/null); then
        agent_version=$(printf '%s\n' "$hashes" | awk '{print $1}' | sha256sum)
        agent_version=${agent_version%% *}
    fi
fi

ap_width() {
    width=$(iw dev "$1" info 2>/dev/null | awk -v freq="$2" -v channel="$3" '
        $1 == "channel" && $2 == channel && $3 == "(" freq && $5 == "width:" && $7 ~ /^MHz,?$/ {
            if ($6 ~ /^[0-9]+$/ || $6 == "80+80") print $6
            exit
        }')
    if [ -n "$width" ]; then
        printf '%s\n' "$width"
        return
    fi
    case "$4" in
        81|82|115|118|121|124|125|131|136) printf '20\n' ;;
        83|84|116|117|119|120|122|123|126|127|132) printf '40\n' ;;
        128|133) printf '80\n' ;;
        129|134) printf '160\n' ;;
        130|135) printf '80+80\n' ;;
        137) printf '320\n' ;;
    esac
}

bss_config() {
    # Radio flags are shared by the BSSs in a file. Each BSS can disable them.
    awk -F= -v iface="$1" '
        function emit() {
            if (!found) return
            generation = "legacy"
            if (enabled["11be"] && !disabled["11be"]) generation = "EHT"
            else if (enabled["11ax"] && !disabled["11ax"]) generation = "HE"
            else if (enabled["11ac"] && !disabled["11ac"]) generation = "VHT"
            else if (enabled["11n"] && !disabled["11n"]) generation = "HT"
            print (ft == "" ? "-" : ft), generation
        }
        FNR == 1 && NR > 1 {
            if (found) { emit(); printed = 1; exit }
            for (key in enabled) delete enabled[key]
            current = ""
        }
        $1 == "interface" || $1 == "bss" { current = $2; if (current == iface) found = 1 }
        $1 ~ /^ieee80211(be|ax|ac|n)$/ { enabled[substr($1, 8)] = ($2 == 1) }
        current == iface && $1 ~ /^disable_11(be|ax|ac|n)$/ { disabled[substr($1, 9)] = ($2 == 1) }
        current == iface && $1 == "wpa_key_mgmt" { ft = ($2 ~ /(^|[[:space:]])FT-/) ? 1 : 0 }
        END { if (!printed) emit() }
    ' /var/run/hostapd*.conf 2>/dev/null
}

bss_generation() {
    hostapd_cli -p /var/run/hostapd -i "$1" status 2>/dev/null | awk -F= -v freq="$2" '
        $1 ~ /^(state|freq|ieee80211(be|ax|ac|n))$/ { value[$1] = $2 }
        END {
            if (value["state"] != "ENABLED" || value["freq"] != freq || !("ieee80211n" in value)) exit
            if (value["ieee80211be"] == 1) print "EHT"
            else if (value["ieee80211ax"] == 1) print "HE"
            else if (value["ieee80211ac"] == 1) print "VHT"
            else if (value["ieee80211n"] == 1) print "HT"
            else print "legacy"
        }'
}

station_links() {
    if [ "$has_cli" -eq 1 ]; then
        # all_sta may return nonzero after the final station. Use its parsed records.
        links=$(hostapd_cli -p /var/run/hostapd -i "$1" all_sta 2>/dev/null | LC_ALL=C awk -v prefix="$2" -v bssid="$3" '
            function selector(value) {
                return (value ~ /^[0-9a-f][0-9a-f]-[0-9a-f][0-9a-f]-[0-9a-f][0-9a-f]-[0-9][0-9]?[0-9]?$/) ? value : ""
            }
            function emit(    generation) {
                if (mac == "" || flags !~ /\[ASSOC\]/ || flags !~ /\[AUTHORIZED\]/) return
                generation = "legacy"
                if (flags ~ /\[EHT\]/) generation = "EHT"
                else if (flags ~ /\[HE\]/) generation = "HE"
                else if (flags ~ /\[VHT\]/) generation = "VHT"
                else if (flags ~ /\[HT\]/) generation = "HT"
                printf "%s{\"kind\":\"station_link\",\"bssid\":\"%s\",\"mac\":\"%s\",\"generation\":\"%s\",\"wpa\":\"%s\",\"akm\":\"%s\",\"cipher\":\"%s\"}\n",
                    prefix, bssid, mac, generation, wpa, akm, cipher
            }
            length($0) == 17 && split($0, octets, ":") == 6 && $0 ~ /^[0-9a-fA-F:]+$/ {
                emit()
                mac = tolower($0)
                flags = wpa = akm = cipher = ""
            }
            /^flags=/ { flags = substr($0, 7) }
            /^wpa=[12]$/ { wpa = substr($0, 5) }
            /^AKMSuiteSelector=/ { akm = selector(substr($0, index($0, "=") + 1)) }
            /^dot11RSNAStatsSelectedPairwiseCipher=/ { cipher = selector(substr($0, index($0, "=") + 1)) }
            END { emit() }')
        if [ -n "$links" ]; then
            printf '%s\n' "$links"
            return
        fi
    fi
    # Builds without the station MIB expose association flags through ubus.
    clients=$(ubus call "hostapd.$1" get_clients 2>/dev/null) || return
    json_load "$clients" && json_select clients || return
    json_get_keys macs
    for key in $macs; do
        json_select "$key" || continue
        json_get_vars assoc authorized eht he vht ht
        json_select ..
        [ "$assoc" = 1 ] && [ "$authorized" = 1 ] || continue
        mac=${key//_/:}
        case 1 in
            "$eht") generation=EHT ;;
            "$he") generation=HE
                # OpenWrt 25.12 ubus may omit the EHT flag.
                [ "$4" = HE ] || generation=HE+ ;;
            "$vht") generation=VHT ;;
            "$ht") generation=HT ;;
            *) generation=legacy ;;
        esac
        printf '%s{"kind":"station_link","bssid":"%s","mac":"%s","generation":"%s"}\n' "$2" "$3" "$mac" "$generation"
    done
}

sample() {
    stamp=$(date '+%b %d %H:%M:%S')
    if [ -n "$agent_version" ]; then
        address=$(ip -4 route get "$target" 2>/dev/null | awk '
            { for (i = 1; i < NF; i++) if ($i == "src" && $(i+1) ~ /^[0-9.]+$/) { print $(i+1); exit } }')
        if [ -n "$address" ]; then
            printf '<30>%s %s wifi-monitor-telemetry: {"kind":"agent","ip":"%s","version":"%s","period":"%s"}\n' \
                "$stamp" "$ap" "$address" "$agent_version" "$interval"
        fi
    fi
    for object in $(ubus list 'hostapd.*'); do
        iface=${object#hostapd.}
        status=$(ubus call "$object" get_status 2>/dev/null) || continue
        bssid=$(printf '%s' "$status" | jsonfilter -e '@.bssid')
        ssid=$(printf '%s' "$status" | jsonfilter -e '@.ssid')
        [ -n "$bssid" ] && [ -n "$ssid" ] || continue
        set -- $(bss_config "$iface")
        ft_enabled=${1:--}
        generation=${2-}
        json_init
        json_add_string kind bss
        json_add_string bss "$iface"
        json_add_string bssid "$bssid"
        json_add_string ssid "$ssid"
        if [ "$mode" = stations ]; then
            state=$(printf '%s' "$status" | jsonfilter -e '@.status')
            freq=$(printf '%s' "$status" | jsonfilter -e '@.freq')
            channel=$(printf '%s' "$status" | jsonfilter -e '@.channel')
            op_class=$(printf '%s' "$status" | jsonfilter -e '@.op_class')
            phy=$(printf '%s' "$status" | jsonfilter -e '@.phy')
            json_add_string state "$state"
            json_add_string freq "$freq"
            json_add_string channel "$channel"
            json_add_string phy "$phy"
            if [ "$state" = ENABLED ] || [ -z "$state" ]; then
                width=$(ap_width "$iface" "$freq" "$channel" "$op_class")
                [ -z "$width" ] || json_add_string ap_width "$width"
                if [ "$has_cli" -eq 1 ]; then
                    active_generation=$(bss_generation "$iface" "$freq")
                    generation=${active_generation:-$generation}
                fi
                [ -z "$generation" ] || json_add_string generation "$generation"
            fi
        fi
        [ "$ft_enabled" = "-" ] || json_add_string ft_enabled "$ft_enabled"
        prefix="<30>$stamp $ap wifi-monitor-telemetry: "
        printf '%s%s\n' "$prefix" "$(json_dump)"

        [ "$mode" = stations ] || continue
        [ "$state" = ENABLED ] || [ -z "$state" ] || continue
        stations=$(iw dev "$iface" station dump 2>/dev/null | LC_ALL=C awk -v prefix="$prefix" -v bssid="$bssid" '
            function emit() {
                if (mac ~ /^[0-9a-fA-F:]+$/ && length(mac) == 17)
                    printf "%s{\"kind\":\"station\",\"bssid\":\"%s\",\"mac\":\"%s\",\"tx_rate\":%s,\"rx_rate\":%s,\"tx_bytes\":%s,\"rx_bytes\":%s,\"tx_width\":%s,\"rx_width\":%s}\n", prefix, bssid, mac, tx_rate, rx_rate, tx_bytes, rx_bytes, tx_width, rx_width
            }
            function width(    i, x, mcs, reserved_width) {
                for (i = 5; i <= NF; i++) {
                    if ($i == "80P80MHz") return "\"80+80\""
                    if ($i ~ /^(1|2|4|5|8|10|16|20|40|80|160|320)MHz$/) {
                        x = $i
                        sub(/MHz$/, "", x)
                        return x
                    }
                    if ($i ~ /^(MCS|VHT-MCS|HE-MCS|EHT-MCS)$/) mcs = 1
                    if ($i ~ /(-RU-ALLOC|MHz)$/) reserved_width = 1
                }
                # nl80211 omits the bandwidth flag for ordinary 20 MHz MCS rates.
                # Leave legacy rates and OFDMA resource-unit rates unspecified.
                return mcs && !reserved_width && $4 == "MBit/s" && $3 > 0 ? 20 : "null"
            }
            $1 == "Station" {
                emit()
                mac = $2
                tx_rate = rx_rate = tx_bytes = rx_bytes = tx_width = rx_width = "null"
            }
            $1 == "tx" && $2 == "bytes:" && $3 ~ /^[0-9]+$/ { tx_bytes = $3 }
            $1 == "rx" && $2 == "bytes:" && $3 ~ /^[0-9]+$/ { rx_bytes = $3 }
            $1 == "tx" && $2 == "bitrate:" && $3 ~ /^[0-9]+([.][0-9]+)?$/ { tx_rate = $3; tx_width = width() }
            $1 == "rx" && $2 == "bitrate:" && $3 ~ /^[0-9]+([.][0-9]+)?$/ { rx_rate = $3; rx_width = width() }
            END { emit() }')
        if [ -n "$stations" ]; then
            printf '%s\n' "$stations"
            station_links "$iface" "$prefix" "$bssid" "$generation"
        fi
    done
}

while :; do
    sample > "$payload"
    if [ -s "$payload" ]; then
        nc "$target" "$port" < "$payload" >/dev/null &
        sender=$!
        (sleep 6; kill "$sender" 2>/dev/null) &
        watchdog=$!
        sent=0
        wait "$sender" || sent=$?
        kill "$watchdog" 2>/dev/null
        wait "$watchdog" 2>/dev/null
        if [ "$interval" -eq 0 ]; then
            if [ "$mode" = --inventory-only ] && [ "$sent" -eq 0 ]; then
                printf '%s: sent %s BSS mappings\n' "$ap" "$(wc -l < "$payload")"
            fi
            exit "$sent"
        fi
    fi
    if [ "$interval" -eq 0 ]; then
        printf '%s: no BSS mappings available\n' "$ap" >&2
        exit 1
    fi
    sleep "$interval"
done
