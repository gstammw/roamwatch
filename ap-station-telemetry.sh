#!/bin/sh
# Required Notice: Copyright (c) 2026 Gunther Stammwitz
# License: https://polyformproject.org/licenses/noncommercial/1.0.0
# Push station metrics over the administrator-selected telemetry transports.
target=${1:-}
port=${2:-5514}
interval=${3:-8}
mode=${4:-stations}
tls_dir=/etc/roamwatch-tls
tls_port=15516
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
legacy_sender=
tls_sender=
watchdog=
stop_senders() {
    for pid in "$watchdog" "$legacy_sender" "$tls_sender"; do
        [ -z "$pid" ] || kill "$pid" 2>/dev/null
    done
}
trap 'stop_senders; rm -f "$payload"' 0
trap 'exit 0' INT TERM

agent_version=
if [ "$mode" = stations ] && [ "$interval" -gt 0 ] && command -v sha256sum >/dev/null; then
    # Hash the exact installed collector and service, once per process start.
    if hashes=$(sha256sum "$0" /etc/init.d/wifi-monitor-telemetry 2>/dev/null); then
        agent_version=$(printf '%s\n' "$hashes" | awk '{print $1}' | sha256sum)
        agent_version=${agent_version%% *}
    fi
fi

private_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    case "$(stat -c '%u:%g:%a:%h' "$1" 2>/dev/null)" in
        0:0:400:1|0:0:600:1) return 0 ;;
    esac
    return 1
}

select_transport() {
    transport=legacy
    address=
    mode_file=$tls_dir/telemetry.mode
    required=$tls_dir/telemetry.required
    if [ -e "$tls_dir" ] || [ -L "$tls_dir" ]; then
        [ -d "$tls_dir" ] && [ ! -L "$tls_dir" ] &&
            [ "$(stat -c '%u:%g:%a' "$tls_dir" 2>/dev/null)" = 0:0:700 ] || return 1
    fi
    if [ ! -e "$required" ] && [ ! -L "$required" ] &&
        [ ! -e "$mode_file" ] && [ ! -L "$mode_file" ]; then
        if [ "$mode" = stations ]; then
            address=$(ip -4 route get "$target" 2>/dev/null | awk '
                { for (i = 1; i < NF; i++) if ($i == "src" && $(i+1) ~ /^[0-9.]+$/) { print $(i+1); exit } }')
        fi
        return 0
    fi
    private_file "$required" && [ ! -s "$required" ] && private_file "$mode_file" || return 1
    selection=$(LC_ALL=C awk '
        NR != 1 || $0 !~ /^(shadow|secure_required) [0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/ { exit 1 }
        {
            split($2, octets, "[.]")
            for (i = 1; i <= 4; i++)
                if (octets[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || octets[i] > 255) exit 1
            if (octets[1] == 0 || octets[1] == 127 || octets[1] >= 224) exit 1
            print
        }
        END { if (NR != 1) exit 1 }
    ' "$mode_file") || return 1
    [ "$(stat -c %s "$mode_file" 2>/dev/null)" = "$((${#selection} + 1))" ] || return 1
    address=${selection#* }
    local_addresses=$(ip -4 addr show 2>/dev/null) || return 1
    printf '%s\n' "$local_addresses" | awk -v address="$address" '
        $1 ~ /^[0-9]+:$/ { loopback = ($2 == "lo:" || /[<,]LOOPBACK[,>]/) }
        $1 == "inet" {
            split($2, fields, "/")
            if (fields[1] == address) {
                count++
                if (!loopback && $0 !~ /[[:space:]](scope host|tentative|dadfailed)([[:space:]]|$)/) usable++
            }
        }
        END { exit !(count == 1 && usable == 1) }
    ' || return 1
    transport=${selection%% *}
}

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
            print (ft == "" ? "-" : ft), generation, (domain == "" ? "-" : domain),
                (ft_iface == "" ? "-" : ft_iface), (pmf == "" ? "-" : pmf),
                (ft_akms == "" ? "-" : ft_akms)
        }
        FNR == 1 && NR > 1 {
            if (found) { emit(); printed = 1; exit }
            for (key in enabled) delete enabled[key]
            current = ""
        }
        $1 == "interface" || $1 == "bss" { current = $2; if (current == iface) found = 1 }
        $1 ~ /^ieee80211(be|ax|ac|n)$/ { enabled[substr($1, 8)] = ($2 == 1) }
        current == iface && $1 ~ /^disable_11(be|ax|ac|n)$/ { disabled[substr($1, 9)] = ($2 == 1) }
        current == iface && $1 == "wpa_key_mgmt" {
            ft = ($2 ~ /(^|[[:space:]])FT-/) ? 1 : 0
            n = split($2, keys, /[[:space:]]+/)
            for (i = 1; i <= n; i++) {
                if (keys[i] ~ /^FT-[A-Z0-9-]+$/)
                    ft_akms = ft_akms (ft_akms == "" ? "" : ",") keys[i]
            }
        }
        current == iface && $1 == "mobility_domain" && $2 ~ /^[0-9a-fA-F]+$/ && length($2) == 4 { domain = $2 }
        current == iface && $1 == "ft_iface" && $2 ~ /^[a-zA-Z0-9_.-]+$/ && length($2) <= 32 { ft_iface = $2 }
        current == iface && $1 == "ieee80211w" && $2 ~ /^[012]$/ { pmf = $2 }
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
                printf "%s{\"kind\":\"station_link\",\"bssid\":\"%s\",\"mac\":\"%s\",\"generation\":\"%s\",\"wpa\":\"%s\",\"akm\":\"%s\",\"cipher\":\"%s\",\"connected_seconds\":%s}\n",
                    prefix, bssid, mac, generation, wpa, akm, cipher, (seconds == "" ? "null" : seconds)
            }
            length($0) == 17 && split($0, octets, ":") == 6 && $0 ~ /^[0-9a-fA-F:]+$/ {
                emit()
                mac = tolower($0)
                flags = wpa = akm = cipher = seconds = ""
            }
            /^flags=/ { flags = substr($0, 7) }
            /^wpa=[12]$/ { wpa = substr($0, 5) }
            /^connected_time=[0-9]+$/ { seconds = substr($0, 16) + 0 }
            /^AKMSuiteSelector=/ { akm = selector(substr($0, index($0, "=") + 1)) }
            /^dot11RSNAStatsSelectedPairwiseCipher=/ { cipher = selector(substr($0, index($0, "=") + 1)) }
            END { emit() }')
        if [ -n "$links" ]; then
            printf '%s\n' "$links"
            return
        fi
    fi
    # Builds without the station MIB expose association flags through ubus.
    clients=$5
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

report_associations() (
    # Emit one complete list, including a successful empty list. A failed
    # query or oversized inventory must not override observer state.
    json_load "$1" && json_select clients || return
    json_get_keys keys
    members=
    count=0
    for key in $keys; do
        json_select "$key" || continue
        json_get_vars assoc authorized
        json_select ..
        [ "$assoc" = 1 ] && [ "$authorized" = 1 ] || continue
        mac=${key//_/:}
        case "$mac" in *[!0-9a-fA-F:]*) continue ;; esac
        [ "${#mac}" -eq 17 ] || continue
        count=$((count + 1))
        [ "$count" -le 512 ] || return
        members="${members:+$members,}\"$mac\""
    done
    printf '%s{"kind":"associations","version":1,"bssid":"%s","members":[%s]}\n' "$2" "$3" "$members"
)

report_policy() (
    # Keep the ubus input separate. Only explicitly named settings are sent.
    config=$(ubus call usteer get_config 2>/dev/null) || return
    json_set_namespace RW_IN_
    json_load "$config" || return
    json_set_namespace RW_OUT_
    json_init
    json_add_string kind usteer_policy
    json_add_int version 1
    json_add_int period 60
    json_add_string ap_ip "$2"
    if command -v apk >/dev/null 2>&1; then
        package=$(apk list --installed usteer 2>/dev/null | awk '$1 ~ /^usteer-/ {print $1; exit}')
    elif command -v opkg >/dev/null 2>&1; then
        package=$(opkg list-installed usteer 2>/dev/null | awk '$1 == "usteer" && $2 == "-" {print $1 "-" $3; exit}')
    fi
    [ -z "$package" ] || json_add_string package "$package"
    json_add_object config
    for field in syslog local_mode ipv6 probe_steering assoc_steering load_kick_enabled debug_level \
            remote_update_interval remote_node_timeout local_sta_update max_neighbor_reports signal_diff_threshold \
            roam_scan_snr roam_trigger_snr roam_kick_delay roam_trigger_interval band_steering_interval \
            band_steering_min_snr band_steering_threshold max_retry_band link_measurement_interval \
            measurement_report_timeout steer_reject_timeout min_snr min_connect_snr load_balancing_threshold; do
        json_set_namespace RW_IN_
        json_get_type type "$field" || continue
        json_get_var value "$field" || continue
        json_set_namespace RW_OUT_
        case "$type" in
            boolean) json_add_boolean "$field" "$value" ;;
            int) json_add_int "$field" "$value" ;;
        esac
    done
    for field in interfaces ssid_list event_log_types; do
        json_set_namespace RW_IN_
        json_get_type type "$field" && [ "$type" = array ] && json_select "$field" || continue
        json_get_keys keys
        count=0
        for key in $keys; do count=$((count + 1)); done
        if [ "$count" -gt 64 ]; then
            json_select ..
            continue
        fi
        json_set_namespace RW_OUT_
        json_add_array "$field"
        for key in $keys; do
            json_set_namespace RW_IN_
            json_get_type type "$key" && [ "$type" = string ] && json_get_var value "$key" || continue
            json_set_namespace RW_OUT_
            [ "${#value}" -le 64 ] && json_add_string "" "$value"
        done
        json_set_namespace RW_IN_
        json_select ..
        json_set_namespace RW_OUT_
        json_close_array
    done
    json_set_namespace RW_IN_
    devices=
    if json_select interfaces; then
        json_get_keys keys
        for key in $keys; do
            json_get_var value "$key"
            case "$value" in ''|*[!a-zA-Z0-9_.-]*) continue ;; esac
            devices="$devices $value"
        done
        json_select ..
    fi
    json_set_namespace RW_OUT_
    json_close_object
    json_add_object devices
    count=0
    for device in $devices; do
        count=$((count + 1))
        [ "$count" -le 16 ] || break
        status=$(ubus call network.device status "{\"name\":\"$device\"}" 2>/dev/null) || continue
        json_set_namespace RW_IN_
        json_load "$status" || continue
        json_get_vars up present
        json_set_namespace RW_OUT_
        json_add_object "$device"
        case "$up" in 0|1) json_add_boolean up "$up" ;; esac
        case "$present" in 0|1) json_add_boolean present "$present" ;; esac
        json_close_object
    done
    json_set_namespace RW_OUT_
    json_close_object

    for method in local_info remote_hosts; do
        response=$(ubus call usteer "$method" 2>/dev/null) || continue
        json_set_namespace RW_IN_
        json_load "$response" || continue
        json_get_keys keys
        count=0
        for key in $keys; do count=$((count + 1)); done
        [ "$count" -le 128 ] || continue
        json_set_namespace RW_OUT_
        if [ "$method" = local_info ]; then
            json_add_array managed_bssids
        else
            json_add_array peers
        fi
        for key in $keys; do
            json_set_namespace RW_IN_
            if [ "$method" = local_info ]; then
                json_select "$key" || continue
                json_get_var value bssid
                json_select ..
            else
                # usteer keys this object by IP. jshn replaces IP punctuation
                # in keys with underscores. A native IPv4 address has three.
                case "$key" in
                    *[a-fA-F]*|*__*|*_*_*_*_*) value=${key//_/:} ;;
                    *) value=${key//_/.} ;;
                esac
            fi
            json_set_namespace RW_OUT_
            [ -n "$value" ] && [ "${#value}" -le 64 ] && json_add_string "" "$value"
        done
        json_set_namespace RW_OUT_
        json_close_array
    done
    printf '%s%s\n' "$1" "$(json_dump)"
)

report_system_inventory() (
    # Query existing read-only ubus methods; never send the complete response.
    [ -n "$2" ] || return
    board=$(ubus call system board 2>/dev/null) || return
    [ -n "$board" ] || return
    json_init
    json_add_string kind system_inventory
    json_add_int version 1
    json_add_int period 300
    json_add_string ap_ip "$2"
    for field in system_hostname model board_name kernel release revision target; do
        case "$field" in
            system_hostname) selector='@.hostname' ;;
            release) selector='@.release.version' ;;
            revision|target) selector="@.release.$field" ;;
            *) selector="@.$field" ;;
        esac
        value=$(printf '%s' "$board" | jsonfilter -e "$selector" 2>/dev/null)
        [ -n "$value" ] && [ "${#value}" -le 160 ] && json_add_string "$field" "$value"
    done
    info=$(ubus call system info 2>/dev/null) || info=
    if [ -n "$info" ]; then
        uptime=$(printf '%s' "$info" | jsonfilter -e '@.uptime' 2>/dev/null)
        case "$uptime" in
            ''|*[!0-9]*) ;;
            *) [ "${#uptime}" -le 9 ] && json_add_int uptime "$uptime" ;;
        esac
    fi
    [ -z "$boot_id" ] || json_add_string boot_id "$boot_id"
    printf '%s%s\n' "$1" "$(json_dump)"
)

last_inventory=
last_policy=0
boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
case "$boot_id" in *[!0-9a-f-]*) boot_id= ;; esac
sample() {
    stamp=$(date '+%b %d %H:%M:%S')
    if [ "$mode" = stations ]; then
        if [ -n "$address" ] && [ -n "$agent_version" ]; then
            printf '<30>%s %s wifi-monitor-telemetry: {"kind":"agent","ip":"%s","version":"%s","period":"%s"}\n' \
                "$stamp" "$ap" "$address" "$agent_version" "$interval"
        fi
        now=$(date +%s)
        if [ -z "$last_inventory" ] || [ "$now" -lt "$last_inventory" ] || [ "$((now - last_inventory))" -ge 300 ]; then
            report_system_inventory "<30>$stamp $ap wifi-monitor-telemetry: " "$address"
            last_inventory=$now
        fi
        if [ "$now" -lt "$last_policy" ] || [ "$((now - last_policy))" -ge 60 ]; then
            report_policy "<30>$stamp $ap wifi-monitor-telemetry: " "$address"
            last_policy=$now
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
        [ -z "$address" ] || json_add_string ap_ip "$address"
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
        [ "${3:--}" = "-" ] || json_add_string mobility_domain "$3"
        [ "${4:--}" = "-" ] || json_add_string ft_iface "$4"
        [ "${5:--}" = "-" ] || json_add_string pmf "$5"
        [ "${6:--}" = "-" ] || json_add_string ft_akms "$6"
        prefix="<30>$stamp $ap wifi-monitor-telemetry: "
        printf '%s%s\n' "$prefix" "$(json_dump)"

        [ "$mode" = stations ] || continue
        [ "$state" = ENABLED ] || [ -z "$state" ] || continue
        station_clients=$(ubus call "$object" get_clients 2>/dev/null) || station_clients=
        stations=$(iw dev "$iface" station dump 2>/dev/null | LC_ALL=C awk -v prefix="$prefix" -v bssid="$bssid" -v frequency="$freq" -v boot="$boot_id" '
            function emit() {
                if (mac ~ /^[0-9a-fA-F:]+$/ && length(mac) == 17)
                    printf "%s{\"kind\":\"station\",\"bssid\":\"%s\",\"mac\":\"%s\",\"tx_rate\":%s,\"rx_rate\":%s,\"tx_bytes\":%s,\"rx_bytes\":%s,\"tx_width\":%s,\"rx_width\":%s,\"signal\":%s,\"tx_retries\":%s,\"tx_failed\":%s,\"tx_packets\":%s,\"inactive_ms\":%s,\"freq\":%s,\"boot_id\":\"%s\"}\n",
                        prefix, bssid, mac, tx_rate, rx_rate, tx_bytes, rx_bytes, tx_width, rx_width,
                        signal, tx_retries, tx_failed, tx_packets, inactive_ms,
                        (frequency ~ /^[1-9][0-9]*$/ ? frequency : "null"), boot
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
                signal = tx_retries = tx_failed = tx_packets = inactive_ms = "null"
            }
            $1 == "tx" && $2 == "bytes:" && $3 ~ /^[0-9]+$/ { tx_bytes = $3 }
            $1 == "rx" && $2 == "bytes:" && $3 ~ /^[0-9]+$/ { rx_bytes = $3 }
            $1 == "inactive" && $2 == "time:" && $3 ~ /^[0-9]+$/ { inactive_ms = $3 }
            $1 == "signal:" && $2 ~ /^-[0-9]+$/ { signal = $2 }
            $1 == "tx" && $2 == "retries:" && $3 ~ /^[0-9]+$/ { tx_retries = $3 }
            $1 == "tx" && $2 == "failed:" && $3 ~ /^[0-9]+$/ { tx_failed = $3 }
            $1 == "tx" && $2 == "packets:" && $3 ~ /^[0-9]+$/ { tx_packets = $3 }
            $1 == "tx" && $2 == "bitrate:" && $3 ~ /^[0-9]+([.][0-9]+)?$/ { tx_rate = $3; tx_width = width() }
            $1 == "rx" && $2 == "bitrate:" && $3 ~ /^[0-9]+([.][0-9]+)?$/ { rx_rate = $3; rx_width = width() }
            END { emit() }')
        if [ -n "$stations" ]; then
            printf '%s\n' "$stations"
        fi
        station_links "$iface" "$prefix" "$bssid" "$generation" "$station_clients"
        [ -z "$station_clients" ] || report_associations "$station_clients" "$prefix" "$bssid"
    done
}

send_sample() {
    if [ "$transport" != legacy ]; then
        nc 127.0.0.1 "$tls_port" < "$payload" >/dev/null &
        tls_sender=$!
    fi
    if [ "$transport" != secure_required ]; then
        nc "$target" "$port" < "$payload" >/dev/null &
        legacy_sender=$!
    fi
    (
        sleep 6 &
        timer=$!
        trap 'kill "$timer" 2>/dev/null; exit 0' TERM
        wait "$timer"
        [ -z "$legacy_sender" ] || kill "$legacy_sender" 2>/dev/null
        [ -z "$tls_sender" ] || kill "$tls_sender" 2>/dev/null
    ) >/dev/null 2>&1 &
    watchdog=$!
    sent=0
    tls_status=0
    if [ -n "$legacy_sender" ]; then
        wait "$legacy_sender" || sent=$?
        legacy_sender=
    fi
    if [ -n "$tls_sender" ]; then
        wait "$tls_sender" || tls_status=$?
        tls_sender=
    fi
    kill "$watchdog" 2>/dev/null
    wait "$watchdog" 2>/dev/null
    watchdog=
    if [ "$transport" = secure_required ]; then
        sent=$tls_status
    fi
}

config_blocked=0
while :; do
    if ! select_transport; then
        if [ "$config_blocked" -eq 0 ]; then
            printf '%s\n' 'Telemetry paused: check the TLS policy files and the local management IPv4 assignment.' >&2
            config_blocked=1
        fi
        [ "$interval" -ne 0 ] || exit 1
        sleep "$interval"
        continue
    fi
    config_blocked=0
    sample > "$payload"
    if [ -s "$payload" ]; then
        send_sample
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
