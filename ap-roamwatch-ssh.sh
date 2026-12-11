# Enrollment prepends the approved settings and the installer function.
set -uf
LC_ALL=C
export LC_ALL

deny() {
    echo 'RoamWatch: command or payload not approved. Run enrollment as an administrator.' >&2
    exit 64
}

valid_mac() {
    case "$1" in *[!0-9a-f:]*|"") return 1 ;; esac
    printf '%s\n' "$1" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'
}

valid_station() {
    case "$1" in *[!A-Za-z0-9_.-]*|"") return 1 ;; esac
    [ "${#1}" -le 32 ] && valid_mac "$2"
}

command=${SSH_ORIGINAL_COMMAND:-}
[ "${#command}" -le 700 ] || deny
IFS=' '
set -- $command
case "${1:-}" in
    roamwatch-deploy)
        shift
        [ "$#" -eq 3 ] && [ "$*" = "$approved_args" ] || deny
        umask 077
        lock=/tmp/roamwatch-deploy.lock
        mkdir "$lock" 2>/dev/null || { echo 'RoamWatch: deployment already in progress.' >&2; exit 65; }
        archive=$lock/archive
        trap 'rm -f "$archive"; rmdir "$lock"' EXIT
        trap 'exit 1' HUP INT TERM
        head -c "$archive_size" > "$archive" || deny
        digest=$(sha256sum "$archive") || deny
        [ "${digest%% *}" = "$archive_hash" ] || deny
        install_agent "$@" < "$archive"
        ;;
    roamwatch-station)
        [ "$#" -eq 3 ] && valid_station "$2" "$3" || deny
        shift
        if command -v hostapd_cli >/dev/null 2>&1; then
            reply=$(hostapd_cli -p /var/run/hostapd -i "$1" sta "$2" 2>/dev/null) || reply=
            first=$(printf '%s\n' "$reply" | awk 'NR == 1 { print tolower($0); exit }')
            if [ "$first" = "$2" ]; then
                printf 'STA\n%s\n' "$reply"
            fi
        fi
        printf '\nUBUS\n'
        ubus call "hostapd.$1" get_clients 2>/dev/null | jsonfilter -e "@.clients['$2']" 2>/dev/null
        printf '\nUSTEER\n'
        ubus call usteer connected_clients 2>/dev/null | jsonfilter -e "@['hostapd.$1']['$2']" 2>/dev/null
        ;;
    roamwatch-steer)
        [ "$#" -eq 6 ] && valid_station "$2" "$3" && valid_mac "$4" && valid_mac "$5" || deny
        shift
        [ "$3" != "$4" ] || deny
        case "$5" in *[!0-9a-f]*) deny ;; esac
        size=${#5}
        [ "$size" -ge 26 ] && [ "$size" -le 510 ] && [ "$((size % 2))" -eq 0 ] || deny
        target_prefix=$(printf '%s' "$4" | tr -d ':')
        case "$5" in "$target_prefix"*) ;; *) deny ;; esac
        message=$(printf '{"addr":"%s","neighbors":["%s"],"validity_period":100,"abridged":false,"disassociation_imminent":false}' "$2" "$5")
        set -- "$1" "$2" "$3" "$message"
        actual=$(ubus call "hostapd.$1" get_status 2>/dev/null | jsonfilter -e '@.bssid')
        [ "$actual" = "$3" ] || exit 3
        station=$(ubus call "hostapd.$1" get_clients 2>/dev/null | jsonfilter -e "@.clients['$2']")
        case "$(printf '%s' "$station" | jsonfilter -e '@.authorized')/$(printf '%s' "$station" | jsonfilter -e '@.assoc')" in
            true/true|1/1) ;;
            *) exit 4 ;;
        esac
        cap=$(printf '%s' "$station" | jsonfilter -e '@.extended_capabilities[2]')
        case "$cap" in ''|*[!0-9]*|????*) exit 5 ;; esac
        [ "$((cap & 8))" -ne 0 ] || exit 5
        ubus call "hostapd.$1" bss_transition_request "$4" || exit 6
        ;;
    *) deny ;;
esac
