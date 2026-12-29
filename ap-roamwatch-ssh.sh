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

btm_clock() {
    read -r uptime unused < /proc/uptime || return 1
    seconds=${uptime%.*}
    case "$seconds" in ''|*[!0-9]*|0[0-9]*) return 1 ;; esac
    case "${uptime#*.}" in [0-9][0-9]) ;; *) return 1 ;; esac
    [ "${#seconds}" -le 12 ] || return 1
    printf '%s\n' "$seconds"
}

# Keep at most one recent dialog per source BSS and station. With whole-second
# uptime, a difference of 16 ensures at least 15 elapsed seconds.
btm_allocate() {
    ledger=$btm_dir/state
    ledger_size=0
    if [ -e "$ledger" ] || [ -L "$ledger" ]; then
        [ -f "$ledger" ] && [ ! -L "$ledger" ] || return 1
        metadata=$(stat -c '%u:%a:%h:%s' "$ledger") || return 1
        case "$metadata" in "$owner:600:1:"*) ;; *) return 1 ;; esac
        ledger_size=${metadata##*:}
        [ "$ledger_size" -gt 0 ] && [ "$ledger_size" -le 16384 ] || return 1
    else
        ledger=/dev/null
    fi
    : > "$btm_lock/next" || return 1
    awk -v source="$1" -v station="$2" -v now="$3" \
        -v size="$ledger_size" -v next_file="$btm_lock/next" '
        function mac(s) {
            return s ~ /^[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]$/
        }
        {
            bytes += length($0) + 1
            key = $1 " " $2
            if (NR > 256 || NF != 4 || $0 != key " " $3 " " $4 ||
                !mac($1) || !mac($2) || $3 !~ /^[1-9][0-9]*$/ || $3 > 255 ||
                $4 !~ /^(0|[1-9][0-9]*)$/ || length($4) > 12 || $4 > now || key in seen) {
                invalid = 1
                exit 1
            }
            seen[key] = 1
            if ($1 == source && $2 == station) {
                if (now - $4 < 16) {
                    invalid = 1
                    exit 1
                }
                previous = $3
                next
            }
            records[++count] = $0
            if (now - $4 >= 16 && (!oldest || $4 + 0 < oldest_time)) {
                oldest = count
                oldest_time = $4 + 0
            }
        }
        END {
            if (invalid || bytes + 0 != size || (count == 256 && !oldest))
                exit 1
            for (i = 1; i <= count; i++)
                if (count < 256 || i != oldest)
                    print records[i] > next_file
            # usteer normally uses 1. One active dialog per pair leaves 2..255 free
            # after expiry, including when the sequence wraps.
            print (previous >= 2 && previous < 255 ? previous + 1 : 2)
        }
    ' "$ledger"
}

btm_evidence() {
    [ -n "$request_id" ] || return 0
    "$btm_helper" manual "$@" "$request_id" >/dev/null 2>&1 || :
}

manual_btm() (
    umask 077
    btm_dir=/var/run/roamwatch-btm
    btm_lock=$btm_dir/lock
    mkdir "$btm_dir" 2>/dev/null || :
    owner=$(id -u) || exit 7
    [ -d "$btm_dir" ] && [ ! -L "$btm_dir" ] &&
        [ "$(stat -c '%u:%a' "$btm_dir")" = "$owner:700" ] || exit 7
    mkdir "$btm_lock" 2>/dev/null || exit 7
    safe_to_unlock=yes
    trap 'if [ "$safe_to_unlock" = yes ]; then rm -f "$btm_lock/next"; rmdir "$btm_lock"; fi' EXIT
    trap 'exit 7' HUP INT TERM
    started=$(btm_clock) && [ "$started" -ge 16 ] || exit 7
    token=$(btm_allocate "$3" "$2" "$started") || exit 7
    case "$token" in ''|*[!0-9]*|????*) exit 7 ;; esac
    [ "$token" -ge 1 ] && [ "$token" -le 255 ] || exit 7

    btm_helper=/usr/sbin/roamwatch-event
    request_id=
    if [ -x "$btm_helper" ]; then
        read -r request_id 2>/dev/null < /proc/sys/kernel/random/uuid || request_id=
        case "$request_id" in *[!0-9a-f-]*) request_id= ;; esac
        [ "${#request_id}" -eq 36 ] || request_id=
    fi
    message=$(printf '{"addr":"%s","neighbors":["%s"],"validity_period":100,"abridged":false,"disassociation_imminent":false,"dialog_token":%s}' "$2" "$5" "$token")
    btm_evidence attempt "$1" "$2" "$3" "$4" "$token" "$5"
    # An interrupted or unrecordable submission leaves the lock in place.
    safe_to_unlock=no
    if ubus -t 3 call "hostapd.$1" bss_transition_request "$message"; then
        stage=accepted
        result=0
    else
        stage=failed
        result=6
    fi
    if completed=$(btm_clock) && [ "$completed" -ge "$started" ] &&
        printf '%s %s %s %s\n' "$3" "$2" "$token" "$completed" >> "$btm_lock/next" &&
        mv -f "$btm_lock/next" "$btm_dir/state"; then
        safe_to_unlock=yes
    else
        echo 'RoamWatch: manual BTM token state could not be saved.' >&2
    fi
    btm_evidence "$stage" "$1" "$2" "$3" "$4" "$token" "$5"
    exit "$result"
)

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
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM
        # Bound the read and reject even an otherwise approved archive with a suffix.
        head -c "$((archive_size + 1))" > "$archive" || deny
        digest=$(sha256sum "$archive") || deny
        [ "${digest%% *}" = "$archive_hash" ] || deny
        # The installer can outlive an interrupted SSH command.
        trap 'trap - EXIT; exit 129' HUP
        trap 'trap - EXIT; exit 130' INT
        trap 'trap - EXIT; exit 143' TERM
        install_agent "$@" < "$archive"
        status=$?
        if [ "$status" -ge 128 ]; then
            trap - EXIT
            exit "$status"
        fi
        [ "$status" -eq 0 ] || exit 66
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
        actual=$(ubus call "hostapd.$1" get_status 2>/dev/null | jsonfilter -e '@.bssid')
        [ "$actual" = "$3" ] || exit 3
        station=$(ubus call "hostapd.$1" get_clients 2>/dev/null | jsonfilter -e "@.clients['$2']")
        case "$(printf '%s' "$station" | jsonfilter -e '@.authorized')/$(printf '%s' "$station" | jsonfilter -e '@.assoc')" in
            true/true|1/1) ;;
            *) exit 4 ;;
        esac
        cap=$(printf '%s' "$station" | jsonfilter -e '@.extended_capabilities[2]')
        case "$cap" in ''|*[!0-9]*|????*) exit 5 ;; esac
        # Reject malformed byte values before shell arithmetic.
        case "$cap" in 0[0-9]*) exit 5 ;; esac
        [ "$cap" -le 255 ] && [ "$((cap & 8))" -ne 0 ] || exit 5
        methods=$(ubus -v -t 3 list "hostapd.$1" 2>/dev/null) || exit 8
        policy=$(printf '%s\n' "$methods" | sed -n 's/^[[:space:]]*"bss_transition_request":[[:space:]]*//p')
        [ "$(printf '%s\n' "$policy" | jsonfilter -e '@.dialog_token' 2>/dev/null)" = Integer ] || exit 8
        manual_btm "$@"
        ;;
    *) deny ;;
esac
