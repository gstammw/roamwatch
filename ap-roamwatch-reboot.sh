#!/bin/sh
# Dedicated forced command for a separately authorized reboot key.
set -u
LC_ALL=C
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL PATH

# Shared with the ordinary dispatcher and direct telemetry installer.
lock=/tmp/roamwatch-deploy.lock

deny() {
    echo 'RoamWatch: reboot command or payload not approved.' >&2
    exit 64
}

valid_boot_id() {
    # Linux boot IDs are lowercase version-4 UUIDs with exactly four separators.
    case "$1" in
        *[!0-9a-f-]*|*-*-*-*-*-*) return 1 ;;
        ????????-????-4???-[89ab]???-????????????) return 0 ;;
        *) return 1 ;;
    esac
}

read_boot_id() {
    if ! {
        IFS= read -r boot_id && ! IFS= read -r trailing &&
            [ -z "$trailing" ] && valid_boot_id "$boot_id"
    } 2>/dev/null < /proc/sys/kernel/random/boot_id; then
        echo 'RoamWatch: kernel boot identity unavailable or invalid.' >&2
        return 67
    fi
}

check_reboot_baseline() {
    read_boot_id || return "$?"
    if [ "$boot_id" != "$1" ]; then
        echo 'RoamWatch: boot identity changed.' >&2
        return 68
    fi
}

reboot_error() {
    printf 'RoamWatch: %s\n' "$2" >&2
    exit "$1"
}

request_reboot() {
    valid_boot_id "$1" || deny
    check_reboot_baseline "$1" || exit "$?"
    reboot_ubus=/bin/ubus
    [ -f "$reboot_ubus" ] && [ -x "$reboot_ubus" ] ||
        reboot_error 69 'OpenWrt reboot interface unavailable.'

    umask 077
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    mkdir "$lock" 2>/dev/null || reboot_error 65 'AP maintenance lock unavailable.'
    if check_reboot_baseline "$1"; then
        # procd may receive the request even when SSH or ubus reports failure.
        # Keep the lock in /tmp until reboot or administrator reconciliation.
        "$reboot_ubus" call system reboot </dev/null >/dev/null 2>&1 && exit 0
        reboot_error 70 'Reboot request outcome uncertain.'
    else
        status=$?
        rmdir "$lock" 2>/dev/null || reboot_error 65 'AP maintenance lock could not be released.'
        exit "$status"
    fi
}

[ "$#" -eq 0 ] || deny
command=${SSH_ORIGINAL_COMMAND:-}
[ "${#command}" -le 64 ] || deny
case "$command" in
    roamwatch-boot-evidence)
        read_boot_id || exit "$?"
        printf '%s\n' "$boot_id"
        ;;
    'roamwatch-reboot '*) request_reboot "${command#roamwatch-reboot }" ;;
    *) deny ;;
esac
