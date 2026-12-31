#!/bin/sh
set -eu

cd "$(git rev-parse --show-toplevel)"
temp_dir=$(mktemp -d)
trap 'rm -rf "$temp_dir"' EXIT
context=$temp_dir/context
mkdir -p "$context"
git archive --output="$temp_dir/source.tar" HEAD
tar -xf "$temp_dir/source.tar" -C "$context"
cp .dockerignore "$context/.dockerignore"

mkdir -p "$context/deploy-ssh"
local_files=".env config/sites.json config/roam-diagnostics.json deploy-ssh/id_ed25519 data/ieee-vendors.json.gz sources/local-settings.json licenses/local-password.txt backup.zip"
for path in $local_files; do
    printf '%s\n' 'synthetic local-only fixture' > "$context/$path"
done

printf 'FROM scratch\nCOPY . /context/\n' > "$context/Check.Dockerfile"
docker build --quiet -f "$context/Check.Dockerfile" --output "type=local,dest=$temp_dir/export" "$context"
for path in $local_files; do
    if [ -e "$temp_dir/export/context/$path" ]; then
        printf 'Local fixture leaked into the Docker context: %s\n' "$path" >&2
        exit 1
    fi
done
test -f "$temp_dir/export/context/monitor.py"
test -f "$temp_dir/export/context/browser_security.py"
test -f "$temp_dir/export/context/command_audit.py"
test -f "$temp_dir/export/context/ap_ingress.py"
test -f "$temp_dir/export/context/ap_maintenance.py"
test -f "$temp_dir/export/context/ap_reboot_requests.py"
test -f "$temp_dir/export/context/ap_reboot_worker.py"
test -f "$temp_dir/export/context/roam_events.py"
test -f "$temp_dir/export/context/btm_dialogs.py"
test -f "$temp_dir/export/context/roam_diagnostics.py"
test -f "$temp_dir/export/context/wlan_probe.py"
test -f "$temp_dir/export/context/wlan_results.py"
test -f "$temp_dir/export/context/tls_relay.py"
test -f "$temp_dir/export/context/observer_channel.py"
test -f "$temp_dir/export/context/observer_actions.py"
test -f "$temp_dir/export/context/observer-ubus-acl.json"
test -f "$temp_dir/export/context/sources/SHA256SUMS"
echo 'Docker context check passed with synthetic local files.'
