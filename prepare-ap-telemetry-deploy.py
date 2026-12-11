#!/usr/bin/env python3
"""Enroll a known OpenWrt AP for telemetry deployment from the observer."""
import argparse
import hashlib
import ipaddress
import io
import json
import os
import re
import shlex
import subprocess
import tarfile
import tempfile
from pathlib import Path

from telemetry_worker import telemetry_archive

PROJECT = Path(__file__).resolve().parent
INSTANCE_SETTINGS = {
    "OBSERVER_IP", "OBSERVER_SYSLOG_PORT", "TELEMETRY_INTERVAL",
    "ROAMWATCH_CONFIG_DIR", "ROAMWATCH_DEPLOY_SSH_DIR",
}
INSTALL_RESTRICTED_KEY = r'''
set -eu
umask 077
auth=/etc/dropbear/authorized_keys
dispatcher=/etc/roamwatch-ssh
lock=/tmp/roamwatch-enroll.lock
mkdir "$lock" 2>/dev/null || { echo 'RoamWatch enrollment already in progress' >&2; exit 1; }
new_dispatcher=
new_keys=
trap 'rm -f "${new_dispatcher:-}" "${new_keys:-}"; rmdir "$lock"' EXIT
trap 'exit 1' HUP INT TERM
new_dispatcher=$(mktemp /etc/.roamwatch-ssh.XXXXXX)
new_keys=$(mktemp /etc/dropbear/.roamwatch-keys.XXXXXX)
cat > "$new_dispatcher"
test -s "$new_dispatcher"
sh -n "$new_dispatcher"
chmod 700 "$new_dispatcher"
touch "$auth"
awk -v key="$1" '
    /^[[:space:]]*#/ { print; next }
    { for (i = 1; i < NF; i++) if ($i == "ssh-ed25519" && $(i + 1) == key) next
      print }
' "$auth" > "$new_keys"
printf '%s ssh-ed25519 %s roamwatch\n' \
    'command="/etc/roamwatch-ssh",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty' "$1" >> "$new_keys"
grep -Fqx "$dispatcher" /etc/sysupgrade.conf 2>/dev/null || printf '\n%s\n' "$dispatcher" >> /etc/sysupgrade.conf
mv -f "$new_dispatcher" "$dispatcher"
mv -f "$new_keys" "$auth"
'''


def host_keys(path, address):
    if not path.is_file():
        return set()
    lookup = subprocess.run(["ssh-keygen", "-F", address, "-f", str(path)],
                            capture_output=True, text=True)
    if lookup.returncode and (lookup.returncode != 1 or lookup.stderr):
        raise ValueError(lookup.stderr.strip() or f"Could not read {path}")
    return {" ".join(fields[1:3]) for line in lookup.stdout.splitlines()
            if not line.startswith(("#", "@")) and len(fields := line.split()) >= 3}


def write_atomic(path, text, mode):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write(text)
        temporary.chmod(mode)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def ssh_connection(address, key_address, jump, *, accept_new=False):
    local_hosts = Path.home() / ".ssh" / "known_hosts"
    checking = "accept-new" if accept_new else "yes"
    ssh = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
           "-o", f"StrictHostKeyChecking={checking}", "-o", f"UserKnownHostsFile={local_hosts}",
           "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no"]
    if jump:
        proxy = shlex.join(ssh + ["-W", "[%h]:%p", f"root@{jump}"])
        ssh += ["-o", f"ProxyCommand={proxy}", "-o", "CheckHostIP=no"]
    if key_address:
        ssh += ["-o", f"HostKeyAlias={key_address}"]
    return ssh + [f"root@{address}"]


def dispatcher_script(target, port, interval):
    archive, _ = telemetry_archive(PROJECT)
    approved_args = shlex.quote(f"{target} {port} {interval}")
    return (
        f"#!/bin/sh\napproved_args={approved_args}\n"
        f"archive_size={len(archive)}\narchive_hash={hashlib.sha256(archive).hexdigest()}\n"
        "install_agent() (\n"
        + (PROJECT / "install-ap-telemetry.remote.sh").read_text()
        + "\n)\n"
        + (PROJECT / "ap-roamwatch-ssh.sh").read_text()
    )


def prepare(address, name, interface, *, dispatcher, config_dir, ssh_dir, key_address=None, jump=None):
    config = config_dir / "deploy-targets.json"
    local_hosts = Path.home() / ".ssh" / "known_hosts"
    trusted_address = key_address or address
    keys = host_keys(local_hosts, trusted_address)
    if not keys:
        raise ValueError(f"No trusted SSH host key for {trusted_address} in {local_hosts}")
    ssh = ssh_connection(address, key_address, jump)
    management = address
    if interface:
        output = subprocess.check_output(ssh + [f"ip -4 addr show dev {shlex.quote(interface)}"], text=True, timeout=20)
        addresses = re.findall(r"(?m)^\s*inet\s+([\d.]+)/\d+\s", output)
        if len(addresses) != 1:
            raise ValueError(f"Expected one IPv4 address on {interface} at {address}, found {len(addresses)}")
        management = str(ipaddress.IPv4Address(addresses[0]))

    targets = json.loads(config.read_text()) if config.exists() else {}
    if not isinstance(targets, dict):
        raise ValueError(f"{config} must contain a JSON object")
    if management in targets and targets[management] != name:
        raise ValueError(f"{management} is already assigned to {targets[management]} in {config}")
    if any(ip != management and label == name for ip, label in targets.items()):
        raise ValueError(f"{name} already has another address in {config}")
    targets[management] = name

    config_dir.mkdir(parents=True, exist_ok=True)
    ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    ssh_dir.chmod(0o700)
    known_hosts = ssh_dir / "known_hosts"
    previous = host_keys(known_hosts, management)
    if previous - keys:
        raise ValueError(f"Conflicting host keys for {management} in {known_hosts}")

    private = ssh_dir / "id_ed25519"
    if not private.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)], check=True)
    private.chmod(0o600)
    public = subprocess.check_output(["ssh-keygen", "-y", "-P", "", "-f", str(private)], text=True).split()
    if len(public) < 2 or public[0] != "ssh-ed25519":
        raise ValueError("The RoamWatch key must be an Ed25519 key")
    install_key = f"set -- {shlex.quote(public[1])}\n" + INSTALL_RESTRICTED_KEY
    subprocess.run(ssh + [install_key], input=dispatcher, text=True, check=True, timeout=30)

    contents = known_hosts.read_text() if known_hosts.exists() else ""
    lines = [contents.rstrip("\n"), *(f"{management} {key}" for key in sorted(keys - previous))]
    write_atomic(known_hosts, "\n".join(filter(None, lines)) + "\n", 0o600)
    write_atomic(config, json.dumps(targets, ensure_ascii=False, indent=2) + "\n", 0o644)
    print(f"{name}: {management} approved for restricted telemetry deployment and station actions")


def inventory(path):
    data = json.loads(path.read_text())
    if isinstance(data, list):
        # Accept inventories written before sites were introduced.
        return {}, data
    if not isinstance(data, dict) or not isinstance(data.get("access_points"), list):
        raise ValueError("The inventory must contain an access_points array.")
    sites = data.get("sites", {})
    if not isinstance(sites, dict) or not all(isinstance(row, dict) for row in sites.values()):
        raise ValueError("The inventory sites must be an object keyed by site name.")
    return sites, data["access_points"]


def direct_installer(target, port, interval, *, accept_new):
    if not 1 <= port <= 65535 or not 1 <= interval <= 86400:
        raise ValueError("Use a TCP port in 1–65535 and an interval in 1–86400 seconds.")
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
        for name in ("ap-station-telemetry.sh", "ap-station-telemetry.init"):
            bundle.add(PROJECT / name, arcname=name)
    command = f"set -- {target} {port} {interval}\n" + (PROJECT / "install-ap-telemetry.remote.sh").read_text()

    def install(address, name, interface, *, key_address, jump):
        ssh = ssh_connection(address, key_address, jump, accept_new=accept_new)
        subprocess.run(ssh + [command], input=archive.getvalue(), check=True, timeout=40)

    return install


def process_inventory(path, site, interface, jump, *, include_down=False, operation):
    sites, records = inventory(path)
    if not all(isinstance(row, dict) for row in records):
        raise ValueError("Each AP in the inventory must be an object.")
    selected = [row for row in records if site in (None, "all") or row.get("site", row.get("group")) == site]
    if not selected:
        raise ValueError("No APs match the selected site.")
    completed = failed = 0
    for row in selected:
        name = row.get("name", "(unnamed)")
        if row.get("enabled") is False and not include_down:
            print(f"{name}: skipped (disabled in inventory)", flush=True)
            continue
        try:
            if not isinstance(name, str) or not name.strip() or "name" not in row:
                raise ValueError("Missing AP name")
            site_name = row.get("site", row.get("group"))
            if "site" in row and site_name not in sites:
                raise ValueError(f"Unknown site {site_name!r}")
            defaults = sites.get(site_name, {})
            ssh_ip = str(ipaddress.IPv4Address(row.get("ssh_ip", row.get("lan_ip"))))
            key_address = str(ipaddress.IPv4Address(row.get("host_key_ip", ssh_ip)))
            device = interface or row.get("interface", defaults.get("interface"))
            if device is not None and (not isinstance(device, str) or not re.fullmatch(r"[\w.-]{1,32}", device)):
                raise ValueError("Invalid management device name")
            gateway = jump or defaults.get("jump")
            operation(ssh_ip, name, device,
                      key_address=key_address if key_address != ssh_ip else None,
                      jump=str(ipaddress.IPv4Address(gateway)) if gateway else None)
        except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
            print(f"{name}: setup failed: {error}", flush=True)
            failed += 1
        else:
            completed += 1
    print(f"Completed: {completed} · Failed: {failed}")
    return int(failed != 0)


def read_instance_settings(dotenv):
    settings = {}
    if dotenv.is_file():
        for line in dotenv.read_text().splitlines():
            match = re.match(r"^\s*(?:export\s+)?([A-Z_][A-Z_0-9]*)\s*=(.*)$", line)
            if match and match[1] in INSTANCE_SETTINGS:
                parts = shlex.split(match[2], comments=True)
                if len(parts) > 1:
                    raise ValueError(f"Quote the value of {match[1]} in the environment file")
                settings[match[1]] = parts[0] if parts else ""
    return settings


def deployment_settings(args, settings):
    target = args.target or os.environ.get("TELEMETRY_TARGET") or os.environ.get("OBSERVER_IP") or settings.get("OBSERVER_IP")
    if not target:
        raise ValueError("Set --target or OBSERVER_IP to the collector IPv4 address")
    port = args.port if args.port is not None else int(os.environ.get("TELEMETRY_PORT")
            or os.environ.get("OBSERVER_SYSLOG_PORT") or settings.get("OBSERVER_SYSLOG_PORT") or "5514")
    interval = args.interval if args.interval is not None else int(
        os.environ.get("TELEMETRY_INTERVAL") or settings.get("TELEMETRY_INTERVAL") or "8")
    if not 1 <= port <= 65535 or not 1 <= interval <= 86400:
        raise ValueError("Use a TCP port in 1–65535 and an interval in 1–86400 seconds.")
    return ipaddress.IPv4Address(target), port, interval


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ssh_ip", type=ipaddress.IPv4Address, nargs="?")
    parser.add_argument("ap_name", nargs="?")
    parser.add_argument("--inventory", type=Path, help="AP inventory (default: sites.json in the instance config directory)")
    parser.add_argument("--env-file", type=Path, default=PROJECT / ".env", help="Local Compose environment file")
    parser.add_argument("--site", "--group", dest="site", help="Select an inventory site")
    parser.add_argument("--include-down", action="store_true", help="Include disabled inventory entries")
    parser.add_argument("--jump", type=ipaddress.IPv4Address, help="Connect through this trusted OpenWrt AP")
    parser.add_argument("--host-key-ip", type=ipaddress.IPv4Address, help="Use the AP's verified host key under a different IP")
    parser.add_argument("--interface", help="AP device holding its observer-facing IPv4 address")
    parser.add_argument("--direct-deploy", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--target", type=ipaddress.IPv4Address, help="Approved TCP collector address (defaults to OBSERVER_IP)")
    parser.add_argument("--port", type=int)
    parser.add_argument("--interval", type=int)
    parser.add_argument("--accept-new-host-keys", action="store_true", help="Accept new keys for direct deployment")
    args = parser.parse_args()
    jump = str(args.jump) if args.jump else None
    try:
        settings = read_instance_settings(args.env_file)
        config_dir = PROJECT / (os.environ.get("ROAMWATCH_CONFIG_DIR") or settings.get("ROAMWATCH_CONFIG_DIR") or "config")
        ssh_dir = PROJECT / (os.environ.get("ROAMWATCH_DEPLOY_SSH_DIR") or settings.get("ROAMWATCH_DEPLOY_SSH_DIR") or "deploy-ssh")
        target, port, interval = deployment_settings(args, settings)
        if args.direct_deploy:
            operation = direct_installer(target, port, interval, accept_new=args.accept_new_host_keys)
        else:
            dispatcher = dispatcher_script(target, port, interval)

            def operation(address, name, interface, *, key_address, jump):
                prepare(address, name, interface, dispatcher=dispatcher, config_dir=config_dir, ssh_dir=ssh_dir,
                        key_address=key_address, jump=jump)
        if args.inventory or args.site or args.direct_deploy:
            if args.ssh_ip or args.ap_name or args.host_key_ip:
                parser.error("Use either --inventory or an individual AP")
            return process_inventory(args.inventory or config_dir / "sites.json", args.site, args.interface, jump,
                                     include_down=args.include_down, operation=operation)
        if not args.ssh_ip or not args.ap_name:
            parser.error("Supply an SSH IP and AP name, or use --inventory")
        key_address = str(args.host_key_ip) if args.host_key_ip else None
        operation(str(args.ssh_ip), args.ap_name, args.interface, key_address=key_address, jump=jump)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Setup failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
