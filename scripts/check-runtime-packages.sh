#!/bin/sh
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || { [ "$2" != monitor ] && [ "$2" != observer ]; }; then
    echo "Usage: $0 IMAGE monitor|observer [OBSERVER_UID]" >&2
    exit 2
fi

docker run --rm --interactive --network none --entrypoint python "$1" - "$2" "${3:-10003}" <<'PY'
import grp
import os
from pathlib import Path
import pwd
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
from zoneinfo import ZoneInfo

service = sys.argv[1]
apk = ["apk", "--no-network", "--repositories-file", "/dev/null", "info"]
packages = set(subprocess.check_output(apk, text=True).splitlines())
unwanted_packages = {
    "alpine-base", "alpine-baselayout", "bash", "build-base", "cmake", "dash", "fish", "gawk",
    "gcc", "g++", "ksh", "libpcap", "linux-headers", "make", "mawk", "mksh", "musl-utils",
    "openssh-server", "perl", "py3-pip", "scanelf", "sqlite", "ssl_client", "util-linux", "zsh",
}
shell_commands = {"ash", "awk", "bash", "busybox", "dash", "fish", "ksh", "mksh", "sh", "ssl_client", "zsh"}
unwanted_commands = shell_commands | {"cc", "cmake", "gcc", "make", "perl", "pip", "pip3", "sqlite3", "sshd"}
required_packages = {
    "alpine-baselayout-data", "alpine-keys", "alpine-release", "apk-tools",
    "ca-certificates-bundle", "python3", "sqlite-libs",
}
required_commands = {"apk", "python"}
if service == "monitor":
    unwanted_commands.update({"ssh", "ssh-keygen", "ubus", "ubusd", "usteerd"})
    required_packages.update({"tzdata", "py3-cryptography"})
    expected = 10001
else:
    expected = int(sys.argv[2])
    if not 10003 <= expected <= 19999 or os.environ.get("RW_OBSERVER_ID") != str(expected):
        raise SystemExit("Observer image UID setting mismatch")
    required_commands.update({"ssh", "ubus", "ubusd", "usteerd"})
    required_packages.update({"json-c", "openssh-client-default"})

unexpected = (packages & unwanted_packages) | {name for name in unwanted_commands if shutil.which(name)}
unexpected.update(name for name in packages if name.startswith("busybox"))
runtime_bins = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin")
unexpected.update(f"{folder}/{name}" for folder in runtime_bins for name in shell_commands
                  if os.path.lexists(f"{folder}/{name}"))
missing = (required_packages - packages) | {name for name in required_commands if not shutil.which(name)}
if unexpected or missing:
    raise SystemExit(f"{service}: unexpected {sorted(unexpected)}, missing {sorted(missing)}")

account = pwd.getpwnam(service)
home = f"/home/{service}"
if ((os.getuid(), os.getgid()) != (expected, expected)
        or (account.pw_uid, account.pw_gid, grp.getgrnam(service).gr_gid) != (expected,) * 3
        or account.pw_dir != home or os.environ.get("HOME") != home):
    raise SystemExit(f"{service}: runtime identity or home directory mismatch")
if os.readlink("/var/run") != "/run":
    raise SystemExit(f"{service}: /var/run must point to /run")
if not ssl.create_default_context().cert_store_stats()["x509_ca"]:
    raise SystemExit(f"{service}: TLS trust store is empty")
with sqlite3.connect(":memory:") as db:
    db.execute("CREATE TABLE probe (value INTEGER NOT NULL)")
    db.execute("INSERT INTO probe VALUES (42)")
    if db.execute("SELECT value FROM probe").fetchone() != (42,):
        raise SystemExit(f"{service}: SQLite query failed")
    if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
        raise SystemExit(f"{service}: SQLite integrity check failed")


def check_permissions(path, uid, gid, mode, *, writable=False):
    info = Path(path).stat()
    if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, mode):
        raise SystemExit(f"{service}: unexpected owner or permissions at {path}")
    if writable and not os.access(path, os.W_OK | os.X_OK):
        raise SystemExit(f"{service}: expected a writable directory at {path}")


check_permissions(home, expected, expected, 0o700, writable=True)
check_permissions("/tmp", 0, 0, 0o1777, writable=True)
for folder in ("roamwatch-ingress", "roamwatch-channel", "roamwatch-keys"):
    check_permissions(f"/run/{folder}", 10001, 10001, 0o750, writable=service == "monitor")
if service == "monitor":
    from cryptography import x509

    ZoneInfo("Europe/Berlin")
    check_permissions("/data", 10001, 10001, 0o755, writable=True)
    check_permissions("/audit", 10001, 10001, 0o700, writable=True)
    check_permissions("/run/roamwatch-relay", 10001, 10001, 0o750, writable=True)
else:
    from telemetry_worker import ssh_command

    check_permissions("/run/ubus", expected, expected, 0o700, writable=True)
    check_permissions("/etc/roamwatch/ubus-acl.d/observer.json", 0, 0, 0o444)
    # Each CLI must actually load its shared libraries in the scratch image.
    for command in ("ubus", "ubusd", "usteerd"):
        probe = subprocess.run([command, "-h"], capture_output=True, timeout=5)
        if b"Usage:" not in probe.stderr + probe.stdout:
            raise SystemExit(f"{service}: {command} did not reach its usage function")
    args = ssh_command("192.0.2.1", "status")
    if args[args.index("-i") + 1] != "/run/deploy-ssh/id_ed25519":
        raise SystemExit("Observer SSH identity path changed")
    config = subprocess.run([args[0], "-G", *args[1:]], capture_output=True, check=True, text=True, timeout=5)
    options = dict(line.split(" ", 1) for line in config.stdout.splitlines())
    if (options.get("user") != "root" or options.get("hostname") != "192.0.2.1"
            or options.get("userknownhostsfile") != "/run/deploy-ssh/known_hosts"
            or options.get("globalknownhostsfile") != "/dev/null" or options.get("identitiesonly") != "yes"
            or options.get("batchmode") != "yes" or options.get("identityagent") != "none"
            or options.get("stricthostkeychecking") not in {"yes", "true"}):
        raise SystemExit("Observer SSH configuration mismatch")

print(f"{service}: Python {sys.version.split()[0]}, SQLite {sqlite3.sqlite_version}, {ssl.OPENSSL_VERSION}", file=sys.stderr)
subprocess.run(apk + ["-v"], check=True)
PY
