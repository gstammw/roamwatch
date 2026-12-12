#!/bin/sh
set -eu

if [ "$#" -ne 2 ] || { [ "$2" != monitor ] && [ "$2" != observer ]; }; then
    echo "Usage: $0 IMAGE monitor|observer" >&2
    exit 2
fi

docker run --rm --interactive --network none --entrypoint python "$1" - "$2" <<'PY'
import os
import shutil
import sqlite3
import ssl
import subprocess
import sys
from zoneinfo import ZoneInfo

service = sys.argv[1]
apk = ["apk", "--no-network", "--repositories-file", "/dev/null", "info"]
packages = set(subprocess.check_output(apk, text=True).splitlines())
unwanted_packages = {
    "bash", "build-base", "cmake", "gcc", "g++", "libpcap", "linux-headers",
    "make", "musl-utils", "openssh-server", "perl", "py3-pip", "scanelf", "sqlite", "util-linux",
}
unwanted_commands = {"bash", "cc", "cmake", "gcc", "make", "perl", "pip", "pip3", "sqlite3", "sshd"}
required_packages = {"python3"}
required_commands = set()
if service == "monitor":
    unwanted_commands.update({"ssh", "ssh-keygen", "ubus", "ubusd", "usteerd"})
    required_packages.update({"ca-certificates", "tzdata"})
    if os.getuid() != 10001 or not ssl.create_default_context().cert_store_stats()["x509_ca"]:
        raise SystemExit("Monitor requires UID 10001 and a TLS trust store")
    ZoneInfo("Europe/Berlin")
else:
    required_commands.update({"ssh", "ubus", "ubusd", "usteerd"})
    required_packages.update({"json-c", "openssh-client-default"})

unexpected = (packages & unwanted_packages) | {name for name in unwanted_commands if shutil.which(name)}
missing = (required_packages - packages) | {name for name in required_commands if not shutil.which(name)}
if unexpected or missing:
    raise SystemExit(f"{service}: unexpected {sorted(unexpected)}, missing {sorted(missing)}")
print(f"{service}: Python {sys.version.split()[0]}, SQLite {sqlite3.sqlite_version}, {ssl.OPENSSL_VERSION}", file=sys.stderr)
subprocess.run(apk + ["-v"], check=True)
PY
