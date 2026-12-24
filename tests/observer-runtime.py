"""Run via python - in an isolated observer after a fresh monitor snapshot."""
import json
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path


def check(condition, message):
    if not condition:
        raise SystemExit(message)


EXPECTED = int(sys.argv[1]) if len(sys.argv) > 1 else 10003
check(10003 <= EXPECTED <= 19999, "Invalid expected ID")
check(os.environ.get("RW_OBSERVER_ID", "10003") == str(EXPECTED), "Unexpected observer setting")


def verify_processes():
    found = set()
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            cmd = (proc / "cmdline").read_bytes().split(b"\0")
            name = os.path.basename(cmd[0]).decode()
            if b"/app/observer.py" in cmd and name.startswith("python"):
                name = "observer"
            if name not in ("observer", "ubusd", "usteerd"):
                continue
            fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
        except FileNotFoundError:
            continue
        for key in ("Uid", "Gid"):
            check(fields[key].split() == [str(EXPECTED)] * 4, f"{name}: unexpected {key}")
        groups = set(fields["Groups"].split())
        check("10001" in groups and groups <= {"10001", str(EXPECTED)}, f"{name}: unexpected groups")
        check(int(fields["CapEff"], 16) == 0 and int(fields["NoNewPrivs"]) == 1,
              f"{name}: unexpected capabilities or privilege escalation allowed")
        found.add(name)
    check(found == {"observer", "ubusd", "usteerd"}, f"Missing observer processes, saw {found}")


def verify_storage():
    check(os.statvfs("/").f_flag & os.ST_RDONLY, "Root filesystem writable")
    check(os.environ["HOME"] == pwd.getpwuid(EXPECTED).pw_dir == "/home/observer", "Wrong HOME")
    mounts = {row[1]: row[2:4] for row in (line.split() for line in Path("/proc/mounts").read_text().splitlines())}
    for path in ("/run/ubus", "/home/observer", "/tmp"):
        kind, options = mounts[path]
        check(kind == "tmpfs" and {"rw", "nosuid", "nodev", "noexec"} <= set(options.split(",")),
              f"Unprotected tmpfs at {path}")
        item = Path(path).stat()
        check((item.st_uid, item.st_gid, stat.S_IMODE(item.st_mode)) == (EXPECTED, EXPECTED, 0o700),
              f"Wrong private mount owner or permissions at {path}")
    acl = Path("/etc/roamwatch/ubus-acl.d/observer.json").stat()
    check((acl.st_uid, acl.st_gid, stat.S_IMODE(acl.st_mode)) == (0, 0, 0o444), "Wrong ACL permissions")
    bus = Path("/var/run/ubus/ubus.sock")
    check(bus.resolve() == Path("/run/ubus/ubus.sock") and bus.is_socket(), "Wrong ubus socket")
    for path in ("/run/roamwatch-channel", "/run/roamwatch-keys"):
        check(os.statvfs(path).f_flag & os.ST_RDONLY, "Channel mount writable")
    channel = Path("/run/roamwatch-channel/exchange.sock")
    check(channel.is_socket() and stat.S_IMODE(channel.stat().st_mode) == 0o660, "Wrong channel socket")
    check(not os.environ.get("OBSERVER_TOKEN"), "Legacy token present")
    relay = Path("/run/roamwatch-relay")
    check(os.statvfs(relay).f_flag & os.ST_RDONLY, "Relay mount writable")
    for item, mode in ((relay, 0o750), (relay / "syslog.sock", 0o660)):
        meta = item.stat()
        check((meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) == (10001, 10001, mode),
              f"Unexpected relay permissions at {item}")


def verify_bus():
    subprocess.run(["ubus", "-t", "3", "wait_for", "usteer"], timeout=5, check=True)
    for method in ("remote_info", "get_clients"):
        json.loads(subprocess.check_output(["ubus", "call", "usteer", method], timeout=5))
    denied = subprocess.run(["ubus", "call", "usteer", "get_config"], capture_output=True, timeout=5)
    check(denied.returncode != 0 and b"Permission denied" in denied.stderr,
          "Expected explicit denial for get_config")
    table = "udp6" if os.environ.get("USTEER_IPV6") == "1" else "udp"
    rows = (Path("/proc/net") / table).read_text().splitlines()[1:]
    check(any(int(row.split()[1].split(":")[1], 16) == 16720 for row in rows),
          f"usteer did not bind {table} port 16720")


if __name__ == "__main__":
    verify_processes()
    verify_storage()
    verify_bus()
    if os.environ.get("TELEMETRY_DEPLOY") == "1":
        sys.path.insert(0, "/app")
        from telemetry_worker import TelemetryWorker
        result = TelemetryWorker(None).report()
        check(result["deploy_status"].startswith("SSH disabled:"),
              "Synthetic empty SSH directory should disable the deployment worker")
    print("PASS: observer credentials, private mounts, relay permissions and local ubus ACL")
