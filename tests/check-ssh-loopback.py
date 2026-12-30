#!/usr/bin/env python3
"""Exercise the real SSH client, a one-shot loopback sshd and the restricted dispatcher."""
import concurrent.futures
import importlib.util
import json
import os
import pwd
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import monitor
import observer_channel as channel
import telemetry_worker as worker

SPEC = importlib.util.spec_from_file_location("enroll", ROOT / "prepare-ap-telemetry-deploy.py")
enroll = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enroll)
HOST = "127.0.0.1"
COLLECTOR = "192.0.2.200"
BOOT_ID = "c1b6d525-b8d5-4ff9-9e45-c2397b488e0f"
NEXT_BOOT_ID = "029cfb5b-1d3c-4f4f-91ec-2d802b90d7a1"


def keypair(path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
    return path.with_suffix(".pub").read_text()


def dispatcher_fixture(work):
    for name in ("ap-station-telemetry.sh", "ap-station-telemetry.init", "ap-roamwatch-ssh.sh"):
        shutil.copyfile(ROOT / name, work / name)
    # A successful archive check reaches a sink. No installer or radio is used.
    (work / "install-ap-telemetry.remote.sh").write_text("cat >/dev/null && touch accepted\n")
    for tool, body in {
        "hostapd_cli": "printf '%s\\n' \"$6\" 'flags=[ASSOC][HE]'",
        "ubus": "echo '{}'",
        "jsonfilter": "cat",
        "mkdir": '''/bin/mkdir "$@" || exit "$?"
if [ -f reboot.interrupt-before ]; then kill -TERM "$PPID"; fi
if [ -f boot_id.next ]; then mv boot_id.next boot_id; fi''',
        "reboot-ubus": '''printf '%s\\n' "$#" "$@" >> reboot-calls
if [ -f reboot.interrupt ]; then kill -TERM "$PPID"; fi
[ ! -f reboot.fail ]''',
    }.items():
        target = work / tool
        target.write_text("#!/bin/sh\n" + body + "\n")
        target.chmod(0o700)
    with patch.object(enroll, "PROJECT", work):
        dispatchers = {
            "dispatch": enroll.dispatcher_script(COLLECTOR, 5514, 8),
            "dispatch-station": enroll.dispatcher_script(),
        }
    for name, script in dispatchers.items():
        (work / name).write_text(script.replace("/tmp/roamwatch-deploy.lock", "./deploy.lock"))
    script = (ROOT / "ap-roamwatch-reboot.sh").read_text()
    # A future change to the native path must fail here before any SSH command runs.
    assert script.count("reboot_ubus=/bin/ubus") == 1
    script = (script.replace("reboot_ubus=/bin/ubus", "reboot_ubus=./reboot-ubus")
              .replace("/proc/sys/kernel/random/boot_id", "./boot_id")
              .replace("/tmp/roamwatch-deploy.lock", "./deploy.lock")
              .replace("PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PATH=.:/usr/bin:/bin"))
    staged = work / "staged-reboot"
    staged.write_text(script)
    staged.chmod(0o700)


def authorized_key(work, public, dispatcher="/bin/sh ./dispatch"):
    command = f"cd {shlex.quote(str(work))} && PATH=.:/usr/bin:/bin exec {dispatcher}"
    return f'command="{command}",restrict {public}'


def call_once(config, operation):
    # The test accepts one connection, on loopback only, as the invoking non-root user.
    original = worker.ssh_command
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        listener.listen(1)
        listener.settimeout(8)
        port = listener.getsockname()[1]

        def local_command(address, command):
            if str(address) != HOST:
                raise ValueError("fixture permits loopback only")
            args = original(address, command)
            login = pwd.getpwuid(os.getuid()).pw_name
            assert args[-2] == f"root@{HOST}"
            return [*args[:-2], "-p", str(port), "-o", f"HostKeyAlias={HOST}", f"{login}@{HOST}", command]

        with patch.object(worker, "ssh_command", local_command), concurrent.futures.ThreadPoolExecutor(1) as pool:
            result = pool.submit(operation)
            with listener.accept()[0] as peer:
                server = subprocess.Popen([shutil.which("sshd") or "/usr/sbin/sshd", "-i", "-e", "-f", config],
                                          stdin=peer, stdout=peer, stderr=subprocess.DEVNULL)
            try:
                return result.result(timeout=40)
            finally:
                try:
                    server.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def authenticated_actions(work, config, label):
    """Drive both real SSH paths from committed SQLite claims, with a result ACK."""
    root = work / label
    root.mkdir(mode=0o750)
    root.chmod(0o750)
    targets = root / "targets.json"
    targets.write_text(json.dumps({HOST: "Lab"}))
    node = HOST + "#hostapd.wlan0"
    mac = "02:00:00:00:00:01"
    creds = (os.geteuid(), os.getegid())
    with (patch.object(monitor, "DB", str(root / "test.sqlite3")),
          patch.multiple(channel, MONITOR=creds, OBSERVER=creds, KEYS=root / "channel.json"),
          concurrent.futures.ThreadPoolExecutor(2) as pool):
        channel.update_keys("init")
        monitor.initialize()
        monitor.reset_observer("fixture")
        jobs = monitor.Deployments(True, 15, targets)
        receiver = channel.Receiver(b"fixture", lambda data, stamp: monitor.observer_exchange(jobs, data, stamp))
        client = worker.TelemetryWorker(pool)
        left, right = socket.socketpair()

        def run_server():
            with right:
                try:
                    receiver.handle(right)
                except EOFError:
                    pass

        server = pool.submit(run_server)
        with left:
            session = channel.client_handshake(left, b"fixture", channel.read_keys()[0])

            def report():
                data = client.report()
                sample = dict(data, remote_info={node: {}}, get_clients={mac: {node: {"connected": 1}}})
                result = session.exchange(sample, time.monotonic_ns())
                client.receive(data, result["deployment"], result["station_query"])

            def station():
                report()
                return client.station_future.result(timeout=15)

            def deploy():
                report()
                return client.future.result(timeout=38)

            report()
            with monitor.database() as conn:
                assert jobs.enqueue_station_query(conn, node, mac)[0] == 202
            assert call_once(config, station)["details"]["source"] == "Hostapd station details"
            report()
            with monitor.database() as conn:
                assert json.loads(conn.execute("SELECT result FROM station_queries").fetchone()[0])["details"]
                assert jobs.enqueue(conn, HOST)[0] == 202
            assert call_once(config, deploy)["ok"]
            report()
            assert client.future is None and client.station_future is None
            with monitor.database() as conn:
                assert conn.execute("SELECT state FROM telemetry_deployments").fetchone()[0] == "success"
                assert conn.execute("SELECT count(*) FROM action_history").fetchone()[0] == 1
        server.result(timeout=3)
    print(f"PASS: {label} SQLite claims, authenticated Unix stream, SSH worker, persisted results and ACK")


def exercise_reboot(work, config, pin):
    identities = {"deploy": worker.SSH_DIR}
    with (work / "authorized").open("a") as authorized:
        for role, command in (("station", "/bin/sh ./dispatch-station"), ("reboot", "./roamwatch-reboot-v1")):
            identity = work / role
            identity.mkdir(mode=0o700)
            authorized.write(authorized_key(work, keypair(identity / "id_ed25519"), command))
            (identity / "known_hosts").write_text(HOST + " " + pin)
            identities[role] = identity

    def run(role, command, status):
        def ssh():
            return subprocess.run(worker.ssh_command(HOST, command), capture_output=True, timeout=8)

        with patch.object(worker, "SSH_DIR", identities[role]):
            result = call_once(config, ssh)
        assert result.returncode == status, (role, command, result)
        return result.stdout

    boot_file = work / "boot_id"
    lock = work / "deploy.lock"
    calls = work / "reboot-calls"
    native_call = "3\ncall\nsystem\nreboot\n"
    boot_file.write_text(BOOT_ID + "\n")
    probe = "roamwatch-boot-evidence"
    reboot = f"roamwatch-reboot {BOOT_ID}"
    deploy = f"roamwatch-deploy {COLLECTOR} 5514 8"
    station = "roamwatch-station wlan0 02:00:00:00:00:01"
    for role in ("deploy", "station"):
        run(role, probe, 64)
        run(role, reboot, 64)
    assert b"STA" in run("station", station, 0)
    # The existing dispatchers are still available while the new path is absent.
    # A reboot credential must fail at exec, including for otherwise valid legacy commands.
    for command in (probe, reboot, station, deploy):
        run("reboot", command, 127)
    assert not calls.exists() and not (work / "accepted").exists()
    (work / "staged-reboot").rename(work / "roamwatch-reboot-v1")

    for command in (station, deploy, "true", probe + " ", reboot + "\ntrue", reboot + " ",
                    reboot.replace(" ", "  "), f"roamwatch-reboot {BOOT_ID.upper()}",
                    "roamwatch-reboot 00000000-0000-0000-0000-000000000000"):
        run("reboot", command, 64)

    assert run("reboot", probe, 0) == (BOOT_ID + "\n").encode()
    run("reboot", f"roamwatch-reboot {NEXT_BOOT_ID}", 68)
    boot_file.write_text(BOOT_ID + "\n\n")
    run("reboot", probe, 67)
    run("reboot", reboot, 67)
    boot_file.write_text(BOOT_ID + "\n")
    native = work / "reboot-ubus"
    native.chmod(0o600)
    run("reboot", reboot, 69)
    native.chmod(0o700)
    assert not lock.exists()

    lock.mkdir()
    marker = lock / "deployment"
    marker.touch()
    run("reboot", reboot, 65)
    assert marker.is_file()
    marker.unlink()
    lock.rmdir()

    (work / "boot_id.next").write_text(NEXT_BOOT_ID + "\n")
    run("reboot", reboot, 68)
    assert not lock.exists()
    assert not calls.exists()
    assert run("reboot", probe, 0) == (NEXT_BOOT_ID + "\n").encode()
    boot_file.write_text(BOOT_ID + "\n")

    (work / "reboot.interrupt-before").touch()
    run("reboot", reboot, 143)
    assert lock.is_dir()
    assert not calls.exists()
    (work / "reboot.interrupt-before").unlink()
    lock.rmdir()

    (work / "reboot.fail").touch()
    assert run("reboot", reboot, 70) == b""
    assert calls.read_text() == native_call
    assert lock.is_dir()
    run("reboot", reboot, 65)
    run("deploy", deploy, 65)
    assert calls.read_text() == native_call
    (work / "reboot.fail").unlink()
    lock.rmdir()

    (work / "reboot.interrupt").touch()
    run("reboot", reboot, 143)
    assert calls.read_text() == native_call * 2
    assert lock.is_dir()
    (work / "reboot.interrupt").unlink()
    lock.rmdir()

    assert run("reboot", reboot, 0) == b""
    assert lock.is_dir()
    assert run("reboot", probe, 0) == (BOOT_ID + "\n").encode()
    run("reboot", reboot, 65)
    assert calls.read_text() == native_call * 3
    lock.rmdir()
    print("PASS: separate reboot executable and SSH key, no fallback, strict boot evidence and shared lock")


def exercise(work):
    dispatcher_fixture(work)
    pin = keypair(work / "host")
    wrong = keypair(work / "other")
    config = work / "sshd_config"
    config.write_text(f"""HostKey "{work}/host"
AuthorizedKeysFile "{work}/authorized"
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers {pwd.getpwuid(os.getuid()).pw_name}
DisableForwarding yes
PermitTTY no
PermitUserRC no
""")
    # Emulate only the numeric identity and ro bind. Docker checks these separately.
    env = {"TELEMETRY_DEPLOY": "1", "OBSERVER_ACTIONS": "station.read,deploy", "OBSERVER_IP": COLLECTOR, "OBSERVER_SYSLOG_PORT": "5514",
           "TELEMETRY_INTERVAL": "8"}
    job = {"id": 1, "ap": HOST}
    station = dict(job, mac="02:00:00:00:00:01", iface="wlan0")
    parent = work / "staging"
    parent.mkdir(mode=0o700)
    mapping = work / "identity-map"
    mapping.write_text(f"10003 {os.geteuid()} 1\n")
    mapping.chmod(0o600)
    selected = None
    for label in ("first", "rotated"):
        source = work / f"enrollment-{label}"
        source.mkdir(mode=0o700)
        key = source / "id_ed25519"
        public = keypair(key)
        hosts = source / "known_hosts"
        hosts.write_text(HOST + " " + pin)
        hosts.chmod(0o600)
        key.chmod(0o600)
        stage = [sys.executable, ROOT / "scripts/stage-observer-ssh.py", "--source", source,
                 "--parent", parent, "--uid-map", mapping, "--gid-map", mapping, "--generation"]
        subprocess.run([*stage, label], check=True)
        generation = parent / label
        assert not generation.exists()
        subprocess.run([*stage, label, "--apply"], check=True)
        assert set(os.listdir(generation)) == {"id_ed25519", "known_hosts"}
        assert key.read_bytes() == (generation / "id_ed25519").read_bytes()
        assert hosts.read_bytes() == (generation / "known_hosts").read_bytes()
        with (patch.dict(os.environ, env, clear=True), patch.object(worker, "SSH_DIR", generation),
              patch.object(worker, "OBSERVER_ID", os.getuid()),
              patch.object(worker.os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY))):
            client = worker.TelemetryWorker(None)
            assert client.report()["deploy_status"] == "ready"
            if selected:
                # The new identity must fail before authorization.
                assert "error" in call_once(config, lambda: client.read_station(station))
            authorized = work / "authorized"
            authorized.write_text(authorized_key(work, public))
            authorized.chmod(0o600)
            if selected:
                with patch.object(worker, "SSH_DIR", selected):
                    assert "error" in call_once(config, lambda: client.read_station(station))
            selected = generation
            authenticated_actions(work, config, label)
            (work / "accepted").unlink()
            if label == "first":
                exercise_reboot(work, config, pin)
            client.archive = b"x" + client.archive[1:]
            denied = call_once(config, lambda: client.install(job))
            assert not denied["ok"] and "rejected" in denied["detail"]
            assert not (work / "accepted").exists()

            def unapproved():
                return subprocess.run(worker.ssh_command(HOST, "fixture-not-approved"), capture_output=True,
                                      timeout=8).returncode

            assert call_once(config, unapproved) == 64
            client.archive, _ = worker.telemetry_archive(ROOT)
            hosts.write_text(HOST + " " + wrong)
            subprocess.run([*stage, label + "-wrong", "--apply"], check=True)
            with patch.object(worker, "SSH_DIR", parent / (label + "-wrong")):
                denied = call_once(config, lambda: client.install(job))
            assert not denied["ok"] and "host pin" in denied["detail"]
            assert not (work / "accepted").exists()
            # Reselect the previous generation without mutating its pins.
            assert "details" in call_once(config, lambda: client.read_station(station))
            print(f"PASS: {label} identity, station, deployment, modified archive, forbidden command, wrong pin")


if __name__ == "__main__":
    if not __debug__ or os.getuid() == 0 or os.getuid() != os.getgid():
        raise SystemExit("Run with assertions enabled as a non-root test user with matching UID/GID.")
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
