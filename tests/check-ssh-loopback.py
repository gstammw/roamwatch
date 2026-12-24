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
    }.items():
        target = work / tool
        target.write_text("#!/bin/sh\n" + body + "\n")
        target.chmod(0o700)
    with patch.object(enroll, "PROJECT", work):
        script = enroll.dispatcher_script(COLLECTOR, 5514, 8)
    script = script.replace("/tmp/roamwatch-deploy.lock", "./deploy.lock")
    (work / "dispatch").write_text(script)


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


def exercise(work):
    dispatcher_fixture(work)
    pin = keypair(work / "host")
    wrong = keypair(work / "other")
    config = work / "sshd_config"
    quoted = shlex.quote(str(work))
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
ForceCommand cd {quoted} && PATH=.:/usr/bin:/bin exec /bin/sh ./dispatch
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
            authorized.write_text("restrict " + public)
            authorized.chmod(0o600)
            if selected:
                with patch.object(worker, "SSH_DIR", selected):
                    assert "error" in call_once(config, lambda: client.read_station(station))
            selected = generation
            authenticated_actions(work, config, label)
            (work / "accepted").unlink()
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
