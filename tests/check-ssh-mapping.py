#!/usr/bin/env python3
"""Opt-in root-only fixture for a disposable Linux Docker host with a local observer image."""
import argparse
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

STAGE = Path(__file__).resolve().parents[1] / "scripts/stage-observer-ssh.py"
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]


def docker(*args):
    return subprocess.check_output([*DOCKER, *args], text=True, timeout=30).strip()


def snapshot(directory):
    return {f.name: (f.stat().st_uid, f.stat().st_gid, stat.S_IMODE(f.stat().st_mode), f.read_bytes())
            for f in directory.iterdir()}


def exercise(work, image, expected):
    source = work / "original"
    parent = work / "runtime"
    source.mkdir(mode=0o700)
    parent.mkdir(mode=0o700)
    private = source / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", private], check=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / "host"], check=True)
    pins = source / "known_hosts"
    pins.write_text("192.0.2.1 " + (work / "host.pub").read_text())
    pins.chmod(0o600)
    before = snapshot(source)
    for name in ("id_ed25519", "known_hosts"):
        assert before[name][:3] == (0, 0, 0o600)
    flags = ["run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
             "--security-opt=no-new-privileges", "--group-add=10001", "--entrypoint=python"]
    def readiness(folder):
        return docker(*flags, "--mount", f"type=bind,src={folder},dst=/run/deploy-ssh,readonly",
                      "-e", "TELEMETRY_DEPLOY=1", "-e", "OBSERVER_IP=192.0.2.200", "-e", "OBSERVER_SYSLOG_PORT=5514",
                      image, "-c", "from telemetry_worker import TelemetryWorker; "
                      "print(TelemetryWorker(None).report()['deploy_status'])")

    assert readiness(source).startswith("SSH disabled:")
    container = docker(*flags, "--detach", image, "-c", "import time; time.sleep(120)")
    try:
        pid = docker("inspect", "-f", "{{.State.Pid}}", container)
        assert docker("exec", container, "python", "-c",
                      "import os; print(os.getuid(), os.getgid())") == f"{expected} {expected}"
        args = [sys.executable, STAGE, "--observer-id", str(expected), "--source", source, "--parent", parent, "--pid", pid, "--generation"]
        for name in ("first", "next"):
            subprocess.run([*args, name], check=True)
            assert not (parent / name).exists()
            subprocess.run([*args, name, "--apply"], check=True)
            assert readiness(parent / name) == "ready"
        assert readiness(parent / "first") == "ready"
        assert snapshot(source) == before
        assert stat.S_IMODE(source.stat().st_mode) == 0o700
        print("PASS: original blocked, staged generations ready, rollback ready, enrollment unchanged")
    finally:
        docker("rm", "-f", container)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="locally built candidate observer image")
    parser.add_argument("--observer-id", type=int, default=10003)
    args = parser.parse_args()
    if not 10003 <= args.observer_id <= 19999:
        parser.error("Unexpected observer ID.")
    if not __debug__ or os.geteuid() or os.getegid():
        parser.error("Use a disposable local Docker test host as root:root with assertions enabled.")
    os.umask(0o077)
    image = docker("image", "inspect", "-f", "{{.Id}}", "--", args.image)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        exercise(Path(tmp), image, args.observer_id)
