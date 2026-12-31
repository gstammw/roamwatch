"""Observer-side execution with a dedicated SSH role and bounded reconnect."""
import os
import selectors
import subprocess
import time
from collections import deque
from pathlib import Path

from ap_maintenance import (BOOT_ID, MAX_TARGETS, PROTOCOL, RECONNECT_TIMEOUT, Enrollment,
                            canonical_ap, expired, fingerprint, matches, valid_job)
from telemetry_worker import SSH_DIR, ssh_command, ssh_readiness


REBOOT_SSH_DIR = Path("/run/ap-reboot-ssh")
SSH_TIMEOUT = 7
RECONNECT_INTERVAL = 3


class RebootWorker:
    def __init__(self, executor, observer, *, directory=REBOOT_SSH_DIR):
        self.executor = executor
        self.observer = observer
        self.directory = directory
        self.enrollment = Enrollment(True)
        self.future = None
        self.recent = deque(maxlen=128)

    def bindings(self):
        targets = self.enrollment.read()
        if not targets or ssh_readiness(self.directory) != "ready":
            return {}
        try:
            with (self.directory / "known_hosts").open(encoding="ascii") as stream:
                content = stream.read(32769)
            lines = content.splitlines()
            if len(content) > 32768 or len(lines) > MAX_TARGETS:
                return {}
            pins = {}
            fingerprints = set()
            for line in lines:
                ap, key_type, key = line.split()
                if key_type != "ssh-ed25519" or canonical_ap(ap) in pins:
                    return {}
                pin = fingerprint(key)
                if pin in fingerprints:
                    return {}
                pins[ap] = pin
                fingerprints.add(pin)
            ordinary_key = SSH_DIR / "id_ed25519"
            reboot_key = self.directory / "id_ed25519"
            if ordinary_key.exists() and (ordinary_key.samefile(reboot_key)
                                          or ordinary_key.read_bytes() == reboot_key.read_bytes()):
                return {}
            return {ap: entry for ap, entry in targets.items() if pins.get(ap) == entry["pin"]}
        except (OSError, ValueError):
            return {}

    def report(self):
        done = self.future is not None and self.future.done()
        bindings = self.bindings()
        if not bindings and self.future is None:
            return {}
        result = {PROTOCOL: True, "maintenance_targets": bindings,
                  "maintenance_idle": self.future is None or done}
        if done:
            result["maintenance_result"] = self.future.result()
        return result

    def receive(self, sent, job):
        if self.future is not None and self.future.done() and sent.get("maintenance_result") == self.future.result():
            self.future = None
        if (self.future is not None or sent.get(PROTOCOL) is not True or not valid_job(job)
                or job["observer"] != self.observer):
            return
        key = (job["op"], job["id"])
        if key in self.recent:
            return
        self.future = self.executor.submit(self.execute, job)
        self.recent.append(key)

    def command(self, job, verb):
        command = ssh_command(job["ap"], verb, directory=self.directory)
        return command[:-2] + ["-o", "HostKeyAlgorithms=ssh-ed25519"] + command[-2:]

    def bound(self, job):
        return self.bindings().get(job["ap"]) == {key: job[key] for key in ("pin", "generation")}

    def probe(self, job, timeout=SSH_TIMEOUT):
        deadline = time.monotonic() + timeout
        try:
            with subprocess.Popen(self.command(job, "roamwatch-boot-evidence"), stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
                try:
                    with selectors.DefaultSelector() as selector:
                        selector.register(child.stdout, selectors.EVENT_READ)
                        output = bytearray()
                        while len(output) < 38:
                            if not selector.select(max(0, deadline - time.monotonic())):
                                return None
                            part = os.read(child.stdout.fileno(), 38 - len(output))
                            if not part:
                                break
                            output.extend(part)
                    if len(output) == 37 and output.endswith(b"\n") and child.wait(
                            timeout=max(0, deadline - time.monotonic())) == 0:
                        boot = output[:-1].decode("ascii")
                        if matches(BOOT_ID, boot):
                            return boot
                finally:
                    if child.poll() is None:
                        child.kill()
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        return None

    def execute(self, job):
        def result(outcome, dispatch="none", boot=None):
            return {"job": job, "outcome": outcome, "dispatch": dispatch, "boot_id": boot,
                    "sampled_ns": time.monotonic_ns()}

        if expired(job) or not self.bound(job):
            return result("not_sent")
        before = self.probe(job)
        if job["op"] == "probe":
            return result("probe", boot=before) if before else result("not_sent")
        if before != job["boot_id"] or not self.bound(job) or expired(job):
            return result("not_sent")
        try:
            native = subprocess.run(self.command(job, "roamwatch-reboot " + before), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=SSH_TIMEOUT)
            if native.returncode in (64, 65, 67, 68, 69, 127):
                return result("not_sent", "refused")
            dispatch = "accepted" if native.returncode == 0 else "uncertain"
        except (OSError, subprocess.TimeoutExpired):
            dispatch = "uncertain"
        deadline = time.monotonic() + RECONNECT_TIMEOUT
        while time.monotonic() < deadline and self.bound(job):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            after = self.probe(job, timeout=min(remaining, SSH_TIMEOUT))
            if after and after != before and self.bound(job):
                return result("observed", dispatch, after)
            time.sleep(max(0, min(RECONNECT_INTERVAL, deadline - time.monotonic())))
        return result("unknown", dispatch)
