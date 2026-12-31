import base64
import json
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import Future
from pathlib import Path
from unittest.mock import Mock, patch

from ap_maintenance import fingerprint, valid_result
from ap_reboot_worker import RebootWorker


AP = "192.0.2.23"
BOOT = "4ea1fe43-cc2c-4cce-b9f0-d01382c9a860"
NEW_BOOT = "28324a83-7f6a-4a14-9df5-cbb10d85540c"
HOST_KEY = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode()


class RebootWorkerTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.executor = Mock()
        self.worker = RebootWorker(self.executor, "fixture-observer", directory=self.directory)
        self.binding = {"generation": "fixture-generation", "pin": fingerprint(HOST_KEY)}
        self.job = {"id": "a" * 32, "op": "reboot", "ap": AP, "observer": "fixture-observer",
                    **self.binding, "expires": int(time.time()) + 20,
                    "expires_ns": time.monotonic_ns() + 20 * 10**9, "boot_id": BOOT}

    def test_explicit_binding_pin_and_separate_key(self):
        pins = self.directory / "known_hosts"
        pins.write_text(f"{AP} ssh-ed25519 {HOST_KEY}\n", encoding="ascii")
        previous = self.directory / "deploy"
        previous.mkdir()
        with patch("ap_reboot_worker.ssh_readiness", return_value="ready"), patch("ap_reboot_worker.SSH_DIR", previous):
            self.assertEqual(self.worker.bindings(), {})
            path = self.directory / "enrolled.json"
            path.write_text(json.dumps({AP: self.binding}))
            self.worker.enrollment.enabled, self.worker.enrollment.path = True, path
            self.assertEqual(self.worker.bindings(), {AP: self.binding})
            (previous / "id_ed25519").write_bytes(b"fixture only")
            (self.directory / "id_ed25519").write_bytes(b"fixture only")
            self.assertEqual(self.worker.bindings(), {})
            (self.directory / "id_ed25519").write_bytes(b"separate fixture only")
            self.assertEqual(self.worker.bindings(), {AP: self.binding})
            pins.write_text(f"{AP},other ssh-ed25519 {HOST_KEY}\n", encoding="ascii")
            self.assertEqual(self.worker.bindings(), {})
            pins.write_text(f"{AP} ssh-ed25519 {HOST_KEY}\n" * 2, encoding="ascii")
            self.assertEqual(self.worker.bindings(), {})

    def test_probe_reads_one_boot_identity_with_bounded_output(self):
        for output, status, expected in (
                (BOOT + "\n", 0, BOOT), (BOOT + "\n", 255, None), (BOOT, 0, None),
                (BOOT + "\nextra", 0, None), ("x" * 4096, 0, None)):
            with self.subTest(length=len(output), status=status), patch.object(
                    self.worker, "command", return_value=[sys.executable, "-c",
                        "import sys; sys.stdout.write(sys.argv[1]); sys.exit(int(sys.argv[2]))", output, str(status)]):
                self.assertEqual(self.worker.probe(self.job, timeout=1), expected)

    def test_wrong_boot_wrong_pin_and_expired_job_do_not_call_native(self):
        with patch.object(self.worker, "bindings", return_value={AP: self.binding}), patch.object(
                self.worker, "probe", return_value=NEW_BOOT), patch("ap_reboot_worker.subprocess.run") as native:
            for job in (self.job, {**self.job, "pin": "SHA256:" + "C" * 43},
                        {**self.job, "expires": 1}, {**self.job, "expires_ns": 1}):
                result = self.worker.execute(job)
                self.assertTrue(valid_result(result))
                self.assertEqual(result["outcome"], "not_sent")
            native.assert_not_called()

    def test_lost_native_ack_only_retries_read_only_evidence(self):
        with patch.object(self.worker, "bound", return_value=True), patch.object(
                self.worker, "probe", side_effect=[BOOT, BOOT, NEW_BOOT]) as probe, patch(
                "ap_reboot_worker.time.sleep"), patch("ap_reboot_worker.subprocess.run",
                    side_effect=subprocess.TimeoutExpired("ssh", 7)) as native:
            result = self.worker.execute(self.job)
        self.assertTrue(valid_result(result))
        self.assertEqual((result["outcome"], result["dispatch"], result["boot_id"]), ("observed", "uncertain", NEW_BOOT))
        native.assert_called_once()
        command = native.call_args.args[0]
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertIn(f"UserKnownHostsFile={self.directory / 'known_hosts'}", command)
        self.assertEqual(command[-1], "roamwatch-reboot " + BOOT)
        self.assertEqual(probe.call_count, 3)

    def test_reconnect_after_binding_change_remains_uncertain(self):
        with patch.object(self.worker, "bound", side_effect=[True, True, True, False, False]), patch.object(
                self.worker, "probe", side_effect=[BOOT, NEW_BOOT]), patch("ap_reboot_worker.time.sleep"), patch(
                "ap_reboot_worker.subprocess.run", return_value=Mock(returncode=0)) as native:
            result = self.worker.execute(self.job)
        self.assertTrue(valid_result(result))
        self.assertEqual((result["outcome"], result["dispatch"]), ("unknown", "accepted"))
        native.assert_called_once()

    def test_worker_accepts_two_distinct_phases_and_ignores_duplicate_jobs(self):
        probe = {key: value for key, value in self.job.items() if key != "boot_id"} | {"op": "probe"}
        first, second = Future(), Future()
        self.executor.submit.side_effect = [first, second]
        consent = {"maintenance_v1": True}
        self.worker.receive({}, probe)
        self.worker.receive(consent, {**probe, "observer": "wrong-observer"})
        self.executor.submit.assert_not_called()
        self.worker.receive(consent, probe)
        first.set_result({"test-result": "probe"})
        self.worker.receive({**consent, "maintenance_result": first.result()}, self.job)
        second.set_result({"test-result": "reboot"})
        self.worker.receive({**consent, "maintenance_result": second.result()}, self.job)
        self.assertIsNone(self.worker.future)
        self.assertEqual(self.executor.submit.call_count, 2)
