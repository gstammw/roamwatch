import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import telemetry_worker as worker

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("enroll", ROOT / "prepare-ap-telemetry-deploy.py")
enroll = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enroll)


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.base / "generation"
        self.folder.mkdir(mode=0o700)
        self.key = self.folder / "id_ed25519"
        self.pins = self.folder / "known_hosts"
        for path in (self.key, self.pins):
            path.write_bytes(b"fixture")
            path.chmod(0o400)
        self.enterContext(patch.object(worker, "SSH_DIR", self.folder))
        self.enterContext(patch.object(worker, "OBSERVER_ID", os.getuid()))
        self.enterContext(patch.object(os, "getegid", return_value=os.getuid()))
        self.enterContext(patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)))
        self.enterContext(patch.dict(os.environ, {"TELEMETRY_DEPLOY": "1", "OBSERVER_IP": "192.0.2.200",
                                                "OBSERVER_SYSLOG_PORT": "5514"}, clear=True))
        self.executor = Mock()
        self.client = worker.TelemetryWorker(self.executor)

    def rejected(self):
        report = self.client.report()
        self.assertTrue(report["deploy_status"].startswith("SSH disabled:"), report)
        self.assertNotIn(str(self.base), report["deploy_status"])
        self.client.receive(report, {"id": 1}, {"id": 2})
        self.executor.submit.assert_not_called()

    def test_owner_access_and_mount(self):
        with patch.object(worker, "OBSERVER_ID", os.getuid() + 1):
            self.rejected()
        with patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=0)):
            self.rejected()
        with patch.object(os, "access", return_value=False):
            self.rejected()
        with patch.object(Path, "lstat", side_effect=PermissionError("sensitive")):
            self.rejected()
        self.folder.chmod(0o750)
        self.rejected()

    def test_rejects_root_owned_source_and_wrong_file_owner(self):
        real_lstat = Path.lstat
        def metadata(path):
            result = real_lstat(path)
            uid = 0 if path == wrong else 10003
            return SimpleNamespace(st_uid=uid, st_gid=10003, st_mode=result.st_mode, st_size=result.st_size,
                                   st_nlink=result.st_nlink)
        with (patch.object(worker, "OBSERVER_ID", 10003), patch.object(os, "geteuid", return_value=10003),
              patch.object(os, "getegid", return_value=10003), patch.object(Path, "lstat", metadata)):
            for wrong in (self.folder, self.pins, self.key):
                self.rejected()
            wrong = None
            self.assertEqual(self.client.report()["deploy_status"], "ready")

    @unittest.skipUnless(shutil.which("ssh-keygen"), "requires temporary Ed25519 keys")
    def test_explicit_new_enrollment_preserves_private_key_on_repeat(self):
        source = self.base / "fresh"
        config = self.base / "config"
        def enroll_fixture(generate):
            with patch.object(enroll, "host_keys", side_effect=[{"ssh-ed25519 fixture"}, set()]), \
                    patch.object(enroll, "ssh_connection", return_value=["true"]):
                enroll.prepare("192.0.2.1", "fixture", None, dispatcher="fixture", config_dir=config,
                               ssh_dir=source, create_key=generate)
        enroll_fixture(True)
        private = source / "id_ed25519"
        key = private.read_bytes()
        private.chmod(0o400)
        enroll_fixture(False)
        self.assertTrue(private.read_bytes() == key)
        self.assertEqual(private.stat().st_mode & 0o777, 0o400)
        private.unlink()
        with self.assertRaisesRegex(ValueError, "Missing enrollment key"):
            enroll_fixture(True)
        self.assertFalse(private.exists())

    def test_modes_links_and_unexpected_files(self):
        for item in (self.key, self.pins):
            item.chmod(0o640)
            self.rejected()
            item.chmod(0o400)
            elsewhere = self.base / item.name
            os.link(item, elsewhere)
            self.rejected()
            item.unlink()
            item.symlink_to(elsewhere)
            self.rejected()
            item.unlink()
            elsewhere.rename(item)
        (self.folder / "config").touch()
        self.rejected()

    def test_ready_then_key_removed_before_execution(self):
        if os.getgid() != os.getuid():
            self.skipTest("local fixture requires identical numeric UID/GID")
        self.assertEqual(self.client.report()["deploy_status"], "ready")
        self.key.unlink()
        self.rejected()
        with patch.object(subprocess, "run") as run:
            self.assertFalse(self.client.install({"id": 1, "ap": "192.0.2.1"})["ok"])
            self.assertIn("SSH disabled:", self.client.read_station({"id": 2})["error"])
        run.assert_not_called()

    def test_no_raw_ssh_output_in_job_results(self):
        completed = subprocess.CompletedProcess([], 255, b"sensitive ssh output")
        with patch.object(worker, "ssh_readiness", return_value="ready"), \
                patch.object(subprocess, "run", return_value=completed):
            result = self.client.install({"id": 1, "ap": "192.0.2.1"})
        self.assertFalse(result["ok"])
        self.assertIn("host pin", result["detail"])
        self.assertNotIn("sensitive", result["detail"])

    def test_worker_client_uses_only_the_selected_identity_and_host_pins(self):
        args = worker.ssh_command("192.0.2.1", "fixture")
        self.assertEqual(args[:3], ["ssh", "-F", "/dev/null"])
        for option in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "UpdateHostKeys=no",
                       "IdentityAgent=none", "BatchMode=yes", "IdentitiesOnly=yes", f"UserKnownHostsFile={self.pins}"):
            self.assertIn(option, args)
        self.assertEqual(args[-4:], ["-i", str(self.key), "root@192.0.2.1", "fixture"])

    def test_enrollment_has_no_implicit_regeneration(self):
        config = self.base / "deploy-targets.json"
        fresh = self.base / "source"
        with self.assertRaisesRegex(ValueError, "Missing enrollment key"):
            enroll.check_enrollment_source(fresh, config, False)
        enroll.check_enrollment_source(fresh, config, True)
        self.key.unlink()
        with self.assertRaisesRegex(ValueError, "Missing enrollment key"):
            enroll.check_enrollment_source(self.folder, config, True)
        config.write_text("{}")
        with self.assertRaisesRegex(ValueError, "Missing enrollment key"):
            enroll.check_enrollment_source(fresh, config, True)
        self.assertFalse(fresh.exists())
