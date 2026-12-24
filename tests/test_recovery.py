import importlib.util
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import monitor
from syslog_server import LimitedSyslogServer
from telemetry_worker import telemetry_archive

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("enroll", ROOT / "prepare-ap-telemetry-deploy.py")
enroll = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enroll)


class RecoveryTests(unittest.TestCase):
    def test_external_environment_is_used_for_enrollment(self):
        with tempfile.TemporaryDirectory() as directory:
            instance = Path(directory)
            config = instance / "private config"
            keys = instance / "private keys"
            config.mkdir()
            (config / "sites.json").write_text(json.dumps({
                "sites": {"main": {}},
                "access_points": [{"site": "main", "name": "AP fixture", "ssh_ip": "192.0.2.101"}],
            }))
            env_file = instance / ".env"
            env_file.write_text(
                f'ROAMWATCH_CONFIG_DIR="{config}"\nROAMWATCH_DEPLOY_SSH_DIR="{keys}"\nOBSERVER_IP=192.0.2.200\n'
            )
            args = ["prepare-ap-telemetry-deploy.py", "--env-file", str(env_file), "--site", "main"]
            with patch.object(sys, "argv", args), patch.dict(os.environ, {}, clear=True), patch.object(enroll, "prepare") as prepare:
                self.assertEqual(enroll.main(), 0)
            self.assertEqual(prepare.call_args.args[0], "192.0.2.101")
            self.assertEqual(prepare.call_args.kwargs["config_dir"], config)
            self.assertEqual(prepare.call_args.kwargs["ssh_dir"], keys)

    def test_only_approved_archive_and_target(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            for name in ("ap-station-telemetry.sh", "ap-station-telemetry.init", "ap-roamwatch-ssh.sh"):
                shutil.copyfile(ROOT / name, fixture / name)
            (fixture / "install-ap-telemetry.remote.sh").write_text("cat >/dev/null\n")
            with patch.object(enroll, "PROJECT", fixture):
                script = enroll.dispatcher_script("192.0.2.200", 5514, 8)
            dispatcher = fixture / "dispatcher.sh"
            dispatcher.write_text(script.replace("/tmp/roamwatch-deploy.lock", str(fixture / "deploy.lock")))
            archive, _ = telemetry_archive(ROOT)
            approved = "roamwatch-deploy 192.0.2.200 5514 8"
            for command, data, expected in (
                (approved, archive, 0),
                (approved, b"x" + archive[1:], 64),
                (approved, archive + b"x", 64),
                (approved, archive[:-1], 64),
                ("roamwatch-deploy 192.0.2.201 5514 8", archive, 64),
                ("roamwatch-deploy 192.0.2.200 15516 8", archive, 64),
                ("true", b"", 64),
            ):
                with self.subTest(command=command, expected=expected):
                    result = subprocess.run(["sh", dispatcher], input=data, capture_output=True, timeout=3,
                                            env=os.environ | {"SSH_ORIGINAL_COMMAND": command})
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_syslog_source_allowlist(self):
        with LimitedSyslogServer(("127.0.0.1", 0), socketserver.BaseRequestHandler,
                                 allowed_sources="192.0.2.1,198.51.100.0/24") as server:
            self.assertTrue(server.verify_request(None, ("192.0.2.1", 1024)))
            self.assertTrue(server.verify_request(None, ("198.51.100.11", 1024)))
            self.assertFalse(server.verify_request(None, ("192.0.2.2", 1024)))

    def test_log_budget_keeps_newest_rows(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(monitor, "MAX_LOG_ROWS", 2), \
                patch.object(monitor, "DB", str(Path(directory) / "logs.sqlite3")):
            monitor.initialize()
            for index in range(4):
                monitor.store_received([monitor.parse_log(f"event {index}", "192.0.2.1", index)])
            with monitor.database() as conn:
                self.assertEqual([row[0] for row in conn.execute("SELECT message FROM logs ORDER BY id")],
                                 ["event 2", "event 3"])
