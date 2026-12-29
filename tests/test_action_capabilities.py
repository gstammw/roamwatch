import importlib.util
import ipaddress
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import Future
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from deployments import SIGHTING_MAX_AGE, Deployments, initialize_deployments, steer_payload
from observer_actions import ACTION_CAPABILITIES, valid_action_capabilities
from telemetry_worker import TelemetryWorker


AP = "192.0.2.10"
MAC = "02:00:00:00:00:05"
SOURCE = f"{AP}#hostapd.wlan0"
TARGET = "192.0.2.11#hostapd.wlan0"
TARGET_BSSID = "02:00:00:00:00:02"
STATION = {"id": "station", "ap": AP, "iface": "wlan0", "mac": MAC}
DEPLOYMENT = {"id": "deployment", "ap": AP}
SETTINGS = {"TELEMETRY_DEPLOY": "1", "OBSERVER_SYSLOG_PORT": "0"}
ENROLL_SCRIPT = Path(__file__).resolve().parents[1] / "prepare-ap-telemetry-deploy.py"
SPEC = importlib.util.spec_from_file_location("enroll", ENROLL_SCRIPT)
enroll = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enroll)


class WorkerCapabilities(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, SETTINGS, clear=True))
        self.enterContext(patch("telemetry_worker.ssh_readiness", return_value="ready"))
        self.archive = self.enterContext(patch("telemetry_worker.telemetry_archive", return_value=(b"tar", "a" * 64)))
        self.executor = Mock()

    def test_strict_allowlist_with_master_switch(self):
        defaults = frozenset({"station.read", "steer", "deploy"})
        self.assertEqual(TelemetryWorker(self.executor).actions, defaults)
        with patch("observer_actions.ACTION_CAPABILITIES", ACTION_CAPABILITIES | {"ap.reboot"}):
            self.assertTrue(valid_action_capabilities(["ap.reboot"]))
            self.assertEqual(TelemetryWorker(self.executor).actions, defaults)
            self.assertEqual(Deployments(True, 15).actions, defaults)
        with patch.dict(os.environ, OBSERVER_ACTIONS=""):
            self.assertEqual(TelemetryWorker(self.executor).report()["action_capabilities"], [])
        for value in ("disconnect", "station.read,disconnect", "deploy,", "steer,steer", "DEPLOY"):
            with self.subTest(value=value), patch.dict(os.environ, OBSERVER_ACTIONS=value):
                with self.assertRaisesRegex(ValueError, "OBSERVER_ACTIONS"):
                    TelemetryWorker(self.executor)
                with self.assertRaisesRegex(ValueError, "OBSERVER_ACTIONS"):
                    Deployments(True, 15)
        with patch.dict(os.environ, TELEMETRY_DEPLOY="0", OBSERVER_ACTIONS="station.read"):
            with self.assertRaisesRegex(ValueError, "TELEMETRY_DEPLOY"):
                TelemetryWorker(self.executor)
            with self.assertRaisesRegex(ValueError, "TELEMETRY_DEPLOY"):
                Deployments(False, 15)
        for value in ("station.read", ["deploy", "deploy"], ["deploy", {}], ["disconnect"]):
            self.assertFalse(valid_action_capabilities(value))

    def test_zero_relay_station_and_independent_deployment_endpoint(self):
        with patch.dict(os.environ, OBSERVER_IP="192.0.2.200"):
            worker = TelemetryWorker(self.executor)
            self.assertEqual(worker.report()["action_capabilities"], ["station.read", "steer"])
            self.assertNotEqual(worker.report()["deploy_status"], "ready")
            self.archive.assert_not_called()
            with patch.dict(os.environ, TELEMETRY_COLLECTOR_IP="192.0.2.201", TELEMETRY_COLLECTOR_PORT="1514"):
                worker = TelemetryWorker(self.executor)
                self.assertEqual(worker.report()["action_capabilities"], ["deploy", "station.read", "steer"])
                self.assertEqual(worker.remote_command, "roamwatch-deploy 192.0.2.201 1514 8")
            with patch.dict(os.environ, OBSERVER_SYSLOG_PORT="5514", TELEMETRY_COLLECTOR_IP="", TELEMETRY_COLLECTOR_PORT=""):
                worker = TelemetryWorker(self.executor)
                self.assertEqual(worker.remote_command, "roamwatch-deploy 192.0.2.200 5514 8")

    def test_disallowed_jobs_do_not_reach_ssh_directly_or_via_reply(self):
        with patch.dict(os.environ, OBSERVER_ACTIONS="station.read"):
            worker = TelemetryWorker(self.executor)
        forged_report = {"action_capabilities": sorted(ACTION_CAPABILITIES)}
        worker.receive(forged_report, DEPLOYMENT, dict(STATION, steer={}))
        worker.receive(forged_report, None, dict(STATION, disconnect=True))
        self.executor.submit.assert_not_called()
        with patch("telemetry_worker.subprocess.run") as ssh:
            self.assertFalse(worker.install(DEPLOYMENT)["ok"])
            self.assertIn("disabled", worker.read_station(dict(STATION, steer=None))["error"])
            self.assertIn("disabled", worker.read_station(dict(STATION, steer={}))["error"])
        ssh.assert_not_called()

    def test_allowed_station_actions_use_distinct_ssh_commands_without_a_collector(self):
        candidate = {"source_bssid": "02:00:00:00:00:01", "target_bssid": TARGET_BSSID,
                     "nr": "02000000000200000000510107"}
        completed = SimpleNamespace(returncode=0, stdout='\nUBUS\n{"assoc":1,"he":1}\n')
        with patch("telemetry_worker.subprocess.run", return_value=completed) as ssh:
            with patch.dict(os.environ, OBSERVER_ACTIONS="station.read"):
                reader = TelemetryWorker(self.executor)
                self.assertIn("details", reader.read_station(STATION))
                self.assertEqual(ssh.call_args.args[0][-1], f"roamwatch-station wlan0 {MAC}")
            with patch.dict(os.environ, OBSERVER_ACTIONS="steer"):
                steerer = TelemetryWorker(self.executor)
                self.assertIn("error", steerer.read_station(STATION))
                self.assertTrue(steerer.read_station(dict(STATION, steer=candidate))["sent"])
                self.assertEqual(ssh.call_args.args[0][-1],
                                 f"roamwatch-steer wlan0 {MAC} {candidate['source_bssid']} "
                                 f"{TARGET_BSSID} {candidate['nr']}")
        self.assertEqual(ssh.call_count, 2)

    def test_duplicate_replies_and_outdated_acknowledgements(self):
        worker = TelemetryWorker(self.executor)
        first, second = Future(), Future()
        self.executor.submit.side_effect = [first, second]
        initial = worker.report()
        worker.receive(initial, None, STATION)
        worker.receive(initial, None, STATION)
        first.set_result({"id": STATION["id"], "details": {}})
        acknowledgment = worker.report()
        self.assertEqual(acknowledgment, worker.report())
        worker.receive(acknowledgment, None, STATION)
        worker.receive(acknowledgment, None, dict(STATION, id="second"))
        second.set_result({"id": "second", "details": {}})
        worker.receive(acknowledgment, None, STATION)
        self.assertEqual(worker.report()["station_result"]["id"], "second")
        worker.receive(worker.report(), None, STATION)
        self.assertNotIn("station_result", worker.report())
        self.assertEqual(self.executor.submit.call_count, 2)

    def test_enrollment_and_direct_deployment_share_endpoint_and_lock(self):
        fixture = Path(self.enterContext(tempfile.TemporaryDirectory()))
        env_file = fixture / ".env"
        env_file.write_text("TELEMETRY_COLLECTOR_IP=192.0.2.201\nTELEMETRY_COLLECTOR_PORT=1514\n")
        args = SimpleNamespace(target=None, port=None, interval=None)
        expected = (ipaddress.IPv4Address("192.0.2.201"), 1514, 8)
        self.assertEqual(enroll.deployment_settings(args, enroll.read_instance_settings(env_file)), expected)

        (fixture / "ap-roamwatch-ssh.sh").write_text((enroll.PROJECT / "ap-roamwatch-ssh.sh").read_text())
        (fixture / "install-ap-telemetry.remote.sh").write_text("""\
cat >/dev/null
if [ -n "${CONTENDER:-}" ]; then
    CONTENDER= sh "$CONTENDER" < payload
    [ "$?" -eq 65 ] && [ -d deploy.lock ] || exit 74
fi
if [ -n "${INTERRUPT:-}" ]; then
    kill -s "$INTERRUPT" "$$"
    exit "$?"
fi
if [ -n "${INSTALLER_INTERRUPT:-}" ]; then
    exec sh -c 'kill -s "$1" "$$"' sh "$INSTALLER_INTERRUPT"
fi
[ ! -e reject ] || exit 73
touch accepted
""")
        (fixture / "payload").write_bytes(b"tar")
        lock = fixture / "deploy.lock"
        lock.mkdir()
        archive = lock / "archive"
        archive.write_bytes(b"already running")
        with patch.multiple(enroll, PROJECT=fixture, telemetry_archive=Mock(return_value=(b"tar", "a" * 64))):
            restricted = enroll.dispatcher_script(*expected)
            direct = enroll.direct_installer(*expected, accept_new=False)
            with (patch.object(enroll, "ssh_connection", return_value=["ssh", "fixture"]),
                  patch.object(enroll.subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh", 40)) as ssh,
                  self.assertRaises(subprocess.TimeoutExpired)):
                direct(AP, "Fixture AP", None, key_address=None, jump=None)
            ssh.assert_called_once()
            direct_command = ssh.call_args.args[0][-1]
        self.assertEqual(archive.read_bytes(), b"already running")

        commands = fixture / "restricted.sh", fixture / "direct.sh"
        for path, script in zip(commands, (restricted, direct_command), strict=True):
            path.write_bytes(script.replace("/tmp/roamwatch-deploy.lock", "./deploy.lock").encode())

        def run(command, *, contender="", interrupt="", installer_interrupt=""):
            return subprocess.run(
                ["sh", command], cwd=fixture, input=b"tar", capture_output=True, timeout=3,
                env=os.environ | {"SSH_ORIGINAL_COMMAND": "roamwatch-deploy 192.0.2.201 1514 8",
                                  "CONTENDER": contender, "INTERRUPT": interrupt,
                                  "INSTALLER_INTERRUPT": installer_interrupt},
            )

        accepted = fixture / "accepted"
        for command in commands:
            result = run(command)
            self.assertEqual(result.returncode, 65, result.stderr)
            self.assertEqual(archive.read_bytes(), b"already running")
            self.assertFalse(accepted.exists())
        archive.unlink()
        lock.rmdir()
        for owner, contender in (commands, commands[::-1]):
            result = run(owner, contender=contender.name)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(accepted.exists())
            self.assertFalse(lock.exists())
            accepted.unlink()
        for command in commands:
            for signal, expected_status in (("HUP", 129), ("INT", 130), ("TERM", 143)):
                with self.subTest(command=command.name, signal=signal):
                    result = run(command, interrupt=signal)
                    self.assertEqual(result.returncode, expected_status, result.stderr)
                    self.assertTrue(lock.is_dir())
                    archive.unlink(missing_ok=True)
                    lock.rmdir()
        for command in commands:
            result = run(command, installer_interrupt="TERM")
            self.assertEqual(result.returncode, 143, result.stderr)
            self.assertTrue(lock.is_dir())
            archive.unlink(missing_ok=True)
            lock.rmdir()
        (fixture / "reject").touch()
        for command, expected_status in zip(commands, (66, 73), strict=True):
            result = run(command)
            self.assertEqual(result.returncode, expected_status, result.stderr)
            self.assertFalse(lock.exists())
        with patch.dict(os.environ, TELEMETRY_COLLECTOR_IP=str(expected[0]), TELEMETRY_COLLECTOR_PORT=str(expected[1])):
            worker = TelemetryWorker(self.executor)
        for returncode, confirmed in ((0, True), (1, False), (65, True), (66, True), (143, False), (255, False)):
            with self.subTest(returncode=returncode), patch("telemetry_worker.subprocess.run",
                                                           return_value=SimpleNamespace(returncode=returncode)):
                self.assertIs(worker.install(DEPLOYMENT)["confirmed_finished"], confirmed)

    def test_station_only_reenrollment_replaces_previous_deployment_dispatcher(self):
        fixture = Path(self.enterContext(tempfile.TemporaryDirectory()))
        env_file = fixture / ".env"
        args = [str(ENROLL_SCRIPT), "--env-file", str(env_file), "--station-only", AP, "Fixture AP"]
        with patch.object(sys, "argv", args), patch.object(enroll, "prepare") as prepare:
            self.assertEqual(enroll.main(), 0)
        bundle = prepare.call_args.kwargs["dispatcher"]
        self.archive.assert_not_called()
        (fixture / "etc/dropbear").mkdir(parents=True)
        key_file = fixture / "etc/dropbear/authorized_keys"
        key_file.write_text("ssh-ed25519 fixture admin\nssh-ed25519 observer previous\n")
        dispatcher = fixture / "etc/roamwatch-ssh"
        dispatcher.write_text("#!/bin/sh\nexit 0\n")
        installer = ("set -- observer\n" + enroll.INSTALL_RESTRICTED_KEY)
        installer = installer.replace("/tmp/", f"{fixture}/").replace("/etc/", f"{fixture}/etc/")
        for _ in range(2):
            subprocess.run(["sh", "-c", installer], input=bundle, text=True, check=True, timeout=3)
        installed = key_file.read_text().splitlines()
        self.assertEqual(len(installed), 2)
        self.assertEqual(installed[0], "ssh-ed25519 fixture admin")
        self.assertTrue(installed[1].endswith("ssh-ed25519 observer roamwatch"))
        for command in ("roamwatch-deploy 192.0.2.201 1514 8", f"roamwatch-disconnect wlan0 {MAC}"):
            result = subprocess.run(["sh", dispatcher], capture_output=True, timeout=3,
                                    env=os.environ | {"SSH_ORIGINAL_COMMAND": command})
            self.assertEqual(result.returncode, 64, result.stderr)


class MonitorCapabilities(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, SETTINGS, clear=True))
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "targets.json"
        path.write_text(json.dumps({AP: "Fixture AP"}))
        self.path = path
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        initialize_deployments(self.conn)
        self.conn.execute("CREATE TABLE observer (id INTEGER PRIMARY KEY, received REAL, snapshot TEXT, sampled_ns INTEGER)")
        self.now = time.time()
        self.snapshot = {
            "action_capabilities": ["station.read", "steer"],
            "deploy_status": "Deployment worker disabled", "station_idle": True,
            "remote_info": {SOURCE: {"ssid": "Fixture", "bssid": "02:00:00:00:00:01"},
                            TARGET: {"ssid": "Fixture", "bssid": TARGET_BSSID,
                                     "rrm_nr": [TARGET_BSSID, "Fixture", "02000000000200000000510107"]}},
            "get_clients": {MAC: {SOURCE: {"connected": 1}, TARGET: {"signal": -55, "seen_ms": 10}}}
        }

    def monitor(self, actions):
        with patch.dict(os.environ, OBSERVER_ACTIONS=actions):
            return Deployments(True, 15, self.path)

    def save_snapshot(self):
        self.conn.execute("INSERT OR REPLACE INTO observer VALUES (1, ?, ?, ?)",
                          (self.now, json.dumps(self.snapshot), time.monotonic_ns()))

    def test_independent_monitor_enqueue_and_dispatch(self):
        self.save_snapshot()
        for action, target in (("station.read", None), ("steer", TARGET)):
            with self.subTest(action=action):
                monitor = self.monitor(action)
                denied_target = TARGET if target is None else None
                self.assertEqual(monitor.enqueue(self.conn, AP)[0], 409)
                self.assertEqual(monitor.enqueue_station_query(self.conn, SOURCE, MAC, denied_target)[0], 409)
                code, payload = monitor.enqueue_station_query(self.conn, SOURCE, MAC, target)
                self.assertEqual(code, 202, payload)
                job = monitor.exchange_station_query(self.conn, self.snapshot, self.now)
                self.assertEqual(job["id"], payload["id"])
                self.assertEqual("steer" in job, target is not None)
                self.assertIsNone(monitor.exchange_station_query(self.conn, self.snapshot, self.now))
                self.conn.execute("DELETE FROM station_queries")

    def test_queued_jobs_checked_again_and_result_is_idempotent(self):
        original = self.monitor("station.read,steer,deploy")
        self.snapshot.update(action_capabilities=sorted(ACTION_CAPABILITIES), deploy_status="ready", deploy_idle=True)
        self.save_snapshot()
        self.assertEqual(original.enqueue(self.conn, AP)[0], 202)
        code, query = original.enqueue_station_query(self.conn, SOURCE, MAC, TARGET)
        self.assertEqual(code, 202, query)
        monitor = self.monitor("station.read,deploy")
        self.assertIsNone(monitor.exchange_station_query(self.conn, self.snapshot, self.now))
        result = self.conn.execute("SELECT claimed, result FROM station_queries WHERE id = ?", (query["id"],)).fetchone()
        self.assertEqual(result["claimed"], 0)
        self.assertIn("disabled", result["result"])
        without_deploy = dict(self.snapshot, action_capabilities=["station.read"])
        self.assertIsNone(monitor.exchange(self.conn, without_deploy, self.now))
        deployment = monitor.exchange(self.conn, self.snapshot, self.now)
        self.assertIsNone(monitor.exchange(self.conn, self.snapshot, self.now))
        completed = dict(without_deploy, deploy_result={"id": deployment["id"], "ok": True, "detail": "Installed"})
        self.assertIsNone(monitor.exchange(self.conn, completed, self.now))
        self.assertIsNone(monitor.exchange(self.conn, completed, self.now))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM action_history").fetchone()[0], 1)

    def test_candidate_cannot_regain_freshness_after_clock_rollback(self):
        monitor = self.monitor("station.read,steer")
        self.snapshot["get_clients"][MAC][TARGET]["seen_ms"] = (SIGHTING_MAX_AGE - 2) * 1000
        with patch.object(time, "monotonic_ns", return_value=10_000_000_000):
            self.save_snapshot()
        # Wall time advanced by one second, but the observation aged by three.
        with patch.object(time, "time", return_value=self.now + 1), \
                patch.object(time, "monotonic_ns", return_value=13_000_000_000):
            self.assertEqual(monitor.enqueue_station_query(self.conn, SOURCE, MAC, TARGET)[0], 409)
            self.assertEqual(monitor.enqueue_station_query(self.conn, SOURCE, MAC)[0], 202)

    def test_steering_queued_when_station_report_changes(self):
        self.save_snapshot()
        monitor = self.monitor("steer")
        code, query = monitor.enqueue_station_query(self.conn, SOURCE, MAC, TARGET)
        self.assertEqual(code, 202, query)
        self.snapshot["get_clients"][MAC][TARGET]["seen_ms"] = SIGHTING_MAX_AGE * 1000
        self.assertIsNotNone(steer_payload(self.snapshot, 0, SOURCE, MAC, TARGET))
        self.assertIsNone(monitor.exchange_station_query(self.conn, self.snapshot, self.now, sample_age=1))
        self.assertIn("candidate changed", self.conn.execute("SELECT result FROM station_queries").fetchone()[0])


if __name__ == "__main__":
    unittest.main()
