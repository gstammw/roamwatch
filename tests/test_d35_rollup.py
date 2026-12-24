"""Synthetic SQLite backups for the offline sticky coverage report."""

from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import replace
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import btm_dialogs
import roam_diagnostics as diag
import roam_events as roam

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sticky-coverage.py"
SPEC = importlib.util.spec_from_file_location("sticky_coverage_report", SCRIPT)
rollup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rollup)
S = roam.SECOND
NOW = 1_800_000_000 * S
SERVING = roam.Endpoint("fixture-private-serving", "pilot-site", "pilot-ess", "02:00:00:00:10:01", "wlan0", "mtls")
CANDIDATE = replace(SERVING, ap="fixture-private-target", bssid="02:00:00:00:10:02")


class StickyCoverageRollupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.database = self.root / "copy #1?.sqlite3"
        with closing(sqlite3.connect(self.database)) as conn:
            roam.initialize(conn)
            diag.initialize(conn)
            btm_dialogs.initialize(conn)

    def event(self, client, offset):
        at = NOW + offset * S
        return roam.Event(SERVING, "ap-event", "associated", client, at, at, "boot", f"stream-{client[-2:]}",
                          1, at, uncertainty_us=0, generation="generation", authorized=True)

    def sample(self, client, offset, endpoint=SERVING, signal=-78, freq=5180, method="data_frame"):
        at = NOW + offset * S
        payload = dict(kind="diagnostic_sample", version=1, bssid=endpoint.bssid, mac=client,
                       method=method, direction="ap_rx", boot_id="boot", signal=signal, freq=freq,
                       sent_us=at, measurement_us=at, uncertainty_us=0, usable=True, data_active=True)
        sample = diag.sample(payload, endpoint, at, at)
        self.assertIsNotNone(sample)
        return sample

    def args(self, *extra):
        return ["--database", str(self.database), "--at-us", str(NOW), "--site", SERVING.site,
                "--ess", SERVING.ess, *extra]

    def main(self, *extra):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = rollup.main(self.args(*extra))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_scoped_weighted_coverage_from_a_standalone_backup(self):
        first, second, probe, clear, association_only, overflow, cutoff, old, future, foreign_site, foreign_ess = (
            f"02:00:00:00:20:{i:02x}" for i in range(1, 12))
        with closing(sqlite3.connect(self.database)) as conn, conn:
            conn.row_factory = sqlite3.Row
            roam.store(conn, [self.event(client, -300) for client in (first, second, probe, clear, overflow)]
                       + [self.event(association_only, -3700)], [])
            samples = [self.sample(first, t) for t in range(-260, 1, 10) if t <= -230 or t >= -120]
            samples += [self.sample(first, t, signal=-64) for t in range(-220, -120, 10)]
            samples += [self.sample(first, t, CANDIDATE, signal=-65) for t in range(-260, -229, 10)]
            samples += [self.sample(first, -230, CANDIDATE, signal=-65)]
            for t in (-30, -20, -10, 0):
                samples.extend((self.sample(second, t), self.sample(second, t, CANDIDATE, signal=-72),
                                self.sample(probe, t, freq=2412, method="probe_frame"),
                                self.sample(clear, t, signal=-60)))
            samples += [self.sample(overflow, 0)] * (diag.EVIDENCE_LIMIT + 1)
            samples.extend((self.sample(cutoff, -3600), self.sample(old, -3601), self.sample(future, 1),
                            self.sample(foreign_site, 0, replace(SERVING, site="elsewhere")),
                            self.sample(foreign_ess, 0, replace(SERVING, ess="other-ess"))))
            diag.store(conn, samples)

        classes = self.root / "classes.json"
        classes.write_text(json.dumps({first.upper(): "phone", second: "phone", clear: "laptop"}), encoding="utf-8")
        original = self.database.read_bytes()
        entries = set(self.root.iterdir())
        process = subprocess.run([sys.executable, "-B", str(SCRIPT), *self.args("--classes", str(classes))],
                                 cwd=self.root, capture_output=True, text=True, check=True)
        report = json.loads(process.stdout)
        self.assertEqual(process.stderr, "")
        self.assertEqual(self.database.read_bytes(), original)
        self.assertEqual(set(self.root.iterdir()), entries)
        self.assertEqual(report["at_us"], NOW)
        self.assertEqual(report["retention_us"], roam.RAW_AGE)
        self.assertEqual(report["sticky_horizon_us"], 267 * S)
        groups = {(g["method"], g["freq"], g["band"], g["device_class"]): g for g in report["groups"]}
        phone = groups["data_frame", 5180, "5 GHz", "phone"]
        self.assertEqual((phone["clients"], phone["phases"], phone["comparable_phases"], phone["qualified_phases"]),
                         (2, 3, 2, 1))
        self.assertEqual((phone["comparable_ratio"], phone["qualified_ratio"]), (2 / 3, 1 / 3))
        probe_group = groups["probe_frame", 2412, "2.4 GHz", "unknown"]
        self.assertEqual((probe_group["comparable_ratio"], probe_group["qualified_ratio"]), (0, 0))
        laptop = groups["data_frame", 5180, "5 GHz", "laptop"]
        self.assertEqual(laptop["no_active_weak_phase_clients"], 1)
        self.assertIsNone(laptop["comparable_ratio"])
        unknown = groups[None, None, None, "unknown"]
        self.assertEqual((unknown["unavailable_clients"], unknown["analysis_limit_clients"]), (3, 1))
        self.assertIsNone(unknown["qualified_ratio"])
        totals = report["totals"]
        self.assertEqual((totals["clients"], totals["phases"], totals["comparable_ratio"], totals["qualified_ratio"]),
                         (7, 4, 1 / 2, 1 / 4))
        for secret in (first, second, SERVING.ap, CANDIDATE.ap, SERVING.bssid, CANDIDATE.bssid,
                       SERVING.site, SERVING.ess, str(self.database), str(classes)):
            self.assertNotIn(secret, process.stdout)

    def test_client_limit_refuses_before_reading_any_client(self):
        with closing(sqlite3.connect(self.database)) as conn, conn:
            diag.store(conn, [self.sample(f"02:00:00:00:20:{i:02x}", 0) for i in range(rollup.CLIENT_LIMIT)])
        code, stdout, stderr = self.main()
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["totals"]["clients"], rollup.CLIENT_LIMIT)
        with closing(sqlite3.connect(self.database)) as conn, conn:
            diag.store(conn, [self.sample(f"02:00:00:00:20:{rollup.CLIENT_LIMIT:02x}", 0)])
        with patch.object(diag, "read") as read:
            code, stdout, stderr = self.main()
        self.assertEqual((code, stdout), (2, ""))
        self.assertIn(f"More than {rollup.CLIENT_LIMIT} clients", stderr)
        read.assert_not_called()

    def test_uses_explicit_policy_and_sqlite_read_only_transaction(self):
        client = "02:00:00:00:ab:cd"
        with closing(sqlite3.connect(self.database)) as conn, conn:
            conn.row_factory = sqlite3.Row
            roam.store(conn, [self.event(client, -40)], [])
            diag.store(conn, [self.sample(client, t) for t in (-30, -20, -10, 0)])
        with patch.object(diag, "policy", side_effect=AssertionError("Unexpected default policy lookup")):
            code, stdout, stderr = self.main()
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["totals"]["phases"], 1)

        policy = self.root / "private-policy.json"
        policy.write_text(json.dumps({"scopes": [{"site": SERVING.site, "ess": SERVING.ess,
                                                 "sticky": {"weak_rssi": -80, "sustained": 130}}]}), encoding="utf-8")
        read = diag.read

        def verify(conn, mac, now, site, ess, configuration):
            self.assertTrue(conn.in_transaction)
            self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 1)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM roam_diagnostic_sample")
            return read(conn, mac, now, site, ess, configuration)

        with patch.object(diag, "read", side_effect=verify) as patched:
            code, stdout, stderr = self.main("--policy", str(policy))
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertEqual(report["totals"]["no_active_weak_phase_clients"], 1)
        self.assertEqual(report["sticky_horizon_us"], 287 * S)
        patched.assert_called_once()

    def test_error_output_omits_private_arguments_and_data(self):
        private_value = "02:00:00:00:ab:cd"
        policies = self.root / "private-policy.json"
        policies.write_text(json.dumps({"scopes": [{"site": private_value}]}), encoding="utf-8")
        classes = self.root / "private-classes.json"
        classes.write_text(json.dumps({private_value: private_value}), encoding="utf-8")
        for args in (("--classes", str(classes)), ("--policy", str(policies)),
                     ("--policy", str(self.root / "missing-policy.json")),
                     ("--database", str(self.root / private_value))):
            with self.subTest(args=args):
                code, stdout, stderr = self.main(*args)
                self.assertEqual((code, stdout), (2, ""))
                self.assertNotIn(str(self.root), stderr)
                self.assertNotIn(private_value, stderr)
        process = subprocess.run([sys.executable, "-B", str(SCRIPT), *self.args("--at-us", private_value)],
                                 cwd=self.root, capture_output=True, text=True)
        self.assertEqual((process.returncode, process.stdout), (2, ""))
        self.assertNotIn(private_value, process.stderr)

    def test_active_wal_rejected_and_sqlite_backup_accepted(self):
        offline = self.root / "offline.sqlite3"
        with closing(sqlite3.connect(self.database)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            with writer:
                diag.store(writer, [self.sample("02:00:00:00:ab:cd", 0)])
            wal = self.database.with_name(self.database.name + "-wal")
            before = wal.read_bytes()
            code, stdout, stderr = self.main()
            self.assertEqual((code, stdout), (2, ""))
            self.assertIn("standalone SQLite backup", stderr)
            self.assertEqual(wal.read_bytes(), before)
            with closing(sqlite3.connect(offline)) as target:
                writer.backup(target)
            code, stdout, stderr = self.main("--database", str(offline))
            self.assertEqual((code, stderr), (0, ""))
            self.assertEqual(json.loads(stdout)["totals"]["unavailable_clients"], 1)
