"""Regression cases for bounded reads, timing uncertainty and scoped evidence."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import monitor
import roam_diagnostics as diag
import test_roam_diagnostics as fixtures
from test_roam_diagnostics import A, B, OTHER_ESS, CLIENT, S


class WindowTests(unittest.TestCase):
    setUp = fixtures.DiagnosticsTests.setUp
    event = fixtures.DiagnosticsTests.event
    reading = fixtures.DiagnosticsTests.reading
    read = fixtures.DiagnosticsTests.read
    cycle = fixtures.DiagnosticsTests.cycle

    def test_long_history_does_not_hide_recent_signal(self):
        self.event(0)
        rows = []
        for tick in range(0, 3600, 5):
            stamp = self.now + tick * S
            for ap in (A, B):
                payload = dict(version=1, kind="diagnostic_sample", bssid=ap.bssid, mac=CLIENT,
                               method="data_frame", direction="ap_rx", signal=-75 if ap == A else -61,
                               boot_id="boot", freq=5180, sent_us=stamp, measurement_us=stamp,
                               uncertainty_us=1000, usable=True, data_active=True)
                rows.append(diag.sample(payload, ap, stamp, stamp))
        with monitor.database() as conn:
            diag.store(conn, rows)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM roam_diagnostic_sample").fetchone()[0], 1440)
        result = self.read(3599)
        self.assertEqual(result["quality"], "partial_capture")
        self.assertEqual(result["scopes"][0]["sticky"]["state"], "sustained")

    def test_full_return_window_preserves_signal_and_foreign_ess(self):
        self.event(0)
        for t in (1, 5, 10, 15, 20, 370, 380, 390, 400):
            self.reading(t)
        self.reading(400, OTHER_ESS)
        with patch.object(diag, "EVIDENCE_LIMIT", 4):
            result = self.read(400)
            with monitor.database() as conn:
                other = diag.read(conn, CLIENT, self.now + 400 * S, OTHER_ESS.site, OTHER_ESS.ess, ({}, []))
        self.assertEqual(result["quality"], "incomplete_history")
        first, second = result["scopes"]
        self.assertEqual(first["sticky"]["state"], "coverage")
        self.assertEqual(first["sticky"]["alternative_reason"], "no_candidate")
        self.assertEqual(first["ping_pong"]["rule"], "analysis_limit")
        self.assertEqual(second["ping_pong"]["quality"], "partial_capture")
        self.assertEqual(other["scopes"], [second])
        self.assertEqual(other["quality"], "partial_capture")

    def test_longer_custom_signal_window_preserves_short_return_window(self):
        for tick in range(10):
            self.reading(tick)
        self.cycle(offset=550)
        config = {(A.site, A.ess): (replace(diag.StickyRules(), sustained=320), diag.ReturnRules())}
        with patch.object(diag, "EVIDENCE_LIMIT", 4), monitor.database() as conn:
            result = diag.read(conn, CLIENT, self.now + 590 * S, configuration=(config, []))
        item = result["scopes"][0]
        self.assertEqual(item["sticky"]["rule"], "analysis_limit")
        self.assertEqual(item["ping_pong"]["spontaneous"]["fast"], 1)

    def test_scope_selection_before_limit(self):
        self.reading(10)
        self.reading(10, OTHER_ESS)
        with patch.object(diag, "SCOPE_LIMIT", 1), monitor.database() as conn:
            all_scopes = self.read(10)
            selected = diag.read(conn, CLIENT, self.now + 10 * S, OTHER_ESS.site, OTHER_ESS.ess, ({}, []))
        self.assertTrue(all_scopes["scopes_truncated"])
        self.assertEqual(len(all_scopes["scopes"]), 1)
        self.assertFalse(selected["scopes_truncated"])
        self.assertEqual(selected["scopes"][0]["ess"], OTHER_ESS.ess)

    def test_predecessor_anchors_a_long_lived_connection(self):
        self.event(0)
        self.event(899, kind="disassociated")
        self.event(900, B)
        self.event(929, B, kind="disassociated")
        self.event(930, A, "g2")
        item = self.read(930)["scopes"][0]
        self.assertEqual(item["ping_pong"]["spontaneous"]["fast"], 1)

    def timed_cycle(self, dwell, uncertainty):
        self.event(0)
        self.event(9, kind="disassociated")
        self.event(10, B, uncertainty_us=uncertainty)
        self.event(9 + dwell, B, kind="disassociated")
        self.event(10 + dwell, A, "g2", uncertainty_us=uncertainty)
        return self.read(10 + dwell)["scopes"][0]["ping_pong"]

    def test_no_error_bounds_never_clear_on_nominal_121_seconds(self):
        result = self.timed_cycle(121, None)
        self.assertEqual(result["state"], "unknown")
        cycle, = result["cycles"]
        self.assertEqual(cycle["kind"], "unknown")
        self.assertIn("time_uncertainty", cycle["exclusions"])
        self.assertIsNone(cycle["uncertainty_us"])
        self.assertIsNone(cycle["dwell_us"])

    def test_uncertain_boundary(self):
        cycle, = self.timed_cycle(30, 1000)["cycles"]
        self.assertEqual((cycle["kind"], cycle["uncertainty_us"]), ("unknown", 2000))

    def test_certain_slow(self):
        self.assertEqual(self.timed_cycle(31, 1000)["spontaneous"]["slow"], 1)

    def test_unbounded_active_sample_cannot_prove_continuity(self):
        self.event(0)
        self.reading(9, uncertainty_us=None)
        self.event(10, B)
        self.event(39, B, kind="disassociated")
        self.event(40, A, "g2")
        self.assertIn("data_gap", self.read(40)["scopes"][0]["ping_pong"]["cycles"][0]["exclusions"])

    def test_different_methods_are_explained(self):
        self.event(0)
        for tick in range(0, 33, 8):
            self.reading(tick, kind="station", inactive_ms=0, rx_bytes=tick * 1000)
            self.reading(tick, B, -60)
        signal = self.read(32)["scopes"][0]["sticky"]
        self.assertEqual((signal["state"], signal["alternative_reason"]), ("coverage", "different_method"))
