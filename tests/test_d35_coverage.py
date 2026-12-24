"""Sticky coverage is a read-only phase count based on the detector's actual windows."""
from dataclasses import replace
from unittest.mock import patch
import unittest

import monitor
import roam_diagnostics as diag
import test_roam_diagnostics as fixtures
from test_roam_diagnostics import A, B, CLIENT, OTHER_ESS, S


C = replace(B, ap="fixture-c", bssid="02:00:00:00:00:03")


class CoverageTests(unittest.TestCase):
    setUp = fixtures.DiagnosticsTests.setUp
    event = fixtures.DiagnosticsTests.event
    reading = fixtures.DiagnosticsTests.reading
    read = fixtures.DiagnosticsTests.read

    def coverage(self, at=30, exclusions=()):
        d = self.read(at, exclusions)["scopes"][0]["sticky"]["measurement_coverage"]
        if d["phases"] is not None:
            self.assertLessEqual(0, d["qualified_phases"])
            self.assertLessEqual(d["qualified_phases"], d["comparable_phases"])
            self.assertLessEqual(d["comparable_phases"], d["phases"])
        return d

    def serve(self, ticks=(0, 10, 20, 30), **kw):
        self.event(0)
        for t in ticks:
            self.reading(t, **kw)

    def test_candidate_thresholds_distinct_from_coverage(self):
        self.serve()
        for t in (0, 10, 20, 30):
            self.reading(t, B, -68)
        self.assertEqual(self.coverage(), dict(state="available", method="data_frame",
            freq=5180, phases=1, comparable_phases=1, qualified_phases=0,
            current="thresholds", best_pairs=4, span_us=30*S))
        self.assertEqual(self.read(30)["scopes"][0]["sticky"]["state"], "coverage")

    def test_full_and_partial_pairs_do_not_pool_candidates(self):
        self.serve()
        for t in (0, 10):
            self.reading(t, B, -61)
        for t in (20, 30):
            self.reading(t, C, -61)
        d = self.coverage()
        self.assertEqual((d["best_pairs"], d["span_us"], d["current"]), (2, 10*S, "insufficient_pairs"))
        self.assertEqual(d["comparable_phases"], 0)

    def test_distinct_pairs_need_span_on_both_radios(self):
        self.serve((0, 10, 20, 25, 30))
        for t in (20, 25, 30):
            self.reading(t, B, -57)
        d = self.coverage()
        self.assertEqual((d["best_pairs"], d["span_us"], d["current"]), (3, 10*S, "insufficient_span"))

    def test_duplicate_native_measurement_cannot_supply_extra_pairs(self):
        self.serve()
        for t in (0, 10, 20, 30):
            self.reading(t, B, -57, measurement_id="same")
        self.assertEqual(self.coverage()["best_pairs"], 1)

    def test_one_run_many_windows_one_count_and_idempotent(self):
        self.serve(range(0, 151, 5))
        for t in range(0, 151, 5):
            self.reading(t, B, -67, load_percent=None)
            self.reading(t, C, -68)
        d = self.coverage(150)
        self.assertEqual((d["phases"], d["comparable_phases"], d["qualified_phases"]), (1, 1, 1))
        self.assertEqual(d["current"], "qualified")
        self.assertEqual(self.coverage(150), d)
        self.assertEqual(self.read(150)["scopes"][0]["sticky"]["confidence"], "reduced")

    def test_earlier_comparison_does_not_make_current_comparable(self):
        self.serve(range(0, 91, 10))
        for t in (0, 10, 20, 30):
            self.reading(t, B, -69)
        d = self.coverage(90)
        self.assertEqual((d["phases"], d["comparable_phases"], d["current"]), (1, 1, "stale"))

    def test_two_phases_keep_numerator_and_denominator_separate(self):
        self.event(0)
        for t in range(0, 241, 10):
            self.reading(t, signal=-77 if t <= 30 or t >= 100 else -55)
            if t<=30:
                self.reading(t+1, B, -61)
        d = self.coverage(240)
        self.assertEqual((d["phases"], d["comparable_phases"], d["qualified_phases"]), (2, 1, 1))
        self.assertEqual(d["current"], "no_candidate")

    def test_candidate_in_different_ess_does_not_count(self):
        self.serve()
        for t in (0, 10, 20, 30):
            self.reading(t, OTHER_ESS, -53)
        self.assertEqual(self.coverage()["current"], "no_candidate")

    def test_station_only_and_mixed_methods(self):
        self.event(0)
        for t in (0, 10, 20, 30):
            self.reading(t, kind="station", inactive_ms=0, rx_bytes=100*t, tx_bytes=10)
        d = self.coverage()
        self.assertEqual((d["method"], d["phases"], d["current"]), ("iw_station", 1, "no_candidate"))
        self.reading(30, B, -57)
        self.assertEqual(self.coverage()["current"], "different_method")

    def test_missing_time_or_load_or_usability(self):
        self.event(0)
        # Gaps greater than 12 seconds isolate three serving series.
        for when, kw, reason in [(0, dict(uncertainty_us=None), "missing_timing"),
                                 (50, dict(usable=False), "unusable"),
                                 (100, dict(load_percent=81), "high_load")]:
            for t in range(when, when + 31, 10):
                self.reading(t)
                self.reading(t, B, -58, **kw)
            d = self.coverage(when + 30)
            self.assertEqual((d["current"], d["best_pairs"], d["comparable_phases"]), (reason, 0, 0))

    def test_old_channel_must_not_supply_more_phase_support(self):
        self.serve(range(0, 81, 10))
        for t in range(0, 81, 10):
            if t <= 30:
                self.reading(t, B, -60)
        self.reading(41, A, freq=5200)
        after = self.coverage(80)
        self.assertEqual((after["phases"], after["comparable_phases"], after["current"]),
                         (1, 0, "no_candidate"))

    def test_reset_after_inactive_candidate_window_is_not_a_qualified_phase(self):
        self.event(0)
        for t in range(0, 91, 10):
            self.reading(t, data_active=t <= 30)
            if t >= 50:
                self.reading(t, B, -63)
        exc = dict(site=A.site, ess=A.ess, bssid=B.bssid, reason="maintenance",
                   start=self.now//S + 40, end=self.now//S + 45)
        d = self.coverage(90, [exc])
        self.assertEqual((d["phases"], d["comparable_phases"], d["qualified_phases"]), (1, 0, 0))
        self.assertEqual(d["current"], "reset")

    def test_uncertainty_budget_exceeded(self):
        self.serve(uncertainty_us=2*S)
        for t in (0, 10, 20, 30):
            self.reading(t, B, -60, uncertainty_us=S+1)
        self.assertEqual(self.coverage()["current"], "insufficient_pairs")
        self.assertEqual(self.coverage()["best_pairs"], 0)

    def test_weak_inactive_is_not_denominator(self):
        self.serve(data_active=False)
        d = self.coverage()
        self.assertEqual((d["state"],d["phases"],d["current"]),("no_active_weak_phase",0,"not_active_weak"))

    def test_missing_activity_unavailable(self):
        self.serve(data_active=None)
        self.assertIsNone(self.coverage()["phases"])

    def test_no_association_and_old_measurement_unavailable(self):
        self.reading(0)
        self.assertEqual(self.coverage(0), diag.empty_coverage())
        self.event(0)
        self.assertEqual(self.coverage(15), diag.empty_coverage())

    def test_incomplete_windows_never_imply_zero_coverage(self):
        self.serve()
        self.assertIsNone(self.coverage(20)["phases"])
        with patch.object(diag,"EVIDENCE_LIMIT",3):
            self.assertEqual(self.coverage(), diag.empty_coverage())

    def test_serving_dfs_resets_phase_and_candidate_dfs_resets_comparison(self):
        self.serve(range(0, 91, 5))
        for t in range(0, 91, 5):
            self.reading(t,B,-60)
        def dfs(ap):
            return dict(site=A.site,ess=A.ess,start=self.now//S+43,end=self.now//S+49,
                        bssid=ap.bssid,reason="dfs")
        self.assertIsNone(self.coverage(70,[dfs(A)])["phases"])
        d = self.coverage(70,[dfs(B)])
        self.assertEqual((d["current"], d["best_pairs"],d["comparable_phases"]), ("reset",5,1))
        self.assertEqual(self.coverage(80,[dfs(B)])["current"], "qualified")

    def test_custom_ess_thresholds_drive_both_comparisons(self):
        self.serve()
        for t in (0,10,20,30):
            self.reading(t,B,-67)
        for rules, reason in ((diag.StickyRules(pairs=5),"insufficient_pairs"),
                              (diag.StickyRules(advantage=11),"thresholds"),
                              (diag.StickyRules(pair_span=31),"insufficient_span")):
            with monitor.database() as conn:
                settings = {(A.site,A.ess):(rules,diag.ReturnRules())}
                d = diag.read(conn, CLIENT, self.now+30*S, A.site,A.ess,(settings,[]))
            self.assertEqual(d["scopes"][0]["sticky"]["measurement_coverage"]["current"], reason)
