"""D3.1 counterexamples for independent sticky evidence after exclusions."""
from dataclasses import replace
import unittest

import test_roam_diagnostics as fixture

A, B, S = fixture.A, fixture.B, fixture.S
C = replace(B, ap="fixture-c", bssid="02:00:00:00:00:03")


class StickyExclusionTests(unittest.TestCase):
    setUp = fixture.DiagnosticsTests.setUp
    event = fixture.DiagnosticsTests.event
    reading = fixture.DiagnosticsTests.reading
    read = fixture.DiagnosticsTests.read

    def exclusion(self, start, end, ap=None, reason="maintenance"):
        return {"site": A.site, "ess": A.ess, "reason": reason,
                "start": self.now // S + start, "end": self.now // S + end,
                "bssid": ap.bssid if ap else None}

    def sticky(self, when, *exclusions):
        return self.read(when, exclusions)["scopes"][0]["sticky"]

    def pair(self, when, **target):
        self.reading(when)
        self.reading(when, B, -60, **target)

    def test_serving_and_scope_exclusions_restart_full_window(self):
        self.event(0)
        for at in range(0, 156, 5):
            self.pair(at)
        for ap in (A, None):
            with self.subTest(ap=ap):
                exclusion = self.exclusion(5, 115, ap)
                self.assertEqual(self.sticky(115, exclusion)["rule"], "known_exclusion")
                finding = self.sticky(120, exclusion)
                self.assertEqual((finding["state"], finding["duration_us"]), ("unknown", 0))
                self.assertEqual(len(finding["measurements"]), 1)
                self.assertEqual(self.sticky(149, exclusion)["state"], "unknown")
                self.assertEqual(self.sticky(150, exclusion)["state"], "suspected")

    def test_serving_exclusion_between_polls_cannot_be_bridged(self):
        self.event(0)
        for at in range(0, 161, 10):
            self.pair(at)
        exclusion = self.exclusion(121, 124, A, reason="dfs")
        self.assertEqual(self.sticky(120, exclusion)["state"], "sustained")
        self.assertEqual(self.sticky(125, exclusion)["state"], "unknown")
        self.assertEqual(self.sticky(130, exclusion)["duration_us"], 0)
        self.assertEqual(self.sticky(160, exclusion)["state"], "suspected")

    def test_candidate_exclusion_preserves_other_candidates(self):
        self.event(0)
        for at in range(0, 151, 5):
            self.pair(at)
            self.reading(at, C, -63)
        exclusion = self.exclusion(121, 123, B)
        self.assertEqual(self.sticky(120, exclusion)["candidate"], B.bssid)
        for at in (122, 124, 125, 150):
            with self.subTest(at=at):
                finding = self.sticky(at, exclusion)
                self.assertEqual((finding["state"], finding["candidate"]), ("sustained", C.bssid))
                self.assertEqual([item["bssid"] for item in finding["alternatives"]], [C.bssid])

    def test_candidate_exclusion_requires_independent_duration_and_pairs(self):
        self.event(0)
        for at in range(0, 156, 5):
            self.pair(at)
        exclusion = self.exclusion(121, 123, B)
        for at in (122, 124, 125, 145, 154):
            self.assertEqual(self.sticky(at, exclusion)["alternatives"], [])
        finding = self.sticky(155, exclusion)
        self.assertEqual((finding["state"], finding["candidate"]), ("suspected", B.bssid))
        pairs = finding["alternatives"][0]["pairs"]
        self.assertEqual(pairs[0]["candidate"]["observed_us"], self.now + 125 * S)

    def assert_candidate_restart(self, restart, **metadata):
        self.event(0)
        for at in range(0, restart + 31, 5):
            self.reading(at)
            if at <= 120 or at >= restart:
                self.reading(at, B, -60, **(metadata if at >= restart else {}))
        self.assertEqual(self.sticky(120)["state"], "sustained")
        self.assertEqual(self.sticky(restart + 25)["alternatives"], [])
        finding = self.sticky(restart + 30)
        self.assertEqual(finding["state"], "suspected")
        pairs = finding["alternatives"][0]["pairs"]
        self.assertEqual(pairs[0]["candidate"]["observed_us"], self.now + restart * S)
        self.assertEqual(len({entry["candidate"]["boot"] for entry in pairs}), 1)

    def test_candidate_boot_drops_confirmation(self):
        self.assert_candidate_restart(125, boot_id="boot2")

    def test_candidate_channel_change_drops_confirmation(self):
        self.assert_candidate_restart(125, freq=5200)

    def test_candidate_measurement_gap_drops_confirmation(self):
        self.assert_candidate_restart(135)

    def test_pre_exclusion_activity_cannot_confirm_post_exclusion_candidate(self):
        self.event(0)
        for at in range(0, 156, 5):
            self.reading(at, data_active=at <= 120)
            self.reading(at, B, -60)
        finding = self.sticky(155, self.exclusion(121, 123, B))
        self.assertEqual(finding["alternatives"][0]["bssid"], B.bssid)
        self.assertNotIn(finding["state"], ("sustained", "suspected"))

    def test_other_candidate_never_inherits_sustained_state(self):
        self.event(0)
        for at in range(0, 151, 5):
            self.reading(at)
            if at <= 120:
                self.reading(at, B, -60)
            if at >= 100:
                self.reading(at, C, -63)
        exclusion = self.exclusion(121, 123, B)
        self.assertEqual(self.sticky(120, exclusion)["state"], "sustained")
        finding = self.sticky(125, exclusion)
        self.assertEqual((finding["state"], finding["candidate"]), ("suspected", C.bssid))

    def test_serving_channel_return_and_new_connection_restart_window(self):
        self.event(0)
        for at in range(0, 166, 5):
            self.reading(at, freq=5200 if at == 125 else 5180)
            self.reading(at, B, -60)
        self.assertEqual(self.sticky(120)["state"], "sustained")
        self.assertEqual(self.sticky(130)["duration_us"], 0)
        self.assertEqual(self.sticky(160)["state"], "suspected")
        self.event(164, generation="g2")
        self.assertEqual(self.sticky(165)["duration_us"], 0)

    def test_stale_measurements_do_not_accompany_current_gap(self):
        self.event(0)
        for at in range(0, 121, 5):
            self.pair(at)
        finding = self.sticky(133)
        self.assertEqual((finding["state"], finding["rule"]), ("unknown", "measurement_gap"))
        self.assertEqual(finding["measurements"], [])
        self.assertEqual(finding["alternatives"], [])
