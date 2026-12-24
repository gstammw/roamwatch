"""Historical weak-link improvements from authenticated roaming evidence."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import monitor
import roam_diagnostics as diag
import test_d33_transitions as transitions
import test_roam_diagnostics as fixtures
from test_roam_diagnostics import A, B, S


BEFORE = ((5, -82), (15, -71), (25, -82), (35, -72))
AFTER = ((47, -66), (56, -67), (66, -68))


class StickyHistoryTests(unittest.TestCase):
    setUp = fixtures.DiagnosticsTests.setUp
    event = fixtures.DiagnosticsTests.event
    reading = fixtures.DiagnosticsTests.reading
    read = fixtures.DiagnosticsTests.read
    store_btm = transitions.TransitionTests.store_btm
    request = transitions.TransitionTests.request

    def movement(self, offset=0, *, source=A, target=B, before=BEFORE, after=AFTER,
                 method="iw_station", error=None, departure=True, active=True,
                 target_freq=5180, mlo=False):
        source_id, target_id = f"a-{offset}", f"b-{offset}"
        link = {"mlo": True, "link": 0} if mlo else {}
        self.event(offset, source, source_id, uncertainty_us=error, **link)
        if departure:
            self.event(offset + 40, source, source_id, kind="disassociated", uncertainty_us=error, **link)
        self.event(offset + 41, target, target_id, uncertainty_us=error)
        for ap, readings, freq in ((source, before, 5180), (target, after, target_freq)):
            for idx, (at, dbm) in enumerate(readings):
                counters = (idx + 1 if active else 1) * 1000
                metadata = ({"kind": "station", "inactive_ms": 0, "rx_bytes": counters, "tx_bytes": counters}
                            if method == "iw_station" else {"uncertainty_us": error, "data_active": active})
                self.assertIsNotNone(self.reading(offset + at, ap, dbm, freq=freq, **metadata))

    def history(self, when=75, exclusions=()):
        return self.read(when, exclusions)["scopes"][0]["sticky_history"]

    def test_exact_signal_thresholds_and_repeated_station_improvement(self):
        self.movement()
        single = self.history()
        self.assertEqual((single["state"], single["rule"], single["assessed"], single["improved"],
                          single["repeated_count"]), ("single", "improved_once", 1, 1, 1))
        example, = single["examples"]
        self.assertEqual(
            {key: example[key] for key in ("at_us", "from_bssid", "to_bssid", "before_dbm",
                                           "after_dbm", "gain_db", "method")},
            {"at_us": self.now + 41 * S, "from_bssid": A.bssid, "to_bssid": B.bssid,
             "before_dbm": -77, "after_dbm": -67, "gain_db": 10, "method": "iw_station"},
        )
        self.assertGreaterEqual(example["weak_span_us"], 30 * S)

        self.event(450, B, "b-0", kind="disassociated", uncertainty_us=None)
        self.movement(500)
        output = self.read(575)
        scope, = output["scopes"]
        repeated = scope["sticky_history"]
        self.assertEqual((repeated["state"], repeated["rule"], repeated["improved"],
                          repeated["repeated_count"]), ("repeated", "repeated_improvement", 2, 2))
        self.assertEqual({row["at_us"] for row in repeated["examples"]},
                         {self.now + 41 * S, self.now + 541 * S})
        self.assertEqual((scope["sticky"]["state"], scope["sticky"]["bssid"]), ("unknown", B.bssid))
        self.assertEqual(scope["sticky"]["alternatives"], [])
        self.assertEqual(self.read(575), output)

        with patch.object(diag, "EVIDENCE_LIMIT", 8):
            limited = self.read(575)["scopes"][0]
        self.assertEqual(limited["sticky"], scope["sticky"])
        self.assertEqual((limited["sticky_history"]["state"], limited["sticky_history"]["rule"]),
                         ("unknown", "analysis_limit"))

    def test_two_methods_do_not_confirm_a_repeated_pattern(self):
        self.movement(method="data_frame", error=0)
        self.event(450, B, "b-0", kind="disassociated")
        self.movement(500)
        result = self.history(575)
        self.assertEqual((result["state"], result["improved"], result["repeated_count"]), ("single", 2, 1))

    def test_sufficient_evidence_with_insufficient_gain(self):
        self.movement(before=((5, -78), (15, -77), (25, -75), (35, -73)),
                      method="data_frame", error=0)
        result = self.history()
        self.assertEqual((result["state"], result["rule"], result["assessed"], result["improved"]),
                         ("no_pattern", "thresholds", 1, 0))
        self.assertEqual(result["examples"], [])

    def test_excludes_rejected_btm_and_configured_exclusions(self):
        self.movement(method="data_frame", error=0)
        self.assertEqual(self.history()["state"], "single")
        for reason in ("manual", "dfs"):
            with self.subTest(reason=reason):
                settings = [{"site": A.site, "ess": A.ess, "bssid": A.bssid, "reason": reason,
                             "start": self.now // S + 37, "end": self.now // S + 39}]
                self.assert_excluded(self.history(exclusions=settings))
        self.request(37, status=7)
        self.assert_excluded(self.history())

    def assert_excluded(self, result):
        self.assertEqual((result["state"], result["rule"], result["improved"]),
                         ("unknown", "insufficient_evidence", 0))
        self.assertEqual(result["examples"], [])
        self.assertTrue(any(result["excluded"].values()))

    def test_excludes_incompatible_or_incomplete_evidence(self):
        scenarios = {
            "same AP": {"target": replace(B, ap=A.ap, iface="wlan1")},
            "band switch": {"target_freq": 2412},
            "MLO": {"mlo": True},
            "missing departure": {"departure": False},
            "no activity": {"active": False},
            "duplicate poll": {"before": BEFORE[:3] + (BEFORE[-2],)},
            "handoff sample gap": {"after": ((48, -66),) + AFTER[1:]},
            "unknown frame timing": {"method": "data_frame"},
        }
        for idx, (name, changes) in enumerate(scenarios.items()):
            with self.subTest(name=name):
                if idx:
                    self.setUp()
                self.movement(**changes)
                self.assert_excluded(self.history())

    def test_monitor_order_and_overlapping_station_reports(self):
        self.movement()
        self.assertEqual(self.history()["examples"][0]["timing"], "approximate")
        with monitor.database() as conn:
            conn.execute("UPDATE roam_event SET received_us = sent_us + ? WHERE kind = 'disassociated'", (2 * S,))
        self.assertEqual(self.history()["excluded"], {"timing": 1})
        with monitor.database() as conn:
            conn.execute("UPDATE roam_event SET received_us = sent_us")
        self.reading(30, B, kind="station", inactive_ms=0)
        self.assertEqual(self.history()["excluded"], {"association_unknown": 1})

    def test_rolling_window_and_unfinished_target_stay(self):
        self.movement()
        self.assert_excluded(self.history(70))
        self.assertEqual(self.history(71)["state"], "single")
        self.assertEqual(self.history(3601)["state"], "single")
        self.assertEqual(self.history(3642)["state"], "unknown")

    def test_fast_return_does_not_confirm_improvement(self):
        self.movement(method="data_frame", error=0)
        self.event(69, B, "b-0", kind="disassociated")
        self.event(70, A, "return")
        result = self.history()
        self.assertEqual(result["improved"], 0)
        self.assertEqual(result["examples"], [])
