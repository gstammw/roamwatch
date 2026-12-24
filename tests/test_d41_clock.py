"""Client clock quality, bounded source deltas and local path evidence."""
import unittest

import monitor
import wlan_results as results
import test_d33_transitions as transitions
import test_roam_diagnostics as fixtures
from test_roam_diagnostics import A, CLIENT
from test_wlan_measurements import calibrated_run
from wlan_probe import MS, SECOND


def measured():
    raw = calibrated_run("wlan")
    for row in raw["samples"]:
        if abs(row[1] - raw["marker_ns"]) <= 20 * MS:
            row[2] = None
    return raw


class ClockEvidenceTests(unittest.TestCase):
    def test_bad_calibration_does_not_remove_local_evidence(self):
        for state in ("uncalibrated", "expired", "clock_step", "anchor_gap", "inconsistent"):
            with self.subTest(state=state):
                raw = measured()
                if state == "uncalibrated":
                    raw["calibration"] = None
                elif state == "expired":
                    raw["calibration"]["mono_ns"] = 0
                    for key in ("start_ns", "ended_ns", "marker_ns"):
                        raw[key] += 300 * SECOND
                    for row in raw["samples"]:
                        row[:] = [v + 300 * SECOND if v is not None else None for v in row]
                    for point in raw["anchors"]:
                        point["mono_ns"] += 300 * SECOND
                elif state == "clock_step":
                    raw["anchors"][-1]["epoch"] = 1
                elif state == "anchor_gap":
                    del raw["anchors"][11:14]
                else:
                    # Each adjacent pair fits a 100 ppb drift with 10 ns brackets.
                    for index, point in enumerate(raw["anchors"]):
                        point["utc_ns"] += index * 110
                wlan = results.analysis(results.validate(raw))
                self.assertEqual(wlan["clock_quality"], {"state": state, "bound_ms": None})
                self.assertIsNone(wlan["marker"]["utc_interval_ns"])
                self.assertEqual(wlan["episode"]["example"]["gap_ms"], 80)

    def test_outward_rounding_and_uncertain_order(self):
        wlan = results.analysis(results.validate(measured()))
        marker_us = (wlan["marker"]["observed_utc_ns"]) // 1000
        self.assertAlmostEqual(wlan["clock_quality"]["bound_ms"], 1.00121)
        for offset, relation in ((-60, "before"), (-40, "uncertain"), (-10, "inside"),
                                 (40, "uncertain"), (60, "after")):
            event = {}
            results.align_event(event, wlan, marker_us + 1000 * offset, 500)
            self.assertEqual(event["marker_delta_us"], [1000 * offset - 1502, 1000 * offset + 1502])
            self.assertEqual(event["probe_relation"], relation)
        for error in (None, 0, -1):
            event = {}
            results.align_event(event, wlan, marker_us, error)
            self.assertEqual(event, {})
        del wlan["marker"]["clock_state"]
        event = {}
        results.align_event(event, wlan, marker_us, 500)
        self.assertEqual(event, {})


class TrackTests(unittest.TestCase):
    setUp = fixtures.DiagnosticsTests.setUp
    event = fixtures.DiagnosticsTests.event
    store_btm = transitions.TransitionTests.store_btm

    def test_only_clean_authenticated_events_get_deltas(self):
        raw = measured()
        self.now = raw["anchors"][0]["utc_ns"] // 1000
        self.event(12, uncertainty_us=500)
        self.store_btm("response", 12, A, "boot", "btm", 1, 17, 1000, status=0)
        path = results.storage_path(monitor.DB)
        results.store(path, raw, CLIENT)
        wlan = results.read(path)[0]["wlan"]
        self.assertNotIn("before_ns", wlan["episode"]["example"])
        with monitor.database() as conn:
            def tracks():
                return results.tracks(conn, CLIENT, results.track_window(wlan), wlan)
            self.assertNotIn("probe_relation", tracks()["btm"][0])
            self.assertEqual(tracks()["btm"][0]["ap_clock_quality"], {"state": "unknown", "bound_us": None})
            self.assertEqual(tracks()["authorization"][0]["ap_clock_quality"], {"state": "reported_bound", "bound_us": 500})
            conn.execute("UPDATE btm_event SET uncertainty_us = 500, received_us = sent_us + 9000000")
            for lane in ("btm", "authorization"):
                self.assertEqual(tracks()[lane][0]["probe_relation"], "inside")
                self.assertEqual(tracks()[lane][0]["marker_delta_us"], [-1502, 1502])
                self.assertEqual(tracks()[lane][0]["ap_clock_quality"], {"state": "reported_bound", "bound_us": 500})
            conn.execute("UPDATE btm_event SET conflict = 1")
            conn.execute("UPDATE roam_stream SET gaps = 1")
            for lane in ("btm", "authorization"):
                self.assertNotIn("marker_delta_us", tracks()[lane][0])
                self.assertEqual(tracks()[lane][0]["ap_clock_quality"], {"state": "context_only", "bound_us": None})
            conn.execute("UPDATE roam_event SET trust = 'legacy'")
            self.assertEqual(tracks()["authorization"][0]["capture"], "context-only")

    def test_stock_source_without_bound_remains_unknown_even_with_calibrated_client(self):
        # Stock OpenWrt event sender has no uncertainty_us member. Exercise
        # both persisted structured-event types and the legacy syslog track.
        raw = measured()
        self.now = raw["anchors"][0]["utc_ns"] // 1000
        self.event(12, uncertainty_us=None)
        self.store_btm("response", 12, A, "boot", "btm", 1, 17, 1000, status=0)
        wlan = results.analysis(results.validate(raw))
        with monitor.database() as conn:
            conn.execute("UPDATE btm_event SET uncertainty_us = NULL")
            at = self.now / 1_000_000 + 12
            conn.execute("INSERT INTO logs (at, received, ap, source, service, message, mac) VALUES (?, ?, ?, ?, ?, ?, ?)",
                         (at, at, A.ap, "fixture", "usteer", "synthetic", CLIENT))
            tracks = results.tracks(conn, CLIENT, results.track_window(wlan), wlan)
            self.assertEqual(tracks["usteer"][0]["ap_clock_quality"], {"state": "context_only", "bound_us": None})
            for lane in ("btm", "authorization"):
                event = tracks[lane][0]
                self.assertEqual(event["ap_clock_quality"], {"state": "unknown", "bound_us": None})
                self.assertIsNone(event["utc_interval_ns"])
                self.assertNotIn("marker_delta_us", event)
                self.assertNotIn("probe_relation", event)
            self.assertEqual(wlan["episode"]["example"]["gap_ms"], 80)
            # A positive AP bound is still advisory if the client lacks a valid bound.
            conn.execute("UPDATE btm_event SET uncertainty_us = 500")
            conn.execute("UPDATE roam_event SET uncertainty_us = 500")
            raw["calibration"] = None
            wlan = results.analysis(results.validate(raw))
            tracks = results.tracks(conn, CLIENT, results.track_window(wlan), wlan)
            for lane in ("btm", "authorization"):
                event = tracks[lane][0]
                self.assertEqual(event["ap_clock_quality"], {"state": "reported_bound", "bound_us": 500})
                self.assertIsNone(event["utc_interval_ns"])
                self.assertNotIn("marker_delta_us", event)
                self.assertNotIn("probe_relation", event)
