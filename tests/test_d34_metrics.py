"""Radio identity and interval regressions for return-cycle measurements."""
from dataclasses import replace
import unittest

import test_roam_diagnostics as fixtures
from test_roam_diagnostics import A, B, S


class TransitionMetricsTests(unittest.TestCase):
    setUp = fixtures.DiagnosticsTests.setUp
    event = fixtures.DiagnosticsTests.event
    reading = fixtures.DiagnosticsTests.reading
    read = fixtures.DiagnosticsTests.read
    cycle = fixtures.DiagnosticsTests.cycle

    def result(self):
        return self.read(42)["scopes"][0]["ping_pong"]["cycles"][0]

    def test_confirmed_measurements_and_deltas_for_both_directions(self):
        self.cycle()
        for when, ap, power in [(9, A, -82), (11, B, -62), (39, B, -76), (41, A, -71)]:
            self.reading(when, ap, power)
        cycle = self.result()
        self.assertEqual(cycle["signal_change_db"], [20, 5])
        self.assertEqual(cycle["measurement_states"], ["matched"] * 4)
        self.assertEqual([x["iface"] for x in cycle["measurements"]], [A.iface, B.iface, B.iface, A.iface])

    def test_wrong_interface_cannot_supply_a_signal_delta(self):
        self.cycle()
        self.reading(9, replace(A, iface="wlan9"), -84)
        self.reading(11, B, -60)
        cycle = self.result()
        self.assertIsNone(cycle["signal_change_db"][0])
        self.assertEqual(cycle["measurement_states"][0], "no_sample")

    def test_other_interface_cannot_consume_native_id_or_sticky_series(self):
        self.event(0)
        for t in (0, 10, 20, 30):
            self.reading(t, A, -77, measurement_id=str(t))
            self.reading(t, replace(A, iface="wlan9"), -50, measurement_id=str(t))
            self.reading(t, B, -60)
        finding = self.read(30)["scopes"][0]["sticky"]
        self.assertEqual(finding["state"], "suspected")
        self.assertEqual([x["iface"] for x in finding["measurements"]], [A.iface]*4)

    def test_unbounded_sample_time_is_unknown_not_zero(self):
        self.cycle()
        self.reading(9, A, -84, uncertainty_us=None)
        self.reading(11, B, -60)
        cycle = self.result()
        self.assertEqual(cycle["measurement_states"][0], "unbounded_time")
        self.assertIsNone(cycle["signal_change_db"][0])
        self.assertEqual(cycle["kind"], "fast")

    def test_post_disassociation_reading_is_outside_the_link(self):
        self.cycle()
        self.reading(10, A, -84)
        self.reading(11, B, -60)
        cycle = self.result()
        self.assertEqual(cycle["measurement_states"][0], "outside_bounds")
        self.assertIsNone(cycle["signal_change_db"][0])

    def test_target_interval_must_fit_before_and_after_authorization(self):
        self.cycle()
        self.reading(5, A, -84, uncertainty_us=1)
        self.reading(10, B, -60, uncertainty_us=1)
        cycle = self.result()
        self.assertEqual(cycle["measurement_states"][:2], ["outside_bounds"]*2)

    def test_closer_but_uncertain_sample_does_not_hide_usable_sample(self):
        self.cycle()
        self.reading(8, A, -70, uncertainty_us=S)
        self.reading(9, A, -84, uncertainty_us=1)
        self.reading(11, B, -60, uncertainty_us=S)
        self.assertEqual(self.result()["signal_change_db"][0], 10)

    def test_missing_target_clock_bound_blocks_both_sides(self):
        self.event(0)
        self.event(9, kind="disassociated")
        self.event(10, B, uncertainty_us=None)
        self.event(39, B, kind="disassociated")
        self.event(40, A, "g2")
        self.reading(8, A, -80)
        self.reading(11, B, -60)
        cycle = self.result()
        self.assertEqual(cycle["measurement_states"][:2], ["unbounded_time"]*2)
        self.assertIsNone(cycle["signal_change_db"][0])

    def test_no_sample_from_b_before_became_serving(self):
        self.cycle(dwell=2)
        self.reading(9, B, -75)
        self.reading(12, B, -76)
        cycle = self.result()
        self.assertEqual(cycle["measurement_states"][1:3], ["outside_bounds"]*2)

    def test_different_methods_keep_values_without_delta(self):
        self.cycle()
        self.reading(8, A, -78)
        self.reading(11, B, -64, method="probe_frame")
        cycle = self.result()
        self.assertEqual(cycle["measurement_states"][:2], ["matched"]*2)
        self.assertIsNone(cycle["signal_change_db"][0])
