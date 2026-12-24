import unittest

import wlan_results as results
from test_wlan_measurements import calibrated_run


def episode(raw):
    return results.episode(results.validate(raw))


def sample(raw, offset_ms):
    due = raw["marker_ns"] + offset_ms * results.MS
    return next(row for row in raw["samples"] if row[0] == due)


def set_rtt(raw, offset_ms, rtt_ms):
    row = sample(raw, offset_ms)
    row[2] = None if rtt_ms is None else row[1] + rtt_ms * results.MS


class EpisodeTests(unittest.TestCase):
    def test_requires_marker_and_resolved_coverage(self):
        raw = calibrated_run("wlan")
        empty = {"bursts": 0, "unbracketed": 0, "example": None}
        self.assertEqual(episode(raw | {"marker_ns": None}), empty | {"state": "no_marker"})
        self.assertEqual(episode(raw | {"samples": []}), empty | {"state": "incomplete"})
        set_rtt(raw, -10_020, None)
        set_rtt(raw, 15_020, None)
        set_rtt(raw, 0, raw["useful_ms"])
        self.assertEqual(episode(raw), empty | {"state": "clear"})

    def test_counts_closed_burst_and_unbracketed_window_edges(self):
        raw = calibrated_run("wlan")
        for offset, rtt in ((-10_000, None), (-40, 101), (-20, 1_000), (0, 1_001), (20, None),
                            (15_000, None)):
            set_rtt(raw, offset, rtt)
        marker, ms = raw["marker_ns"], results.MS
        self.assertEqual(episode(raw), {
            "state": "observed", "bursts": 3, "unbracketed": 2,
            "example": {"first_ms": -40, "last_ms": 20, "span_ms": 60, "gap_ms": 100, "missed": 4,
                        "lost": 2, "late": 2, "before_ns": marker - 60 * ms, "after_ns": marker + 40 * ms}
        })

    def test_window_uses_actual_sends_and_can_have_only_unbracketed_bursts(self):
        raw = calibrated_run("wlan", send_delay_ms=7)
        for offset in (-10_020, -10_000, 15_000):
            set_rtt(raw, offset, None)
        self.assertEqual(episode(raw), {"state": "observed", "bursts": 1, "unbracketed": 1, "example": None})

    def test_skipped_and_censored_slots_break_bursts(self):
        raw = calibrated_run("wlan")
        for offset in (-100, -20, 20):
            set_rtt(raw, offset, None)
        sample(raw, 0)[1:] = [None, None]
        self.assertEqual(episode(raw), {"state": "incomplete", "bursts": 3, "unbracketed": 2, "example": None})

        raw = calibrated_run("wlan")
        upper = raw["marker_ns"] + 15 * results.SECOND
        raw.update(useful_ms=1, ended_ns=upper + 5 * results.MS, stop="operator")
        raw["samples"] = [row for row in raw["samples"] if row[0] <= upper]
        for offset, rtt in ((-100, 2), (14_960, 2), (14_980, None), (15_000, 2)):
            set_rtt(raw, offset, rtt)
        self.assertEqual(episode(raw), {"state": "incomplete", "bursts": 3, "unbracketed": 2, "example": None})

    def test_example_ranks_by_count_then_span_then_marker_distance(self):
        raw = calibrated_run("wlan")
        for offset in (-400, -380, 80, 100):
            set_rtt(raw, offset, None)
        self.assertEqual(episode(raw)["example"]["first_ms"], 80)

        for row in raw["samples"]:
            if row[0] >= raw["marker_ns"] - 380 * results.MS:
                row[1] += results.MS
                if row[2] is not None:
                    row[2] += results.MS
        example = episode(raw)["example"]
        self.assertEqual((example["first_ms"], example["last_ms"], example["span_ms"]), (-400, -379, 21))

        for offset in (-800, -780, -760):
            set_rtt(raw, offset, None)
        self.assertEqual(episode(raw)["example"]["first_ms"], -800)
