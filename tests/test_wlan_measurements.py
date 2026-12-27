import base64
import http.client
import io
import json
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import monitor
import wlan_probe as probe
import wlan_results as results


class Clock:
    def __init__(self):
        self.now = 10 * probe.SECOND
        self.offset = 1_800_000_000 * probe.SECOND

    def mono(self):
        return self.now

    def utc(self):
        return self.now + self.offset


class Terminal:
    stopped = False

    def active(self):
        return True


def ticket(clock, profile="ft", duration=3):
    return probe.Ticket.create({"session": "01" * 16, "key": "ab" * 32, "profile": profile,
                                "duration": duration, "starts_ns": clock.utc(),
                                "reflector": "10.77.0.1", "wlan": "10.77.0.2",
                                "reference": "10.77.0.3", "port": 19016, "ess": "Synthetic WLAN",
                                "bssids": ["02:00:00:00:00:01", "02:00:00:00:00:02"]})


def report(gap_ms, role="wlan", offset_ns=0):
    clock = Clock()
    run = ticket(clock, duration=30)
    step = probe.cadence(run.profile, role)
    start = clock.now
    samples = [[start + offset, start + offset, start + offset + probe.MS if offset in (0, gap_ms * probe.MS) else None]
               for offset in range(0, gap_ms * probe.MS + 1, step)]
    return {"version": 1, "session": run.session, "role": role, "profile": run.profile, "duration": run.duration,
            "start_ns": start, "ended_ns": start + 2 * probe.SECOND, "marker_ns": start,
            "boot": "b" * 36, "capture": "linux-boottime-userspace", "calibration": None,
            "anchors": [{"mono_ns": start, "utc_ns": clock.utc() + offset_ns, "epoch": 0, "pairing_ns": 10}],
            "useful_ms": 100, "lost_ms": 1000, "stop": "operator", "duplicates": 0, "reordered": 0,
            "samples": samples}


def calibrated_run(role, *, lost_ms=1000, marker_ms=12_000, send_delay_ms=0):
    raw = report(100, role)
    start = raw["start_ns"]
    end = start + raw["duration"] * probe.SECOND
    step = probe.cadence(raw["profile"], role)
    anchor = raw["anchors"][0]
    raw.update(ended_ns=end, stop="deadline", lost_ms=lost_ms,
               marker_ns=start + marker_ms * probe.MS if role == "wlan" else None,
               calibration=dict(boot=raw["boot"], mono_ns=start, offset_ns=0,
                                uncertainty_ns=probe.MS, drift_ppb=100, method="external-clock-bound"))
    raw["anchors"] = [dict(anchor, mono_ns=t, utc_ns=anchor["utc_ns"] + t - start)
                      for t in range(start, end + 1, probe.SECOND)]
    raw["samples"] = [[due, due + send_delay_ms * probe.MS, due + (send_delay_ms + 1) * probe.MS]
                      for due in range(start, end - lost_ms * probe.MS, step)]
    return raw


class ProbeTests(unittest.TestCase):
    def test_reflector_authenticates_and_caps_even_without_monitor(self):
        clock = Clock()
        run = ticket(clock)
        window = probe.Window(run, clock.mono, clock.utc)
        echo = probe.Echo(run, window)
        packet = run.packet("wlan", 0, 0, b"abcdefgh")
        peer = (run.wlan, 12220)
        self.assertIsNone(echo.reply(packet, ("10.77.0.4", 12220)))
        self.assertIsNone(echo.reply(packet, (run.reference, 12220)))
        self.assertIsNone(echo.reply(packet[:-1] + bytes([packet[-1] ^ 1]), peer))
        self.assertIsNone(echo.reply(packet + b"x", peer))
        response = echo.reply(packet, peer)
        self.assertEqual(len(response), len(packet))
        self.assertEqual(run.decode(response, "wlan", 1), (0, b"abcdefgh"))
        self.assertIsNone(echo.reply(response, peer))
        for seq in range(1, 50):
            clock.now += 20 * probe.MS
            self.assertIsNotNone(echo.reply(run.packet("wlan", 0, seq, b"abcdefgh"), peer))
        # Bounded arrival compression allows two extra replies per second.
        for seq in (50, 51):
            self.assertIsNotNone(echo.reply(run.packet("wlan", 0, seq, b"abcdefgh"), peer))
        self.assertIsNone(echo.reply(run.packet("wlan", 0, 52, b"abcdefgh"), peer))
        clock.now += 20 * probe.MS
        self.assertIsNone(echo.reply(packet, peer))
        self.assertIsNone(echo.reply(run.packet("wlan", 0, 50, b"abcdefgh"), (run.wlan, 12221)))
        clock.now = window.end
        clock.offset -= 60 * probe.SECOND
        self.assertIsNone(echo.reply(run.packet("wlan", 0, 50, b"abcdefgh"), peer))

    def test_client_local_deadline_and_reordering(self):
        clock = Clock()
        run = ticket(clock)
        window = probe.Window(run, clock.mono, clock.utc)
        anchors = probe.ClockAnchors("b" * 36, clock.mono, clock.utc, clock.mono)

        class FakeSocket:
            pending = []
            sent = []

            def send(self, data):
                sequence, nonce = run.decode(data, "wlan", 0)
                self.sent.append(clock.now)
                if sequence == 1:
                    self.pending.extend([run.packet("wlan", 1, seq, nonce) for seq in (1, 0, 0)])

            def recv(self, _size):
                return self.pending.pop(0)

        sock = FakeSocket()

        def poll(_readers, _writers, _errors, timeout):
            if sock.pending:
                return [sock], [], []
            clock.now += max(1, round(timeout * probe.SECOND))
            return [], [], []

        raw = probe.sample(run, "wlan", window, sock, lambda: True, Terminal(), anchors, 100, 1000,
                           poll=poll, nonce_source=lambda _: b"abcdefgh")
        self.assertEqual(raw["ended_ns"], window.end)
        self.assertEqual(raw["stop"], "deadline")
        self.assertEqual(raw["reordered"], 1)
        self.assertEqual(raw["duplicates"], 1)
        self.assertEqual(len(sock.sent), 100)
        self.assertTrue(all(b - a >= 20 * probe.MS for a, b in zip(sock.sent, sock.sent[1:])))
        self.assertEqual(results.analysis(results.validate(raw))["lost"], 98)

    def test_absolute_pacing_with_periodic_processing_delay(self):
        for profile, role, duration, check_delay, max_skips in (
                ("standard", "reference", 120, 100_000, 0),
                ("standard", "wlan", 120, 11 * probe.MS, 5),
                ("ft", "wlan", 60, 11 * probe.MS, 10)):
            with self.subTest(profile=profile, role=role):
                clock = Clock()
                run = ticket(clock, profile, duration)
                window = probe.Window(run, clock.mono, clock.utc)
                anchors = probe.ClockAnchors("b" * 36, clock.mono, clock.utc, clock.mono)

                echo = probe.Echo(run, window)

                class Sink:
                    def send(self, data):
                        self_outer.assertIsNotNone(echo.reply(data, (getattr(run, role), 12345)))

                self_outer = self

                def check():
                    clock.now += check_delay
                    return True

                def poll(_readers, _writers, _errors, timeout):
                    clock.now += max(1, round(timeout * probe.SECOND) + 200_000)
                    return [], [], []

                raw = probe.sample(run, role, window, Sink(), check, Terminal(), anchors, 100, 1000,
                                   poll=poll, nonce_source=lambda _: b"abcdefgh")
                summary = results.analysis(results.validate(raw))
                self.assertEqual(raw["stop"], "deadline")
                self.assertEqual(summary["scheduled"], (duration - 1) * probe.SECOND // probe.cadence(profile, role))
                self.assertLessEqual(summary["skipped"], max_skips, summary)
                self.assertEqual(raw["binding_checks"]["max_ns"], check_delay)
                self.assertGreater(raw["binding_checks"]["count"], 0)

    def test_pacer_bounds_compression_and_rolling_quota(self):
        step = 50 * probe.MS
        pacer = probe.SendPacer(step)
        start = 10 * probe.SECOND
        pacer.record(start + 40 * probe.MS)
        self.assertEqual(pacer.ready(start + step), start + 65 * probe.MS)
        for seq in range(1, 20):
            due = start + seq * step
            pacer.record(pacer.ready(due))
        self.assertEqual(pacer.ready(start + probe.SECOND), start + probe.SECOND + 40 * probe.MS)

    def test_report_versions_validate_distinct_pacing_rules(self):
        raw = calibrated_run("wlan")
        results.validate(raw)
        short = dict(raw, samples=[row[:] for row in raw["samples"][:3]])
        short["samples"][0][1] += 5 * probe.MS
        short["samples"][0][2] += 5 * probe.MS
        with self.assertRaises(ValueError):
            results.validate(short)
        short.update(version=2, binding_checks=dict(count=1, total_ns=11, max_ns=11))
        results.validate(short)
        too_close = dict(short, samples=[row[:] for row in short["samples"]])
        too_close["samples"][0][1] += 10 * probe.MS
        too_close["samples"][0][2] += 10 * probe.MS
        with self.assertRaises(ValueError):
            results.validate(too_close)
        rolling = dict(raw, version=2, binding_checks=short["binding_checks"],
                       samples=[row[:] for row in raw["samples"]])
        rolling["samples"][0][1] += 5 * probe.MS
        rolling["samples"][0][2] += 5 * probe.MS
        with self.assertRaises(ValueError):
            results.validate(rolling)
        with self.assertRaises(ValueError):
            results.validate(dict(short, binding_checks=dict(count=0, total_ns=11, max_ns=11)))
        partial = calibrated_run("wlan", lost_ms=1001)
        partial.update(version=2, binding_checks=short["binding_checks"])
        results.validate(partial)
        partial["samples"][-1][1] = partial["start_ns"] + partial["duration"] * probe.SECOND - 1001 * probe.MS
        partial["samples"][-1][2] = partial["samples"][-1][1]
        with self.assertRaises(ValueError):
            results.validate(partial)

    def test_reflector_counts_early_rate_and_replay_rejections(self):
        clock = Clock()
        run = ticket(clock)
        window = probe.Window(run, clock.mono, clock.utc)
        echo = probe.Echo(run, window)
        peer = (run.wlan, 12220)
        packet = run.packet("wlan", 0, 0, b"abcdefgh")
        clock.now -= 1
        self.assertIsNone(echo.reply(packet, peer))
        clock.now += 1
        self.assertIsNotNone(echo.reply(packet, peer))
        clock.now += 20 * probe.MS
        self.assertIsNone(echo.reply(packet, peer))
        for seq in range(1, 50):
            clock.now = window.start + seq * 20 * probe.MS
            self.assertIsNotNone(echo.reply(run.packet("wlan", 0, seq, b"abcdefgh"), peer))
        for seq in (50, 51):
            self.assertIsNotNone(echo.reply(run.packet("wlan", 0, seq, b"abcdefgh"), peer))
        self.assertIsNone(echo.reply(run.packet("wlan", 0, 52, b"abcdefgh"), peer))
        self.assertEqual(echo.counts["before_start"], 1)
        self.assertEqual(echo.counts["rate_limited"], 1)
        self.assertEqual(echo.counts["replay"], 1)
        self.assertEqual(echo.counts["accepted"], 52)
        self.assertEqual(echo.counts["received"], 55)
        self.assertEqual(echo.by_role["wlan"], echo.counts)

    def test_reflector_rolling_boundary_with_arrival_jitter(self):
        for profile in ("standard", "ft"):
            with self.subTest(profile=profile):
                clock = Clock()
                run = ticket(clock, profile)
                window = probe.Window(run, clock.mono, clock.utc)
                echo = probe.Echo(run, window)
                step = probe.cadence(profile, "wlan")
                for seq in range(2 * probe.SECOND // step):
                    # An 8 ms initial delay creates N+1 arrivals in a rolling
                    # second at the next boundary despite perfectly paced sends.
                    clock.now = window.start + seq * step + (8 * probe.MS if seq == 0 else 0)
                    self.assertIsNotNone(echo.reply(run.packet("wlan", 0, seq, b"abcdefgh"),
                                                   (run.wlan, 12220)))
                self.assertEqual(echo.counts["rate_limited"], 0)

    def test_reflector_end_to_end_pacing_with_arrival_jitter(self):
        for profile, role, duration, check_delay in (
                ("standard", "reference", 120, 100_000),
                ("standard", "wlan", 120, 11 * probe.MS),
                ("ft", "wlan", 60, 11 * probe.MS)):
            with self.subTest(profile=profile, role=role):
                clock = Clock()
                run = ticket(clock, profile, duration)
                window = probe.Window(run, clock.mono, clock.utc)
                anchors = probe.ClockAnchors("b" * 36, clock.mono, clock.utc, clock.mono)
                packets = []

                class Sink:
                    def send(self, data):
                        seq, _ = run.decode(data, role, 0)
                        jitter = (seq * 7 % 13) * probe.MS
                        packets.append((clock.now + jitter, data))

                def check():
                    clock.now += check_delay
                    return True

                def poll(_readers, _writers, _errors, timeout):
                    clock.now += max(1, round(timeout * probe.SECOND) + 200_000)
                    return [], [], []

                raw = probe.sample(run, role, window, Sink(), check, Terminal(), anchors, 100, 1000,
                                   poll=poll, nonce_source=lambda _: b"abcdefgh")
                results.validate(raw)
                clock.now = window.start
                echo = probe.Echo(run, window)
                for arrival, data in sorted(packets):
                    clock.now = arrival
                    self.assertIsNotNone(echo.reply(data, (getattr(run, role), 12345)))
                self.assertEqual(echo.counts["accepted"], len(packets))
                self.assertEqual(echo.counts["rate_limited"], 0)

    def test_reflector_rejects_burst_and_preserves_role_isolation(self):
        clock = Clock()
        run = ticket(clock, "standard", 3)
        window = probe.Window(run, clock.mono, clock.utc)
        echo = probe.Echo(run, window)
        for seq in range(30):
            answer = echo.reply(run.packet("wlan", 0, seq, b"abcdefgh"), (run.wlan, 12220))
            self.assertEqual(answer is not None, seq < 3)
        self.assertIsNotNone(echo.reply(run.packet("reference", 0, 0, b"abcdefgh"),
                                       (run.reference, 12221)))
        self.assertEqual(echo.by_role["wlan"]["rate_limited"], 27)
        self.assertEqual(echo.by_role["reference"]["rate_limited"], 0)
        self.assertEqual(echo.counts["accepted"], 4)
        clock.now += 50 * probe.MS
        self.assertIsNotNone(echo.reply(run.packet("wlan", 0, 3, b"abcdefgh"),
                                       (run.wlan, 12220)))
        self.assertIsNone(echo.reply(run.packet("wlan", 0, 4, b"abcdefgh"),
                                    (run.wlan, 12220)))

    def test_reflector_session_sequence_and_deadline_caps(self):
        clock = Clock()
        run = ticket(clock, "standard", 1)
        window = probe.Window(run, clock.mono, clock.utc)
        echo = probe.Echo(run, window)
        peer = (run.wlan, 12220)
        self.assertIsNone(echo.reply(run.packet("wlan", 0, 20, b"abcdefgh"), peer))
        for seq in range(20):
            clock.now = window.start + seq * 50 * probe.MS
            self.assertIsNotNone(echo.reply(run.packet("wlan", 0, seq, b"abcdefgh"), peer))
        self.assertEqual(echo.counts["accepted"], 20)
        clock.now = window.end
        self.assertIsNone(echo.reply(run.packet("wlan", 0, 0, b"abcdefgh"), peer))
        self.assertEqual(echo.counts["after_end"], 1)

    def test_synchronous_binding_check_crosses_session_deadline(self):
        for profile in ("standard", "ft"):
            for wall_expiry in (False, True):
                with self.subTest(profile=profile, wall_expiry=wall_expiry):
                    clock = Clock()
                    run = ticket(clock, profile, 60)
                    window = probe.Window(run, clock.mono, clock.utc)
                    anchors = probe.ClockAnchors("b" * 36, clock.mono, clock.utc, clock.mono)
                    clock.now = window.end - (probe.SECOND if wall_expiry else probe.MS)

                    def check():
                        clock.now += 20 * probe.MS
                        if wall_expiry:
                            clock.offset += 2 * probe.SECOND
                        return True

                    def poll(_readers, _writers, _errors, timeout):
                        self.fail(f"Poll after session expiry, timeout={timeout}")

                    raw = probe.sample(run, "wlan", window, None, check, Terminal(), anchors,
                                       100, 1000, poll=poll)
                    self.assertEqual(raw["stop"], "deadline")
                    self.assertEqual(raw["ended_ns"], min(clock.now, window.end))
                    self.assertEqual(raw["binding_checks"]["count"], 1)
                    self.assertEqual(raw["samples"], [])
                    results.validate(raw)

    def test_invalid_binding_still_stops_before_transmission(self):
        clock = Clock()
        run = ticket(clock)
        window = probe.Window(run, clock.mono, clock.utc)
        anchors = probe.ClockAnchors("b" * 36, clock.mono, clock.utc, clock.mono)
        raw = probe.sample(run, "wlan", window, None, lambda: False, Terminal(), anchors, 100, 1000)
        self.assertEqual(raw["stop"], "binding")
        self.assertEqual(raw["samples"], [])
        self.assertEqual(raw["binding_checks"]["count"], 1)

    def test_caps_and_separate_ft_reference_cadence(self):
        clock = Clock()
        for profile, duration in (("ft", 61), ("standard", 301)):
            with self.assertRaises(ValueError):
                ticket(clock, profile, duration)
        self.assertEqual(probe.cadence("ft", "reference"), 50 * probe.MS)

    def test_wlan_binding_allows_bssid_change_only_inside_ess(self):
        class WirelessPath:
            def __truediv__(self, _name):
                return self

            def exists(self):
                return True

        ready = b"\0" * 20 + bytes((10, 77, 0, 2)) + b"\0" * 232
        with patch.object(probe.socket, "if_nametoindex", return_value=2):
            interface = probe.LinuxInterface("wlan0", "wlan", "Synthetic WLAN", {"02:00:00:00:00:01", "02:00:00:00:00:02"})
            interface.path = WirelessPath()
            for bssid, ess, allowed in (("02:00:00:00:00:01", "Synthetic WLAN", True),
                                        ("02:00:00:00:00:02", "Synthetic WLAN", True),
                                        ("02:00:00:00:00:02", "Other WLAN", False),
                                        ("02:00:00:00:00:03", "Synthetic WLAN", False)):
                response = type("Response", (), {"stdout": f"Connected to {bssid} (on wlan0)\n\tSSID: {ess}\n".encode()})
                with patch.object(probe.socket, "socket"), patch.object(probe.fcntl, "ioctl", return_value=ready), \
                     patch.object(probe.subprocess, "run", return_value=response):
                    self.assertIs(interface.check("10.77.0.2"), allowed)
                    self.assertFalse(interface.check("10.77.0.9"))


class AnalysisTests(unittest.TestCase):
    def test_reference_requires_all_scheduled_probes(self):
        wlan = results.analysis(results.validate(calibrated_run("wlan")))
        raw = calibrated_run("reference")
        self.assertEqual(len(raw["samples"]), 580)
        for count in (580, 579, 1, 0):
            with self.subTest(count=count):
                summary = results.analysis(results.validate(raw | {"samples": raw["samples"][:count]}))
                self.assertEqual(results.reference_status(wlan, summary), "available" if count == 580 else "incomplete")
        for index in (0, 250, -1):
            with self.subTest(skipped=index):
                amended = calibrated_run("reference")
                amended["samples"][index][1:] = [None, None]
                self.assertEqual(results.reference_status(wlan, results.analysis(results.validate(amended))), "incomplete")
        # A missing interior row breaks the cadence, unlike an explicit unsent slot.
        with self.assertRaises(ValueError):
            results.validate(raw | {"samples": raw["samples"][:250] + raw["samples"][251:]})
        stopped = results.analysis(results.validate(raw | {"stop": "operator"}))
        self.assertEqual(results.reference_status(wlan, stopped), "incomplete")
        for lost_ms in (999, 1001, 5000):
            with self.subTest(lost_ms=lost_ms):
                lan = results.analysis(results.validate(calibrated_run("reference", lost_ms=lost_ms)))
                self.assertEqual(results.reference_status(wlan, lan), "incomplete" if lost_ms == 5000 else "available")

    def test_reference_uses_actual_sends_and_clock_bounds(self):
        for marker_ms, delay_ms, expected in (
            (10_001, 0, "incomplete"), (10_020, 0, "available"), (10_020, 30, "incomplete"),
            (13_940, 0, "available"), (13_950, 0, "incomplete"), (13_975, 0, "incomplete"),
        ):
            with self.subTest(marker_ms=marker_ms, delay_ms=delay_ms):
                wlan = results.analysis(results.validate(calibrated_run("wlan", marker_ms=marker_ms)))
                lan = results.analysis(results.validate(calibrated_run("reference", send_delay_ms=delay_ms)))
                self.assertEqual(results.reference_status(wlan, lan), expected)

    def test_reference_coverage_survives_storage_and_requires_new_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "measurements.sqlite3"
            results.store(path, calibrated_run("reference"))
            results.store(path, calibrated_run("wlan"))
            session, = results.read(path)
            self.assertEqual(session["reference_status"], "available")
            old = session["reference"].copy()
            old.pop("reference_window_utc_ns", None)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE measurement SET summary=? WHERE role='reference'", (json.dumps(old),))
            self.assertEqual(results.read(path)[0]["reference_status"], "incomplete")

    def test_wlan_coverage_needs_observed_boundaries_and_resolved_attempts(self):
        for profile in ("ft", "standard"):
            raw = calibrated_run("wlan")
            raw["profile"] = profile
            step = probe.cadence(profile, "wlan")
            first = raw["marker_ns"] - 10 * probe.SECOND
            last = raw["marker_ns"] + 15 * probe.SECOND
            rows = [[t, t, t + probe.MS] for t in range(raw["start_ns"], last + 1, step)]

            def covered(samples, end):
                run = raw | {"stop": "operator", "samples": samples, "ended_ns": end}
                return results.analysis(results.validate(run))["coverage_complete"]

            with self.subTest(profile=profile):
                self.assertFalse(covered(rows[:-1], last - 1))
                self.assertFalse(covered(rows[:-1], last + probe.SECOND))
                self.assertTrue(covered(rows[:-1] + [[last, last, last]], last))
                self.assertTrue(covered(rows, last + probe.MS))
                self.assertFalse(covered(rows[:-1] + [[last, last, None]], last + probe.MS))
                self.assertTrue(covered(rows[:-1] + [[last, last, None]], last + probe.SECOND))
                for pos in ((first - raw["start_ns"]) // step, len(rows) // 2, len(rows) - 1):
                    missing = rows.copy()
                    missing[pos] = [rows[pos][0], None, None]
                    self.assertFalse(covered(missing, last + probe.SECOND))
                # Delayed sends still bracket the start when the previous slot is usable.
                delayed = [[due, sent + 1, reply + 1] for due, sent, reply in rows]
                self.assertTrue(covered(delayed, last + probe.SECOND))
                i = (first - raw["start_ns"]) // step - 1
                delayed[i] = [delayed[i][0], None, None]
                self.assertFalse(covered(delayed, last + probe.SECOND))

    def test_old_local_coverage_cannot_claim_observed_bounds(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "measurements.sqlite3"
            results.store(path, calibrated_run("wlan"))
            old = results.read(path)[0]["wlan"]
            self.assertTrue(old["coverage_complete"])
            old.pop("coverage_basis", None)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE measurement SET summary=? WHERE role='wlan'", (json.dumps(old),))
            self.assertFalse(results.read(path)[0]["wlan"]["coverage_complete"])

    def test_gap_and_span(self):
        for gap in (40, 100, 300):
            with self.subTest(gap=gap):
                metrics = results.analysis(results.validate(report(gap)))
                self.assertEqual(metrics["success_gap_ms"], gap)
                self.assertEqual(metrics["failure_span_ms"], gap - 40)
                self.assertFalse(metrics["coverage_complete"])

    def test_reference_outage_and_missing_calibration(self):
        wlan = results.analysis(report(100))
        self.assertEqual(results.reference_status(wlan, results.analysis(report(100, "reference"))), "disturbed")
        reference = report(100, "reference", offset_ns=200 * probe.MS)
        for row in reference["samples"]:
            row[2] = row[1] + probe.MS
        self.assertEqual(results.reference_status(wlan, results.analysis(reference)), "unaligned")

    def test_calibration_preserves_negative_intervals_and_clock_step(self):
        sample = report(100, offset_ns=80 * probe.MS)
        ns = sample["start_ns"]
        sample["calibration"] = {"boot": sample["boot"], "mono_ns": ns, "offset_ns": 80 * probe.MS,
                                 "uncertainty_ns": 4 * probe.MS, "drift_ppb": 100,
                                 "method": "external-clock-bound"}
        interval = results.at(sample, ns)["utc_interval_ns"]
        self.assertEqual(sum(interval) // 2, sample["anchors"][0]["utc_ns"] - 80 * probe.MS)
        self.assertEqual(results.utc_delta([100, 110], [80, 90]), [-30, -10])
        clock = Clock()
        anchors = probe.ClockAnchors(sample["boot"], clock.mono, clock.utc, clock.mono)
        anchors.capture()
        clock.now += probe.SECOND
        clock.offset -= 200 * probe.MS
        anchors.capture()
        sample["anchors"] = anchors.anchors
        self.assertEqual(sample["anchors"][-1]["epoch"], 1)
        self.assertIsNone(results.at(sample, clock.now)["utc_interval_ns"])

    def test_store_limits_retention_without_remote_write_path(self):
        data = report(100)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "measurements.sqlite3"
            self.assertEqual(results.read(path), [])
            for idx in range(results.MAX_RUNS + 2):
                data["session"] = f"{idx:032x}"
                results.store(path, data, now=42)
            self.assertEqual(len(results.read(path, now=42)), results.MAX_RUNS)
            self.assertEqual(results.read(path, now=42 + results.MAX_AGE + 1), [])
        with self.assertRaises(ValueError):
            probe.read_json(io.BytesIO(b"0" * (probe.MAX_REPORT + 1)))

    def measurement_api(self):
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        db_path = str(Path(temporary) / "monitor.sqlite3")
        self.enterContext(patch.object(monitor, "DB", db_path))
        monitor.initialize()
        server = self.enterContext(monitor.ThreadingHTTPServer(("127.0.0.1", 0), monitor.WebHandler))
        server.credentials = b"lab:fixture"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)

        def request(method, path, headers):
            with closing(http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=4)) as conn:
                conn.request(method, path, headers=headers)
                response = conn.getresponse()
                return response.status, response.read()

        headers = {"Authorization": "Basic " + base64.b64encode(server.credentials).decode()}
        return Path(temporary), request, headers

    def test_authenticated_read_only_api_and_separate_tracks(self):
        temporary, request, headers = self.measurement_api()
        raw = report(100)
        station = "02:00:00:00:00:21"
        source = temporary / "report.json"
        source.write_text(json.dumps(raw))
        argv = ["monitor.py", "import-wlan-measurement", "--station", station, str(source)]
        with patch("sys.argv", argv), patch.object(monitor.logging, "basicConfig"):
            monitor.main()
        at = raw["anchors"][0]["utc_ns"] / probe.SECOND
        with monitor.database() as conn:
            conn.execute(
                "INSERT INTO logs (at, received, ap, source, service, message, mac) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (at, at, "test-ap", "fixture", "usteer", "synthetic decision", station)
            )
        path = "/api/wlan-measurements"
        detail = path + "?session=" + raw["session"]
        self.assertEqual(request("GET", detail, {})[0], 401)
        status, body = request("GET", path, headers)
        self.assertEqual(status, 200)
        self.assertEqual([item["session"] for item in json.loads(body)["sessions"]], [raw["session"]])
        status, body = request("GET", detail, headers)
        self.assertEqual(status, 200)
        tracks = json.loads(body)["selected"]["tracks"]
        self.assertEqual(set(tracks), {"usteer", "btm", "authorization"})
        self.assertEqual(tracks["usteer"][0]["ap"], "test-ap")
        self.assertIsNone(tracks["usteer"][0]["site"])
        self.assertIsNone(tracks["usteer"][0]["ess"])
        self.assertEqual(request("POST", path, headers)[0], 404)

    def test_track_window_uses_client_interval_and_monitor_receipts(self):
        _, request, headers = self.measurement_api()
        station = "02:00:00:00:00:21"
        center = Clock().utc() // probe.SECOND
        # The AP reports the same send time for every event. Only receipt time varies.
        with monitor.database() as conn:
            for delta in (-90_000_000, -60_001_001, -60_001_000, 0, 60_001_000, 60_001_001, 90_000_000):
                ap = str(delta)
                received = center * 1_000_000 + delta
                conn.execute("INSERT INTO logs (at, received, ap, source, service, message, mac) "
                             "VALUES (?, ?, ?, 'fixture', 'usteer', 'decision', ?)",
                             (center, received / 1_000_000, ap, station))
                conn.execute("""INSERT INTO btm_event (digest, content_hash, site, ess, ap, boot, bssid,
                             iface, client, stream, seq, token, kind, sent_us, received_us, monotonic_us)
                             VALUES (?, 'hash', 'lab', 'test', ?, 'boot', 'bss', 'wlan0', ?, 's', 1, 1,
                             'attempt', ?, ?, 1)""", (ap, ap, station, center * 1_000_000, received))
                conn.execute("""INSERT INTO roam_event (digest, content_hash, source, trust, ap, client, mlo,
                             kind, sent_us, received_us, monotonic_us, coverage, late, eligible, position, authorized)
                             VALUES (?, 'hash', 'fixture', 'test', ?, ?, 0, 'associated', ?, ?, 1, 'test', 0, 1, 1, 1)""",
                             (ap, ap, station, center * 1_000_000, received))

        for i, (offset, mode) in enumerate(((90, "marker"), (-90, "marker"), (0, "marker"), (90, "start"),
                                             (90, "expired"), (90, "step"), (90, "missing"), (90, "no-station"))):
            with self.subTest(offset=offset, mode=mode):
                raw = report(100, offset_ns=offset * probe.SECOND)
                raw["session"] = f"{i+1:032x}"
                if mode == "start":
                    raw["marker_ns"] = None
                if mode == "expired":
                    shift = probe.MAX_CALIBRATION_AGE
                    for key in ("start_ns", "ended_ns", "marker_ns"):
                        raw[key] += shift
                    raw["anchors"][0]["mono_ns"] += shift
                    raw["samples"] = []
                if mode in ("marker", "step"):
                    raw["start_ns"] -= probe.SECOND
                    raw["samples"] = []
                    marker = raw["anchors"][0]
                    jump = 2 * probe.SECOND if mode == "step" else 0
                    raw["anchors"].insert(0, dict(marker, mono_ns=raw["start_ns"],
                                                  utc_ns=marker["utc_ns"] - probe.SECOND - jump))
                    marker["epoch"] = int(mode == "step")
                if mode != "missing":
                    calibration_ns = raw["marker_ns"] if mode == "marker" else raw["start_ns"]
                    raw["calibration"] = dict(boot=raw["boot"], mono_ns=0 if mode == "expired" else calibration_ns,
                                              offset_ns=offset * probe.SECOND, uncertainty_ns=probe.MS + 600,
                                              drift_ppb=100, method="external-clock-bound")
                results.store(results.storage_path(monitor.DB), raw, None if mode == "no-station" else station)
                code, body = request("GET", "/api/wlan-measurements?session=" + raw["session"], headers)
                self.assertEqual(code, 200)
                selected = json.loads(body)["selected"]
                if mode == "no-station":
                    self.assertNotIn("tracks", selected)
                    self.assertNotIn("track_window", selected)
                    continue
                calibrated = mode in ("marker", "start")
                expected = ["-60001000", "0", "60001000"] if calibrated else ["60001000", "60001001", "90000000"]
                for lane in ("usteer", "btm", "authorization"):
                    self.assertEqual([x["ap"] for x in selected["tracks"][lane]], expected, lane)
                for row in selected["tracks"]["authorization"]:
                    self.assertEqual((row["site"], row["ess"]), (None, None))
                for row in selected["tracks"]["btm"]:
                    self.assertEqual((row["site"], row["ess"]), ("lab", "test"))
                window = selected["track_window"]
                self.assertEqual(window["anchor"], "start" if mode == "start" else "marker")
                self.assertEqual(window["client_calibrated"], calibrated)
                self.assertEqual(window["monitor_clock"], "unverified")
                midpoint = (center if calibrated else center + offset) * probe.SECOND
                margin = 60 * probe.SECOND + (probe.MS + 610 if calibrated else 0)
                self.assertEqual([window["start_utc_ns"], window["end_utc_ns"]], [midpoint - margin, midpoint + margin])

    @unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
    def test_dashboard_renders_import_and_clears_stale_session_on_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / "measurements.sqlite3"
            results.store(db, calibrated_run("wlan"))
            results.store(db, calibrated_run("reference"))
            session, = results.read(db)
            session.update(tracks={}, track_window=results.track_window(session["wlan"]))
            other = Path(temporary) / "incomplete.sqlite3"
            results.store(other, calibrated_run("wlan"))
            results.store(other, calibrated_run("reference") | {"samples": []})
            incomplete, = results.read(other)
        html = (Path(monitor.__file__).parent / "dashboard.html").read_text()
        section = html[html.index("let measurementRequest ="):html.index("function showView()")]
        script = """
            const assert = require('node:assert/strict');
            let [session, incomplete] = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
            const selectedView = 'measurements', formatDate = String;
            const node = () => ({children: [], replaceChildren() { this.children = []; }});
            const fields = Object.fromEntries(['measurement-picker', 'measurement-session',
                'measurement-state', 'measurement-tracks'].map(id => [id, node()]));
            const field = id => fields[id];
            function addText(parent, tag, text) {
                const child = {...node(), tag, text};
                parent.children.push(child);
                if (tag === 'option') Object.defineProperty(child, 'value', {set(v) {parent.value = v;}});
                return child;
            }
            let fail = false;
            async function get(url) {
                if (fail) throw Error('unavailable');
                if (url === '/api/wlan-measurements') return {sessions:[session]};
                assert.equal(url, '/api/wlan-measurements?session=' + session.session);
                return {selected:session};
            }
        """ + section + r"""
            (async () => {
                for (const result of [session.wlan, session.reference, incomplete.wlan, incomplete.reference]) {
                    delete result.episode;
                    delete result.clock_quality;
                }
                const event = {ap: 'ap-a', event: 'associated', received_utc_ms: 1000};
                session.tracks = {
                    usteer: [{...event, site: 'lab', ess: null}, {...event, ap: 'old-ap'}],
                    btm: [{...event, site: 'lab', ess: 'private'}, {...event, site: 'lab', ess: 'guest'}],
                    authorization: [{...event, site: null, ess: 'private'}]
                };
                await refreshMeasurements();
                const tracks = field('measurement-tracks');
                assert.deepEqual(tracks.children.filter(n => n.tag === 'h3').map(n => n.text),
                    ['usteer', 'BTM', 'Authorization', 'Data path']);
                const rows = tracks.children.filter(n => n.tag === 'ul').flatMap(n => n.children);
                assert.ok(rows[0].text.includes('ap-a · Site lab · ESS (unknown)'));
                assert.ok(rows[1].text.includes('old-ap · Site (unknown) · ESS (unknown)'));
                assert.match(rows[2].text, /ap-a · Site lab · ESS private/);
                assert.match(rows[3].text, /ap-a · Site lab · ESS guest/);
                assert.ok(rows[4].text.includes('ap-a · Site (unknown) · ESS private'));
                for (const row of rows.slice(0, 5)) assert.match(row.text, /AP UTC uncertainty: unknown/);
                assert.equal(apClockQualityLabel({ap_clock_quality:{state:'reported_bound',bound_us:500}}), 'AP UTC uncertainty: reported ±500 µs (advisory)');
                assert.equal(apClockQualityLabel({ap_clock_quality:{state:'context_only',bound_us:500}}), 'AP UTC uncertainty: unknown (context only)');
                for (const bound of [0, -1, null, '500', true, Number.MAX_SAFE_INTEGER])
                    assert.equal(apClockQualityLabel({ap_clock_quality:{state:'reported_bound',bound_us:bound}}), 'AP UTC uncertainty: unknown');
                assert.match(JSON.stringify(tracks), /multiple ESS/);
                assert.match(JSON.stringify(tracks), /WLAN client/);
                assert.match(JSON.stringify(tracks), /WLAN marker.*calibrated client UTC interval/);
                assert.match(JSON.stringify(tracks), /Monitor clock accuracy and AP clock alignment are unverified/);
                assert.match(field('measurement-state').textContent, /covered the episode/);
                assert.doesNotMatch(JSON.stringify(tracks), /Incomplete episode coverage/);
                assert.doesNotMatch(JSON.stringify(tracks), /WLAN episode|Clock quality at|AP send-time bounds/);
                session.wlan.episode = {state: 'observed', bursts: 3, unbracketed: 1,
                    example: {first_ms: -20, last_ms: 40, span_ms: 60, gap_ms: 100, missed: 4, lost: 1, late: 3}};
                session.reference.episode = {...session.wlan.episode};
                session.wlan.clock_quality = {state: 'bounded', bound_ms: 1.001};
                session.reference.clock_quality = {state: 'clock_step', bound_ms: null};
                session.tracks.usteer[0].marker_delta_us = [Number.MAX_SAFE_INTEGER + 1, Number.MAX_SAFE_INTEGER + 3];
                for (const [index, relation] of ['before', 'inside', 'after', 'uncertain', undefined].entries()) {
                    const row = {...event, ap: 'timed-' + index, marker_delta_us: [-987, 654], probe_relation: relation};
                    session.tracks.authorization.push(row);
                }
                await refreshMeasurements();
                const rendered = tracks.children.filter(n => n.tag === 'ul').map(n => n.children.map(row => row.text));
                const [usteer, , authorization, wlan, reference] = rendered;
                assert.doesNotMatch(usteer.join(' '), /AP send vs WLAN marker/);
                assert.match(authorization[1], /monitor receipt 1 · AP send vs WLAN marker -987 µs to \+654 µs · Before/);
                assert.match(authorization[2], /Inside the example’s usable-send interval/);
                assert.match(authorization[3], /After the example’s usable-send interval/);
                assert.match(authorization[4], /the example’s usable-send interval is uncertain/);
                assert.match(authorization[5], /\+654 µs$/);
                assert.match(JSON.stringify(tracks), /Monitor clock accuracy is unverified/);
                assert.match(JSON.stringify(tracks), /AP send-time bounds are advisory. Timing alone does not establish cause/);
                assert.match(JSON.stringify(tracks), /multiple ESS/);
                assert.match(wlan.join(' '), /WLAN episode \(−10 s to \+15 s from marker\) · Missed usability deadlines observed. · 3 runs · 1 unbracketed/);
                assert.match(wlan.join(' '), /Largest bracketed run by missed count .* -20 ms to \+40 ms from marker · 60 ms span of missed probes · 100 ms between surrounding usable sends · 4 missed, including 1 lost and 3 late/);
                assert.match(wlan.join(' '), /Clock quality at marker · Bounded \(error bound 1\.001 ms\)/);
                assert.match(reference.join(' '), /Clock quality at start · Clock step or suspend/);
                assert.doesNotMatch(reference.join(' '), /WLAN episode|Largest bracketed run/);
                for (const rows of [wlan, reference]) {
                    assert.match(rows.join(' '), /Session-wide maxima · success gap .* · failed probe span/);
                    assert.match(rows.join(' '), /longest failure streak/);
                }
                for (const [state, label] of [
                    ['no_marker', 'No WLAN marker.'],
                    ['incomplete', 'Incomplete probe coverage.'],
                    ['clear', 'No missed usability deadlines observed.']
                ]) {
                    session.wlan.episode = {state, bursts: 0, unbracketed: 0, example: null};
                    await refreshMeasurements();
                    assert.ok(JSON.stringify(tracks).includes(label));
                    assert.doesNotMatch(JSON.stringify(tracks), /Largest bracketed run/);
                }
                delete session.tracks.usteer[0].marker_delta_us;
                session.tracks.authorization.length = 1;
                session.track_window = {anchor: 'start', client_calibrated: false};
                await refreshMeasurements();
                assert.match(JSON.stringify(tracks), /WLAN start.*no valid calibration/);
                session.tracks.btm.pop();
                delete session.track_window;
                await refreshMeasurements();
                assert.match(JSON.stringify(tracks), /window basis are unknown/);
                assert.match(JSON.stringify(tracks), /measured ESS is unverified/);
                assert.doesNotMatch(JSON.stringify(tracks), /multiple ESS/);
                session.tracks.usteer[1].site = 'remote';
                await refreshMeasurements();
                assert.match(JSON.stringify(tracks), /multiple ESS or sites/);
                session = incomplete;
                await refreshMeasurements();
                assert.match(field('measurement-state').textContent, /could not confirm full coverage/);
                assert.match(JSON.stringify(tracks), /0 sent/);
                assert.match(JSON.stringify(tracks), /requires a WLAN report with a station address/);
                assert.doesNotMatch(JSON.stringify(tracks), /No evidence|multiple ESS|Site lab/);
                fail = true;
                await refreshMeasurements();
                assert.equal(tracks.children.length, 0);
                assert.equal(field('measurement-session').children.length, 0);
                assert.equal(field('measurement-picker').hidden, true);
            })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        subprocess.run(["node", "-e", script], input=json.dumps([session, incomplete]), text=True, check=True, timeout=5)
