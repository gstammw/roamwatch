"""Reproducible tests for the two read-only monitor diagnostics."""
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import ap_ingress
import monitor
import roam_diagnostics as diag
import roam_events as roam

CLIENT = "02:00:00:00:00:21"
A = roam.Endpoint("fixture-a", "site-a", "ess-a", "02:00:00:00:00:01", "wlan0", "mtls")
B = roam.Endpoint("fixture-b", "site-a", "ess-a", "02:00:00:00:00:02", "wlan0", "mtls")
OTHER_ESS = replace(B, ap="fixture-c", ess="ess-b", bssid="02:00:00:00:00:03")
S = roam.SECOND


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(monitor, "DB", str(root / "test.sqlite3")))
        monitor.initialize()
        self.root = root
        self.now = int(time.time()) * S
        self.seqs = {}

    def event(self, when, ap=A, generation="g1", kind="associated", **other):
        boot = other.pop("boot", "boot")
        key = ap.ap, boot
        self.seqs[key] = self.seqs.get(key, 0) + 1
        time_us = self.now + when * S
        default = dict(authorized=True, uncertainty_us=0, ft=False)
        default.update(other)
        event = roam.Event(ap, "ap-event", kind, CLIENT, time_us, time_us, boot, "stream",
                           self.seqs[key], (when + 1) * S, generation=generation, **default)
        with monitor.database() as conn:
            roam.store(conn, [event], [])

    def reading(self, when, ap=A, signal=-77, **changes):
        capture = self.now + when * S
        payload = dict(kind="diagnostic_sample", version=1, bssid=ap.bssid, mac=CLIENT,
                       boot_id="boot", method="data_frame", direction="ap_rx", signal=signal,
                       freq=5180, sent_us=capture, measurement_us=capture, uncertainty_us=0,
                       usable=True, data_active=True, load_percent=40)
        payload.update(changes)
        row = diag.sample(payload, ap, capture, capture)
        if row:
            with monitor.database() as conn:
                diag.store(conn, [row])
        return row

    def read(self, when, exclusions=()):
        with monitor.database() as conn:
            return diag.read(conn, CLIENT, self.now + when * S, configuration=({}, exclusions))

    def test_exact_sticky_threshold_and_repeated_polls(self):
        self.event(0)
        for t in (0, 10, 20, 30):
            self.reading(t)
            self.reading(t, B, -67)
            if t:
                self.reading(t, B, -67, measurement_us=None, seen_ms=10_000)
        before = self.read(29)["scopes"][0]["sticky"]
        self.assertEqual(before["state"], "unknown")
        finding = self.read(30)["scopes"][0]["sticky"]
        self.assertEqual((finding["state"], finding["weak"]), ("suspected", 4))
        option = finding["alternatives"][0]
        self.assertEqual((option["median_advantage"], option["median_signal"], len(option["pairs"])), (10, -67, 4))
        self.assertEqual(self.read(43)["scopes"][0]["sticky"]["rule"], "measurement_gap")

    def test_weak_fraction_and_matched_noise_at_threshold(self):
        self.event(0)
        for t, signal in ((0, -72), (10, -70), (20, -74), (30, -70)):
            metadata = {"noise": signal - 18, "noise_freq": 5180, "noise_us": self.now + t * S} if t == 10 else {}
            self.reading(t, signal=signal, **metadata)
        finding = self.read(30)["scopes"][0]["sticky"]
        self.assertEqual((finding["state"], finding["weak"]), ("coverage", 3))
        self.assertEqual(finding["measurements"][1]["snr"], 18)

    def test_sustained_and_hysteresis(self):
        self.event(0)
        for t in range(0, 121, 10):
            self.reading(t)
            self.reading(t, B, -67)
        self.assertEqual(self.read(119)["scopes"][0]["sticky"]["state"], "suspected")
        self.assertEqual(self.read(120)["scopes"][0]["sticky"]["state"], "sustained")
        for t in (125, 130, 140):
            self.reading(t, signal=-67)
            self.reading(t, B, -67)
        self.assertEqual(self.read(130)["scopes"][0]["sticky"]["state"], "sustained")
        self.assertEqual(self.read(140)["scopes"][0]["sticky"]["rule"], "recovery_hysteresis")

    def test_missing_noise_load_band_or_activity(self):
        self.event(0)
        for t in (0, 10, 20, 30):
            self.reading(t, data_active=False, noise=-88, noise_freq=2412, noise_us=self.now + t * S)
            self.reading(t, B, -67, freq=2412, usable=None, load_percent=95)
        finding = self.read(30)["scopes"][0]["sticky"]
        self.assertEqual(finding["state"], "sleeping")
        self.assertEqual(finding["alternatives"], [])
        self.assertIsNone(finding["measurements"][0]["snr"])

    def test_restart_after_measurement_gap(self):
        self.event(0)
        for t in (0, 10, 20, 33, 40, 50):
            self.reading(t)
        finding = self.read(50)["scopes"][0]["sticky"]
        self.assertEqual((finding["state"], finding["duration_us"]), ("unknown", 17 * S))

    def test_polls_without_native_measurement_time_and_incomplete_candidates(self):
        self.event(0)
        for t in (0, 10, 20, 30):
            self.reading(t, B, -67, measurement_us=None, seen_ms=t * 1000)
            self.reading(t, signal=-77)
        finding = self.read(30)["scopes"][0]["sticky"]
        self.assertEqual(finding["state"], "coverage")
        self.assertEqual(finding["alternatives"], [])

    def test_equal_ssid_in_separate_enrolled_ess(self):
        self.event(0)
        registry_path = self.root / "registry.json"
        inventory = {}
        for ap, name, ip, pin in ((A, "fixture-a", "192.0.2.10", "a" * 64),
                                  (OTHER_ESS, "fixture-c", "192.0.2.11", "b" * 64)):
            inventory[ap.ap] = {"hostname": name, "site": ap.site, "ip": ip,
                                "radios": {ap.iface: {"ssid": "Equal", "ess": ap.ess, "bssid": ap.bssid}},
                                "policies": {"syslog": "legacy", "telemetry": "secure_required"},
                                "pins": [{"sha256": pin}]}
        registry_path.write_text(json.dumps({"version": 1, "aps": inventory}))
        registry = ap_ingress.Registry(registry_path)
        for time_offset in (0, 10, 20, 30):
            self.reading(time_offset)
            sent = self.now + time_offset * S
            payload = dict(kind="diagnostic_sample", version=1, bssid=OTHER_ESS.bssid, mac=CLIENT,
                           boot_id="boot", method="data_frame", direction="ap_rx", signal=-65,
                           freq=5180, sent_us=sent, measurement_us=sent, uncertainty_us=0,
                           usable=True, data_active=True)
            stamp = time.strftime("%b %d %H:%M:%S", time.gmtime(sent / S))
            frame = (f"<30>{stamp} fixture-c wifi-monitor-telemetry: " + json.dumps(payload)).encode()
            peer = ap_ingress.Peer(OTHER_ESS.ap, "b" * 64, 0, self.now / S + 120)
            with patch.object(ap_ingress.time, "time", return_value=sent / S):
                monitor.consume_frames([frame], "192.0.2.11", registry, None)
                monitor.consume_frames([frame], "mtls:fixture-c", registry, peer)
        scopes = self.read(30)["scopes"]
        self.assertEqual([(row["ess"], row["sticky"]["state"]) for row in scopes],
                         [("ess-a", "coverage"), ("ess-b", "unknown")])
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM roam_diagnostic_sample").fetchone()[0], 8)

    def cycle(self, offset=0, dwell=30, first="a", after="a2", middle_boot="boot"):
        self.event(offset, A, first)
        self.event(offset + 9, A, first, kind="disassociated")
        self.event(offset + 10, B, "b" + first, boot=middle_boot)
        self.event(offset + 9 + dwell, B, "b" + first, kind="disassociated", boot=middle_boot)
        self.event(offset + 10 + dwell, A, after)

    def test_return_boundaries_and_shared_endpoint(self):
        self.cycle(dwell=30)
        self.event(49, A, "a2", kind="disassociated")
        self.event(50, B, "b2")
        self.event(169, B, "b2", kind="disassociated")
        self.event(170, A, "a3")
        finding = self.read(170)["scopes"][0]["ping_pong"]
        self.assertEqual(finding["state"], "warning")
        self.assertEqual(finding["spontaneous"], {"fast": 1, "slow": 1})
        self.assertEqual([cycle["dwell_us"] for cycle in finding["cycles"]], [30 * S, 120 * S])
        self.assertEqual(self.read(341)["scopes"][0]["ping_pong"]["spontaneous"], {"fast": 0, "slow": 1})

    def test_clock_uncertainty_and_maintenance_exclude_cycles(self):
        self.cycle()
        self.event(49, A, "a2", kind="disassociated")
        self.event(50, B, "b2", uncertainty_us=1000)
        self.event(79, B, "b2", kind="disassociated", uncertainty_us=1000)
        self.event(80, A, "a3", uncertainty_us=1000)
        maintenance = {"site": A.site, "ess": A.ess, "reason": "maintenance",
                       "start": self.now // S + 6, "end": self.now // S + 11}
        finding = self.read(80, [maintenance])["scopes"][0]["ping_pong"]
        self.assertEqual(finding["spontaneous"], {"fast": 0, "slow": 0})
        self.assertIn("maintenance", finding["cycles"][0]["exclusions"])
        self.assertIn("time_uncertainty", finding["cycles"][-1]["exclusions"])

    def test_continuity_gap_and_reboot_do_not_count(self):
        self.event(0)
        self.event(10, B)
        self.event(39, B, kind="disassociated")
        self.event(40, boot="boot2")
        finding = self.read(40)["scopes"][0]["ping_pong"]
        self.assertEqual(finding["spontaneous"], {"fast": 0, "slow": 0})
        self.assertEqual(finding["cycles"][0]["exclusions"], ["data_gap", "restart"])

    def test_long_aba_does_not_consume_valid_overlapping_bab(self):
        self.event(0)
        self.event(9, A, kind="disassociated")
        self.event(10, B)
        self.event(130, B, kind="disassociated")
        self.event(131, A, "a2")
        self.event(140, A, "a2", kind="disassociated")
        self.event(141, B, "b2")
        finding = self.read(141)["scopes"][0]["ping_pong"]
        self.assertEqual(finding["spontaneous"], {"fast": 1, "slow": 0})
        self.assertEqual(finding["cycles"][0]["bssids"], [B.bssid, A.bssid, B.bssid])

    def test_same_ap_radios_use_monotonic_and_manual_exclusion(self):
        radio = replace(B, ap=A.ap, iface="wlan1")
        self.event(0)
        self.event(9, kind="disassociated")
        self.event(10, radio, "g2", uncertainty_us=None)
        self.event(39, radio, "g2", kind="disassociated", uncertainty_us=None)
        self.event(40, A, "g3")
        finding = self.read(40)["scopes"][0]["ping_pong"]
        self.assertEqual(finding["spontaneous"], {"fast": 1, "slow": 0})
        self.assertTrue(finding["cycles"][0]["same_ap"])
        self.assertEqual(finding["cycles"][0]["clock"], "monotonic")
        exclusion = {"site": A.site, "ess": A.ess, "reason": "manual",
                     "start": self.now // S + 6, "end": self.now // S + 11, "bssid": A.bssid}
        finding = self.read(40, [exclusion])["scopes"][0]["ping_pong"]
        self.assertEqual(finding["cycles"][0]["exclusions"], ["manual"])
