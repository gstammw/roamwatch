import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import monitor
from clients import StationMetrics
from wifi import normalize_policy


AP_IP = "192.0.2.2"
BSSID = "02:00:00:00:00:ab"
OTHER_BSSID = "02:00:00:00:00:02"
SSID = "Example IoT"


def policy(*, fresh=True, ssid_list=None, managed=None):
    report = normalize_policy({"version": 1, "period": 60, "ap_ip": AP_IP,
                               "config": {"ssid_list": ssid_list}, "managed_bssids": managed})
    return dict(report, fresh=fresh)


class UsteerCoverageTests(unittest.TestCase):
    def radios(self, report, *, ssid=SSID, state="ENABLED", observed_ssid=None):
        metrics = StationMetrics()
        if state:
            metrics.accept_bss("ap-fixture", "phy0-ap1", BSSID, ssid,
                               {"freq": "5745", "state": state, "ap_ip": AP_IP})
        observer = None
        if observed_ssid:
            observer = {"stale": False, "nodes": [{"bssid": BSSID, "ap_ip": AP_IP, "ap": "ap-fixture",
                        "radio": "hostapd.phy0-ap1", "freq": 5745, "ssid": observed_ssid,
                        "ssid_source": "neighbor_report", "noise": -91}]}
        access_points = [{"log_ap": "ap-fixture", "name": "AP fixture", "ip": AP_IP, "usteer": report}]
        with patch.object(monitor, "METRICS", metrics):
            ap, = monitor.wireless_topology(access_points, observer)
        return ap["radios"]

    def test_fresh_inventory_and_ssid_filter(self):
        for inventory, ssids, expected in (
            ([BSSID.upper()], [SSID], ("managed", "listed")),
            ([BSSID], [], ("managed", "listed")),
            ([BSSID], None, ("managed", "listed")),
            ([BSSID], ["Example"], (None, "conflict")),
            ([OTHER_BSSID], ["Example"], ("excluded", "ssid_filter")),
            ([], ["Example"], ("excluded", "ssid_filter")),
            (None, ["Example"], ("excluded", "ssid_filter")),
            ([OTHER_BSSID], [SSID], (None, "not_listed")),
            ([], [], (None, "not_listed")),
            (None, [SSID], (None, "no_inventory")),
            (None, [], (None, "no_inventory")),
        ):
            with self.subTest(inventory=inventory, ssids=ssids):
                radio, = self.radios(policy(managed=inventory, ssid_list=ssids))
                self.assertEqual((radio["usteer"], radio["usteer_reason"]), expected)
                self.assertEqual((radio["ssid"], radio["ssid_source"]), (SSID, "hostapd"))

    def test_missing_legacy_and_stale_policy(self):
        for report, reason in (
            (None, "no_policy"),
            (policy(), "no_inventory"),
            (policy(fresh=False, managed=[BSSID], ssid_list=["Example"]), "stale"),
            (policy(fresh=False, managed=[], ssid_list=["Example"]), "stale"),
        ):
            with self.subTest(report=report):
                radio, = self.radios(report)
                self.assertIsNone(radio["usteer"])
                self.assertEqual(radio["usteer_reason"], reason)

    def test_observer_ssid_is_only_for_display(self):
        for inventory, expected in ((None, (None, "no_inventory")), ([], (None, "not_listed")),
                                    ([BSSID], ("managed", "listed"))):
            with self.subTest(inventory=inventory):
                report = policy(managed=inventory, ssid_list=["Example"])
                radio, = self.radios(report, ssid=None, observed_ssid=SSID)
                self.assertEqual((radio["ssid"], radio["ssid_source"]), (SSID, "neighbor_report"))
                self.assertEqual((radio["usteer"], radio["usteer_reason"]), expected)
        radio, = self.radios(policy(managed=[BSSID], ssid_list=["Example"]), observed_ssid="Example")
        self.assertEqual((radio["usteer"], radio["usteer_reason"]), (None, "conflict"))

    def test_observer_only_and_inactive_bss(self):
        report = policy(managed=[BSSID], ssid_list=[SSID])
        radio, = self.radios(report, state=None, observed_ssid=SSID)
        self.assertNotIn("usteer_reason", radio)
        self.assertNotIn("usteer", radio)
        self.assertEqual(self.radios(report, state="DISABLED", observed_ssid=SSID), [])


@unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
class UsteerCoverageDashboardTests(unittest.TestCase):
    def test_labels_and_legacy_topology(self):
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
        label = html[html.index("function usteerCoverageLabel("):html.index("function showTopology(")]
        script = label + """
            const assert = require('node:assert/strict');
            for (const [reason, expected] of Object.entries({
                listed: 'Listed locally',
                ssid_filter: 'Excluded by SSID filter',
                conflict: 'Local list and SSID filter conflict',
                not_listed: 'Absent from local list',
                no_inventory: 'Local list unavailable',
                stale: 'Runtime report stale',
                no_policy: 'No runtime report',
            })) {
                assert.equal(usteerCoverageLabel({usteer_reason:reason}), expected);
            }
            assert.equal(usteerCoverageLabel({usteer:'managed'}), 'Listed locally');
            assert.equal(usteerCoverageLabel({usteer:'excluded'}), 'Excluded by SSID filter');
            assert.equal(usteerCoverageLabel({usteer:null}), 'Unknown');
            assert.equal(usteerCoverageLabel({}), 'Unknown');
        """
        subprocess.run(["node", "-"], input=script, text=True, check=True, capture_output=True)
