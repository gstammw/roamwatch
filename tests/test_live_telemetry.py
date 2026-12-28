import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import monitor
from clients import StationMetrics
from deployments import Deployments
from wifi import normalize_policy, reported_ssid, signed_signal


AP_IP = "192.0.2.2"
BSSID = "02:00:00:00:00:01"
CLIENT = "02:00:00:00:00:05"
NODE = AP_IP + "#hostapd.phy0-ap1"


class LiveTelemetryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(monitor, "DB", str(Path(directory) / "monitor.sqlite3")))
        self.enterContext(patch.object(monitor, "METRICS", StationMetrics()))
        monitor.initialize()
        self.now = int(time.time())

    def report(self, kind, **fields):
        body = json.dumps({"kind": kind, "bssid": BSSID, **fields})
        stamp = time.strftime("%b %d %H:%M:%S", time.gmtime(self.now))
        return monitor.parse_log(f"<14>{stamp} ap-fixture wifi-monitor-telemetry: {body}",
                                 AP_IP, self.now, timezone=monitor.ZoneInfo("UTC"))

    def bss(self, **fields):
        return self.report("bss", **({"bss": "phy0-ap1", "ssid": "Example IoT", "freq": "5745",
                                      "state": "ENABLED", "ap_ip": AP_IP} | fields))

    def observer(self, *, received=None, seen=1000):
        data = {"remote_info": {NODE: {"bssid": BSSID, "freq": 5745, "ssid": "Example IoT", "noise": 0}},
                "get_clients": {CLIENT: {NODE: {"connected": 1, "signal": 2**32 - 60, "seen_ms": seen}}}}
        stamp = self.now if received is None else received
        return monitor.observer_state(data, stamp, {AP_IP: "AP-Fixture"}, {}, age=self.now - stamp)

    def test_direct_association_visible_without_usteer(self):
        monitor.store_received([
            self.bss(), self.report("station", mac=CLIENT, signal=-65),
            self.report("associations", version=1, members=[CLIENT]),
        ])
        live = monitor.live_associations(None, {})
        client, = live["clients"]
        self.assertEqual((client["source"], client["ssid"], client["signal"], client["freq"]),
                         ("hostapd", "Example IoT", -65, 5745))
        self.assertIsNone(client["observer_node"])
        self.assertEqual(live["unique_clients"], 1)

    def test_legacy_observer_merge_and_empty_authoritative_list(self):
        monitor.store_received([self.bss()])
        observer = self.observer()
        client, = monitor.live_associations(observer, {})["clients"]
        self.assertEqual((client["source"], client["signal"]), ("usteer", -60))
        monitor.store_received([self.report("associations", version=1, members=[CLIENT.upper()])])
        client, = monitor.live_associations(observer, {})["clients"]
        self.assertEqual((client["source"], client["observer_node"], client["signal"]), ("hostapd", NODE, -60))
        self.now += 1
        monitor.store_received([self.report("associations", version=1, members=["invalid"])])
        self.assertEqual(monitor.live_associations(observer, {})["unique_clients"], 1)
        monitor.store_received([self.report("associations", version=1, members=[])])
        self.assertEqual(monitor.live_associations(observer, {})["clients"], [])

    def test_stale_signal_and_observer_are_distinct(self):
        observer = self.observer(seen=(monitor.STALE_SECONDS + 1) * 1000)
        client, = monitor.live_associations(observer, {})["clients"]
        self.assertIsNone(client["signal"])
        self.assertIsNone(client["noise"])
        monitor.store_received([self.bss(), self.report("associations", version=1, members=[CLIENT])])
        stale = monitor.live_associations(self.observer(received=self.now - monitor.STALE_SECONDS - 1), {})
        client, = stale["clients"]
        self.assertEqual(client["source"], "hostapd")
        self.assertIsNone(stale["observer_received"])

    def test_excluded_ssid_remains_in_topology_and_private_options_are_discarded(self):
        monitor.store_received([
            self.bss(), self.report("usteer_policy", version=1, period=60, ap_ip=AP_IP,
                                    config={"ssid_list": ["Example"], "min_snr": 0, "roam_scan_snr": 0,
                                            "roam_trigger_snr": 0, "load_kick_enabled": False,
                                            "node_up_script": "private-value"}, managed_bssids=[]),
        ])
        topology = monitor.read_overview({}, False, None, None, Deployments(False, 15),
                                         include_clients=False, include_topology=True)
        ap, = topology["access_points"]
        radio, = ap["radios"]
        self.assertEqual((radio["ssid"], radio["usteer"]), ("Example IoT", "excluded"))
        self.assertEqual(ap["usteer"]["kick_settings"], "non_enforcing")
        self.assertNotIn("private-value", json.dumps(topology))

    def test_system_inventory_without_radio_or_agent_report(self):
        monitor.store_received([self.report("system_inventory", version=1, period=300, ap_ip=AP_IP,
                                            release="25.12.6", revision="r-fixture",
                                            model="Fixture AP", system_hostname="fixture-device", target="mediatek/filogic",
                                            uptime=1234, secret="not-stored")])
        with monitor.database() as conn:
            data = monitor.access_point_inventory(conn, [], [], {}, {}, Deployments(False, 15), {})
        ap, = monitor.wireless_topology(data, None)
        self.assertEqual(ap["ips"], [AP_IP])
        self.assertEqual(ap["system_inventory"]["release"], "25.12.6")
        self.assertEqual(ap["system_inventory"]["trust"], "unverified")
        self.assertTrue(ap["system_inventory"]["fresh"])
        self.assertNotIn("not-stored", json.dumps(ap))
        monitor.initialize()
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM ap_system_inventory").fetchone()[0], 1)

    def test_system_inventory_old_and_invalid_reports(self):
        report = lambda **fields: self.report("system_inventory", **(
            dict(version=1, period=300, ap_ip=AP_IP, release="new", model="Fixture AP") | fields))
        monitor.store_received([report()])
        self.now -= 1
        monitor.store_received([report(release="old")])
        self.now += 2
        monitor.store_received([report(version=True), report(period=0), report(ap_ip="bad"), report(ap_ip=True), report(ap_ip=123)])
        with patch.object(monitor.time, "time", return_value=self.now + 901):
            with monitor.database() as conn:
                ap, = monitor.access_point_inventory(conn, [], [], {}, {}, Deployments(False, 15), {})
        self.assertEqual(ap["system_inventory"]["release"], "new")
        self.assertFalse(ap["system_inventory"]["fresh"])

    def test_inventory_identity_mismatch_and_ambiguous_group(self):
        monitor.store_received([self.report("system_inventory", version=1, period=300, ap_ip=AP_IP,
                                            model="Fixture AP")])
        row = self.report("agent", ip=AP_IP, version="a" * 64, period="8")
        monitor.store_received([(*row[:2], "different-ap", *row[3:])])
        with monitor.database() as conn:
            ap, = monitor.access_point_inventory(conn, [], [], {}, {}, Deployments(False, 15), {})
        self.assertNotIn("system_inventory", ap)
        first = dict(name="Fixture", log_ap="same", ip=AP_IP, system_inventory={"release": "25.12.6"})
        second = dict(name="Fixture", log_ap="same", ip="192.0.2.3")
        group, = monitor.wireless_topology([first, second], None)
        self.assertNotIn("system_inventory", group)

    def test_reject_invalid_signal_and_neighbor_name(self):
        self.assertEqual(signed_signal(2**32 - 95), -95)
        self.assertIsNone(signed_signal(0))
        self.assertIsNone(signed_signal(True))
        report = {"ssid": "", "rrm_nr": [BSSID, "Example", "02000000000100000000510107"]}
        self.assertEqual(reported_ssid(report, BSSID), ("Example", "neighbor_report"))
        self.assertEqual(reported_ssid(report, "02:00:00:00:00:99"), (None, None))
        self.assertEqual(normalize_policy({"version": 1, "period": 60,
                                          "config": {"band_steering_min_snr": 2**32 - 60}})["config"],
                         {"band_steering_min_snr": -60})
