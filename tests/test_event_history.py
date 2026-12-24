import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import monitor


class EventHistoryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(monitor, "DB", str(Path(directory) / "monitor.sqlite3")))
        monitor.initialize()
        self.now = time.time()

    def sample(self, ssid, bssid="02:00:00:00:00:01", freq="2412", ft="1"):
        data = {"kind": "bss", "bss": "phy0-ap1", "bssid": bssid, "ssid": ssid, "freq": freq, "ft_enabled": ft}
        return self.parse("wifi-monitor-telemetry: " + json.dumps(data))

    def event(self, auth="ft"):
        return self.parse(f"hostapd: phy0-ap1: AP-STA-CONNECTED 02:00:00:00:00:05 auth_alg={auth}")

    def parse(self, msg):
        stamp = time.strftime("%b %d %H:%M:%S", time.gmtime(self.now))
        return monitor.parse_log(f"<14>{stamp} ap-test {msg}", "192.0.2.10", self.now,
                                 timezone=monitor.ZoneInfo("UTC"))

    def test_ssid_change_and_ifname_reuse_in_same_batch(self):
        monitor.store_received([
            self.sample("First"), self.event(),
            self.sample("Second", "02:00:00:00:00:02", "2437", "0"), self.event("open"),
        ])
        monitor.initialize()
        old, = monitor.find_logs({"ssid": ["First"], "limit": ["1"]}, True, {})
        self.assertEqual((old["ssid"], old["freq"], old["bssid"], old["ft_enabled"], old["auth"]),
                         ("First", 2412, "02:00:00:00:00:01", 1, "ft"))
        new, = monitor.find_logs({"ssid": ["Second"]}, True, {})
        self.assertEqual((new["freq"], new["ft_enabled"]), (2437, 0))
        by_ssid = {item["ssid"]: item for item in monitor.read_statistics(1, {})["ssids"]}
        self.assertEqual(by_ssid["First"]["ft"], 1)
        self.assertEqual(by_ssid["Second"]["ft"], 0)

    def test_missing_and_imported_metadata_remains_unknown(self):
        monitor.store_received([self.event(), self.sample("Later")])
        with monitor.database() as conn:
            monitor.append_logs(conn, [self.event()], monitor.INSERT_LOG)
        rows = monitor.find_logs({}, True, {})
        self.assertEqual([row["ssid"] for row in rows], [None, None])
        self.assertEqual(monitor.find_logs({"ssid": ["Later"]}, True, {}), [])
        self.assertEqual(monitor.read_statistics(1, {})["ssids"][0]["ssid"], "Unknown SSID")

    def test_bssid_change_on_same_interface_counts_as_switch(self):
        monitor.store_received([
            self.sample("First"), self.event(), self.sample("First", "02:00:00:00:00:02"), self.event("sae"),
        ])
        stats = monitor.read_statistics(1, {})
        self.assertEqual(stats["ssids"][0]["switches"], 1)
        self.assertEqual(stats["issues"][0]["non_ft"], 1)

    def test_ft_share_requires_switch_and_akm_from_same_association(self):
        first = "02:00:00:00:00:01"
        second = "02:00:00:00:00:02"
        third = "02:00:00:00:00:03"
        monitor.store_received([self.sample("Demo", first), self.event()])
        self.now += 10
        monitor.store_received([self.sample("Demo", second), self.event()])
        self.now += 10
        evidence = {"kind": "station_link", "bssid": second, "mac": "02:00:00:00:00:05", "generation": "HE",
                    "wpa": "2", "akm": "00-0f-ac-9", "connected_seconds": 10}
        monitor.store_received([
            self.parse("wifi-monitor-telemetry: " + json.dumps(evidence)),
            self.sample("Demo", third), self.event(),
        ])
        stats, = monitor.read_statistics(1)["ssids"]
        self.assertEqual((stats["ft"], stats["switches"], stats["classified"]), (3, 2, 2))
        self.assertEqual((stats["ft_sae"], stats["ft_psk"], stats["ft_akm_unknown"]), (1, 0, 1))

    def test_steering_reply_does_not_increase_switches(self):
        monitor.store_received([
            self.parse("hostapd: phy0-ap1: BSS-TM-RESP 02:00:00:00:00:05 status_code=0"),
            self.parse("hostapd: phy0-ap1: BSS-TM-RESP 02:00:00:00:00:05 status_code=7"),
            self.parse("usteer: signal_kick 02:00:00:00:00:05"),
        ])
        stats = monitor.read_statistics(1)
        self.assertEqual(stats["ssids"], [])
        self.assertEqual(stats["steering_observations"], {"manual_requests_sent": 0, "manual_targets_observed": 0,
                         "accepted_replies": 1, "rejected_replies": 1, "usteer_signal_or_load_kicks": 1})

    def test_requested_target_is_recorded_once_after_observed_association(self):
        source = "192.0.2.10#hostapd.phy0-ap1"
        target = "192.0.2.11#hostapd.phy0-ap1"
        bssid = "02:00:00:00:00:04"
        mac = "02:00:00:00:00:05"
        goal = json.dumps({"target": target, "target_bssid": bssid})
        snapshot = {"remote_info": {target: {"bssid": bssid}}, "get_clients": {mac: {source: {"connected": 1}}},
                    "station_result": {"id": "request", "sent": True}}
        worker = monitor.Deployments(True, 15)
        with monitor.database() as conn:
            conn.execute("""
                INSERT INTO station_queries (id, ap, iface, mac, created, steer, claimed)
                VALUES ('request', '192.0.2.10', 'phy0-ap1', ?, ?, ?, 1)
                """, (mac, self.now, goal))
            worker.exchange_station_query(conn, snapshot, self.now)
            snapshot["get_clients"][mac] = {target: {"connected": 1}}
            worker.exchange_station_query(conn, snapshot, self.now + 1)
            worker.exchange_station_query(conn, snapshot, self.now + 2)
        stats = monitor.read_statistics(1)
        self.assertEqual(stats["steering_observations"]["manual_requests_sent"], 1)
        self.assertEqual(stats["steering_observations"]["manual_targets_observed"], 1)
        self.assertEqual(stats["steering_observations"]["accepted_replies"], 0)

    def test_log_budget_recovers_and_preserves_control_data(self):
        with patch.object(monitor, "MAX_DB_MIB", 1), patch.object(monitor, "STORAGE", {
            "dropped": 0, "evicted_for_space": 0, "last_pressure": None, "last_error": None,
        }):
            with monitor.database() as conn:
                conn.execute("INSERT INTO observer (id, received, snapshot) VALUES (1, ?, ?)", (self.now, "{}"))
                conn.execute("INSERT INTO telemetry_deployments VALUES ('ap', 'job', 'queued', ?, '')", (self.now,))
            for i in range(120):
                monitor.store_received([self.parse(f"marker-{i} " + "x" * 1024)] * 10)
            latest, = monitor.find_logs({"limit": ["1"]}, False)
            self.assertTrue(latest["message"].startswith("marker-119"))
            self.assertEqual(monitor.STORAGE["dropped"], 0)
            self.assertGreater(monitor.STORAGE["evicted_for_space"], 0)
            with monitor.database() as conn:
                self.assertEqual(conn.execute("SELECT id FROM telemetry_deployments").fetchone()[0], "job")
                self.assertEqual(conn.execute("SELECT snapshot FROM observer").fetchone()[0], "{}")
                # SQLite's online backup includes data still in the WAL.
                backup = Path(monitor.DB).with_name("backup.sqlite3")
                import sqlite3
                with sqlite3.connect(backup) as copy:
                    conn.backup(copy)
            with patch.object(monitor, "DB", str(backup)):
                monitor.initialize()
                self.assertEqual(monitor.find_logs({"limit": ["1"]}, False)[0]["message"], latest["message"])

    def test_additive_migration_keeps_legacy_data(self):
        import sqlite3
        Path(monitor.DB).unlink()
        with sqlite3.connect(monitor.DB) as conn:
            conn.execute("""
                CREATE TABLE logs (id INTEGER PRIMARY KEY, at REAL, received REAL, ap TEXT, source TEXT,
                    service TEXT, priority TEXT, message TEXT, mac TEXT, bss TEXT, kind TEXT, auth TEXT, freq INTEGER)
            """)
            conn.execute("INSERT INTO logs VALUES (1, ?, ?, 'ap-test', 'observer', 'hostapd', '', 'legacy', "
                         "'02:00:00:00:00:05', 'phy0-ap1', 'connected', 'ft', 2412)", (self.now, self.now))
            conn.execute("INSERT INTO logs (id, at, received, ap, source, service, message, mac) "
                         "VALUES (2, ?, ?, 'ap-test', 'mtls:ap-test', 'usteer', 'legacy', '02:00:00:00:00:05')",
                         (self.now, self.now))
        monitor.initialize()
        monitor.store_received([self.sample("New name")])
        monitor.initialize()
        with monitor.database() as conn:
            self.assertIsNone(conn.execute("SELECT usteer_site FROM logs WHERE id = 2").fetchone()[0])
        legacy, = monitor.find_logs({}, True)
        self.assertEqual((legacy["message"], legacy["freq"], legacy["ssid"]), ("legacy", 2412, None))

    def test_concurrent_batches_respect_row_limit(self):
        from concurrent.futures import ThreadPoolExecutor

        with patch.object(monitor, "MAX_LOG_ROWS", 100), ThreadPoolExecutor(max_workers=4) as threads:
            def write_batch(index):
                monitor.store_received([self.parse(f"batch-{index}")] * 10)

            list(threads.map(write_batch, range(16)))
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0], 100)
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
