"""Synthetic, disposable roaming history and migration fixtures."""
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import ap_ingress
import monitor
import roam_events as history


CLIENT = "02:00:00:00:00:21"
AP_A = history.Endpoint("ap-a", "site-a", "ess-a", "02:00:00:00:00:01", "wlan0", "mtls")
AP_B = history.Endpoint("ap-b", "site-a", "ess-a", "02:00:00:00:00:02", "wlan0", "mtls")
AP_C = history.Endpoint("ap-c", "site-b", "ess-b", "02:00:00:00:00:03", "wlan0", "mtls")


class RoamEventsTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(directory)
        self.enterContext(patch.object(monitor, "DB", str(self.root / "fixture.sqlite3")))
        monitor.initialize()
        self.now = int(time.time()) * history.SECOND

    def event(self, seq, kind="associated", *, ap=AP_A, generation="g1", **changes):
        event = history.Event(ap, "ap-event", kind, CLIENT, self.now + seq * history.SECOND,
                              self.now + seq * history.SECOND, "boot-1", "stream-1", seq,
                              seq * history.SECOND, 1000, generation, authorized=True)
        return replace(event, **changes)

    def store(self, *events, samples=()):
        with monitor.database() as conn:
            conn.execute("BEGIN IMMEDIATE")
            history.store(conn, events, samples)

    def rows(self, sql, args=()):
        with monitor.database() as conn:
            return [tuple(row) for row in conn.execute(sql, args)]

    def test_duplicates_gaps_and_late_projection(self):
        start = self.event(1)
        self.store(start, replace(start, received_us=start.received_us + 1000))
        self.store(self.event(3, generation="g2"), replace(start, generation="tampered"))
        self.store(self.event(2, "disassociated", received_us=self.now + 4 * history.SECOND))
        self.assertEqual(self.rows("SELECT gaps, late_count, conflicts FROM roam_stream"), [(1, 1, 1)])
        self.assertEqual(self.rows("SELECT seq, coverage, late FROM roam_event ORDER BY seq"),
                         [(1, "sequenced", 0), (2, "conflict", 1), (3, "gapped", 0)])
        self.assertEqual(self.rows("SELECT generation, generation_quality, end_us "
                                   "FROM roam_association ORDER BY start_us"),
                         [("g1", "ap_confirmed", self.now + 2 * history.SECOND),
                          ("g2", "ap_confirmed", None)])
        with monitor.database() as conn:
            conn.execute("DELETE FROM roam_event WHERE seq = 2")
        self.store(self.event(2, "disassociated"))
        self.assertEqual(self.rows("SELECT seq FROM roam_event ORDER BY seq"), [(1,), (3,)])

    def test_late_leave_and_reboot_keep_other_generations(self):
        self.store(self.event(1), self.event(1, ap=AP_B, generation="b1", monotonic_us=20,
                                             sent_us=self.now + 2 * history.SECOND))
        self.store(self.event(1, boot="boot-2"))
        self.store(self.event(2, "disassociated", received_us=self.now + 4 * history.SECOND))
        rows = self.rows("SELECT ap, boot, end_us, connection_id FROM roam_association ORDER BY ap, boot")
        self.assertEqual([row[:3] for row in rows], [
            ("ap-a", "boot-1", self.now + 2 * history.SECOND), ("ap-a", "boot-2", None), ("ap-b", "boot-1", None),
        ])
        self.assertEqual(len({row[3] for row in rows}), 3)

    def test_identity_gaps_and_ambiguous_mlo(self):
        self.store(self.event(1, mlo=True), self.event(2, mlo=True, link=0, generation="g2"),
                   self.event(3, mlo=True, link=1, generation="g3"), self.event(1, ap=AP_C),
                   self.event(4, client="02:00:00:00:00:22", generation="g4"),
                   self.event(5, ap=replace(AP_A, bssid=None), generation="g5"))
        associations = set(self.rows("SELECT generation, link, site, ess, client FROM roam_association"))
        self.assertEqual(associations, {
            ("g2", 0, "site-a", "ess-a", CLIENT), ("g3", 1, "site-a", "ess-a", CLIENT),
            ("g1", None, "site-b", "ess-b", CLIENT), ("g4", None, "site-a", "ess-a", "02:00:00:00:00:22"),
        })
        self.assertEqual(self.rows("SELECT count(*) FROM roam_event WHERE scope IS NULL"), [(2,)])

    def test_too_late_and_backward_monotonic_time(self):
        self.store(self.event(1), self.event(3, "disassociated", monotonic_us=0),
                   self.event(2, "disassociated", received_us=self.now + 500 * history.SECOND))
        self.assertEqual(self.rows("SELECT seq, coverage, eligible FROM roam_event ORDER BY seq"),
                         [(1, "sequenced", 1), (2, "conflict", 0), (3, "conflict", 0)])
        self.assertEqual(self.rows("SELECT end_us FROM roam_association"), [(None,)])

    def test_sample_dedup_and_rollups_survive_raw_eviction(self):
        sample = history.Sample(AP_A, CLIENT, self.now, self.now, -60)
        with patch.object(history, "SAMPLE_LIMIT", 2):
            self.store(samples=[sample, replace(sample, signal=-66),
                                replace(sample, sent_us=self.now + history.SECOND, signal=-50),
                                replace(sample, sent_us=self.now + 2 * history.SECOND, signal=-70)])
        self.assertEqual(self.rows("SELECT count(*) FROM roam_sample"), [(2,)])
        self.store(samples=[sample])
        self.assertEqual(self.rows("SELECT sum(count), sum(signal_sum), min(signal_min), max(signal_max) "
                                   "FROM roam_rollup"), [(3, -180, -70, -50)])

    def test_online_backup_reopens_old_database_and_repeats_migration(self):
        old = str(self.root / "old.sqlite3")
        with sqlite3.connect(old) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""CREATE TABLE logs (id INTEGER PRIMARY KEY, at REAL, received REAL,
                         ap TEXT, source TEXT, service TEXT, priority TEXT, message TEXT, mac TEXT,
                         bss TEXT, kind TEXT, auth TEXT, freq INTEGER)""")
            conn.execute("""INSERT INTO logs VALUES
                         (1, 1, 1, 'fixture-a', 'observer', 'hostapd', '', 'legacy', ?, 'wlan0', 'connected', 'ft', 2412)""",
                         (CLIENT,))
            conn.commit()
            backup = str(self.root / "restored.sqlite3")
            with sqlite3.connect(backup) as copy:
                conn.backup(copy)
        with patch.object(monitor, "DB", backup):
            monitor.initialize()
            self.store(self.event(1))
            monitor.initialize()
            self.assertEqual(self.rows("PRAGMA journal_mode"), [("wal",)])
            self.assertEqual(self.rows("PRAGMA integrity_check"), [("ok",)])
            self.assertEqual(self.rows("SELECT message, freq, bssid FROM logs"), [("legacy", 2412, None)])
            self.assertEqual(self.rows("SELECT generation FROM roam_association"), [("g1",)])

    def test_authenticated_ingress_binds_inventory_and_rejects_plain_envelope(self):
        file = self.root / "aps.json"
        fp = "d" * 64
        ap = dict(hostname="fixture-a", ip="192.0.2.10", site=AP_A.site,
                  radios={"wlan0": dict(bssid=AP_A.bssid, ssid="Synthetic", ess=AP_A.ess)},
                  policies=dict(syslog="legacy", telemetry="secure_required"), pins=[{"sha256": fp}])
        file.write_text(json.dumps({"version": 1, "aps": {AP_A.ap: ap}}))
        registry = ap_ingress.Registry(file)
        peer = ap_ingress.Peer(AP_A.ap, fp, 0, time.time() + 60)
        stamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
        prefix = f"<30>{stamp} fixture-a wifi-monitor-telemetry: "
        envelope = dict(version=1, kind="roam_event", event_type="associated",
                        bssid=AP_A.bssid, mac=CLIENT, boot_id="boot-1", stream_id="stream-1",
                        seq=1, sent_us=self.now, monotonic_us=123, generation="g1")
        frame = (prefix + json.dumps(envelope)).encode()
        monitor.consume_frames([frame], ap["ip"], registry, None)
        monitor.consume_frames([frame], ap["ip"], None, None)
        self.assertEqual(self.rows("SELECT count(*) FROM roam_event"), [(0,)])
        wrong = (prefix + json.dumps(dict(envelope, ess="foreign"))).encode()
        invalid = (prefix + json.dumps(dict(envelope, seq=True))).encode()
        monitor.consume_frames([frame, wrong, invalid], "mtls:" + AP_A.ap, registry, peer)
        self.assertEqual(self.rows("SELECT ap, site, ess, trust FROM roam_event"), [(AP_A.ap, AP_A.site, AP_A.ess, "mtls")])

    def test_legacy_generation_requires_bssid_and_keeps_source_quality(self):
        stamp = time.strftime("%b %d %H:%M:%S", time.gmtime(self.now / history.SECOND))
        prefix = f"<30>{stamp} fixture-a "
        bss = json.dumps(dict(kind="bss", bss="wlan0", bssid=AP_A.bssid, ssid="Synthetic"))
        log = f"{prefix}hostapd: wlan0: AP-STA-CONNECTED {CLIENT}"
        rows = [monitor.parse_log(line, "192.0.2.10", self.now / history.SECOND,
                                  timezone=monitor.ZoneInfo("UTC"))
                for line in (log, prefix + "wifi-monitor-telemetry: " + bss, log)]
        monitor.store_received(rows)
        self.assertEqual(self.rows("SELECT bssid, trust, coverage FROM roam_event ORDER BY id"),
                         [(None, "unverified", "unknown"), (AP_A.bssid, "unverified", "unknown")])
        self.assertEqual(self.rows("SELECT generation_quality, ess FROM roam_association"),
                         [("server_inferred", None)])
        self.assertEqual(len(monitor.find_logs({}, True)), 2)

    def test_pressure_prefers_analytics_and_preserves_control_data(self):
        health = {"dropped": 0, "evicted_for_space": 0, "last_pressure": None, "last_error": None}
        with patch.object(monitor, "STORAGE", health), patch.object(monitor, "MAX_DB_MIB", 1):
            with monitor.database() as conn:
                conn.execute("INSERT INTO observer (id, received, snapshot) VALUES (1, 0, '{}')")
            for batch in range(45):
                stamp = self.now + batch * 8 * history.SECOND
                samples = [history.Sample(AP_A, f"02:00:00:00:01:{index:02x}", stamp, stamp, -60)
                           for index in range(100)]
                self.assertTrue(monitor.write_received(lambda conn: history.store(conn, [], samples),
                                                       len(samples), analytics=True))
        self.assertGreater(health["evicted_for_space"], 0)
        self.assertLess(self.rows("SELECT count(*) FROM roam_sample")[0][0], 4500)
        self.assertEqual(self.rows("SELECT snapshot FROM observer"), [("{}",)])
        self.assertEqual(self.rows("PRAGMA integrity_check"), [("ok",)])

    def test_transport_upgrade_keeps_independent_evidence(self):
        unverified = replace(AP_A, trust="inventory")
        connect = replace(self.event(1), source="syslog", boot=None, stream=None, seq=None,
                          monotonic_us=None, generation=None)
        sample = history.Sample(AP_A, CLIENT, self.now, self.now, -60)
        self.store(replace(connect, endpoint=unverified), connect,
                   samples=[replace(sample, endpoint=unverified, signal=-90), sample])
        self.assertEqual(self.rows("SELECT trust, signal FROM roam_sample ORDER BY trust"),
                         [("inventory", -90), ("mtls", -60)])
        self.assertEqual(self.rows("SELECT trust, count FROM roam_rollup ORDER BY trust"),
                         [("inventory", 1), ("mtls", 1)])
        self.assertEqual(self.rows("SELECT count(DISTINCT scope) FROM roam_association"), [(2,)])
        self.assertEqual(self.rows("SELECT count(DISTINCT digest) FROM roam_event"), [(2,)])

    def test_reader_can_hold_snapshot_during_writes(self):
        with monitor.database() as reader:
            reader.execute("BEGIN")
            self.assertEqual(reader.execute("SELECT count(*) FROM roam_event").fetchone()[0], 0)
            self.store(self.event(1))
            self.assertEqual(reader.execute("SELECT count(*) FROM roam_event").fetchone()[0], 0)
            self.assertGreater(Path(monitor.DB + "-wal").stat().st_size, 0)
        self.assertEqual(self.rows("SELECT count(*) FROM roam_event"), [(1,)])
