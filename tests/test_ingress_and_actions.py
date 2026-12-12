import os
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import deployments
import monitor


class IngressTests(unittest.TestCase):
    def test_relay_uses_only_unix_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "receiver.sock")
            with patch.dict(os.environ, {"SYSLOG_MODE": "auto", "OBSERVER_SYSLOG_PORT": "5514",
                                         "SYSLOG_ALLOWED_SOURCES": ""}), patch.object(monitor, "RELAY_SOCKET", path):
                with monitor.syslog_receiver() as receiver:
                    self.assertEqual(receiver.address_family, socket.AF_UNIX)
                    self.assertEqual(Path(path).stat().st_mode & 0o777, 0o660)
                self.assertFalse(Path(path).exists())

    def test_direct_mode_filters_remote_peers(self):
        with patch.dict(os.environ, {"SYSLOG_MODE": "direct", "SYSLOG_BIND": "127.0.0.1",
                                     "SYSLOG_ALLOWED_SOURCES": "192.0.2.0/24", "SYSLOG_PORT": "0"}):
            with monitor.syslog_receiver() as receiver:
                self.assertEqual(receiver.address_family, socket.AF_INET)
                self.assertEqual(receiver.server_address[0], "127.0.0.1")
                with socket.create_connection(receiver.server_address, timeout=1) as peer:
                    self.assertEqual(peer.recv(1), b"")

    def test_bad_configuration_does_not_open_a_listener(self):
        for config in ({"SYSLOG_MODE": "invalid"}, {"SYSLOG_MODE": "relay", "SYSLOG_ALLOWED_SOURCES": "192.0.2.1"}):
            with patch.dict(os.environ, config), self.assertRaises(ValueError):
                with monitor.syslog_receiver():
                    self.fail("Unexpected syslog listener")


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.mac = "02:1a:2b:00:00:05"
        self.source = "192.0.2.10#hostapd.phy0-ap1"
        self.target = "192.0.2.11#hostapd.phy0-ap1"
        self.target_bssid = "02:00:00:00:00:02"
        info = {
            self.source: {"ssid": "Demo", "bssid": "02:00:00:00:00:01"},
            self.target: {"ssid": "Demo", "bssid": self.target_bssid,
                          "rrm_nr": [self.target_bssid, "Demo", "02000000000200000000510107"]},
        }
        seen = {self.source: {"connected": 1}, self.target: {"connected": 0, "signal": -55, "seen_ms": 10}}
        self.snapshot = {"remote_info": info, "get_clients": {self.mac.upper(): seen}}
        self.now = time.time()

    def test_steering_target_eligibility(self):
        args = (self.snapshot, self.now, self.source, self.mac, self.target, self.now)
        self.assertIsNotNone(deployments.steer_payload(*args))
        self.assertIsNotNone(deployments.steer_payload(*args, {self.target_bssid}))
        self.assertIsNone(deployments.steer_payload(*args, {"02:00:00:00:00:03"}))
        self.snapshot["get_clients"][self.mac.upper()][self.target]["seen_ms"] = 90_000
        self.assertIsNone(deployments.steer_payload(*args))

    def test_ambiguous_source_blocks_steering_even_across_case_variants(self):
        self.snapshot["get_clients"][self.mac] = {self.target: {"connected": 1}}
        self.assertIsNone(deployments.steer_payload(self.snapshot, self.now, self.source,
                                                  self.mac, self.target, self.now))
