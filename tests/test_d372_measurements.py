"""Station query only. A cache entry cannot prove a better roaming destination."""
import json
import unittest
from unittest.mock import patch

from telemetry_worker import TelemetryWorker, station_actions, parse_station

IFACE = "phy1-ap0"
LOCAL = "hostapd." + IFACE
PEER = "192.0.2.12#" + LOCAL
MAC = "02:00:00:00:00:01"
HOST = {"assoc": True, "authorized": True, "rrm": [65, 0, 0, 0, 0]}


def row(node=LOCAL, age=0, rcpi=94, rsni=45):
    return dict(node=node, age=age, rcpi=rcpi, rsni=rsni)


def summary(rows, connected=10000, iface=IFACE, host=HOST):
    cache = dict(measurements=rows, connected=connected)
    return station_actions(host, cache, iface)["measurement_cache"]


class MeasurementTests(unittest.TestCase):
    def test_serving_examples_include_zero_age_and_unreliable_signal(self):
        for age, rcpi in [(0, 94), (350, 255)]:
            s = summary([row(age=age, rcpi=rcpi, rsni=0)])
            self.assertEqual(s, dict(state="present", serving=1, other_local=0, remote_hint=0,
                                     unknown=0, timing_uncertain=0, signal_uncertain=1, newest_ms=age))

    def test_no_inference_from_beacon_table_support(self):
        details = station_actions(HOST, {"measurements": []}, IFACE)
        self.assertEqual(details["rrm"], ["Link measurement", "Beacon table report"])
        self.assertEqual(details["measurement_cache"], {"state": "empty"})
        self.assertNotIn("measurement_age", details)

    def test_malformed_advertisement_is_unknown(self):
        for data in ([True], [-1], [256], [0, None], [], [0]*6, "1"):
            self.assertNotIn("rrm", station_actions(dict(HOST, rrm=data), {}, IFACE))

    def test_sources_and_age_are_independent(self):
        s = summary([row(), row("hostapd.phy0-ap1", 321), row(PEER, 20000),
                     row("2001:db8::1#hostapd.wlan0", None), row("unmapped", 0)])
        self.assertEqual(s, dict(state="present", serving=1, other_local=1, remote_hint=2,
                                 unknown=1, timing_uncertain=2, signal_uncertain=0, newest_ms=0))

    def test_malformed_node_never_becomes_a_known_peer(self):
        for node in ("hostapd.", "hostapd."+"w"*33, "x#"+LOCAL, "127.0.0.1#"+LOCAL,
                     "::#"+LOCAL, "ff02::1#"+LOCAL, PEER+"\n", [], {}, None, "192.0.2.1#"+PEER):
            self.assertEqual(summary([row(node)])["unknown"], 1)

    def test_timing_boundaries(self):
        for age, connected, expected in ((0, 2000, 1), (0, 2001, 0), (1, 2001, 1),
                                         (1, 2002, 0), (0, True, 1), (100, None, 1)):
            self.assertEqual(summary([row(age=age)], connected)["timing_uncertain"], expected)
        for age in (-1, 86400001, True, 1.0, "0", None):
            s = summary([row(age=age)])
            self.assertIsNone(s["newest_ms"])
            self.assertEqual(s["timing_uncertain"], 1)

    def test_signal_fields_flagged_once_per_entry(self):
        for rcpi, rsni in ((0, 0), (220, 10), (94, 255), (94, -1), (None, 42), (False, None)):
            self.assertEqual(summary([row(rcpi=rcpi, rsni=rsni)])["signal_uncertain"], 1)

    def test_do_not_guess_context_or_conflate_empty_with_missing(self):
        for iface in (None, 1, "", "a/b"):
            self.assertEqual(summary([row()], iface=iface), {"state":"unbound"})
        for value in (0, False, "1", 1.0, None):
            self.assertEqual(summary([row()], host={"assoc": value}), {"state":"unbound"})
        self.assertEqual(summary(None), {"state":"unavailable"})
        self.assertEqual(summary([]), {"state":"empty"})
        for rows in ([row(), row()], {}, ["x"], [{}]*513):
            self.assertEqual(summary(rows), {"state":"invalid"})

    def test_parse_legacy_both_paths_and_preserve_age(self):
        raw = json.dumps({"measurements":[row(age=4321)], "connected":10000})
        for prefix in ("", "STA\n"+MAC+"\nflags=[ASSOC]\n"):
            output = prefix + "UBUS\n" + json.dumps(HOST) + "\nUSTEER\n" + raw
            old = parse_station(output, MAC)
            new = parse_station(output, MAC, IFACE)
            self.assertEqual(old["measurement_age"], 4)
            self.assertEqual(old.pop("measurement_cache")["state"], "unbound")
            self.assertEqual(new.pop("measurement_cache")["serving"], 1)
            self.assertEqual(old, new)

    def test_single_existing_station_rpc_and_bounded_result(self):
        rows = [row("192.0.2.11#hostapd.bss"+str(i), 8123) for i in range(512)]
        host = dict(HOST, rrm=[255]*5, extended_capabilities=[0,0,8])
        cache = {"measurements":rows, "connected":50000, "bss-transition-management":True,
                 "bss-transition-response":{"age":4000,"status-code":0}}
        job = dict(id="a"*64, ap="192.0.2.10", iface=IFACE, mac=MAC)
        with patch("telemetry_worker.ssh_readiness", return_value="ready"), \
                patch("telemetry_worker.subprocess.run") as ssh, \
                patch.dict("os.environ", {"TELEMETRY_DEPLOY":"1","OBSERVER_ACTIONS":"station.read"}):
            ssh.return_value.returncode = 0
            ssh.return_value.stdout = "UBUS\n" + json.dumps(host) + "\nUSTEER\n" + json.dumps(cache)
            result = TelemetryWorker(None).read_station(job)
            ssh.assert_called_once()
            self.assertEqual(ssh.call_args.args[0][-1], "roamwatch-station "+IFACE+" "+MAC)
        self.assertEqual(result["details"]["measurement_cache"]["remote_hint"], 512)
        self.assertIn("btm_response", result["details"])
        self.assertLessEqual(len(json.dumps(result)), 2048)
        for private in (MAC, IFACE, "192.0.2.", "hostapd.bss"):
            self.assertNotIn(private, json.dumps(result))
