"""Preserve unknown and contradictory 802.11v evidence from the two station sources."""
import json
import unittest

from telemetry_worker import parse_station, station_actions


class CapabilityTests(unittest.TestCase):
    def details(self, caps, flag, assoc=True):
        return station_actions({"assoc": assoc, "extended_capabilities": caps},
                               {"bss-transition-management": flag})

    def test_short_arrays_keep_support_unknown_even_with_cache(self):
        for short in ([], [8], [8, 8]):
            for flag in (True, False, None):
                item = self.details(short, flag)
                self.assertNotIn("btm", item)
                self.assertEqual(item["btm_capability"],
                                 dict(hostapd="short", usteer=flag, comparison="unknown"))

    def test_only_a_valid_octet_array_can_supply_support(self):
        for bad in (None, {}, "000008", [0, 0, True], [0, 0, 8.0], [0, 0, 264],
                    [-1, 0, 8], [0, 0, 8, None], [0] * 256):
            item = self.details(bad, False)
            self.assertNotIn("btm", item)
            self.assertEqual(item["btm_capability"]["hostapd"], "invalid")
            self.assertEqual(item["btm_capability"]["comparison"], "unknown")

    def test_exhaustive_octet_agreement_and_disagreement(self):
        for value in range(256):
            for flag in (True, False, 0, 1):
                item = self.details([8, 8, value, 8], flag)
                advertised = bool(value & 8)
                self.assertIs(item["btm"], advertised)
                self.assertEqual(item["btm_capability"], dict(
                    hostapd="advertised" if advertised else "not_advertised",
                    usteer=bool(flag), comparison="agree" if advertised == flag else "different"))

    def test_missing_or_unusable_usteer_flag_is_not_negative(self):
        for flag in (None, "0", "true", 1.0, -1, 2, {}, []):
            value = self.details([0, 0, 8], flag)["btm_capability"]
            self.assertEqual(value, dict(hostapd="advertised", usteer=None, comparison="unknown"))

    def test_no_association_no_legacy_decision(self):
        for assoc in (False, 0, None, "1", 1.0):
            item = self.details([0, 0, 8], True, assoc)
            self.assertNotIn("btm", item)
            self.assertEqual(item["btm_capability"]["hostapd"], "not_associated")

    def test_both_parsers_preserve_cache_without_backfilling_missing_advertisement(self):
        mac = "02:00:00:00:00:02"
        raw = json.dumps({"connected": 4000, "bss-transition-management": True,
                          "bss-transition-response": {"age": 20, "status-code": 0}})
        for prefix in ("", "STA\n" + mac + "\nflags=[ASSOC]\n"):
            station = parse_station(prefix + 'UBUS\n{"assoc":true}\nUSTEER\n' + raw, mac)
            self.assertNotIn("btm", station)
            self.assertEqual(station["btm_cache"]["state"], "compatible")
            self.assertEqual(station["btm_capability"],
                             dict(hostapd="missing", usteer=True, comparison="unknown"))
            self.assertLess(len(json.dumps({"details":station, "id":"a"*64})), 2048)
