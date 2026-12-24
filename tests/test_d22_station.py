"""Station queries report cached usteer BTM status with its timing limitations."""
from pathlib import Path
import shutil
import subprocess
import unittest

from telemetry_worker import parse_station, station_actions


MAC = "02:00:00:00:00:01"
HOSTAPD = '{"assoc":true,"mfp":true,"he":true,"extended_capabilities":[0,0,8]}'


class StationBtmCacheTests(unittest.TestCase):
    def test_only_compatible_cache_has_legacy_response(self):
        for connected, expected in (
            (6001, "compatible"),
            (6000, "boundary"),
            (5000, "boundary"),
            (4000, "boundary"),
            (3999, "older"),
            (0, "timing_unknown"),
            (-10000, "timing_unknown"),
            ("10000", "timing_unknown"),
            (10000.0, "timing_unknown"),
            (True, "timing_unknown"),
            (None, "timing_unknown"),
        ):
            with self.subTest(connected=connected):
                result = station_actions(
                    {"assoc": 1, "extended_capabilities": [0, 0, 8]},
                    {"connected": connected, "bss-transition-response": {"age": 5000, "status-code": 0}},
                )
                self.assertIs(result["btm"], True)
                self.assertEqual(result["btm_cache"], {"state": expected, "age_ms": 5000, "code": 0})
                if expected == "compatible":
                    self.assertEqual(result["btm_response"], {"age": 5, "code": 0})
                else:
                    self.assertNotIn("btm_response", result)

    def test_missing_ambiguous_malformed_and_expired_cache(self):
        for response, expected in (
            (None, "unknown"),
            ([], "unknown"),
            ({"status-code": 0}, "unknown"),
            ({"age": 2}, "unknown"),
            ({"age": 0, "status-code": 0}, "unknown"),
            ({"age": -1, "status-code": 0}, "unknown"),
            ({"age": "2", "status-code": 0}, "unknown"),
            ({"age": 2.0, "status-code": 0}, "unknown"),
            ({"age": True, "status-code": 0}, "unknown"),
            ({"age": 2, "status-code": False}, "unknown"),
            ({"age": 2, "status-code": -1}, "unknown"),
            ({"age": 2, "status-code": 256}, "unknown"),
            ({"age": 86_400_001, "status-code": 0}, "expired"),
        ):
            with self.subTest(response=response):
                result = station_actions(
                    {"assoc": 1, "extended_capabilities": [0, 0, 0]},
                    {"connected": 86_500_000, "bss-transition-response": response},
                )
                self.assertIs(result["btm"], False)
                self.assertEqual(result["btm_cache"], {"state": expected})
                self.assertNotIn("btm_response", result)

    def test_timing_limits_and_capability_are_independent(self):
        for age, code in ((1, 0), (86_400_000, 255)):
            with self.subTest(age=age, code=code):
                result = station_actions(
                    {"assoc": 1, "extended_capabilities": [0, 0, 0]},
                    {"connected": age + 1001, "bss-transition-response": {"age": age, "status-code": code}},
                )
                self.assertIs(result["btm"], False)
                self.assertEqual(result["btm_cache"], {"state": "compatible", "age_ms": age, "code": code})
                self.assertEqual(result["btm_response"], {"age": age // 1000, "code": code})

    def test_parse_station_command_with_response_retained_across_reassociation(self):
        output = f"""STA
{MAC}
flags=[AUTH][ASSOC][AUTHORIZED][MFP][HE]

UBUS
{HOSTAPD}

USTEER
{{"signal":-51,"created":88432,"connected":2000,"snr-kick":{{"seen-below":0}},
"bss-transition-response":{{"status-code":0,"age":12233}},"measurements":[{{"age":4200}}]}}
"""
        result = parse_station(output, MAC)
        self.assertEqual(result["source"], "Hostapd station details")
        self.assertIs(result["btm"], True)
        self.assertIs(result["pmf"], True)
        self.assertEqual(result["measurement_age"], 4)
        self.assertEqual(result["btm_cache"], {"state": "older", "age_ms": 12233, "code": 0})
        self.assertNotIn("btm_response", result)

    def test_parse_ubus_only_with_missing_or_malformed_usteer(self):
        for suffix in ("", "\nUSTEER\n", "\nUSTEER\n{bad JSON"):
            with self.subTest(suffix=suffix):
                result = parse_station(f"\nUBUS\n{HOSTAPD}" + suffix, MAC)
                self.assertEqual(result["source"], "Hostapd ubus (limited details)")
                self.assertIs(result["btm"], True)
                self.assertEqual(result["btm_cache"], {"state": "unknown"})
                self.assertNotIn("btm_response", result)


@unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
class StationBtmCacheDashboardTests(unittest.TestCase):
    def test_cache_labels_and_legacy_observers(self):
        html = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
        label = html[html.index("function stationBtmCacheLabel("):html.index("async function submitStationJob(")]
        script = label + r"""
            const assert = require('node:assert/strict');
            const legacy = {btm_response:{code:0, age:5}};
            assert.match(stationBtmCacheLabel(legacy), /Status code 0.*Cache timing unavailable/);
            assert.match(stationBtmCacheLabel({}), /No usable cached response/);
            for (const [state, expected] of Object.entries({
                timing_unknown: /Association timing unavailable/,
                boundary: /Within 1 s of the reported association start/,
                older: /Older than the reported association/,
                compatible: /Fits the reported association timing/
            })) {
                const text = stationBtmCacheLabel({btm_cache:{state, age_ms:5234, code:0}});
                assert.match(text, /Status code 0.*5\.234 s before query/);
                assert.match(text, expected);
                assert.doesNotMatch(text, /accepted/i);
            }
            assert.match(stationBtmCacheLabel({btm_cache:{state:'expired'}}), /over 24 hours old/);
            assert.match(stationBtmCacheLabel({...legacy, btm_cache:{state:'unknown'}}), /No usable cached response/);
        """
        subprocess.run(["node", "-"], input=script, text=True, check=True, capture_output=True)
