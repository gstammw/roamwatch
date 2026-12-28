import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LEGACY = "198.51.100.10-5514"
TLS = "127.0.0.1-15516"
MANAGEMENT = "192.0.2.10"
ADDRESSES = """1: lo: <LOOPBACK,UP>
    inet 127.0.0.1/8 scope host lo
2: br-lan: <BROADCAST,UP>
    inet 192.0.2.10/24 scope global br-lan
3: eth0: <BROADCAST,UP>
    inet 198.51.100.20/24 scope global eth0
"""


class TelemetryTransportTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tls = self.work / "tls"
        self.bin = self.work / "bin"
        self.bin.mkdir()
        self.captures = self.work / "captures"
        self.captures.mkdir()
        self.agent = self.work / "agent.sh"
        jshn = self.work / "jshn.sh"
        text = (ROOT / "ap-station-telemetry.sh").read_text()
        self.agent.write_text(text.replace("/etc/roamwatch-tls", str(self.tls))
                                  .replace("/usr/share/libubox/jshn.sh", str(jshn)))
        jshn.write_text(r"""json_init() { json=; }
json_add_string() { json="${json:+$json,}\"$1\":\"$2\""; }
json_dump() { printf '{%s}' "$json"; }
json_load() { return 1; }
""")
        self.addresses = self.work / "addresses"
        self.addresses.write_text(ADDRESSES)
        self.stub("ip", """case "$*" in
    '-4 addr show') cat "$FIXTURE_ADDRESSES" ;;
    '-4 route get 198.51.100.10') printf '%s\n' '198.51.100.10 dev eth0 src 198.51.100.20' ;;
    *) exit 1 ;;
esac
""")
        self.stub("uci", "printf '%s\n' fixture-ap\n")
        self.stub("ubus", """case "$*" in
    'list hostapd.*') printf '%s\n' hostapd.wlan0 ;;
    'call hostapd.wlan0 get_status') printf '%s\n' '{}' ;;
    *) exit 1 ;;
esac
""")
        self.stub("jsonfilter", """case "$2" in
    '@.bssid') printf '%s\n' 02:00:00:00:00:01 ;;
    '@.ssid') printf '%s\n' Fixture ;;
    '@.status') printf '%s\n' DISABLED ;;
esac
""")
        self.stub("iw", "exit 0\n")
        self.stub("nc", """if [ "$1:$2" = "$FIXTURE_BROKEN" ]; then exit 1; fi
cat > "$FIXTURE_CAPTURES/$1-$2"
""")
        stat = shlex.quote(shutil.which("stat"))
        # Map only the fixture owner's UID/GID to root, including non-root CI.
        self.stub("stat", f"""
if [ "$3" = "$FIXTURE_FOREIGN" ]; then exit 1; fi
case "$2" in
    '%u:%g:'*)
        if [ "$({stat} -c '%u:%g' "$3")" = "{os.geteuid()}:{os.getegid()}" ]; then
            exec {stat} -c "0:0:${{2#%u:%g:}}" "$3"
        fi
        ;;
esac
exec {stat} "$@"
""")

    def stub(self, name, script):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + script)
        path.chmod(0o755)

    def configure(self, selection, *, marker=True):
        self.tls.mkdir(mode=0o700, exist_ok=True)
        required = self.tls / "telemetry.required"
        if marker:
            required.touch(mode=0o600)
        else:
            required.unlink(missing_ok=True)
        mode = self.tls / "telemetry.mode"
        mode.write_text(selection)
        mode.chmod(0o600)
        return mode

    def run_agent(self, *options, broken="", foreign=""):
        for capture in self.captures.iterdir():
            capture.unlink()
        env = os.environ | {"PATH": f"{self.bin}:{os.environ['PATH']}", "TMPDIR": str(self.work),
                            "FIXTURE_ADDRESSES": str(self.addresses), "FIXTURE_CAPTURES": str(self.captures),
                            "FIXTURE_BROKEN": broken, "FIXTURE_FOREIGN": str(foreign)}
        return subprocess.run(["sh", self.agent, "198.51.100.10", "5514", "0", *options],
                              env=env, capture_output=True, timeout=9)

    def capture(self, path):
        raw = (self.captures / path).read_bytes()
        self.assertIn(b" fixture-ap wifi-monitor-telemetry: ", raw)
        return raw, json.loads(raw.partition(b"wifi-monitor-telemetry: ")[2])

    def assert_blocked(self, result):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b"Telemetry paused", result.stderr)
        self.assertEqual(list(self.captures.iterdir()), [])

    def test_legacy_and_inventory_without_enrollment(self):
        self.assertEqual(self.run_agent().returncode, 0)
        self.assertEqual(self.capture(LEGACY)[1]["ap_ip"], "198.51.100.20")
        result = self.run_agent("--inventory-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"sent 1 BSS mappings", result.stdout)
        self.assertNotIn("ap_ip", self.capture(LEGACY)[1])

    def test_system_inventory_uses_allowlisted_ubus_fields(self):
        # The existing one-shot stations mode exercises the real collector.
        self.stub("ubus", """case "$*" in
    'call system board') printf '%s\n' '{"model":"Fixture AP","secret":"private"}' ;;
    'call system info') printf '%s\n' '{"uptime":1234,"secret":"private"}' ;;
    'list hostapd.*') printf '%s\n' hostapd.wlan0 ;;
    'call hostapd.wlan0 get_status') printf '%s\n' '{}' ;;
    *) exit 1 ;;
esac
""")
        self.stub("jsonfilter", """cat >/dev/null
case "$2" in
    '@.hostname') printf '%s\n' fixture-device ;;
    '@.model') printf '%s\n' 'Fixture AP' ;;
    '@.release.version') printf '%s\n' '25.12.6' ;;
    '@.uptime') printf '%s\n' 1234 ;;
    '@.bssid') printf '%s\n' 02:00:00:00:00:01 ;;
    '@.ssid') printf '%s\n' Fixture ;;
    '@.status') printf '%s\n' DISABLED ;;
esac
""")
        with (self.work / "jshn.sh").open("a") as helper:
            helper.write(r'''json_add_int() { json="${json:+$json,}\"$1\":$2"; }
''')
        self.configure(f"secure_required {MANAGEMENT}\n")
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        frames = [json.loads(line.partition(b"wifi-monitor-telemetry: ")[2])
                  for line in (self.captures / TLS).read_bytes().splitlines()]
        inventory, = [frame for frame in frames if frame["kind"] == "system_inventory"]
        self.assertEqual((inventory["ap_ip"], inventory["model"], inventory["release"], inventory["uptime"]),
                         (MANAGEMENT, "Fixture AP", "25.12.6", 1234))
        self.assertEqual((inventory["version"], inventory["period"]), (1, 300))
        self.assertEqual(inventory["system_hostname"], "fixture-device")
        self.assertNotIn("private", json.dumps(inventory))

    def test_shadow_reuses_bytes_and_explicit_management_address(self):
        self.configure(f"shadow {MANAGEMENT}\n")
        result = self.run_agent()
        self.assertEqual(result.returncode, 0, result.stderr)
        legacy, sample = self.capture(LEGACY)
        self.assertEqual(legacy, self.capture(TLS)[0])
        self.assertEqual(sample["ap_ip"], MANAGEMENT)
        self.assertEqual(self.run_agent(broken="127.0.0.1:15516").returncode, 0)
        self.assertEqual({p.name for p in self.captures.iterdir()}, {LEGACY})

    def test_secure_required_inventory_and_transport_failure(self):
        self.configure(f"secure_required {MANAGEMENT}\n")
        for options in ((), ("--inventory-only",)):
            self.assertEqual(self.run_agent(*options).returncode, 0)
            self.assertEqual({p.name for p in self.captures.iterdir()}, {TLS})
            self.assertEqual(self.capture(TLS)[1]["ap_ip"], MANAGEMENT)
            self.assertEqual(self.run_agent(*options, broken="127.0.0.1:15516").returncode, 1)
            self.assertEqual(list(self.captures.iterdir()), [])

    def test_missing_or_untrusted_policy_keeps_transport_closed(self):
        for selection in ("legacy", "shadow 192.0.2.010", "secure_required 127.0.0.1",
                          f"shadow {MANAGEMENT}\n", f"shadow {MANAGEMENT} "):
            with self.subTest(selection=selection):
                self.configure(selection + "\n")
                self.assert_blocked(self.run_agent())
        mode = self.configure(f"shadow {MANAGEMENT}\n", marker=False)
        self.assert_blocked(self.run_agent())
        self.configure(f"shadow {MANAGEMENT}\n")
        mode.write_text(f"shadow {MANAGEMENT}")
        self.assert_blocked(self.run_agent())
        self.configure(f"shadow {MANAGEMENT}\n")
        self.assert_blocked(self.run_agent(foreign=mode))
        mode.chmod(0o644)
        self.assert_blocked(self.run_agent())
        mode.unlink()
        self.assert_blocked(self.run_agent("--inventory-only"))
        other = self.work / "other"
        other.write_text(f"shadow {MANAGEMENT}\n")
        other.chmod(0o600)
        mode.symlink_to(other)
        self.assert_blocked(self.run_agent())

    def test_missing_or_duplicate_management_address_keeps_transport_closed(self):
        self.configure(f"shadow {MANAGEMENT}\n")
        self.addresses.write_text(ADDRESSES.replace(MANAGEMENT, "192.0.2.11"))
        self.assert_blocked(self.run_agent())
        self.addresses.write_text(ADDRESSES + f"    inet {MANAGEMENT}/24 scope global eth0\n")
        self.assert_blocked(self.run_agent())
        self.addresses.write_text(ADDRESSES.replace(f"{MANAGEMENT}/24 scope global", f"{MANAGEMENT}/24 scope host"))
        self.assert_blocked(self.run_agent())


if __name__ == "__main__":
    unittest.main()
