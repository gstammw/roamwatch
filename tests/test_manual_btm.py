"""Exercise the enrolled AP dispatcher with local shell fixtures and no WLAN."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "02:00:00:00:01:01"
TARGET = "02:00:00:00:01:02"
STATION = "02:00:00:00:02:01"
REPORT = TARGET.replace(":", "") + "00000000512407"


class ManualBtmTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.state = self.root / "btm"
        self.ledger = self.state / "state"
        self.trace = self.root / "trace"
        self.clock("100.01")
        dispatcher = (ROOT / "ap-roamwatch-ssh.sh").read_text()
        for ap_path, fixture in (
            ("/var/run/roamwatch-btm", self.state),
            ("/proc/uptime", self.root / "uptime"),
            ("/usr/sbin/roamwatch-event", self.root / "event"),
        ):
            dispatcher = dispatcher.replace(ap_path, str(fixture))
        self.dispatcher = self.root / "dispatch"
        self.dispatcher.write_text(dispatcher)
        self.program("ubus", """case "$*" in
    '-v -t 3 list hostapd.'*)
        printf "\\t\\"bss_transition_request\\": {\\"dialog_token\\": \\"%s\\"}\\n" "$POLICY"
        ;;
    'call hostapd.'*' get_status')
        printf '{"bssid":"%s"}\\n' "$ACTUAL_SOURCE"
        ;;
    'call hostapd.'*' get_clients')
        printf '{"station":{"authorized":%s,"assoc":true,"extended_capabilities":[0,0,%s]}}\\n' "$AUTHORIZED" "$CAP"
        ;;
    '-t 3 call hostapd.'*' bss_transition_request '*)
        printf 'ubus %s\\n' "$6" >> trace
        if [ -e gate ]; then
            while [ -e gate ]; do sleep 0.02; done
        fi
        if [ -n "$POST_RPC_CLOCK" ]; then printf '%s 0.00\\n' "$POST_RPC_CLOCK" > uptime; fi
        exit "$RPC_STATUS"
        ;;
    *) exit 99 ;;
esac
""")
        jsonfilter = self.root / "jsonfilter"
        jsonfilter.write_text(f"""#!{sys.executable}
import json, sys
data = json.load(sys.stdin)
expr = sys.argv[2]
if expr.startswith("@.clients"):
    value = data["station"]
elif expr == "@.extended_capabilities[2]":
    value = data["extended_capabilities"][2]
else:
    value = data[expr[2:]]
print(value if isinstance(value, str) else json.dumps(value))
""")
        jsonfilter.chmod(0o700)

    def program(self, name, script):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + script)
        path.chmod(0o700)

    def helper(self):
        self.program("event", """printf 'event %s\\n' "$*" >> trace
echo 'helper stdout'
echo 'helper stderr' >&2
exit "$HELPER_STATUS"
""")

    def clock(self, value):
        (self.root / "uptime").write_text(f"{value} 0.00\n")

    def environment(self, station=STATION, source=SOURCE, iface="wlan0", extra="", **options):
        return {
            "PATH": f"{self.root}{os.pathsep}{os.defpath}",
            "SSH_ORIGINAL_COMMAND": f"roamwatch-steer {iface} {station} {source} {TARGET} {REPORT}{extra}",
            "ACTUAL_SOURCE": source,
            "AUTHORIZED": "true",
            "CAP": "8",
            "HELPER_STATUS": "0",
            "POLICY": "Integer",
            "POST_RPC_CLOCK": "",
            "RPC_STATUS": "0",
            **options,
        }

    def dispatch(self, **options):
        return subprocess.run(
            ["sh", self.dispatcher], env=self.environment(**options), cwd=self.root,
            capture_output=True, text=True, timeout=5,
        )

    def events(self):
        if not self.trace.exists():
            return []
        return self.trace.read_text().splitlines()

    def assert_submission(self, stage, token, events):
        self.assertEqual(len(events), 3)
        recorded_attempt = events[0].split()
        self.assertRegex(recorded_attempt[-1], r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
        self.assertEqual(
            recorded_attempt[:-1],
            ["event", "manual", "attempt", "wlan0", STATION, SOURCE, TARGET, str(token), REPORT],
        )
        self.assertTrue(events[1].startswith("ubus "))
        self.assertEqual(json.loads(events[1][5:]), {
            "addr": STATION,
            "neighbors": [REPORT],
            "validity_period": 100,
            "abridged": False,
            "disassociation_imminent": False,
            "dialog_token": token,
        })
        self.assertEqual(events[2].split(), [*recorded_attempt[:2], stage, *recorded_attempt[3:]])
        return recorded_attempt[-1]

    def test_optional_evidence_and_cooldown(self):
        self.helper()
        result = self.dispatch(HELPER_STATUS="3", POST_RPC_CLOCK="107.99")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))
        first_id = self.assert_submission("accepted", 2, self.events())
        self.assertEqual(self.ledger.read_text(), f"{SOURCE} {STATION} 2 107\n")
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.ledger.stat().st_mode & 0o777, 0o600)
        self.clock("122.01")
        self.assertEqual(self.dispatch(iface="wlan1").returncode, 7)
        self.assertEqual(len(self.events()), 3)
        self.clock("123.00")
        self.assertEqual(self.dispatch(RPC_STATUS="3").returncode, 6)
        second_id = self.assert_submission("failed", 3, self.events()[3:])
        self.assertNotEqual(first_id, second_id)
        self.assertEqual(self.dispatch().returncode, 7)

    def test_tokens_are_scoped_and_wrap_without_the_optional_helper(self):
        self.state.mkdir(mode=0o700)
        self.ledger.write_text(f"{SOURCE} {STATION} 255 80\n")
        self.ledger.chmod(0o600)
        self.assertEqual(self.dispatch().returncode, 0)
        self.assertEqual(self.dispatch(source="02:00:00:00:01:03").returncode, 0)
        self.assertEqual(self.dispatch(station="02:00:00:00:02:03").returncode, 0)
        self.assertEqual(len(self.events()), 3)
        self.assertEqual([json.loads(event[5:])["dialog_token"] for event in self.events()], [2, 2, 2])

    def test_rejects_token_argument_unverified_station_and_unsupported_build(self):
        for arguments, expected in (
            ({"extra": " 4"}, 64),
            ({"ACTUAL_SOURCE": TARGET}, 3),
            ({"AUTHORIZED": "false"}, 4),
            ({"CAP": "256"}, 5),
            ({"POLICY": "Boolean"}, 8),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.dispatch(**arguments).returncode, expected)
        self.assertEqual(self.events(), [])

    def test_invalid_store_or_clock_fails_closed(self):
        self.state.mkdir(mode=0o700)
        valid = f"{SOURCE} {STATION} 2 80\n"
        for data in ("", valid.rstrip(), valid + valid, valid.replace("2 80", "0 80"),
                     valid.replace("2 80", "256 80"), valid.replace("80", "101"), "x" * 16385):
            with self.subTest(data=data[:120]):
                self.ledger.write_text(data)
                self.ledger.chmod(0o600)
                self.assertEqual(self.dispatch().returncode, 7)
                self.assertEqual(self.ledger.read_text(), data)
        self.ledger.unlink()
        outside = self.root / "outside"
        outside.write_text(valid)
        self.ledger.symlink_to(outside)
        self.assertEqual(self.dispatch().returncode, 7)
        self.ledger.unlink()
        self.clock("15.99")
        self.assertEqual(self.dispatch().returncode, 7)
        self.clock("invalid")
        self.assertEqual(self.dispatch().returncode, 7)
        self.assertEqual(self.events(), [])

    def test_full_store_only_evicts_expired_pairs(self):
        self.state.mkdir(mode=0o700)
        records = [f"{SOURCE} 02:00:00:00:03:{i:02x} 2 {99 if i else 98}\n" for i in range(256)]
        self.ledger.write_text("".join(records))
        self.ledger.chmod(0o600)
        self.assertEqual(self.dispatch().returncode, 7)
        self.assertEqual(self.events(), [])
        self.clock("114.00")
        self.assertEqual(self.dispatch().returncode, 0)
        self.assertEqual(self.ledger.read_text().splitlines(keepends=True),
                         [*records[1:], f"{SOURCE} {STATION} 2 114\n"])

    def test_concurrent_dispatch_and_uncertain_clock_after_submission(self):
        gate = self.root / "gate"
        gate.touch()
        with subprocess.Popen(["sh", self.dispatcher], cwd=self.root, env=self.environment(POST_RPC_CLOCK="bad"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as pending:
            try:
                deadline = time.monotonic() + 3
                while not self.events() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(self.events())
                self.assertEqual(self.dispatch().returncode, 7)
            finally:
                gate.unlink()
            _, stderr = pending.communicate(timeout=3)
            self.assertEqual(pending.returncode, 0)
            self.assertIn("token state could not be saved", stderr)
        self.clock("200.00")
        self.assertEqual(self.dispatch().returncode, 7)
        self.assertEqual(len(self.events()), 1)


if __name__ == "__main__":
    unittest.main()
