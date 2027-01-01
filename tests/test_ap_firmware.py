"""Regression cases for the standalone native OpenWrt firmware check."""

import importlib.util
import ipaddress
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check-ap-firmware.py"
SPEC = importlib.util.spec_from_file_location("check_ap_firmware", SCRIPT)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

FROM_REVISION = "r12345-a123456789"
TO_REVISION = "r12346-b123456789"
TOOL = "owut - OpenWrt Upgrade Tool 2026.11.26~66b7fee4-r1 (/usr/bin/owut)"
SAFE = "It is safe to proceed with an upgrade"
UNCHANGED = "There are no changes, upgrade not necessary"


def native_output(source="25.12.6", target="25.12.7", source_revision=FROM_REVISION,
                  target_revision=TO_REVISION, verdict=SAFE):
    return (
        f"OpenWrt {source} {FROM_REVISION}\n{TOOL}\n"
        "Target         ramips/mt7621\n"
        f"Version-from   {source} {source_revision} (kernel 6.12.66)\n"
        f"Version-to     {target} {target_revision} (kernel 6.12.67)\n"
        f"\n{verdict}\n"
    )


class StableFirmwareCheckTests(unittest.TestCase):
    def test_selects_exact_newer_stable_patch(self):
        for source, target in (("25.12.6", "25.12.7"), ("25.12.9", "25.12.10")):
            with self.subTest(source=source, target=target):
                result = probe.classify_check(0, native_output(source, target), "")
                self.assertEqual(result["status"], "update_available")
                self.assertEqual(result["installed_version"], source)
                self.assertEqual(result["target_version"], target)
                self.assertEqual(result["target_revision"], TO_REVISION)

    def test_current_patch_even_when_packages_have_updates(self):
        for verdict in (SAFE, UNCHANGED):
            with self.subTest(verdict=verdict):
                report = native_output(target="25.12.6", target_revision=FROM_REVISION, verdict=verdict)
                result = probe.classify_check(0, report, "")
                self.assertEqual(result["status"], "up_to_date")
                self.assertNotIn("target_version", result)

    def test_rejects_targets_outside_the_patch_path(self):
        for target in ("25.12.8-rc1", "SNAPSHOT", "25.12-SNAPSHOT", "26.02.1", "25.11.7", "25.12.5"):
            with self.subTest(target=target):
                result = probe.classify_check(0, native_output(target=target), "")
                self.assertEqual(result["status"], "check_failed")
                self.assertNotIn("target_version", result)

    def test_detects_unsupported_source_and_missing_owut(self):
        for source in ("SNAPSHOT", "25.12-SNAPSHOT", "25.12.0-rc3"):
            with self.subTest(source=source):
                report = f"OpenWrt {source} {FROM_REVISION}\nunsupported_release\n"
                self.assertEqual(probe.classify_check(0, report, "")["status"], "unsupported_release")
        report = f"OpenWrt 25.12.6 {FROM_REVISION}\nowut_unavailable\n"
        self.assertEqual(probe.classify_check(0, report, "")["status"], "owut_unavailable")

    def test_native_json_failure_or_ssh_failure_does_not_confirm_current_patch(self):
        report = native_output(target="25.12.6", target_revision=FROM_REVISION, verdict=UNCHANGED)
        error = "ERROR: Expected json, but 'Failed to parse JSON string: unexpected end of data'"
        for status, stdout, stderr in ((1, report, error), (0, report, error), (255, "", "Host key verification failed.")):
            with self.subTest(status=status):
                self.assertEqual(probe.classify_check(status, stdout, stderr)["status"], "check_failed")

    def test_incomplete_or_contradictory_native_output(self):
        expected = native_output()
        cases = (
            native_output(source_revision=TO_REVISION),
            native_output(verdict=UNCHANGED),
            native_output(target="25.12.6"),
            expected.replace(TOOL, ""),
            expected.replace(SAFE, ""),
            expected.replace(SAFE, f"{UNCHANGED}\n{SAFE}"),
            expected.replace("Version-to", "Version-from"),
            expected.replace("Version-to", "Version-to\nVersion-to"),
        )
        for report in cases:
            with self.subTest(report=report):
                self.assertEqual(probe.classify_check(0, report, "")["status"], "check_failed")

    def test_native_package_downgrade_blocks_candidate(self):
        error = "WARNING: Checks reveal package downgrades, upgrade still possible with '--force'"
        self.assertEqual(probe.classify_check(0, native_output(), error)["status"], "check_failed")

    @patch.object(probe.subprocess, "run")
    def test_transport_uses_existing_host_key_verification_and_fixed_probe(self, run):
        run.return_value = subprocess.CompletedProcess("ssh", 0, native_output(), "")
        result = probe.check_ap(ipaddress.IPv4Address("192.0.2.23"), show_native=True)
        args, kwargs = run.call_args
        self.assertEqual(args[0][-2:], ["root@192.0.2.23", "sh -s"])
        for option in ("StrictHostKeyChecking=yes", "BatchMode=yes", "UpdateHostKeys=no", "ClearAllForwardings=yes"):
            self.assertIn(option, args[0])
        self.assertEqual(kwargs["input"], probe.AP_PROBE)
        self.assertIn('exec owut check --verbose --version-to "${version%.*}"', kwargs["input"])
        self.assertEqual(result["native_stdout"], native_output())
        self.assertEqual(result["status"], "update_available")

    @patch.object(probe.subprocess, "run")
    def test_transport_timeout_is_a_failed_check(self, run):
        run.side_effect = subprocess.TimeoutExpired("ssh", 90)
        result = probe.check_ap(ipaddress.IPv4Address("192.0.2.23"))
        self.assertEqual(result, {"status": "check_failed", "reason": "check_timeout"})
