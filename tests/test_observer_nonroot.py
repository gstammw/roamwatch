import errno
import os
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import observer


class ObserverUbusTests(unittest.TestCase):
    def test_compose_acl_probe_invokes_one_networkless_observer(self):
        # sh -n alone cannot catch a command split into several valid shell statements.
        script = (Path(__file__).parent / "check-compose-relay.sh").read_text()
        start = script.index("if docker run", script.index("# Obscure the packaged ACL"))
        end = script.index("grep -Fq", start)
        with tempfile.TemporaryDirectory() as work:
            stub = r"""
set -eu
observer_id=fixture-observer
docker() {
    printf '%s\n' "$@" >> "$work/args"
    echo "check the observer ACL" >&2
    return 1
}
"""
            subprocess.run(["/bin/sh", "-c", stub + script[start:end]], check=True,
                           env={"work": work, "PATH": work}, capture_output=True, timeout=5)
            args = (Path(work) / "args").read_text().splitlines()
            self.assertEqual(args.count("run"), 1)
            self.assertEqual(args[args.index("--network") + 1], "none")
            self.assertIn("OBSERVER_CHANNEL=unix", args)
            self.assertIn("OBSERVER_ID=fixture", args)
            self.assertIn("/etc/roamwatch/ubus-acl.d:ro,nosuid,nodev,noexec,size=1m", args)
            self.assertEqual(args[-3:-1], ["fixture-observer", "-c"])
            self.assertIn("observer.main()", args[-1])
            self.assertIn("check the observer ACL", (Path(work) / "no-acl").read_text())

    def test_selects_configured_ip_family_after_waiting_for_usteer(self):
        wait_command = ["ubus", "-t", "5", "wait_for", "usteer"]
        for value, ipv6 in (("0", False), ("1", True)):
            with self.subTest(ipv6=ipv6), patch.dict(os.environ, {"USTEER_IPV6": value}):
                with patch("observer.subprocess.run") as run, patch("observer.ubus") as ubus:
                    ubus.side_effect = lambda *args: run.assert_called_once_with(
                        wait_command, check=True, timeout=7,
                    )
                    observer.configure_usteer("fixture0")
                    ubus.assert_called_once_with("set_config", {
                        "interfaces": ["fixture0"], "local_mode": False, "ipv6": ipv6,
                    })

    def test_reports_acl_denial_from_wait_for(self):
        denied = subprocess.CalledProcessError(6, ["ubus", "wait_for", "usteer"])
        with patch("observer.subprocess.run", side_effect=denied), patch("observer.ubus") as ubus:
            with self.assertRaisesRegex(RuntimeError, "check the observer ACL") as error:
                observer.configure_usteer("fixture0")
        ubus.assert_not_called()
        self.assertIs(error.exception.__cause__, denied)

    def test_reports_acl_denial_from_set_config(self):
        denied = subprocess.CalledProcessError(6, ["ubus", "call", "usteer", "set_config"])
        with patch("observer.subprocess.run"), patch("observer.ubus", side_effect=denied):
            with self.assertRaisesRegex(RuntimeError, "check the observer ACL") as error:
                observer.configure_usteer("fixture0")
        self.assertIs(error.exception.__cause__, denied)

    def test_removes_stale_socket_before_starting_ubusd_with_acl(self):
        path = Mock(spec=Path)

        def start_bus(*args):
            path.unlink.assert_called_once_with(missing_ok=True)
            raise OSError("test ends before launching ubusd")

        with (
            patch.dict(os.environ, {"OBSERVER_CHANNEL": "unix", "OBSERVER_ID": "fixture"}, clear=True),
            patch.object(observer, "verify_identity"),
            patch.object(observer, "UBUS_SOCKET", path),
            patch("observer.subprocess.Popen", side_effect=start_bus) as popen,
        ):
            with self.assertRaisesRegex(OSError, "test ends before launching ubusd"):
                observer.main()
        popen.assert_called_once_with(["ubusd", "-A", "/etc/roamwatch/ubus-acl.d"])

    def test_stops_ubusd_if_worker_setup_fails(self):
        with (
            patch.dict(os.environ, {"OBSERVER_CHANNEL": "unix", "OBSERVER_ID": "fixture"}, clear=True),
            patch.object(observer, "verify_identity"),
            patch.object(observer, "UBUS_SOCKET"),
            patch("observer.subprocess.Popen") as popen,
            patch("observer.TelemetryWorker", side_effect=ValueError("Invalid fixture")),
        ):
            with self.assertRaisesRegex(ValueError, "Invalid fixture"):
                observer.main()
        popen.return_value.__enter__.return_value.terminate.assert_called_once_with()

    def test_auto_interface_skips_interfaces_without_ipv4(self):
        address = "192.0.2.10"
        no_ipv4 = OSError(errno.EADDRNOTAVAIL, "No IPv4 address")
        nonmatching = bytes(20) + socket.inet_aton("192.0.2.9")
        matching = bytes(20) + socket.inet_aton(address)
        with (
            patch("observer.socket.if_nameindex", return_value=[(1, "v6"), (2, "other"), (3, "ap")]),
            patch("observer.fcntl.ioctl", side_effect=[no_ipv4, nonmatching, matching]),
        ):
            self.assertEqual(observer.interface_for_ipv4(address), "ap")
