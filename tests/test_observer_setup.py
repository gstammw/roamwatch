"""Identity allocation and negative tests with synthetic namespace maps."""
import argparse
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import runpy
import socket
import struct
import tempfile
import unittest
from unittest.mock import patch, Mock

import ap_ingress
import observer
import observer_channel as channel
import telemetry_worker as worker

ROOT = Path(__file__).resolve().parents[1]
setup = runpy.run_path(str(ROOT / "scripts/setup-observer.py"))
staging = setup["staging"]
Error = staging.StagingError
identity = (b"0 0 4294967295\n",)*2


def registered(*reserved):
    def lookup(uid):
        if uid not in reserved:
            raise KeyError(uid)
        return object()
    return lookup


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.parent = self.root / "private"
        self.parent.mkdir(mode=0o700)
        self.args = argparse.Namespace(pid=123, parent=str(self.parent), apply=False,
                                       source=None, generation=None)
        self.user = self.enterContext(patch("pwd.getpwuid", side_effect=registered(10002)))
        self.group = self.enterContext(patch("grp.getgrgid", side_effect=registered(10002)))
        self.maps = self.enterContext(patch.object(staging, "read_maps", return_value=identity))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.file = self.parent / setup["NAME"]

    def invoke(self, apply=True):
        self.args.apply = apply
        setup["setup"](self.args)

    def test_dockerhost_plan_and_repeated_apply(self):
        self.invoke(False)
        self.assertIn("10003:10003 -> host 10003:10003", self.output.getvalue())
        self.assertFalse(self.file.exists())
        self.invoke()
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        stamp = self.file.stat().st_mtime_ns
        self.invoke()
        self.assertEqual(stamp, self.file.stat().st_mtime_ns)
        self.assertEqual(self.file.read_bytes(), setup["render"](10003,10003,10003))

    def test_skips_uid_or_gid_and_pins_first_choice(self):
        self.user.side_effect = registered(10003)
        self.group.side_effect = registered(10004)
        self.invoke()
        data = self.file.read_text()
        self.assertIn('user: "10005:10005"', data)
        self.assertEqual(data.count("uid=10005,gid=10005,mode=0700"), 3)
        self.assertEqual(data.count('RW_OBSERVER_ID: "10005"'), 3)
        self.assertIn("pull_policy: never", data)
        self.user.side_effect = registered()
        self.invoke()
        self.group.side_effect = registered(10005)
        with self.assertRaises(Error):
            self.invoke()
        self.assertEqual(self.file.read_text(), data)

    def test_mapped_ids_and_changed_maps(self):
        self.maps.return_value = (b"0 100000 65536\n", b"0 200000 65536\n")
        self.user.side_effect = registered(110003)
        self.group.side_effect = registered(210004)
        self.invoke()
        self.assertIn("10005 110005 210005",self.file.read_text())
        self.maps.return_value = identity
        with self.assertRaisesRegex(Error, "mapping changed"):
            self.invoke()

    def test_map_changes_before_publish(self):
        self.maps.side_effect = [identity,(b"0 500000 65536\n",)*2]
        with self.assertRaises(Error):
            self.invoke()
        self.assertFalse(self.file.exists())

    def test_missing_and_invalid_ranges(self):
        for maps in ((b"0 0 1\n",)*2, (b"0 0 12000\n10001 90000 1\n",)*2):
            with self.assertRaises(Error):
                setup["choose"](maps)
        self.assertFalse(self.file.exists())

    def test_link_edits_unsafe_parent(self):
        other = self.root / "unrelated"
        other.write_text("unchanged")
        self.file.symlink_to(other)
        with self.assertRaises(Error):
            self.invoke()
        self.assertEqual(other.read_text(),"unchanged")
        self.file.unlink()
        self.parent.chmod(0o755)
        with self.assertRaises(Error):
            self.invoke()
        self.parent.chmod(0o700)
        self.invoke()
        self.file.write_text("edited")
        with self.assertRaises(Error):
            self.invoke()
        self.assertEqual(self.file.read_text(),"edited")

    def test_optional_private_generation(self):
        source = self.root / "source"
        source.mkdir(mode=0o700)
        for name in staging.SSH_FILES:
            (source/name).write_text("synthetic")
            (source/name).chmod(0o600)
        self.args.source=str(source)
        self.args.generation="generation-01"
        self.user.side_effect=registered(10003)
        self.invoke(False)
        self.assertEqual(list(self.parent.iterdir()),[])
        with patch.object(staging,"publish") as publish:
            self.invoke()
            self.assertEqual(publish.call_args.args[-2:],(10004,10004))
        self.assertEqual((source/"id_ed25519").read_text(),"synthetic")
        self.assertEqual(self.file.read_bytes(),setup["render"](10004,10004,10004))

    def test_reject_unsafe_source_before_output(self):
        self.args.source=str(self.parent)
        self.args.generation="gen-1"
        with self.assertRaises(Error):
            self.invoke()
        self.assertFalse(self.file.exists())

    def test_failed_account_lookup_does_not_allocate(self):
        self.group.side_effect=OSError("NSS failure")
        with self.assertRaises(OSError):
            self.invoke()
        self.assertFalse(self.file.exists())


class ObserverIdentityTests(unittest.TestCase):
    def test_default_and_peer_checks(self):
        self.assertEqual(channel.MONITOR,(10001,10001))
        self.assertEqual(channel.OBSERVER,(10003,10003))
        self.assertEqual(ap_ingress.OBSERVER,channel.OBSERVER)
        self.assertEqual(worker.OBSERVER_ID,10003)
        stream=Mock(family=socket.AF_UNIX)
        for creds in ((10002,10002),(10002,10003),(10003,10002)):
            stream.getsockopt.return_value=struct.pack("3i",1,*creds)
            with self.assertRaisesRegex(ValueError,"peer"):
                channel.check_peer(stream,channel.OBSERVER)
        stream.getsockopt.return_value=struct.pack("3i",1,10003,10003)
        channel.check_peer(stream,channel.OBSERVER)

    def test_invalid_configuration(self):
        for value in ("0","10001","10002","20000","10003 ","-1","010003","1e4",""):
            with patch.dict(os.environ,RW_OBSERVER_ID=value),self.assertRaises(ValueError):
                channel.observer_credentials()
        with patch.dict(os.environ,RW_OBSERVER_ID="10005"):
            self.assertEqual(channel.observer_credentials(),(10005,10005))

    def test_wrong_image_or_user(self):
        account=Mock(pw_uid=10003,pw_gid=10003)
        with patch("pwd.getpwnam",return_value=account),patch("os.geteuid",return_value=10003),patch("os.getegid",return_value=10003):
            observer.verify_identity()
            with patch("os.getegid",return_value=10002),self.assertRaises(SystemExit):
                observer.verify_identity()
            account.pw_uid=10002
            with self.assertRaises(SystemExit):
                observer.verify_identity()
