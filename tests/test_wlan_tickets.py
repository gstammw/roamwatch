"""Linux probe ticket tests. All state lives in temporary homes."""
import io
import multiprocessing
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

import wlan_probe as probe


def compete(barrier):
    barrier.wait(timeout=20)
    try:
        probe.consume_ticket("ab" * 16, "reflect")
    except ValueError as exc:
        if "already used" not in str(exc):
            raise
        raise SystemExit(2)


class TicketTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        env = patch.dict(os.environ, HOME=tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.state = self.home / ".roamwatch-probe"
        self.path = self.home / "ticket.json"
        self.issue(self.path)

    def issue(self, path):
        args = ["wlan_probe.py", "issue", "--ess", "Lab", "--bssid", "02:00:00:00:00:01",
                "--wlan", "10.77.0.2", "--reference", "10.77.0.3", "--reflector", "10.77.0.1",
                str(path)]
        with patch.object(sys, "argv", args):
            probe.cli()

    def attempt(self, role, path, message, reached_interface=False, options=()):
        args = ["wlan_probe.py", role, "--interface", "test0", *options, str(path)]
        if role != "reflect":
            args.append(str(path) + ".out")
        with patch.object(sys, "argv", args), patch.object(probe, "Foreground") as foreground, \
                patch.object(probe, "LinuxInterface", side_effect=OSError("simulated link failure")) as link, \
                redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as result:
            foreground.return_value.stopped = False
            probe.cli()
        self.assertEqual(result.exception.code, 2)
        self.assertIn(message, err.getvalue())
        self.assertEqual(link.call_count, int(reached_interface))

    def test_role_scope_copy_and_fresh_session(self):
        self.assertFalse(self.state.exists())
        copy = self.home / "other" / "renamed.json"
        copy.parent.mkdir()
        shutil.copy(self.path, copy)
        for role in ("reflect", "wlan", "reference"):
            self.attempt(role, self.path, "simulated link failure", True)
            self.attempt(role, copy, "already used")
            self.attempt(role, self.path, "already used")
        fresh = self.home / "new.json"
        self.issue(fresh)
        self.attempt("reflect", fresh, "simulated link failure", True)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        markers = list(self.state.iterdir())
        self.assertEqual(len(markers), 4)
        for marker in markers:
            self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
            self.assertEqual(marker.read_bytes(), b"")

    def test_invalid_options_do_not_consume_ticket(self):
        self.attempt("wlan", self.path, "Invalid integer", options=("--useful-ms", "0"))
        self.assertFalse(self.state.exists())
        self.attempt("wlan", self.path, "simulated link failure", True)

    def test_no_start_if_sync_fails(self):
        with patch.object(probe.os, "fsync", side_effect=OSError("simulated sync failure")):
            self.attempt("reflect", self.path, "simulated sync failure")
        self.attempt("reflect", self.path, "already used")

    def test_no_start_with_unsafe_state(self):
        self.home.chmod(0o770)
        self.attempt("reflect", self.path, "owner-controlled home")
        self.assertFalse(self.state.exists())
        self.home.chmod(0o700)
        self.state.mkdir()
        self.state.chmod(0o755)
        self.attempt("reflect", self.path, "0700")
        self.state.rmdir()
        target = self.home / "elsewhere"
        target.mkdir(mode=0o700)
        self.state.symlink_to(target)
        self.attempt("reflect", self.path, self.state.name)
        self.assertFalse(list(target.iterdir()))

    def test_simultaneous_processes_and_later_restart(self):
        ctx = multiprocessing.get_context("spawn")
        barrier = ctx.Barrier(8)
        workers = [ctx.Process(target=compete, args=(barrier,)) for _ in range(8)]
        try:
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=30)
                self.assertFalse(worker.is_alive())
            self.assertCountEqual([w.exitcode for w in workers], [0] + [2] * 7)
        finally:
            for worker in workers:
                if worker.is_alive():
                    worker.terminate()
                    worker.join()
        with self.assertRaisesRegex(ValueError, "already used"):
            probe.consume_ticket("ab" * 16, "reflect")
