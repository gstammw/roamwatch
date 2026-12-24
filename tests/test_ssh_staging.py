import argparse
import importlib.util
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "stage-observer-ssh.py"
SPEC = importlib.util.spec_from_file_location("stage_observer_ssh", SCRIPT)
staging = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(staging)


class SSHStagingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "enrollment"
        self.parent = self.root / "staged"
        self.source.mkdir(mode=0o700)
        self.parent.mkdir(mode=0o700)
        self.uid = os.geteuid() or 10003
        self.gid = os.getegid() or 10003
        self.uid_map = self.root / "uid_map"
        self.gid_map = self.root / "gid_map"
        self.uid_map.write_text(f"10000 {self.uid - 3} 7\n" if self.uid >= 3 else f"10003 {self.uid} 1\n")
        self.gid_map.write_text(f"10001 {self.gid - 2} 3\n" if self.gid >= 2 else f"10003 {self.gid} 1\n")
        for name in staging.SSH_FILES:
            path = self.source / name
            path.write_text("synthetic fixture\n")
            path.chmod(0o600)

    def command(self, *args, process=False):
        mapping = ["--pid", str(os.getpid())] if process else ["--uid-map", self.uid_map, "--gid-map", self.gid_map]
        return subprocess.run(
            [sys.executable, SCRIPT, "--source", self.source, "--parent", self.parent,
             "--generation", "first", *mapping, *args],
            capture_output=True, text=True, timeout=10,
        )

    def source_snapshot(self):
        return {path.name: path.lstat() for path in (self.source, *self.source.iterdir())}

    def make_keys(self, suffix):
        keygen = shutil.which("ssh-keygen")
        if not keygen:
            self.skipTest("ssh-keygen is needed to create temporary SSH test keys")
        for name in ("id_ed25519", "id_ed25519.pub"):
            (self.source / name).unlink(missing_ok=True)
        host_key = self.root / f"host-{suffix}"
        for key in (self.source / "id_ed25519", host_key):
            subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, timeout=10)
        known_hosts = self.source / "known_hosts"
        known_hosts.write_bytes(b"192.0.2.9 " + host_key.with_suffix(".pub").read_bytes())
        return {name: (self.source / name).read_bytes() for name in staging.SSH_FILES}

    def assert_generation(self, generation, files):
        directory = self.parent / generation
        self.assertEqual({path.name for path in directory.iterdir()}, set(staging.SSH_FILES))
        for path, mode in [(directory, 0o700), *((directory / name, 0o400) for name in files)]:
            info = path.stat()
            self.assertEqual((info.st_uid, info.st_gid), (self.uid, self.gid))
            self.assertEqual(stat.S_IMODE(info.st_mode), mode)
        for name, content in files.items():
            self.assertTrue((directory / name).read_bytes() == content, f"Unexpected contents of {name}")

    def test_check_default_with_temporary_keys_leaves_directories_unchanged(self):
        self.make_keys("check")
        before = self.source_snapshot()
        parent_before = self.parent.stat()

        result = self.command()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"host UID {self.uid}, GID {self.gid}", result.stdout)
        self.assertEqual(self.parent.stat(), parent_before)
        self.assertEqual(self.source_snapshot(), before)
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_publishes_separate_generations_and_retains_rollback(self):
        first = self.make_keys("first")
        before = self.source_snapshot()
        result = self.command("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.source_snapshot(), before)
        self.assert_generation("first", first)

        second = self.make_keys("second")
        before = self.source_snapshot()
        overwrite = self.command("--apply")
        self.assertEqual(overwrite.returncode, 1, overwrite.stdout)
        self.assertIn("already exists", overwrite.stderr)
        result = self.command("--generation", "second", "--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.source_snapshot(), before)
        self.assert_generation("second", second)
        self.assert_generation("first", first)
        self.assertEqual({path.name for path in self.parent.iterdir()}, {"first", "second"})

    def test_rejects_bad_names_and_unsafe_directories(self):
        shortcut = self.root / "shortcut"
        shortcut.symlink_to(self.root, target_is_directory=True)
        nested = self.source / "copy"
        nested.mkdir(mode=0o700)
        for arguments in (
            ("--source", str(shortcut / "enrollment")),
            ("--source", ""),
            ("--parent", str(shortcut / "staged")),
            ("--parent", str(nested)),
            ("--parent", str(self.source)),
            ("--generation", "../escaped"),
        ):
            with self.subTest(arguments=arguments):
                result = self.command("--apply", *arguments)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(str(self.root), result.stderr)
        self.assertEqual(list(self.parent.iterdir()), [])
        self.parent.chmod(0o750)
        self.assertIn("must have mode 0700", self.command().stderr)
        self.parent.chmod(0o700)
        self.root.chmod(0o770)
        self.assertIn("writable path component", self.command().stderr)

    def test_rejects_symlink_hard_link_fifo_empty_and_open_file(self):
        key = self.source / "id_ed25519"
        outside = self.root / "outside"
        key.rename(outside)
        for make in (
            lambda: key.symlink_to(outside),
            lambda: os.link(outside, key),
            lambda: os.mkfifo(key, 0o600),
            lambda: key.touch(mode=0o600),
            lambda: key.write_bytes(b"synthetic open fixture"),
        ):
            with self.subTest(make=make):
                make()
                if key.is_file() and not key.is_symlink() and key.stat().st_nlink == 1 and key.stat().st_size:
                    key.chmod(0o644)
                result = self.command("--apply")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("private file", result.stderr)
                key.unlink()
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_reads_both_maps_for_one_actual_process(self):
        mappings = {name: Path(f"/proc/{os.getpid()}/{name}_map").read_bytes() for name in ("uid", "gid")}
        for name, data in mappings.items():
            (self.root / f"{name}_map").write_bytes(data)
        files = self.command()
        process = self.command(process=True)
        self.assertEqual((process.returncode, process.stdout, process.stderr),
                         (files.returncode, files.stdout, files.stderr))
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_rejects_invalid_missing_overlapping_and_root_mappings(self):
        for mapping in ("x 4 20000\n", "0 0 1\n", "10000 80000 4\n10003 90000 1\n",
                        "10000 80000 4\n10010 80003 1\n", "10003 0 1\n", "10003 4294967294 2\n"):
            with self.subTest(mapping=mapping):
                self.gid_map.write_text(mapping)
                result = self.command("--apply")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("GID", result.stderr)
        shortcut = self.root / "map-link"
        shortcut.symlink_to(self.gid_map)
        self.assertIn("trusted regular files", self.command("--gid-map", shortcut).stderr)
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_atomic_publication_cannot_replace_directory_created_after_check(self):
        rename = staging.rename_noreplace()

        def concurrent_creation(parent, temp, destination, generation, flags):
            os.mkdir(generation, 0o700, dir_fd=destination)
            return rename(parent, temp, destination, generation, flags)

        args = argparse.Namespace(source=str(self.source), parent=str(self.parent), generation="first",
                                  pid=None, uid_map=str(self.uid_map), gid_map=str(self.gid_map), apply=True)
        with patch.object(staging, "rename_noreplace", return_value=concurrent_creation):
            with self.assertRaises(FileExistsError):
                staging.stage(args)
        self.assertEqual({path.name for path in self.parent.iterdir()}, {"first"})
        self.assertEqual(list((self.parent / "first").iterdir()), [])

    @unittest.skipUnless(os.geteuid() == 0, "needs root to create the legacy root-owned fixture and then run as UID 10003")
    def test_identity_mapping_migrates_legacy_root_owned_files(self):
        self.uid_map.write_text("0 0 4294967295\n")
        self.gid_map.write_text("0 0 4294967295\n")
        data = self.make_keys("legacy")

        def check_access(directory):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                # Enter the directory through a descriptor to model the root of a direct bind mount.
                return subprocess.run(
                    [sys.executable, "-c", "import os, sys; os.fchdir(int(sys.argv[1])); "
                     "assert all(open(name, 'rb').read(1) for name in sys.argv[2:])", str(fd), *data],
                    user=10003, group=10003, extra_groups=[], pass_fds=(fd,), capture_output=True, timeout=10,
                ).returncode
            finally:
                os.close(fd)

        before = self.source_snapshot()
        self.assertNotEqual(check_access(self.source), 0)
        result = self.command("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(check_access(self.parent / "first"), 0)
        self.assertNotEqual(check_access(self.source), 0)
        self.assertEqual(self.source_snapshot(), before)
        self.assert_generation("first", data)


if __name__ == "__main__":
    unittest.main()
