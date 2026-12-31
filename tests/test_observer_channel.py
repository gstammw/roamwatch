"""Use kernel Unix stream pairs and an isolated SQLite file. No Docker or AP required."""
import json
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

import monitor
import observer_channel as channel


NAME = b"fixture"
AP = "192.0.2.9"
NODE = AP + "#hostapd.phy0-ap0"
MAC = "02:00:00:00:00:01"
SNAPSHOT = dict(remote_info={NODE: {}}, get_clients={MAC: {NODE: {"connected": 1}}},
                deploy_status="ready", deploy_idle=True, station_idle=True,
                action_capabilities=["station.read", "deploy"])
REPLY = dict(ok=True, deployment=None, station_query=None)


class ChannelTests(unittest.TestCase):
    def setUp(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path.chmod(0o750)
        self.enterContext(patch.dict(os.environ, {"OBSERVER_ID": NAME.decode()}, clear=True))
        self.enterContext(patch.object(monitor, "DB", str(path / "fixture.sqlite3")))
        self.credentials = (os.geteuid(), os.getegid())
        self.enterContext(patch.multiple(channel, MONITOR=self.credentials, OBSERVER=self.credentials,
                                         KEYS=path / "channel.json"))
        channel.update_keys("init")
        self.key = channel.read_keys()[0]
        monitor.initialize()
        monitor.reset_observer(NAME.decode())
        targets = path / "targets.json"
        targets.write_text(json.dumps({AP: "Fixture"}))
        self.jobs = monitor.Deployments(True, 15, targets)
        self.receiver = channel.Receiver(NAME, self.apply)

    def apply(self, snapshot, sampled):
        return monitor.observer_exchange(self.jobs, snapshot, sampled)

    @contextmanager
    def connection(self, receiver=None):
        client, server = socket.socketpair()
        failures = []

        def serve():
            with server:
                try:
                    (receiver or self.receiver).handle(server)
                except (ValueError, EOFError, OSError, sqlite3.Error) as exc:
                    failures.append(exc)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with client:
                yield client, failures
        finally:
            thread.join(2)
            self.assertFalse(thread.is_alive(), "channel did not close")
            if failures:
                self.assertIsInstance(failures[0], (ValueError, EOFError, OSError, sqlite3.Error))

    def open(self, sock):
        return channel.client_handshake(sock, NAME, self.key)

    def test_client_reconnect_after_monitor_restart_and_key_switch(self):
        client = channel.Client()
        self.addCleanup(client.close)
        for turn in range(3):
            if turn == 1:
                monitor.reset_observer(NAME.decode())
                client.close()
            elif turn == 2:
                channel.update_keys("rotate", 60)
            with self.connection(channel.Receiver(NAME, self.apply)) as (sock, _):
                # The sandbox can create Unix socketpairs but denies named socket creation.
                # Adapt connect() only. The handshake and SO_PEERCRED use the real pair.
                class Connected:
                    stream = sock

                    def connect(self, address):
                        pass

                    def __getattr__(self, attr):
                        return getattr(self.stream, attr)

                with (patch.object(channel, "SOCKET", channel.KEYS.parent / "test.sock"),
                      patch.object(channel.socket, "socket", return_value=Connected())):
                    client.connect()
                    self.assertEqual(client.exchange(SNAPSHOT, time.monotonic_ns()), REPLY)
                    self.assertEqual(client.session.seq, 2)

    def test_wrong_listener_path_and_concurrent_monitor(self):
        path = channel.KEYS.parent / "exchange.sock"
        path.write_text("untouched")
        with patch.object(channel, "SOCKET", path):
            with self.assertRaisesRegex(ValueError, "Unsafe"):
                with channel.listener(self.apply, on_start=monitor.reset_observer):
                    self.fail("overwrote a regular file")
            self.assertEqual(path.read_text(), "untouched")
            directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                channel.fcntl.flock(directory, channel.fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    with channel.listener(self.apply, on_start=monitor.reset_observer):
                        self.fail("second monitor admitted")
            finally:
                os.close(directory)

    def test_rejects_missing_or_legacy_configuration(self):
        for name in ("", "two names", "x" * 64, "../bad"):
            with patch.dict(os.environ, OBSERVER_ID=name), self.assertRaises(ValueError):
                channel.Client()
        with patch.dict(os.environ, WEB_PASSWORD="fixture-password", OBSERVER_CHANNEL="unix"):
            for field in ("OBSERVER_URL", "OBSERVER_TOKEN"):
                with patch.dict(os.environ, {field: "fixture"}), self.assertRaises(SystemExit):
                    monitor.serve()
        channel.KEYS.unlink()
        with self.assertRaises(FileNotFoundError):
            channel.Client().connect()

    def test_kernel_peer_checks_in_both_directions(self):
        with self.connection() as (sock, _):
            channel.check_peer(sock, self.credentials)
            with patch.object(channel, "MONITOR", (self.credentials[0]+1, self.credentials[1])):
                with self.assertRaisesRegex(ValueError, "peer"):
                    self.open(sock)
        with patch.object(channel, "OBSERVER", (self.credentials[0], self.credentials[1]+1)):
            with self.connection() as (sock, failures):
                with self.assertRaises((EOFError, OSError)):
                    self.open(sock)
            self.assertIn("peer", str(failures[0]))

    def test_different_name_and_unknown_key(self):
        with self.connection() as (sock, _), self.assertRaisesRegex(ValueError, "proof"):
            channel.client_handshake(sock, b"other", self.key)
        with self.connection() as (sock, _), self.assertRaises((EOFError, OSError)):
            channel.client_handshake(sock, NAME, os.urandom(32))
        self.assertEqual(self.receiver.last_sample, 0)

    def test_single_writer_excludes_another_authenticated_session(self):
        with self.connection() as (first, _):
            session = self.open(first)
            with self.connection() as (second, errors):
                with self.assertRaises((EOFError, OSError)):
                    self.open(second)
            self.assertIn("already connected", str(errors[0]))
            for _ in range(2):
                self.assertEqual(session.exchange(SNAPSHOT, time.monotonic_ns()), REPLY)

    def test_delayed_sample_rejected_even_with_new_sequence(self):
        with self.connection() as (sock, errors):
            session = self.open(sock)
            sampled = time.monotonic_ns()
            session.exchange(SNAPSHOT, sampled)
            with self.assertRaises((EOFError, OSError)):
                session.exchange(dict(SNAPSHOT, remote_info={}), sampled)
        self.assertIn("Stale", str(errors[0]))
        with monitor.database() as conn:
            self.assertIn(NODE, json.loads(conn.execute("SELECT snapshot FROM observer").fetchone()[0])["remote_info"])

    def test_monitor_restart_rejects_old_capture_even_with_fresh_mac(self):
        old = time.monotonic_ns()
        with self.connection(channel.Receiver(NAME, self.apply)) as (sock, errors):
            with self.assertRaises((EOFError, OSError)):
                self.open(sock).exchange(SNAPSHOT, old)
        self.assertIn("Stale", str(errors[0]))

    def test_sequence_replay(self):
        with self.connection() as (sock, errors):
            session = self.open(sock)
            session.exchange(SNAPSHOT, time.monotonic_ns())
            session.seq = 1
            with self.assertRaises((EOFError, OSError)):
                session.exchange(SNAPSHOT, time.monotonic_ns())
        self.assertIn("sequence", str(errors[0]))

    def test_bad_request_mac_and_old_session_proof(self):
        with self.connection() as (sock, errors):
            session = self.open(sock)
            previous = session.request_key
            session.request_key = os.urandom(32)
            with self.assertRaises((EOFError, OSError)):
                session.exchange(SNAPSHOT, time.monotonic_ns())
        self.assertIn("proof", str(errors[0]))
        with self.connection() as (sock, errors):
            session = self.open(sock)
            self.assertNotEqual(session.request_key, previous)
            session.request_key = previous
            with self.assertRaises((EOFError, OSError)):
                session.exchange(SNAPSHOT, time.monotonic_ns())
        self.assertIn("proof", str(errors[0]))
        self.assertEqual(self.receiver.last_sample, 0)

    def test_reply_bound_to_request_even_at_same_sequence(self):
        left, right = socket.socketpair()
        with left, right:
            sender = channel.Session(left, self.key, b"id")
            receiver = channel.Session(right, self.key, b"id")
            sender.write(REPLY, 12, b"a"*32, time.monotonic()+1)
            with self.assertRaisesRegex(ValueError, "proof"):
                receiver.read(b"b"*32, time.monotonic()+1)

    def test_maintenance_reply_requires_explicit_negotiation(self):
        with self.connection() as (sock, _):
            session = self.open(sock)
            self.assertEqual(session.exchange(SNAPSHOT, time.monotonic_ns()), REPLY)
            self.assertEqual(session.exchange(dict(SNAPSHOT, maintenance_v1=True), time.monotonic_ns()),
                             dict(REPLY, maintenance=None))
        old = channel.Receiver(NAME, lambda snapshot, sampled: REPLY)
        with self.connection(old) as (sock, _):
            session = self.open(sock)
            self.assertEqual(session.exchange(dict(SNAPSHOT, maintenance_v1=True), time.monotonic_ns()), REPLY)
        incompatible = channel.Receiver(NAME, lambda snapshot, sampled: dict(REPLY, maintenance=None))
        with self.connection(incompatible) as (sock, _):
            session = self.open(sock)
            with self.assertRaisesRegex(ValueError, "Unexpected monitor response"):
                session.exchange(SNAPSHOT, time.monotonic_ns())

    def test_frame_limits_and_invalid_payloads(self):
        with self.connection() as (sock, errors):
            self.open(sock)
            sock.sendall(channel.HEADER.pack(1, time.monotonic_ns(), channel.MAX_SNAPSHOT + 1))
            self.assertEqual(sock.recv(1), b"")
        self.assertIn("size", str(errors[0]))
        with self.assertRaises(ValueError):
            channel.encode({"detail": "a" * channel.MAX_REPLY}, channel.MAX_REPLY)
        for changes in (dict(get_clients=[]), dict(action_capabilities=["disconnect"]), dict(remote_info=False)):
            with self.assertRaises(ValueError):
                self.apply(dict(SNAPSHOT, **changes), time.monotonic_ns())

    def test_partial_frame_and_blocked_receiver_are_bounded(self):
        with patch.object(channel, "IO_SECONDS", 0.15):
            with self.connection() as (sock, failures):
                self.open(sock)
                sock.sendall(b"x")
                sock.settimeout(1)
                self.assertEqual(sock.recv(1), b"")
            self.assertIsInstance(failures[0], TimeoutError)
        left, right = socket.socketpair()
        with left, right:
            left.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            with self.assertRaises(TimeoutError):
                channel.send(left, b"x"*1048576, time.monotonic()+0.1)

    def test_atomic_rotation_overlap_expiry_and_revocation(self):
        with self.assertRaises(ValueError):
            channel.update_keys("init")
        with self.connection() as (sock, errors):
            session = self.open(sock)
            channel.update_keys("rotate", 60)
            new = channel.read_keys()[0]
            self.assertNotEqual(self.key, new)
            self.assertEqual(session.exchange(SNAPSHOT, time.monotonic_ns()), REPLY)
            with self.assertRaises(ValueError):
                channel.update_keys("rotate", 60)
            channel.update_keys("revoke-old")
            with self.assertRaises((EOFError, OSError)):
                session.exchange(SNAPSHOT, time.monotonic_ns())
        self.assertIn("revoked", str(errors[0]))
        with self.connection() as (sock, _):
            session = channel.client_handshake(sock, NAME, new)
            self.assertEqual(session.exchange(SNAPSHOT, time.monotonic_ns()), REPLY)
        with patch.object(channel.time, "time", return_value=1000):
            channel.update_keys("rotate", 60)
        with patch.object(channel.time, "time", return_value=1060):
            self.assertNotIn(channel.key_id(new), channel.read_keys()[1])
            with self.connection() as (sock, _), self.assertRaises((EOFError, OSError)):
                channel.client_handshake(sock, NAME, new)

    def test_key_permissions_symlinks_and_corruption(self):
        keys = channel.KEYS
        keys.chmod(0o444)
        with self.assertRaises(ValueError):
            channel.read_keys()
        keys.unlink()
        keys.symlink_to(keys.parent / "targets.json")
        with self.assertRaises(OSError):
            channel.read_keys()
        keys.unlink()
        keys.write_text("{}")
        keys.chmod(0o440)
        with self.assertRaises(ValueError):
            channel.read_keys()

    def test_snapshot_age_limits_display_and_both_queues(self):
        wall, sampled = int(time.time()), 100_000_000_000
        with patch.object(time, "time", return_value=wall), patch.object(time, "monotonic_ns", return_value=sampled):
            # The channel sample is already two seconds old when persisted.
            self.apply(SNAPSHOT, sampled - 2_000_000_000)
        for wall_delta, elapsed, online in ((-3, 1, False), (10, 14, True), (10, 89, False), (90, 1, False)):
            with self.subTest(wall=wall_delta, elapsed=elapsed), patch.object(monitor, "STALE_SECONDS", 90), \
                    patch.object(time, "time", return_value=wall + wall_delta), \
                    patch.object(time, "monotonic_ns", return_value=sampled + elapsed * 1_000_000_000):
                overview = monitor.read_overview({}, True, None, None, self.jobs,
                                                 include_clients=False, include_client_names=False)
                self.assertEqual(overview["health"]["observer"], "online" if online else "offline")
                with monitor.database() as conn:
                    self.assertEqual(self.jobs.enqueue(conn, AP)[0], 409)
                    self.assertEqual(self.jobs.enqueue_station_query(conn, NODE, MAC)[0], 409)
                    for table in ("telemetry_deployments", "station_queries"):
                        self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
        self.queue_both()

    def test_legacy_snapshot_and_monitor_restart_require_new_sample(self):
        with monitor.database() as conn:
            conn.execute("DROP TABLE observer")
            conn.execute("CREATE TABLE observer (id INTEGER PRIMARY KEY, received REAL, snapshot TEXT)")
            conn.execute("INSERT INTO observer VALUES (1, ?, ?)", (time.time(), json.dumps(SNAPSHOT)))
        monitor.initialize()
        monitor.initialize()
        with monitor.database() as conn:
            self.assertIsNone(conn.execute("SELECT sampled_ns FROM observer").fetchone()[0])
            self.assertEqual(self.jobs.enqueue(conn, AP)[0], 409)
            self.assertEqual(self.jobs.enqueue_station_query(conn, NODE, MAC)[0], 409)
        self.apply(SNAPSHOT, time.monotonic_ns())
        with monitor.database() as conn:
            self.assertEqual(self.jobs.observer_status(conn)[0], "ready")
        monitor.reset_observer(NAME.decode())
        with monitor.database() as conn:
            self.assertIsNone(conn.execute("SELECT * FROM observer").fetchone())
            self.assertEqual(self.jobs.enqueue(conn, AP)[0], 409)
            self.assertEqual(self.jobs.enqueue_station_query(conn, NODE, MAC)[0], 409)
        self.queue_both()

    def queue_both(self):
        self.apply(SNAPSHOT, time.monotonic_ns())
        with monitor.database() as conn:
            self.assertEqual(self.jobs.enqueue(conn, AP)[0], 202)
            self.assertEqual(self.jobs.enqueue_station_query(conn, NODE, MAC)[0], 202)

    def test_lost_job_reply_and_restart_never_reissue_either_claim(self):
        self.queue_both()
        # Drop the connection after commit, before delivery.
        committed = threading.Event()

        def drop(snapshot, stamp):
            self.apply(snapshot, stamp)
            committed.set()
            raise ConnectionResetError()

        with self.connection(channel.Receiver(NAME, drop)) as (sock, _):
            with self.assertRaises((EOFError, OSError)):
                self.open(sock).exchange(SNAPSHOT, time.monotonic_ns())
        self.assertTrue(committed.is_set())
        monitor.reset_observer(NAME.decode())
        with self.connection(channel.Receiver(NAME, self.apply)) as (sock, _):
            self.assertEqual(self.open(sock).exchange(SNAPSHOT, time.monotonic_ns()), REPLY)
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT state FROM telemetry_deployments").fetchone()[0], "running")
            self.assertEqual(conn.execute("SELECT claimed FROM station_queries").fetchone()[0], 1)
            self.jobs.expire(conn, time.time()+91)
            self.assertEqual(conn.execute("SELECT state FROM telemetry_deployments").fetchone()[0], "error")

    def test_result_ack_lost_duplicate_reports_are_idempotent(self):
        self.queue_both()
        with self.connection() as (sock, _):
            result = self.open(sock).exchange(SNAPSHOT, time.monotonic_ns())
        done = dict(SNAPSHOT, deploy_result=dict(id=result["deployment"]["id"], ok=True, detail="ok"),
                    station_result=dict(id=result["station_query"]["id"], details={"source": "fixture"}))
        for _ in range(2):
            with self.connection() as (sock, _):
                self.assertEqual(self.open(sock).exchange(done, time.monotonic_ns()), REPLY)
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM action_history").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT state FROM telemetry_deployments").fetchone()[0], "success")
            self.assertEqual(json.loads(conn.execute("SELECT result FROM station_queries").fetchone()[0]),
                             done["station_result"])
            self.assertNotIn("deploy_result", json.loads(conn.execute("SELECT snapshot FROM observer").fetchone()[0]))

    def test_identity_change_cancels_pending_work(self):
        self.queue_both()
        monitor.reset_observer("another")
        self.assertEqual(self.apply(SNAPSHOT, time.monotonic_ns()), REPLY)
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT state FROM telemetry_deployments").fetchone()[0], "error")
            self.assertIn("error", json.loads(conn.execute("SELECT result FROM station_queries").fetchone()[0]))

    def test_storage_error_rolls_back_both_claim_and_snapshot(self):
        self.queue_both()
        with patch.object(self.jobs, "exchange_station_query", side_effect=sqlite3.OperationalError("fixture")):
            with self.assertRaises(sqlite3.OperationalError):
                self.apply(dict(SNAPSHOT, remote_info={}), time.monotonic_ns())
        with monitor.database() as conn:
            self.assertEqual(conn.execute("SELECT state FROM telemetry_deployments").fetchone()[0], "queued")
            self.assertIn(NODE, json.loads(conn.execute("SELECT snapshot FROM observer").fetchone()[0])["remote_info"])
