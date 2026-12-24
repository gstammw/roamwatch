import os
import socket
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
from unittest.mock import Mock, patch

import tls_relay


def read_to_eof(stream):
    received = bytearray()
    while chunk := stream.recv(4096):
        received.extend(chunk)
    return bytes(received)


class RelayPumpTests(unittest.TestCase):
    @contextmanager
    def streams(self):
        client, left = socket.socketpair()
        right, monitor = socket.socketpair()
        with client, left, right, monitor:
            for stream in (client, left, right, monitor):
                stream.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            client.settimeout(3)
            monitor.settimeout(3)
            yield client, left, right, monitor

    @staticmethod
    def relay(left, right, **options):
        with left, right:
            tls_relay.pump(left, right, **options)

    @staticmethod
    def send_and_half_close(stream, data):
        stream.sendall(data)
        stream.shutdown(socket.SHUT_WR)

    def test_partial_writes_in_both_directions(self):
        request = bytes(range(256)) * 2048
        reply = bytes(reversed(range(256))) * 2048
        with self.streams() as (client, left, right, monitor), ThreadPoolExecutor(5) as executor:
            relay = executor.submit(self.relay, left, right, buffer_size=17179)
            send_request = executor.submit(self.send_and_half_close, client, request)
            send_reply = executor.submit(self.send_and_half_close, monitor, reply)
            get_reply = executor.submit(read_to_eof, client)
            get_request = executor.submit(read_to_eof, monitor)
            self.assertEqual(get_request.result(4), request)
            self.assertEqual(get_reply.result(4), reply)
            send_request.result(4)
            send_reply.result(4)
            relay.result(4)

    def test_client_half_close_preserves_later_reply(self):
        with self.streams() as (client, left, right, monitor), ThreadPoolExecutor(1) as executor:
            relay = executor.submit(self.relay, left, right, buffer_size=3)
            self.send_and_half_close(client, b"request\x00")
            self.assertEqual(read_to_eof(monitor), b"request\x00")
            self.send_and_half_close(monitor, b"reply\n")
            self.assertEqual(read_to_eof(client), b"reply\n")
            relay.result(4)

    def test_monitor_close_with_unread_data_preserves_final_reply(self):
        with self.streams() as (client, left, right, monitor), ThreadPoolExecutor(1) as executor:
            reply = b"final reply"
            monitor.sendall(reply)
            monitor.close()
            client.sendall(b"more input")
            relay = executor.submit(self.relay, left, right, buffer_size=4)
            with client.makefile("rb", buffering=0) as response:
                received = bytearray()
                while len(received) < len(reply):
                    part = response.read(len(reply) - len(received))
                    self.assertTrue(part)
                    received.extend(part)
                self.assertEqual(received, reply)
                with suppress(ConnectionResetError):
                    self.assertEqual(response.read(1), b"")
            relay.result(4)

    def test_blocked_direction_expires_while_other_direction_can_send(self):
        with self.streams() as (client, left, right, monitor), ThreadPoolExecutor(2) as executor:
            right.setblocking(False)
            while True:
                try:
                    right.send(b"x" * 4096)
                except BlockingIOError:
                    break
            client.sendall(b"blocked")
            relay = executor.submit(self.relay, left, right, idle_timeout=2, write_timeout=0.25)
            finished = threading.Event()

            def send_replies():
                while not finished.is_set():
                    try:
                        monitor.sendall(b"reply\n")
                    except (BrokenPipeError, ConnectionResetError):
                        break
                    finished.wait(0.01)

            replies = executor.submit(send_replies)
            try:
                with self.assertRaisesRegex(TimeoutError, "write stalled"):
                    relay.result(1)
                self.assertIn(b"reply\n", client.recv(4096))
            finally:
                finished.set()
                replies.result(4)

    def test_idle_deadline_and_listener_shutdown(self):
        with self.streams() as (client, left, right, monitor):
            with self.assertRaisesRegex(TimeoutError, "idle timeout"):
                tls_relay.pump(left, right, idle_timeout=0.025)
        stop = threading.Event()
        with self.streams() as (client, left, right, monitor), ThreadPoolExecutor(1) as executor:
            relay = executor.submit(self.relay, left, right, stop=stop)
            self.send_and_half_close(client, b"first")
            self.assertEqual(read_to_eof(monitor), b"first")
            stop.set()
            relay.result(1)
            self.assertEqual(read_to_eof(client), b"")


class RelayServerTests(unittest.TestCase):
    def make_server(self, *, max_connections=3):
        with patch("socketserver.ThreadingTCPServer.__init__", return_value=None):
            return tls_relay.RelayServer(
                ("192.0.2.1", 15514), allowed_sources="192.0.2.8/30, 198.51.100.10",
                max_connections=max_connections,
            )

    def test_source_filter_only_admits_the_configured_ipv4_networks(self):
        server = self.make_server()
        self.assertTrue(server.verify_request(None, ("192.0.2.9", 10)))
        self.assertTrue(server.verify_request(None, ("198.51.100.10", 10)))
        self.assertFalse(server.verify_request(None, ("192.0.2.12", 10)))
        self.assertFalse(server.verify_request(None, ("198.51.100.11", 10)))

    def test_empty_or_invalid_allowlist_rejected_before_binding(self):
        for value in ("", " , ", "2001:db8::/32", "192.0.2.1/24", "invalid"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                tls_relay.RelayServer(("192.0.2.1", 15514), allowed_sources=value, max_connections=3)

    def test_relay_does_not_bind_without_a_nonzero_port(self):
        with patch.dict(os.environ, {}, clear=True), patch("tls_relay.RelayServer") as server:
            with tls_relay.management_tls():
                server.assert_not_called()

    def test_limits_threads_per_source_and_in_total_and_releases_slots(self):
        server = self.make_server(max_connections=9)
        first = ("192.0.2.9", 10)
        second = ("192.0.2.10", 11)
        with (
            patch("socketserver.ThreadingTCPServer.process_request") as start,
            patch("socketserver.ThreadingTCPServer.process_request_thread"),
            patch.object(server, "shutdown_request") as reject,
        ):
            for _ in range(8):
                server.process_request(Mock(), first)
            excess_source = Mock()
            server.process_request(excess_source, first)
            reject.assert_called_once_with(excess_source)
            server.process_request(Mock(), second)
            excess_total = Mock()
            server.process_request(excess_total, second)
            self.assertEqual(start.call_count, 9)
            self.assertEqual(reject.call_count, 2)
            reject.assert_called_with(excess_total)
            server.process_request_thread(Mock(), first)
            server.process_request(Mock(), first)
            self.assertEqual(start.call_count, 10)

    def test_thread_creation_failure_releases_slot(self):
        server = self.make_server(max_connections=1)
        source = ("192.0.2.9", 10)
        with patch("socketserver.ThreadingTCPServer.process_request", side_effect=RuntimeError("test")):
            with self.assertRaises(RuntimeError):
                server.process_request(Mock(), source)
        with patch("socketserver.ThreadingTCPServer.process_request") as start:
            server.process_request(Mock(), source)
            start.assert_called_once()

    def test_one_unix_connection_and_peer_check_before_any_forwarding(self):
        ap = Mock()
        server = Mock()
        with (
            patch("tls_relay.socket.socket") as make_socket,
            patch("tls_relay.check_peer") as check_peer,
            patch("tls_relay.pump") as pump,
        ):
            monitor = make_socket.return_value.__enter__.return_value

            def check(stream, expected):
                monitor.connect.assert_called_once_with(tls_relay.INGRESS_SOCKET)
                pump.assert_not_called()
                self.assertIs(stream, monitor)
                self.assertEqual(expected, (10001, 10001))

            check_peer.side_effect = check
            tls_relay.RelayHandler(ap, ("192.0.2.9", 10), server)
            make_socket.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
            check_peer.assert_called_once()
            pump.assert_called_once_with(ap, monitor, stop=server.stop)

    def test_missing_monitor_or_wrong_peer_closes_without_forwarding(self):
        for problem in (ConnectionRefusedError(), ValueError("Wrong local peer")):
            with (
                self.subTest(problem=type(problem)), patch("tls_relay.socket.socket") as make_socket,
                patch("tls_relay.check_peer") as check_peer,
                patch("tls_relay.pump") as pump,
            ):
                if isinstance(problem, OSError):
                    make_socket.return_value.__enter__.return_value.connect.side_effect = problem
                else:
                    check_peer.side_effect = problem
                tls_relay.RelayHandler(Mock(), ("192.0.2.9", 10), Mock())
                pump.assert_not_called()
                make_socket.return_value.__exit__.assert_called_once()
