"""Forward opaque TLS bytes between an AP connection and the monitor."""

import errno
import ipaddress
import logging
import os
import selectors
import socket
import socketserver
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field

from observer_channel import MONITOR, check_peer

LOG = logging.getLogger("tls-relay")
INGRESS_SOCKET = "/run/roamwatch-ingress/ingress-tls.sock"
CONNECTIONS_PER_SOURCE = 8


@dataclass
class _Direction:
    buffered: bytearray = field(default_factory=bytearray)
    eof: bool = False
    deadline: float | None = None

    def read(self, source, buffer_size, write_timeout):
        try:
            data = source.recv(buffer_size - len(self.buffered))
        except BlockingIOError:
            return False
        except ConnectionResetError:
            data = b""
        if data:
            if not self.buffered:
                self.deadline = time.monotonic() + write_timeout
            self.buffered.extend(data)
        else:
            self.eof = True
        return True

    def write(self, destination, write_timeout):
        try:
            sent = destination.send(self.buffered)
        except BlockingIOError:
            return False
        except (BrokenPipeError, ConnectionResetError):
            # The other direction may still contain a final TLS alert or reply.
            self.buffered.clear()
            self.deadline = None
            self.eof = True
            return False
        if not sent:
            raise ConnectionError("TLS relay socket stopped writing")
        del self.buffered[:sent]
        self.deadline = time.monotonic() + write_timeout if self.buffered else None
        return True


def pump(left, right, *, idle_timeout=900, write_timeout=10, buffer_size=65536, stop=None):
    """Copy in both directions. The caller owns both sockets."""
    if buffer_size < 1:
        raise ValueError("TLS relay buffer size must be positive")
    forward, reverse = _Direction(), _Direction()
    endpoints = ((left, forward, reverse), (right, reverse, forward))
    for stream, _, _ in endpoints:
        stream.setblocking(False)

    idle_deadline = time.monotonic() + idle_timeout
    with selectors.DefaultSelector() as selector:
        while stop is None or not stop.is_set():
            now = time.monotonic()
            deadlines = [idle_deadline]
            for stream, outgoing, incoming in endpoints:
                if incoming.deadline is not None:
                    if incoming.deadline <= now:
                        raise TimeoutError("TLS relay write stalled")
                    deadlines.append(incoming.deadline)

                events = 0
                if not outgoing.eof and len(outgoing.buffered) < buffer_size:
                    events |= selectors.EVENT_READ
                if incoming.buffered:
                    events |= selectors.EVENT_WRITE
                registered = selector.get_map().get(stream.fileno())
                if events and registered is None:
                    selector.register(stream, events, (outgoing, incoming))
                elif events and registered.events != events:
                    selector.modify(stream, events, (outgoing, incoming))
                elif not events and registered is not None:
                    selector.unregister(stream)

            if not selector.get_map():
                return
            if idle_deadline <= now:
                raise TimeoutError("TLS relay idle timeout")
            wait = min(deadlines) - now
            if stop is not None:
                wait = min(wait, 0.25)
            for key, events in selector.select(wait):
                stream = key.fileobj
                outgoing, incoming = key.data
                if events & selectors.EVENT_WRITE:
                    if incoming.write(stream, write_timeout):
                        idle_deadline = time.monotonic() + idle_timeout
                    if incoming.eof and not incoming.buffered:
                        _half_close(stream)
                if (events & selectors.EVENT_READ and not outgoing.eof
                        and outgoing.read(stream, buffer_size, write_timeout)):
                    idle_deadline = time.monotonic() + idle_timeout
                    if outgoing.eof and not outgoing.buffered:
                        _half_close(right if stream is left else left)


def _half_close(stream):
    try:
        stream.shutdown(socket.SHUT_WR)
    except OSError as error:
        if error.errno not in (errno.ENOTCONN, errno.EPIPE, errno.ECONNRESET):
            raise


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as monitor:
                monitor.settimeout(3)
                monitor.connect(INGRESS_SOCKET)
                check_peer(monitor, MONITOR)
                pump(self.request, monitor, stop=self.server.stop)
        except (OSError, ValueError) as error:
            LOG.debug("TLS relay connection ended (%s)", type(error).__name__)


class RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self, address, *, allowed_sources, max_connections):
        self.sources = tuple(ipaddress.IPv4Network(entry.strip()) for entry in allowed_sources.split(",")
                             if entry.strip())
        if not self.sources or any(not net.prefixlen for net in self.sources):
            raise ValueError("The TLS relay requires OBSERVER_TLS_ALLOWED_SOURCES")
        if not 1 <= max_connections <= 1024:
            raise ValueError("TLS_MAX_CONNECTIONS must be between 1 and 1024")
        self.stop = threading.Event()
        self.active = Counter()
        self.active_lock = threading.Lock()
        self.max_connections = max_connections
        self.request_queue_size = max_connections
        super().__init__(address, RelayHandler)

    def verify_request(self, request, client_address):
        source = ipaddress.IPv4Address(client_address[0])
        return any(source in network for network in self.sources)

    def process_request(self, request, client_address):
        source = client_address[0]
        with self.active_lock:
            admitted = (self.active[source] < CONNECTIONS_PER_SOURCE
                        and self.active.total() < self.max_connections)
            if admitted:
                self.active[source] += 1
        if not admitted:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release(source)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(client_address[0])

    def _release(self, source):
        with self.active_lock:
            self.active[source] -= 1
            if not self.active[source]:
                del self.active[source]


@contextmanager
def management_tls():
    port = int(os.environ.get("OBSERVER_TLS_PORT", "0"))
    if port == 0:
        yield
        return
    if not 1 <= port <= 65535:
        raise ValueError("OBSERVER_TLS_PORT must be 0 or a valid TCP port")
    address = os.environ.get("OBSERVER_IP", "")
    if not address or ipaddress.IPv4Address(address).is_unspecified:
        raise ValueError("The TLS relay requires a specific OBSERVER_IP")
    with RelayServer(
        (address, port),
        allowed_sources=os.environ.get("OBSERVER_TLS_ALLOWED_SOURCES", ""),
        max_connections=int(os.environ.get("TLS_MAX_CONNECTIONS", "32")),
    ) as server:
        listener = threading.Thread(target=server.serve_forever, daemon=True)
        listener.start()
        LOG.info("Relaying AP TLS from %s:%s to the monitor socket", address, port)
        try:
            yield
        finally:
            server.stop.set()
            server.shutdown()
            listener.join()
