"""Limit concurrent receivers and filter their network peers."""
import ipaddress
import socketserver
import threading
from contextlib import contextmanager
from pathlib import Path


RELAY_SOCKET = "/run/roamwatch-relay/syslog.sock"


class BoundedRequests:
    daemon_threads = True

    def __init__(self, address, handler, *, max_connections=128):
        if not 1 <= max_connections <= 1024:
            raise ValueError("Connection limit must be between 1 and 1024")
        self.slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class LimitedSyslogServer(BoundedRequests, socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self, address, handler, *, allowed_sources="", max_connections=128):
        self.sources = tuple(ipaddress.ip_network(entry.strip(), strict=False)
                             for entry in allowed_sources.split(",") if entry.strip())
        super().__init__(address, handler, max_connections=max_connections)

    def verify_request(self, request, client_address):
        source = ipaddress.ip_address(client_address[0])
        return not self.sources or any(source in network for network in self.sources)


class LimitedRelayServer(BoundedRequests, socketserver.ThreadingUnixStreamServer):
    pass


@contextmanager
def local_relay(path, handler, max_connections):
    # Only the monitor owns this directory. The observer mounts it read-only.
    path = Path(path)
    if path.is_socket():
        path.unlink()
    with LimitedRelayServer(str(path), handler, max_connections=max_connections) as server:
        try:
            path.chmod(0o660)
            yield server
        finally:
            path.unlink()
