"""Bound concurrent syslog connections and filter their network peers."""
import ipaddress
import socketserver
import threading


class LimitedSyslogServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler, *, allowed_sources="", max_connections=128):
        self.sources = tuple(ipaddress.ip_network(entry.strip(), strict=False)
                             for entry in allowed_sources.split(",") if entry.strip())
        if not 1 <= max_connections <= 1024:
            raise ValueError("Syslog connection limit must be between 1 and 1024")
        self.slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def verify_request(self, request, client_address):
        source = ipaddress.ip_address(client_address[0])
        return not self.sources or any(source in network for network in self.sources)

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
