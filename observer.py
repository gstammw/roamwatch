"""Run usteer without radios and export its remote view to the monitor."""
import fcntl
import ipaddress
import json
import logging
import os
import socket
import socketserver
import struct
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from syslog_server import LimitedSyslogServer, RELAY_SOCKET
from telemetry_worker import TelemetryWorker

LOG = logging.getLogger("usteer-observer")
INTERNAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def syslog_relay_status(enabled):
    if not enabled:
        return "disabled"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as monitor:
            monitor.settimeout(0.5)
            monitor.connect(RELAY_SOCKET)
    except OSError:
        return "unreachable"
    return "reachable"


class SyslogRelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(900)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as monitor:
                monitor.settimeout(10)
                monitor.connect(RELAY_SOCKET)
                while chunk := self.request.recv(8192):
                    monitor.sendall(chunk)
        except (TimeoutError, ConnectionResetError):
            pass
        except OSError as error:
            if time.monotonic() - self.server.last_warning >= 60:
                self.server.last_warning = time.monotonic()
                LOG.warning("Could not forward syslog to the monitor: %s", error)


@contextmanager
def management_syslog():
    port = int(os.environ.get("OBSERVER_SYSLOG_PORT", "0"))
    if port == 0:
        yield
        return
    address = os.environ.get("OBSERVER_IP", "")
    if not address or ipaddress.IPv4Address(address).is_unspecified:
        raise ValueError("The syslog relay requires a specific OBSERVER_IP")
    with LimitedSyslogServer(
        (address, port), SyslogRelayHandler,
        allowed_sources=os.environ.get("OBSERVER_SYSLOG_ALLOWED_SOURCES", ""),
        max_connections=int(os.environ.get("SYSLOG_MAX_CONNECTIONS", "128")),
    ) as server:
        server.last_warning = float("-inf")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        LOG.info("Relaying syslog from %s:%s to the monitor socket", address, port)
        try:
            yield
        finally:
            server.shutdown()


def ubus(method, argument=None):
    cmd = ["ubus", "call", "usteer", method]
    if argument is not None:
        cmd.append(json.dumps(argument))
    output = subprocess.check_output(cmd, timeout=4)
    return json.loads(output) if output.strip() else None


def report(endpoint, token, snapshot):
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(snapshot).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    with INTERNAL_HTTP.open(request, timeout=4) as response:
        return json.load(response)


def interface_for_ipv4(address):
    if not address:
        raise ValueError("USTEER_INTERFACE=auto requires a fixed OBSERVER_IP")
    expected = socket.inet_pton(socket.AF_INET, address)
    siocgifaddr = 0x8915
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            try:
                ifreq = fcntl.ioctl(sock, siocgifaddr, struct.pack("256s", os.fsencode(name)))
            except OSError:
                # Interfaces that only have IPv6 do not have an IPv4 address to query.
                continue
            # Linux ifreq: 16-byte name followed by sockaddr_in.
            if ifreq[20:24] == expected:
                return name
    raise ValueError(f"No network interface has OBSERVER_IP {address}")


def main():
    logging.basicConfig(level=logging.INFO)
    interface = os.environ.get("USTEER_INTERFACE", "management")
    if interface == "auto":
        interface = interface_for_ipv4(os.environ.get("OBSERVER_IP", ""))
    endpoint = os.environ.get("OBSERVER_URL", "http://monitor:8080/api/observer")
    token = os.environ["OBSERVER_TOKEN"]
    interval = float(os.environ.get("OBSERVER_INTERVAL", "3"))
    relay_enabled = int(os.environ.get("OBSERVER_SYSLOG_PORT", "0")) != 0
    socket_path = Path("/var/run/ubus/ubus.sock")
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    socket_path.unlink(missing_ok=True)

    with management_syslog(), ThreadPoolExecutor(max_workers=2) as executor, subprocess.Popen(["ubusd"]) as bus:
        worker = TelemetryWorker(executor)
        try:
            for _ in range(30):
                if socket_path.is_socket():
                    break
                if bus.poll() is not None:
                    raise RuntimeError("ubusd wurde beendet")
                time.sleep(0.1)
            else:
                raise RuntimeError("ubusd-Socket fehlt")
            with subprocess.Popen(["usteerd"]) as daemon:
                try:
                    subprocess.run(["ubus", "-t", "5", "wait_for", "usteer"],
                                   check=True, timeout=7)
                    ubus("set_config", {
                        "interfaces": [interface], "local_mode": False,
                        "ipv6": os.environ.get("USTEER_IPV6") == "1",
                    })
                    LOG.info("usteer empfängt auf %s", interface)
                    failed = False
                    while True:
                        if bus.poll() is not None or daemon.poll() is not None:
                            raise RuntimeError("ubusd oder usteerd wurde beendet")
                        snapshot = {method: ubus(method) for method in ("remote_info", "get_clients")}
                        snapshot["syslog_relay"] = syslog_relay_status(relay_enabled)
                        deployment = worker.report()
                        try:
                            response = report(endpoint, token, {**snapshot, **deployment})
                            worker.receive(deployment, response.get("deployment"), response.get("station_query"))
                            if failed:
                                LOG.info("Monitor wieder erreichbar")
                            failed = False
                        except (OSError, ValueError) as error:
                            if not failed:
                                LOG.warning("Monitor nicht erreichbar: %s", error)
                            failed = True
                        time.sleep(interval)
                finally:
                    daemon.terminate()
        finally:
            bus.terminate()


if __name__ == "__main__":
    main()
