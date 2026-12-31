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
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path

from ap_reboot_worker import RebootWorker
from observer_channel import Client, OBSERVER
from syslog_server import LimitedSyslogServer, RELAY_SOCKET
from telemetry_worker import TelemetryWorker
from tls_relay import management_tls

LOG = logging.getLogger("usteer-observer")
UBUS_SOCKET = Path("/var/run/ubus/ubus.sock")
UBUS_ACL_DIR = "/etc/roamwatch/ubus-acl.d"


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


def configure_usteer(interface):
    try:
        subprocess.run(["ubus", "-t", "5", "wait_for", "usteer"], check=True, timeout=7)
        ubus("set_config", {
            "interfaces": [interface], "local_mode": False,
            "ipv6": os.environ.get("USTEER_IPV6") == "1",
        })
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("Could not start usteer on the private ubus; check the observer ACL") from error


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


def verify_identity():
    import pwd
    try:
        user = pwd.getpwnam("observer")
    except KeyError:
        raise SystemExit("Missing observer account in image") from None
    if (os.geteuid(), os.getegid()) != OBSERVER or (user.pw_uid, user.pw_gid) != OBSERVER:
        raise SystemExit("Observer image, runtime user and configured ID must match")


def main():
    verify_identity()
    logging.basicConfig(level=logging.INFO)
    interface = os.environ.get("USTEER_INTERFACE", "management")
    if interface == "auto":
        interface = interface_for_ipv4(os.environ.get("OBSERVER_IP", ""))
    if (os.environ.get("OBSERVER_CHANNEL") != "unix" or os.environ.get("OBSERVER_TOKEN")
            or os.environ.get("OBSERVER_URL")):
        raise SystemExit("Use the private observer channel. HTTP reporting was removed.")
    interval = float(os.environ.get("OBSERVER_INTERVAL", "3"))
    if not 1 <= interval <= 30:
        raise ValueError("OBSERVER_INTERVAL must be between 1 and 30 seconds")
    relay_enabled = int(os.environ.get("OBSERVER_SYSLOG_PORT", "0")) != 0
    UBUS_SOCKET.unlink(missing_ok=True)

    with (
        closing(Client()) as client,
        management_syslog(),
        management_tls(),
        ThreadPoolExecutor(max_workers=2) as executor,
        ThreadPoolExecutor(max_workers=1) as maintenance_executor,
        subprocess.Popen(["ubusd", "-A", UBUS_ACL_DIR]) as bus,
    ):
        try:
            worker = TelemetryWorker(executor)
            maintenance = RebootWorker(maintenance_executor, client.name.decode("ascii"))
            for _ in range(30):
                if bus.poll() is not None:
                    raise RuntimeError("ubusd wurde beendet")
                if UBUS_SOCKET.is_socket():
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("ubusd-Socket fehlt")
            with subprocess.Popen(["usteerd"]) as daemon:
                try:
                    configure_usteer(interface)
                    LOG.info("usteer empfängt auf %s", interface)
                    failed = 0
                    while True:
                        if bus.poll() is not None or daemon.poll() is not None:
                            raise RuntimeError("ubusd oder usteerd wurde beendet")
                        try:
                            client.connect()
                            sampled = time.monotonic_ns()
                            snapshot = {method: ubus(method) for method in ("remote_info", "get_clients")}
                            snapshot["syslog_relay"] = syslog_relay_status(relay_enabled)
                            deployment = worker.report()
                            reboot = maintenance.report()
                            response = client.exchange({**snapshot, **deployment, **reboot}, sampled)
                            worker.receive(deployment, response.get("deployment"), response.get("station_query"))
                            if "maintenance" in response:
                                maintenance.receive(reboot, response["maintenance"])
                            if failed:
                                LOG.info("Monitor wieder erreichbar")
                            failed = 0
                        except (EOFError, OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
                            client.close()
                            if not failed:
                                LOG.warning("Private monitor exchange unavailable (%s)", type(error).__name__)
                            failed = min(5, failed + 1)
                        # Never resend a sample. Unacknowledged results stay with the worker.
                        time.sleep(max(interval, 2 ** (failed - 1)) if failed else interval)
                finally:
                    daemon.terminate()
        finally:
            bus.terminate()


if __name__ == "__main__":
    main()
