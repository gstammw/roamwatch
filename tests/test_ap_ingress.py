"""Ephemeral PKI, loopback and kernel Unix streams. No external peers."""
from contextlib import contextmanager, ExitStack
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage, NameOID

import ap_ingress as ingress
import monitor
import tls_relay

HOST = "127.0.0.1"
MAC = "02:00:00:00:00:01"
EVENT = b"<30>Dec 10 12:00:01 fixture-a hostapd: wlan0: AP-STA-CONNECTED 02:00:00:aa:bb:cc"
BSS = dict(kind="bss", bss="wlan0", bssid=MAC, ssid="Fixture")
AGENT = dict(kind="agent", ip="192.0.2.10", version="a" * 64, period="8")


def telemetry(sample):
    return b"<30>Dec 10 12:00:01 fixture-a wifi-monitor-telemetry: " + json.dumps(sample).encode()


def issue(root, label, ca=None, *, identity="ap-a", role=Usage.CLIENT_AUTH, expired=False, server_ip=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(ca[0].subject if ca else name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=2))
            .not_valid_after(now + timedelta(days=-1 if expired else (2 if ca else 120)))
            .add_extension(x509.BasicConstraints(ca=not ca, path_length=None), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                (ca[1] if ca else key).public_key()), False)
            .add_extension(x509.KeyUsage(True, False, False, False, False, not ca, not ca, None, None), True))
    if ca:
        san = (x509.DNSName("collector.test") if label == "server"
               else x509.UniformResourceIdentifier(ingress.PREFIX + identity))
        cert = cert.add_extension(x509.SubjectAlternativeName([san] + ([x509.IPAddress(server_ip)] if server_ip else [])), False)
        if role:
            cert = cert.add_extension(x509.ExtendedKeyUsage([role]), False)
    cert = cert.sign(ca[1] if ca else key, hashes.SHA256())
    (root / (label + ".crt")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if not ca:
        return cert, key
    path = root / (label + ".key")
    path.touch(mode=0o600)
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return cert.fingerprint(hashes.SHA256()).hex()


def eventually(test):
    deadline = time.monotonic() + 3
    while not test():
        if time.monotonic() > deadline:
            raise AssertionError("event did not arrive")
        time.sleep(0.01)


class IngressTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(monitor, "DB", str(self.root / "db")))
        self.metrics = stack.enter_context(patch.object(monitor, "METRICS", Mock()))
        monitor.initialize()
        self.ca = issue(self.root, "ap-ca")
        issue(self.root, "server", self.ca, role=Usage.SERVER_AUTH)
        self.fp = issue(self.root, "client", self.ca)
        self.ap = dict(hostname="fixture-a", ip="192.0.2.10", site="home",
                       radios={"wlan0": dict(bssid=MAC, ssid="Fixture", ess="lan")},
                       policies=dict(syslog="secure_required", telemetry="secure_required"),
                       pins=[{"sha256": self.fp}])
        self.save()
        self.registry = ingress.Registry(self.root / "aps.json")
        self.peer = ingress.Peer("ap-a", self.fp, 0, time.time() + 30)

    def save(self):
        tmp = self.root / "tmp"
        tmp.write_text(json.dumps({"version": 1, "aps": {"ap-a": self.ap}}))
        tmp.replace(self.root / "aps.json")

    def count(self, table="logs"):
        with monitor.database() as conn:
            return conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]

    def connect(self, address, label="client", hostname="collector.test"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(self.root / "ap-ca.crt"))
        if label:
            ctx.load_cert_chain(self.root / (label + ".crt"), self.root / (label + ".key"))
        with socket.create_connection(address, timeout=3) as raw:
            return ctx.wrap_socket(raw, server_hostname=hostname)

    @contextmanager
    def direct(self, sources=HOST):
        with socket.socket() as test:
            test.bind((HOST, 0))
            address = test.getsockname()
        with patch.dict(os.environ, AP_TLS_MODE="direct", AP_TLS_BIND=HOST, AP_TLS_PORT=str(address[1]),
                        AP_TLS_ALLOWED_SOURCES=sources), ingress.listener(monitor.consume_frames, root=self.root):
            yield address

    def test_direct_and_revoked_open_session(self):
        with self.direct() as address, self.connect(address) as tls:
            tls.sendall(EVENT[:7])
            tls.sendall(EVENT[7:] + b"\0" + telemetry(BSS) + b"\n" + telemetry(AGENT) + b"\n")
            eventually(lambda: self.count() == self.count("radios") == self.count("telemetry_agents") == 1)
            self.metrics.accept_bss.assert_called_once()
            with monitor.database() as conn:
                self.assertEqual(tuple(conn.execute("SELECT ap,source FROM logs").fetchone()),
                                 ("fixture-a", "mtls:ap-a"))
            self.ap["pins"] = []
            self.save()
            tls.sendall(EVENT + b"\n")
            self.assertEqual(tls.recv(1), b"")
            self.assertEqual(self.count(), 1)

    def test_system_inventory_authenticated_and_claims_bound(self):
        inventory = dict(kind="system_inventory", version=1, period=300, ap_ip=self.ap["ip"],
                         model="Fixture AP", release="25.12.6")
        monitor.consume_frames([telemetry(inventory)], "mtls:ap-a", self.registry, self.peer)
        self.assertEqual(self.count("ap_system_inventory"), 1)
        for wrong in (dict(ap_ip="192.0.2.11"), dict(bssid=MAC), dict(site="other")):
            monitor.consume_frames([telemetry(inventory | wrong | {"release": "wrong"})],
                                   "mtls:ap-a", self.registry, self.peer)
        with monitor.database() as conn:
            data = json.loads(conn.execute("SELECT snapshot FROM ap_system_inventory").fetchone()[0])
        self.assertEqual((data["trust"], data["release"]), ("mtls", "25.12.6"))

    def test_usteer_keeps_only_the_authenticated_site_at_receipt(self):
        frame = b"<30>Dec 10 12:00:01 fixture-a usteer: 02:00:00:aa:bb:cc wlan0 site=other ess=lan"
        with self.direct() as address, self.connect(address) as tls:
            tls.sendall(frame + b"\n")
            eventually(lambda: self.count() == 1)
        self.ap["site"] = "new-site"
        self.save()
        monitor.consume_frames([frame], "mtls:ap-a", self.registry, self.peer)
        self.ap["policies"]["syslog"] = "legacy"
        self.save()
        monitor.consume_frames([frame], self.ap["ip"], self.registry, None)
        monitor.consume_frames([frame], "mtls:ap-a", None, None)  # A source string alone proves nothing.
        monitor.initialize()
        now = time.time_ns()
        window = {"start_utc_ns": now - 60_000_000_000, "end_utc_ns": now + 60_000_000_000}
        with monitor.database() as conn:
            rows = monitor.wlan_results.tracks(conn, "02:00:00:aa:bb:cc", window)["usteer"]
        self.assertEqual([(r["site"], r["ess"]) for r in rows],
                         [("home", None), ("new-site", None), (None, None), (None, None)])
        for row in monitor.find_logs({}, False):
            self.assertFalse({"site", "ess", "usteer_site"} & row.keys())

    def test_relay_handshake_and_data_on_unix_stream(self):
        endpoint = ingress.Endpoint(ingress.tls_context(self.root), self.registry, monitor.consume_frames)
        with socket.socket() as listener, patch.object(ingress, "OBSERVER", (os.getuid(), os.getgid())):
            listener.bind((HOST, 0))
            listener.listen()
            listener.settimeout(4)
            errors = []

            def bridge():
                try:
                    with listener.accept()[0] as ap, relay:
                        tls_relay.pump(ap, relay, buffer_size=29, idle_timeout=4)
                except Exception as exc:
                    errors.append(exc)

            def receive():
                try:
                    with raw:
                        endpoint.serve(raw, "")
                except Exception as exc:
                    errors.append(exc)

            raw, relay = socket.socketpair()
            self.assertEqual(raw.family, socket.AF_UNIX)
            threads = [threading.Thread(target=job, daemon=True) for job in (bridge, receive)]
            for thread in threads:
                thread.start()
            try:
                with self.connect(listener.getsockname()) as tls:
                    tls.sendall(EVENT + b"\n" + telemetry(BSS) + b"\0")
                    eventually(lambda: self.count() == self.count("radios") == 1)
            finally:
                for thread in threads:
                    thread.join(5)
                    self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])

    def test_wrong_certificates_have_no_effect(self):
        other = issue(self.root, "other")
        with self.direct() as address:
            for label, kwargs in [("untrusted", {"ca": other}), ("expired", {"expired": True}),
                                  ("foreign", {"identity": "ap-b"}), ("unregistered", {}),
                                  ("wrong-role", {"role": Usage.SERVER_AUTH}), ("missing-role", {"role": None}),
                                  ("absent", None)]:
                with self.subTest(label=label):
                    if kwargs is not None:
                        fp = issue(self.root, label, **dict({"ca": self.ca}, **kwargs))
                        if label != "unregistered":
                            self.ap["pins"] = [{"sha256": fp}]
                            self.save()
                    try:
                        with self.connect(address, label if kwargs is not None else None) as tls:
                            tls.sendall(EVENT + b"\n")
                            self.assertEqual(tls.recv(1), b"")
                    except TimeoutError:
                        self.fail("connection was not rejected")
                    except (ssl.SSLError, ConnectionError):
                        pass
                    self.assertEqual(self.count(), 0)
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.connect(address, hostname="other.test")

    def test_replacement_restart_and_overlapping_pins(self):
        second = issue(self.root, "replacement", self.ca)
        now = int(time.time())
        self.ap["pins"].append({"sha256": second, "start": now - 2, "end": now + 60})
        self.save()
        with self.direct() as address, self.connect(address) as client:
            client.sendall(EVENT + b"\n")
            eventually(lambda: self.count() == 1)
            with self.connect(address, "replacement") as tls:
                tls.sendall(EVENT + b"\n")
                eventually(lambda: self.count() == 2)
                self.ap["pins"] = [{"sha256": second}]
                self.save()
                self.assertEqual(client.recv(1), b"")
                tls.sendall(EVENT + b"\n")
                eventually(lambda: self.count() == 3)
        with self.direct() as address, self.connect(address, "replacement") as tls:
            tls.sendall(EVENT + b"\n")
            eventually(lambda: self.count() == 4)

    def test_ownership_before_all_mutations(self):
        foreign = "02:00:00:00:00:02"
        samples = [dict(AGENT, ip="192.0.2.11"), dict(AGENT, site="away"), dict(BSS, bss="wlan1"),
                   dict(BSS, ssid="foreign"), dict(BSS, ap_id="ap-b"), dict(BSS, bssid=foreign),
                   dict(kind="usteer_policy", ap_ip=self.ap["ip"], managed_bssids=[foreign])]
        samples += [dict(kind=kind, bssid=foreign, mac=MAC) for kind in ("station", "station_link", "associations")]
        frames = [telemetry(sample) for sample in samples]
        frames += [EVENT.replace(b"fixture-a", b"fixture-b"), EVENT.replace(b"wlan0", b"wlan1"),
                   b"PROXY TCP4 " + EVENT, b"\xff", telemetry(BSS)[:-1] + b',"bss":"wlan0"}']
        monitor.consume_frames(frames, "mtls:ap-a", self.registry, self.peer)
        self.assertEqual(self.registry.stats["-", "invalid", "rejected"], len(frames))
        for table in ("logs", "telemetry_agents", "radios", "usteer_policy", "association_akm"):
            self.assertEqual(self.count(table), 0)
        self.assertFalse(self.metrics.mock_calls)
        ingress.check_claims(monitor.parse_log(EVENT.decode(), "mtls:ap-a", time.time()),
                             dict(BSS, neighbors=[foreign]), "ap-a", self.ap)

    def test_per_stream_migration_and_plaintext_guard(self):
        monitor.guard_ingress(None)
        monitor.guard_ingress(self.registry)
        with self.assertRaises(ValueError):
            monitor.guard_ingress(None)
        frames = [EVENT, telemetry(BSS)]
        self.ap["policies"].update(syslog="shadow", telemetry="legacy")
        self.save()
        monitor.consume_frames(frames, "mtls:ap-a", self.registry, self.peer)
        self.assertEqual(self.count(), 0)
        self.assertFalse(self.metrics.mock_calls)
        monitor.consume_frames(frames, "observer", self.registry, None)
        self.assertEqual(self.registry.stats["ap-a", "syslog", "matched"], 1)
        self.ap["policies"].update(syslog="secure_required", telemetry="shadow")
        self.save()
        monitor.consume_frames(frames, "mtls:ap-a", self.registry, self.peer)
        monitor.consume_frames(frames, self.ap["ip"], self.registry, None)
        self.assertEqual(self.registry.stats["ap-a", "telemetry", "matched"], 1)
        self.ap["policies"]["telemetry"] = "secure_required"
        self.save()
        monitor.consume_frames(frames, "observer", self.registry, None)
        self.assertEqual(self.count(), 2)
        self.assertEqual(self.metrics.accept_bss.call_count, 2)
        (self.root / "aps.json").write_text("{}")
        with self.assertRaises(ValueError):
            monitor.consume_frames(frames, "observer", self.registry, None)

    def test_deadlines_limits_and_shutdown(self):
        endpoint = ingress.Endpoint(ingress.tls_context(self.root), self.registry, monitor.consume_frames,
                                    handshake_timeout=0.05)
        with socket.socket() as server:
            server.bind((HOST, 0))
            server.listen()
            with socket.create_connection(server.getsockname()) as slow, server.accept()[0] as raw:
                slow.sendall(b"\x16")
                with self.assertRaises(TimeoutError):
                    endpoint.serve(raw, (HOST, 0))
            self.assertFalse(endpoint.connections or endpoint.streams)
        with self.direct() as address:
            with self.connect(address) as tls:
                tls.sendall(b"x" * (ingress.MAX_FRAME + 1))
                self.assertEqual(tls.recv(1), b"")
            live = self.connect(address)
            live.sendall(EVENT + b"\n")
            eventually(lambda: self.count() == 1)
        with live:
            self.assertEqual(live.recv(1), b"")
        with self.direct("192.0.2.10") as address:
            with self.assertRaises((ssl.SSLError, ConnectionError)):
                self.connect(address)
        with self.assertRaises(ValueError), self.direct(""):
            pass
