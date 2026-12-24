"""Offline admin key issuance and bounded sender integration fixtures."""
from contextlib import ExitStack
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from test_ap_ingress import issue, eventually, HOST, MAC, EVENT, Usage, telemetry, BSS
import monitor
import ap_ingress as ingress

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("offline_tls", ROOT / "scripts/prepare-ap-tls.py")
offline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(offline)
STUNNEL = shutil.which("stunnel") or shutil.which("stunnel4")


class SenderTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(monitor, "DB", str(root / "test.sqlite")))
        monitor.initialize()
        self.addCleanup(os.umask, os.umask(0o077))
        ca = issue(root, "ap-ca")
        server_ca = issue(root, "server-ca")
        address = ipaddress.IPv4Address("192.0.2.58")
        issue(root, "server", server_ca, role=Usage.SERVER_AUTH, server_ip=address)
        (root / "issuer.key").write_bytes(ca[1].private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ap = dict(hostname="fixture-a", ip="192.0.2.10", site="home",
                  radios={"wlan0": dict(bssid=MAC, ssid="Fixture", ess="lan")},
                  policies=dict(syslog="secure_required", telemetry="secure_required"), pins=[])
        (root / "aps.json").write_text(json.dumps({"version": 1, "aps": {"ap-a": ap}}))
        self.args = SimpleNamespace(issuer_key=root / "issuer.key", issuer_cert=root / "ap-ca.crt",
                                    server_ca=root / "server-ca.crt", server_cert=root / "server.crt",
                                    inventory=root / "aps.json", ap="ap-a", destination=address,
                                    server_ip=address, port=15514, days=60, overlap=3600,
                                    telemetry=True, syslog=True, out=root / "first")

    def test_isolated_issuer_rotation_and_tls(self):
        first = offline.prepare(self.args)
        self.args.inventory = self.root / "first/aps.next.json"
        self.args.out = self.root / "second"
        second = offline.prepare(self.args)
        self.assertNotEqual(first, second)
        self.assertFalse(json.loads((self.root / "aps.json").read_bytes())["aps"]["ap-a"]["pins"])
        shutil.copyfile(self.args.out / "aps.next.json", self.root / "aps.json")
        pins = ingress.Registry(self.root / "aps.json").aps["ap-a"]["pins"]
        self.assertEqual(pins[0]["sha256"], second)
        self.assertEqual(pins[1]["sha256"], first)
        self.assertEqual(pins[1]["end"] - pins[1]["start"], 3600)
        with socket.socket() as test:
            test.bind((HOST, 0))
            port = test.getsockname()[1]
        with patch.dict(os.environ, AP_TLS_MODE="direct", AP_TLS_BIND=HOST, AP_TLS_PORT=str(port),
                        AP_TLS_ALLOWED_SOURCES=HOST), ingress.listener(monitor.consume_frames, root=self.root):
            for folder, pin in (("first", first), ("second", second)):
                path = self.root / folder / pin
                self.assertEqual((path / "client.key").stat().st_mode & 0o777, 0o600)
                self.assertEqual(set(f.name for f in path.iterdir()),
                                 {"client.key", "client.crt", "server-ca.crt", "validity", "tunnel.conf"})
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.load_verify_locations(cafile=str(path / "server-ca.crt"))
                ctx.load_cert_chain(path / "client.crt", path / "client.key")
                with socket.create_connection((HOST, port), timeout=3) as raw:
                    with ctx.wrap_socket(raw, server_hostname=str(self.args.server_ip)) as client:
                        client.sendall(EVENT + b"\0")
                with socket.create_connection((HOST, port), timeout=3) as raw:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        ctx.wrap_socket(raw, server_hostname="192.0.2.59")
            eventually(lambda: self.count("logs") == 2)

    def count(self, table):
        with monitor.database() as conn:
            return conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]

    def test_constraints(self):
        for key, value in (("overlap", 86401), ("ap", "ap-b"), ("days", 0), ("port", 0),
                           ("server_ip", ipaddress.IPv4Address("192.0.2.59"))):
            with patch.object(self.args, key, value), self.assertRaises((ValueError, subprocess.CalledProcessError)):
                offline.prepare(self.args)
        self.args.issuer_key.chmod(0o644)
        with self.assertRaises(ValueError):
            offline.prepare(self.args)
        self.assertFalse(self.args.out.exists())

    def test_scoped_listeners(self):
        for name, port, other in (("syslog", "15515", "15516"), ("telemetry", "15516", "15515")):
            config = offline.tunnel_config(self.args.server_ip, "192.0.2.50", 15514, name == "syslog",
                                           name == "telemetry", "a" * 64)
            self.assertIn(f"accept = 127.0.0.1:{port}", config)
            self.assertNotIn(other, config)
            self.assertIn("verifyChain = yes", config)
            self.assertIn("checkIP = 192.0.2.58", config)
            self.assertIn("connect = 192.0.2.50:15514", config)

    def test_runner_blocks_bad_time_or_permissions(self):
        pin = offline.prepare(self.args)
        slot = self.args.out / pin
        text = (ROOT / "openwrt/roamwatch-tls-run").read_text()
        text = (text.replace("/etc/roamwatch-tls", str(self.args.out)).replace("0:0:", f"{os.getuid()}:{os.getgid()}:")
                .replace("/usr/bin/stunnel", "/bin/echo").replace("sleep 30", "exit 44"))
        for now, expected in ((int(time.time()), 0), (1, 44), (4000000000, 44)):
            run = subprocess.run(["sh", "-c", text.replace("$(date +%s)", str(now))],
                                 timeout=2, capture_output=True)
            self.assertEqual(run.returncode, expected, run.stderr)
            self.assertEqual(run.stdout, b"tunnel.conf\n" if not expected else b"")
        (slot / "client.key").chmod(0o644)
        self.assertEqual(subprocess.run(["sh", "-c", text], timeout=2).returncode, 1)

    def test_stock_logread_selection(self):
        path = self.root / "syslog.mode"
        script = (ROOT / "openwrt/roamwatch-tls.init").read_text()
        script = (script.replace("/etc/roamwatch-tls", str(self.root))
                  .replace("0:0:", f"{os.getuid()}:{os.getgid()}:")
                  .replace("/usr/bin/stunnel", "/bin/sh").replace("/usr/sbin/roamwatch-tls-run", "/bin/sh"))
        for mode, remote, expected in (("shadow", 1, True), ("secure_required", 1, False),
                                       ("secure_required", 0, True), ("invalid", 0, False)):
            path.write_text(mode + "\n")
            mock = """
procd_open_instance() { :; }
procd_set_param() { echo "$*"; }
procd_close_instance() { :; }
config_load() { :; }
uci() {
  case "$3" in
      *.log_remote) echo REMOTE ;;
      *.log_ip) echo 192.0.2.58 ;;
      *.log_hostname) echo fixture-a ;;
      *) return 1 ;;
  esac
}
start_service
""".replace("REMOTE", str(remote))
            run = subprocess.run(["sh", "-c", script + mock], capture_output=True, timeout=2)
            self.assertEqual(run.returncode == 0, expected, run.stderr)
            self.assertEqual(b"logread -f -h fixture-a -r 127.0.0.1 15515" in run.stdout, expected)

    @unittest.skipUnless(STUNNEL, "stunnel binary required for sender integration")
    def test_actual_stunnel_loopback(self):
        pin = offline.prepare(self.args)
        slot = self.args.out / pin
        shutil.copyfile(self.args.out / "aps.next.json", self.root / "aps.json")
        with ExitStack() as stack:
            ports = []
            for _ in range(3):
                probe = stack.enter_context(socket.socket())
                probe.bind((HOST, 0))
                ports.append(probe.getsockname()[1])
        config = (slot / "tunnel.conf").read_text().replace("/etc/roamwatch-tls/" + pin, str(slot))
        config = config.replace("setuid = 65534\nsetgid = 65534\n", "")
        config = config.replace("connect = 192.0.2.58:15514", f"connect = {HOST}:{ports[0]}")
        for old, new in zip((15515, 15516), ports[1:]):
            config = config.replace(f"accept = {HOST}:{old}", f"accept = {HOST}:{new}")
        (slot / "test.conf").write_text(config)
        with patch.dict(os.environ, AP_TLS_MODE="direct", AP_TLS_BIND=HOST, AP_TLS_PORT=str(ports[0]),
                        AP_TLS_ALLOWED_SOURCES=HOST), ingress.listener(monitor.consume_frames, root=self.root):
            process = subprocess.Popen([STUNNEL, "test.conf"], cwd=slot)
            try:
                for port, frame, table in zip(ports[1:], [EVENT, telemetry(BSS)], ["logs", "radios"]):
                    def send():
                        try:
                            with socket.create_connection((HOST, port), timeout=2) as raw:
                                raw.sendall(frame + b"\n")
                                raw.shutdown(socket.SHUT_WR)
                            return True
                        except ConnectionRefusedError:
                            return False
                    eventually(send)
                    eventually(lambda: self.count(table) == 1)
            finally:
                process.terminate()
                process.wait(timeout=5)
