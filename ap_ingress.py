"""Authenticated AP ingress. The observer never terminates TLS."""
from collections import Counter
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from datetime import timezone
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import stat
import threading
import time

from clients import TELEMETRY, canonical_mac
from observer_channel import OBSERVER, check_peer, check_directory
import btm_dialogs
from roam_events import Endpoint as EventEndpoint, SECOND
from syslog_server import LimitedSyslogServer, local_relay

LOG = logging.getLogger("ap-ingress")
ROOT = Path("/run/roamwatch-ap-tls")
SOCKET = Path("/run/roamwatch-ingress/ingress-tls.sock")
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
IFACE = re.compile(r"[a-zA-Z0-9_.-]{1,32}")
PREFIX = "urn:roamwatch:ap:"
MAX_FRAME = 16384
MODES = ("legacy", "shadow", "secure_required")


def require(ok):
    if not ok:
        raise ValueError("Invalid AP inventory, credential or identity")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


@dataclass(frozen=True)
class Peer:
    name: str
    fingerprint: str
    start: float
    end: float


def peer_identity(tls):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    der = tls.getpeercert(binary_form=True)
    require(der)
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("Missing AP certificate extension") from exc
    require(not basic.ca and list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH])
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    require(len(san) == len(uris) == 1 and uris[0].startswith(PREFIX))
    name = uris[0][len(PREFIX):]
    require(ID.fullmatch(name))
    def timestamp(attr):
        utc = getattr(cert, attr + "_utc", None)
        return (utc or getattr(cert, attr).replace(tzinfo=timezone.utc)).timestamp()

    return Peer(name, hashlib.sha256(der).hexdigest(),
                timestamp("not_valid_before"), timestamp("not_valid_after"))


def tls_context(root):
    key = root / "server.key"
    meta = key.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_mode & 0o027 == 0)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.options |= ssl.OP_NO_TICKET | ssl.OP_NO_RENEGOTIATION
    ctx.num_tickets = 0
    ctx.load_verify_locations(cafile=str(root / "ap-ca.crt"))
    ctx.load_cert_chain(root / "server.crt", key, password=lambda: b"")
    return ctx


def validate_inventory(data):
    require(isinstance(data, dict) and set(data) == {"version", "aps"} and type(data["version"]) is int
            and data["version"] == 1 and isinstance(data["aps"], dict) and 1 <= len(data["aps"]) <= 512)
    hosts, addresses, bssids, pins = {}, set(), set(), set()
    for name, ap in data["aps"].items():
        require(ID.fullmatch(name) and isinstance(ap, dict))
        fields = {"hostname", "site", "ip", "radios", "policies", "pins"}
        require(set(ap) == fields)
        for key in ("hostname", "site"):
            require(isinstance(ap[key], str) and ID.fullmatch(ap[key]))
        host = ap["hostname"]
        require(host not in hosts and isinstance(ap["ip"], str) and ap["ip"] not in addresses)
        address = ipaddress.IPv4Address(ap["ip"])
        require(not (address.is_loopback or address.is_multicast or address.is_unspecified))
        hosts[host] = name
        addresses.add(ap["ip"])
        require(isinstance(ap["policies"], dict) and set(ap["policies"]) == {"syslog", "telemetry"})
        require(all(mode in MODES for mode in ap["policies"].values()))
        require(isinstance(ap["pins"], list) and len(ap["pins"]) <= 2)
        for index, pin in enumerate(ap["pins"]):
            require(isinstance(pin, dict) and set(pin) == ({"sha256"} if not index else {"sha256", "start", "end"}))
            fp = pin["sha256"]
            require(isinstance(fp, str) and re.fullmatch("[0-9a-f]{64}", fp) and fp not in pins)
            pins.add(fp)
            if index:
                require(type(pin["start"]) is int and type(pin["end"]) is int
                        and 0 < pin["end"] - pin["start"] <= 86400)
        require(isinstance(ap["radios"], dict) and 1 <= len(ap["radios"]) <= 128)
        for iface, radio in ap["radios"].items():
            require(IFACE.fullmatch(iface) and isinstance(radio, dict)
                    and set(radio) == {"bssid", "ssid", "ess"})
            mac = radio["bssid"]
            require(isinstance(mac, str) and canonical_mac(mac) == mac and mac not in bssids
                    and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1)
            require(isinstance(radio["ssid"], str) and 1 <= len(radio["ssid"].encode()) <= 32
                    and isinstance(radio["ess"], str) and ID.fullmatch(radio["ess"]))
            bssids.add(mac)
    return data["aps"], hosts


def check_claims(row, sample, name, ap):
    require(row[2] == ap["hostname"])
    radios = ap["radios"]
    if row[8] is not None:
        require(row[8] in radios)
    iface = row[8]
    if sample is None:
        return iface, radios.get(iface, {})
    require(isinstance(sample, dict))
    for field, expected in (("ap_id", name), ("site", ap["site"]), ("ip", ap["ip"]),
                            ("ap_ip", ap["ip"]), ("hostname", ap["hostname"])):
        require(field not in sample or sample[field] == expected)
    kind = sample.get("kind")
    require(kind in ("agent", "bss", "station", "station_link", "associations", "usteer_policy", "system_inventory", "roam_event", "btm_event", "diagnostic_sample"))
    if kind in ("agent", "usteer_policy", "system_inventory"):
        require(not {"bss", "iface", "interface", "ssid", "ess", "bssid"} & sample.keys())
    if kind == "agent":
        require(sample.get("ip") == ap["ip"])
    if kind in ("usteer_policy", "system_inventory"):
        require(sample.get("ap_ip") == ap["ip"])
    owned = {radio["bssid"]: iface for iface, radio in radios.items()}
    managed = sample.get("managed_bssids", [])
    require(isinstance(managed, list) and all(canonical_mac(b) in owned for b in managed))
    if kind not in ("agent", "usteer_policy", "system_inventory") or "bssid" in sample:
        bssid = canonical_mac(sample.get("bssid"))
        require(bssid in owned)
        iface = owned[bssid]
        require(kind != "bss" or sample.get("bss") == iface)
        require(all(sample.get(k, iface) == iface for k in ("bss", "iface", "interface")))
        radio = radios[iface]
        require(all(sample.get(k, radio[k]) == radio[k] for k in ("ssid", "ess")))
    # Neighbor lists and peers are references, never claims of ownership.
    return iface, radios.get(iface, {})


class Registry:
    """Reload a complete, atomically replaced inventory before admitting each batch."""
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.version = None
        self.stats = Counter()
        self.recent = {}
        self.refresh()

    def refresh(self):
        item = self.path.lstat()
        require(stat.S_ISREG(item.st_mode) and 0 < item.st_size <= 1024 * 1024)
        version = item.st_ino, item.st_mtime_ns, item.st_size, item.st_ctime_ns
        if version != self.version:
            data = json.loads(self.path.read_bytes(), object_pairs_hook=unique)
            self.aps, self.hosts = validate_inventory(data)
            self.version = version
            self.recent.clear()
            self.stats.clear()

    def verify(self, peer):
        if peer is not None:
            now = time.time()
            ap = self.aps.get(peer.name)
            require(ap and peer.start <= now < peer.end and any(
                pin["sha256"] == peer.fingerprint and ("end" not in pin or pin["start"] <= now < pin["end"])
                for pin in ap["pins"]))

    def active(self, peer):
        with self.lock:
            self.refresh()
            self.verify(peer)

    def filter(self, frames, source, peer, parse, service, *, with_context=False):
        accepted = []
        with self.lock:
            self.refresh()
            self.verify(peer)
            received = time.time()
            for frame in frames:
                if not frame:
                    continue
                try:
                    line = frame.decode("utf-8")
                    row = parse(line, source, received)
                    require(row and row[5] is not None and row[2] in self.hosts)
                    name = self.hosts[row[2]]
                    ap = self.aps[name]
                    require(peer.name == name if peer else source in ("observer", ap["ip"]))
                    kind = "telemetry" if row[4] == TELEMETRY else "syslog"
                    mode = ap["policies"][kind]
                    sample = None
                    if kind == "telemetry":
                        sample = json.loads(service.match(row[6])["body"], object_pairs_hook=unique)
                        require(isinstance(sample, dict))
                    iface, radio = check_claims(row, sample, name, ap)
                    side = "tls" if peer else "plain"
                    if sample and sample["kind"] in ("roam_event", "btm_event", "diagnostic_sample"):
                        require(peer is not None and mode == "secure_required")
                    endpoint = EventEndpoint(name, ap["site"], radio.get("ess"), radio.get("bssid"),
                                             iface, "mtls" if peer else "inventory")
                    if sample and sample["kind"] == "btm_event":
                        require(btm_dialogs.structured(sample, endpoint, round(received * SECOND)))
                    if mode == "shadow":
                        # Only one side can enter storage. Keep bounded hashes for comparison.
                        digest = hashlib.sha256(frame).digest()
                        bucket = self.recent.setdefault((name, kind), {})
                        other = bucket.pop(digest, None)
                        if other and other[0] != side and time.monotonic() - other[1] <= 30:
                            self.stats[name, kind, "matched"] += 1
                        else:
                            if len(bucket) >= 128:
                                bucket.pop(next(iter(bucket)))
                            bucket[digest] = (side, time.monotonic())
                        self.stats[name, kind, side] += 1
                        if peer:
                            continue
                    elif (mode == "secure_required") != bool(peer):
                        self.stats[name, kind, "blocked"] += 1
                        continue
                    self.stats[name, kind, "admitted"] += 1
                    if with_context:
                        accepted.append((row, endpoint))
                    else:
                        accepted.append(row)
                except (ValueError, RecursionError, TypeError, OverflowError):
                    self.stats["-", "invalid", "rejected"] += 1
        return accepted

    def summary(self):
        with self.lock:
            return [{"ap_id": name, "stream": kind, "outcome": outcome, "frames": count}
                    for (name, kind, outcome), count in sorted(self.stats.items())]


def receive_frames(stream, source, consume, *, registry=None, peer=None, idle=900, frame_timeout=10):
    pending = b""
    last = time.monotonic()
    started = None
    while True:
        now = time.monotonic()
        remaining = min(last + idle, started + frame_timeout if started is not None else last + idle) - now
        if remaining <= 0:
            raise TimeoutError("AP stream timed out")
        stream.settimeout(min(remaining, 1) if peer else remaining)
        try:
            chunk = stream.recv(8192)
        except TimeoutError:
            if not peer:
                raise
            registry.active(peer)
            continue
        if not chunk:
            return
        last = time.monotonic()
        frames = (pending + chunk).replace(b"\0", b"\n").split(b"\n")
        pending = frames.pop()
        if len(pending) > MAX_FRAME or (registry and any(len(frame) > MAX_FRAME for frame in frames)):
            raise ValueError("Oversized AP frame")
        if frames:
            consume(frames, source, registry, peer)
        if registry and (not pending or frames or started is None):
            started = last if pending else None


class Endpoint:
    def __init__(self, context, registry, consume, *, handshake_timeout=5):
        self.context, self.registry, self.consume = context, registry, consume
        self.handshake_timeout = handshake_timeout
        self.handshakes = threading.BoundedSemaphore(8)
        self.lock = threading.Lock()
        self.connections = Counter()
        self.closing = False
        self.streams = set()

    @contextmanager
    def quota(self, key, limit):
        with self.lock:
            if self.connections[key] >= limit:
                raise ValueError("AP connection limit")
            self.connections[key] += 1
        try:
            yield
        finally:
            with self.lock:
                self.connections[key] -= 1
                if not self.connections[key]:
                    del self.connections[key]

    def serve(self, raw, address):
        relay = raw.family == socket.AF_UNIX
        if relay:
            check_peer(raw, OBSERVER)
        source = self.quota(("ip", address[0]), 8) if not relay else ExitStack()
        with source, self.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as tls:
            with self.lock:
                if self.closing:
                    return
                self.streams.add(tls)
            try:
                if not self.handshakes.acquire(blocking=False):
                    raise ValueError("Handshake limit reached")
                try:
                    tls.settimeout(self.handshake_timeout)
                    tls.do_handshake()
                    peer = peer_identity(tls)
                    self.registry.active(peer)
                finally:
                    self.handshakes.release()
                with self.quota(("ap", peer.name), 4):
                    receive_frames(tls, "mtls:" + peer.name, self.consume,
                                   registry=self.registry, peer=peer)
            finally:
                with self.lock:
                    self.streams.discard(tls)

    def stop(self):
        with self.lock:
            self.closing = True
            for stream in self.streams:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.server.endpoint.serve(self.request, self.client_address)
        except (OSError, ValueError, RecursionError) as error:
            LOG.warning("AP TLS stream closed (%s)", type(error).__name__)


@contextmanager
def listener(consume, *, root=ROOT):
    mode = os.environ.get("AP_TLS_MODE", "off")
    if mode == "off":
        yield None
        return
    if mode not in ("direct", "relay"):
        raise ValueError("Invalid AP_TLS_MODE")
    limit = int(os.environ.get("TLS_MAX_CONNECTIONS", "32"))
    registry = Registry(root / "aps.json")
    endpoint = Endpoint(tls_context(root), registry, consume)
    with ExitStack() as stack:
        if mode == "direct":
            host = str(ipaddress.IPv4Address(os.environ["AP_TLS_BIND"]))
            port = int(os.environ.get("AP_TLS_PORT", "15514"))
            sources = os.environ.get("AP_TLS_ALLOWED_SOURCES", "").strip()
            require(host != "0.0.0.0" and 1024 <= port <= 65535 and any(x.strip() for x in sources.split(",")))
            for entry in sources.split(","):
                require(ipaddress.IPv4Network(entry.strip()).prefixlen > 0)
            server = stack.enter_context(LimitedSyslogServer((host, port), Handler,
                                                            allowed_sources=sources, max_connections=limit))
        else:
            check_directory(SOCKET.parent)
            server = stack.enter_context(local_relay(SOCKET, Handler, limit))
        server.endpoint = endpoint
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        LOG.info("AP TLS ingress active in %s mode", mode)
        try:
            yield registry
        finally:
            server.shutdown()
            endpoint.stop()
            thread.join()
