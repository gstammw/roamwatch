"""One local, authenticated snapshot stream. Never accepts Internet sockets."""
import argparse
import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import socket
import socketserver
import sqlite3
import stat
import struct
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from ap_maintenance import PROTOCOL as MAINTENANCE_PROTOCOL
from syslog_server import BoundedRequests

LOG = logging.getLogger("observer-channel")
SOCKET = Path("/run/roamwatch-channel/exchange.sock")
KEYS = Path("/run/roamwatch-keys/channel.json")
MONITOR = (10001, 10001)


def observer_credentials():
    value = os.environ.get("RW_OBSERVER_ID", "10003")
    if not re.fullmatch(r"1[0-9]{4}", value) or int(value) < 10003:
        raise ValueError("Invalid observer Unix identity")
    return (int(value), int(value))


OBSERVER = observer_credentials()
MAX_SNAPSHOT = 4 * 1024 * 1024
MAX_REPLY = 64 * 1024
IO_SECONDS = 4
IDLE_SECONDS = 45
HEADER = struct.Struct("!QQI")  # session sequence, sample time in ns, body length
DOMAIN = b"RoamWatch/v1/observer/exchange\0"


def identity():
    name = os.environ.get("OBSERVER_ID", "")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}", name):
        raise ValueError("Invalid OBSERVER_ID")
    return name.encode("ascii")


def check_peer(stream, expected):
    if stream.family != socket.AF_UNIX:
        raise ValueError("Local socket required")
    raw = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, uid, gid = struct.unpack("3i", raw)
    # PIDs can be invisible across container PID namespaces.
    if (uid, gid) != expected:
        raise ValueError("Wrong local peer")


def check_directory(path):
    item = path.lstat()
    if (not stat.S_ISDIR(item.st_mode) or stat.S_IMODE(item.st_mode) != 0o750
            or (item.st_uid, item.st_gid) != MONITOR):
        raise ValueError("Invalid channel directory owner or permissions")


def key_id(key):
    return hashlib.sha256(DOMAIN + b"key-id" + key).digest()


def read_keys():
    check_directory(KEYS.parent)
    fd = os.open(KEYS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        item = os.fstat(fd)
        if (not stat.S_ISREG(item.st_mode) or not 1 <= item.st_size <= 1024
                or (item.st_uid, item.st_gid) != MONITOR or stat.S_IMODE(item.st_mode) != 0o440):
            raise ValueError("Invalid channel key owner, size or permissions")
        data = json.loads(stream.read(1025))
    if not isinstance(data, dict) or set(data) not in ({"current"}, {"current", "old", "start", "end"}):
        raise ValueError("Invalid channel key file")

    def decode(name):
        value = data[name]
        if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
            raise ValueError("Invalid channel key")
        return bytes.fromhex(value)

    current = decode("current")
    allowed = {key_id(current): current}
    if "old" in data:
        start, end = data["start"], data["end"]
        old = decode("old")
        if (type(start) is not int or type(end) is not int or not 1 <= end - start <= 86400
                or old == current):
            raise ValueError("Invalid channel rotation window")
        if start <= time.time() < end:
            allowed[key_id(old)] = old
    return current, allowed


def update_keys(command, overlap=300):
    """Run only in the offline key helper with this volume mounted read-write."""
    check_directory(KEYS.parent)
    directory = os.open(KEYS.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if command == "init":
            if os.path.lexists(KEYS):
                raise ValueError("Channel key file already exists")
            data = {"current": secrets.token_hex(32)}
        elif command in ("rotate", "revoke-old"):
            current, allowed = read_keys()
            data = {"current": current.hex()}
            if command == "rotate":
                if len(allowed) != 1 or not 1 <= overlap <= 86400:
                    raise ValueError("Active overlap or invalid rotation interval")
                start = int(time.time())
                data = dict(current=secrets.token_hex(32), old=current.hex(), start=start, end=start + overlap)
        else:
            raise ValueError("Unknown key operation")
        with tempfile.NamedTemporaryFile(dir=KEYS.parent, delete=False) as temp:
            try:
                temp.write(json.dumps(data).encode())
                temp.flush()
                os.fchmod(temp.fileno(), 0o440)
                os.fsync(temp.fileno())
                os.replace(temp.name, KEYS)
                os.fsync(directory)
            finally:
                Path(temp.name).unlink(missing_ok=True)
    finally:
        os.close(directory)


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("Exchange timed out")
    return left


def receive(stream, length, deadline):
    buf = bytearray()
    while len(buf) < length:
        stream.settimeout(remaining(deadline))
        chunk = stream.recv(min(65536, length - len(buf)))
        if not chunk:
            raise EOFError("Channel closed")
        buf.extend(chunk)
    return bytes(buf)


def send(stream, data, deadline):
    stream.settimeout(remaining(deadline))
    stream.sendall(data)


def mac(key, data):
    return hmac.digest(key, data, "sha256")


def verify(actual, expected):
    if not hmac.compare_digest(actual, expected):
        raise ValueError("Invalid channel proof")


def derive(key, name, hello, challenge):
    # Both nonces and the configured single observer name scope all proofs.
    return mac(key, DOMAIN + name + b"\0" + hello + challenge)


def encode(data, limit):
    body = json.dumps(data, separators=(",", ":"), allow_nan=False).encode()
    if len(body) > limit:
        raise ValueError("Channel frame too large")
    return body


class Session:
    def __init__(self, stream, master, kid):
        self.stream = stream
        self.kid = kid
        self.request_key = mac(master, b"request")
        self.reply_key = mac(master, b"reply")
        self.seq = 1

    def write(self, obj, stamp, request_tag, deadline):
        reply = bool(request_tag)
        body = encode(obj, MAX_REPLY if reply else MAX_SNAPSHOT)
        header = HEADER.pack(self.seq, stamp, len(body))
        tag = mac(self.reply_key if reply else self.request_key, request_tag + header + body)
        send(self.stream, header + tag + body, deadline)
        return tag

    def read(self, request_tag, deadline):
        reply = bool(request_tag)
        if reply:
            header = receive(self.stream, HEADER.size, deadline)
        else:
            first = receive(self.stream, 1, time.monotonic() + IDLE_SECONDS)
            deadline = time.monotonic() + IO_SECONDS
            header = first + receive(self.stream, HEADER.size - 1, deadline)
        seq, stamp, length = HEADER.unpack(header)
        if seq != self.seq or not 0 < length <= (MAX_REPLY if reply else MAX_SNAPSHOT):
            raise ValueError("Invalid channel sequence or size")
        tag = receive(self.stream, 32, deadline)
        body = receive(self.stream, length, deadline)
        verify(tag, mac(self.reply_key if reply else self.request_key, request_tag + header + body))
        obj = json.loads(body)
        if not isinstance(obj, dict):
            raise ValueError("Invalid channel payload")
        return obj, tag, stamp

    def exchange(self, snapshot, sampled):
        deadline = time.monotonic() + IO_SECONDS
        tag = self.write(snapshot, sampled, b"", deadline)
        response, _, stamp = self.read(tag, deadline)
        fields = {"ok", "deployment", "station_query"}
        valid_shape = set(response) == fields or (
            snapshot.get(MAINTENANCE_PROTOCOL) is True and set(response) == fields | {"maintenance"})
        if (stamp != sampled or response.get("ok") is not True or not valid_shape
                or any(job is not None and not isinstance(job, dict)
                       for key, job in response.items() if key != "ok")):
            raise ValueError("Unexpected monitor response")
        remaining(deadline)
        self.seq += 1
        return response


def client_handshake(stream, name, key):
    check_peer(stream, MONITOR)
    deadline = time.monotonic() + IO_SECONDS
    kid = key_id(key)
    hello = kid + secrets.token_bytes(32)
    send(stream, hello, deadline)
    challenge = receive(stream, 32, deadline)
    master = derive(key, name, hello, challenge)
    verify(receive(stream, 32, deadline), mac(master, b"monitor"))
    send(stream, mac(master, b"observer"), deadline)
    verify(receive(stream, 32, deadline), mac(master, b"ready"))
    return Session(stream, master, kid)


class Client:
    def __init__(self):
        self.name = identity()
        self.session = None

    def close(self):
        if self.session:
            self.session.stream.close()
            self.session = None

    def connect(self):
        key, _ = read_keys()
        if self.session and self.session.kid != key_id(key):
            self.close()
        if self.session is None:
            check_directory(SOCKET.parent)
            stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                stream.settimeout(IO_SECONDS)
                stream.connect(str(SOCKET))
                self.session = client_handshake(stream, self.name, key)
            except BaseException:
                stream.close()
                raise

    def exchange(self, snapshot, sampled):
        response = self.session.exchange(snapshot, sampled)
        if self.session.kid not in read_keys()[1]:
            raise ValueError("Channel key revoked")
        return response


class Receiver:
    def __init__(self, name, apply):
        self.name = name
        self.apply = apply
        self.active = threading.Lock()
        self.stopping = threading.Event()
        self.last_sample = 0

    def handle(self, stream):
        check_peer(stream, OBSERVER)
        deadline = time.monotonic() + IO_SECONDS
        hello = receive(stream, 64, deadline)
        kid = hello[:32]
        key = read_keys()[1].get(kid)
        if key is None:
            raise ValueError("Unknown channel key")
        challenge = secrets.token_bytes(32)
        master = derive(key, self.name, hello, challenge)
        send(stream, challenge + mac(master, b"monitor"), deadline)
        verify(receive(stream, 32, deadline), mac(master, b"observer"))
        if not self.active.acquire(blocking=False):
            raise ValueError("Observer already connected")
        try:
            session = Session(stream, master, kid)
            admitted = time.monotonic_ns()
            send(stream, mac(master, b"ready"), deadline)
            while not self.stopping.is_set():
                snapshot, tag, sampled = session.read(b"", None)
                if self.stopping.is_set():
                    return
                if (sampled < admitted or sampled <= self.last_sample
                        or not 0 <= time.monotonic_ns() - sampled <= 15_000_000_000):
                    raise ValueError("Stale observer sample")
                if kid not in read_keys()[1]:
                    raise ValueError("Channel key revoked")
                # The callback commits claims and results before any reply is sent.
                result = self.apply(snapshot, sampled)
                self.last_sample = sampled
                session.write(result, sampled, tag, time.monotonic() + IO_SECONDS)
                session.seq += 1
        finally:
            self.active.release()


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            if not self.server.receiver.stopping.is_set():
                self.server.receiver.handle(self.request)
        except EOFError:
            pass
        except (OSError, ValueError, RecursionError, sqlite3.Error) as exc:
            # Never include payloads, key material, station IDs or database contents.
            LOG.warning("Observer exchange closed (%s)", type(exc).__name__)


class Server(BoundedRequests, socketserver.ThreadingUnixStreamServer):
    request_queue_size = 4
    daemon_threads = False  # Join remaining handlers before releasing the directory lock.

    def __init__(self, *args, **kwargs):
        self.guard = threading.Lock()
        self.clients = set()
        super().__init__(*args, **kwargs)

    def process_request_thread(self, request, address):
        with self.guard:
            self.clients.add(request)
            if self.receiver.stopping.is_set():
                request.close()
        try:
            super().process_request_thread(request, address)
        finally:
            with self.guard:
                self.clients.discard(request)

    def stop(self):
        self.receiver.stopping.set()
        self.shutdown()
        with self.guard:
            for stream in self.clients:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


@contextmanager
def lock_listener_directory():
    """Exclude the listener and offline maintenance using the same channel volume."""
    check_directory(SOCKET.parent)
    directory = os.open(SOCKET.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(directory)


@contextmanager
def listener(apply, *, on_start):
    receiver = Receiver(identity(), apply)
    read_keys()
    with lock_listener_directory():
        if os.path.lexists(SOCKET):
            item = SOCKET.lstat()
            if not stat.S_ISSOCK(item.st_mode) or item.st_uid != MONITOR[0]:
                raise ValueError("Unsafe channel socket path")
            SOCKET.unlink()
        with Server(str(SOCKET), Handler, max_connections=4) as server:
            server.receiver = receiver
            try:
                SOCKET.chmod(0o660)
                on_start(receiver.name.decode("ascii"))
                threading.Thread(target=server.serve_forever, daemon=True).start()
                LOG.info("Private observer channel listening")
                try:
                    yield
                finally:
                    server.stop()
            finally:
                SOCKET.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Maintain the private observer key volume")
    parser.add_argument("command", choices=["init", "rotate", "revoke-old"])
    parser.add_argument("--overlap", type=int, default=300)
    args = parser.parse_args()
    update_keys(args.command, args.overlap)
