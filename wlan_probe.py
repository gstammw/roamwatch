"""Explicit, short-lived Linux WLAN measurements and their offline report format."""
import argparse
from collections import deque
from contextlib import ExitStack
from dataclasses import dataclass
import fcntl
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import uuid

MS = 1_000_000
SECOND = 1000 * MS
MAX_REPORT = 1_048_576
PROFILES = {"standard": (50, 300), "ft": (20, 60)}
ROLES = {"wlan": 1, "reference": 2}
STOP_REASONS = {"deadline", "operator", "binding", "socket", "suspend", "foreground", "authentication"}
PRIVATE = tuple(ipaddress.IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
WIRE = struct.Struct("!4s16sBBH8s")
PACKET_BYTES = WIRE.size + 32
MAC = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}", re.I)
MAX_CALIBRATION_AGE = 300 * SECOND


def cadence(profile, role):
    return (50 if role == "reference" else PROFILES[profile][0]) * MS


class SendPacer:
    """Absolute slots, bounded compression and a hard rolling-second quota."""

    def __init__(self, interval):
        self.interval = interval
        self.recent = deque(maxlen=SECOND // interval)

    def ready(self, due):
        earliest = due
        if self.recent:
            earliest = max(earliest, self.recent[-1] + self.interval // 2)
        if len(self.recent) == self.recent.maxlen:
            earliest = max(earliest, self.recent[0] + SECOND)
        return earliest

    def record(self, sent):
        self.recent.append(sent)


def checked_int(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Invalid integer in measurement data")
    return value


def private_ip(value):
    address = ipaddress.IPv4Address(value)
    if not any(address in network for network in PRIVATE):
        raise ValueError("Use a private unicast IPv4 address")
    return str(address)


def session_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{32}", value):
        raise ValueError("Invalid session ID")
    return value


def read_json(file, limit=MAX_REPORT):
    data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Measurement file exceeds the size limit")
    return json.loads(data)


def write_private(path, value):
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        json.dump(value, file, separators=(",", ":"), allow_nan=False)
        file.write("\n")


def consume_ticket(session, role):
    """Reserve one local start per session and role, including across restarts."""
    if role not in ("reflect", "wlan", "reference"):
        raise ValueError("Invalid probe role")
    marker = f"{session_id(session)}.{role}"
    home = Path.home()
    if not home.is_absolute():
        raise ValueError("Use a stable absolute home directory for the probe")
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent = os.open(home, flags)
        stack.callback(os.close, parent)
        info = os.fstat(parent)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("Use an owner-controlled home directory for the probe")
        name = ".roamwatch-probe"
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        state = os.open(name, flags, dir_fd=parent)
        stack.callback(os.close, state)
        info = os.fstat(state)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Probe state must be owned by this user with mode 0700")
        try:
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                         0o600, dir_fd=state)
        except FileExistsError:
            raise ValueError("Ticket already used for this role. Issue a new ticket.") from None
        stack.callback(os.close, fd)
        # Never release the reservation, even if binding or the measurement fails.
        os.fsync(fd)
        os.fsync(state)
        os.fsync(parent)


@dataclass(frozen=True)
class Ticket:
    session: str
    key: bytes
    profile: str
    duration: int
    starts_ns: int
    reflector: str
    port: int
    wlan: str
    reference: str
    ess: str
    bssids: tuple

    @property
    def expires_ns(self):
        return self.starts_ns + self.duration * SECOND

    @classmethod
    def create(cls, values):
        key = bytes.fromhex(values["key"])
        profile = values["profile"]
        if len(key) != 32 or profile not in PROFILES:
            raise ValueError("Invalid measurement credentials or profile")
        ess = values["ess"]
        if (not isinstance(ess, str) or not 1 <= len(ess.encode()) <= 32
                or any(not char.isprintable() for char in ess) or "\\" in ess or ess != ess.strip()):
            raise ValueError("Use an unambiguous printable SSID")
        bssids = values["bssids"]
        if (not isinstance(bssids, list) or not 1 <= len(bssids) <= 32
                or any(not isinstance(item, str) or not MAC.fullmatch(item) or int(item[:2], 16) & 1
                       or item == "00:00:00:00:00:00" for item in bssids)):
            raise ValueError("Provide the approved unicast BSSIDs in the ESS")
        addresses = [private_ip(values[name]) for name in ("reflector", "wlan", "reference")]
        if len(set(addresses)) != 3:
            raise ValueError("The reflector and both sources need distinct IPv4 addresses")
        reflector, wlan, reference = addresses
        return cls(session_id(values["session"]), key, profile, checked_int(values["duration"], 1, PROFILES[profile][1]),
                   checked_int(values["starts_ns"], 0, 2**63 - 1), reflector,
                   checked_int(values["port"], 1024, 65535), wlan, reference, ess, tuple(item.lower() for item in bssids))

    def packet(self, role, direction, sequence, nonce):
        data = WIRE.pack(b"RW16", bytes.fromhex(self.session), ROLES[role], direction, sequence, nonce)
        return data + hmac.digest(self.key, data, "sha256")

    def decode(self, packet, role, direction):
        if len(packet) != PACKET_BYTES:
            return None
        data = packet[:WIRE.size]
        magic, session, claimed_role, claimed_direction, sequence, nonce = WIRE.unpack(data)
        if ((magic, session, claimed_role, claimed_direction) !=
                (b"RW16", bytes.fromhex(self.session), ROLES[role], direction)
                or sequence >= self.duration * SECOND // cadence(self.profile, role)
                or not hmac.compare_digest(packet[WIRE.size:], hmac.digest(self.key, data, "sha256"))):
            return None
        return sequence, nonce


def boot_time():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class Window:
    def __init__(self, ticket, clock=boot_time, utc=time.time_ns):
        self.clock, self.utc = clock, utc
        wall, now = utc(), clock()
        if not -ticket.duration * SECOND < ticket.starts_ns - wall <= 60 * SECOND:
            raise ValueError("The session is expired or its start is more than 60 seconds away")
        self.start = now + ticket.starts_ns - wall
        self.end = self.start + ticket.duration * SECOND
        self.expires = ticket.expires_ns

    def available(self):
        return self.clock() < self.end and self.utc() < self.expires


class Echo:
    def __init__(self, ticket, window):
        self.ticket, self.window = ticket, window
        self.sources = {ticket.wlan: "wlan", ticket.reference: "reference"}
        self.used = {role: set() for role in ROLES}
        self.recent = {role: deque() for role in ROLES}
        # The sender enforces its exact rolling quota. Arrival times can be
        # compressed by transport jitter. Bound that tolerance independently:
        # three immediate replies at most, nominal token refill, and +2 in
        # any rolling second. Ticket sequence limits still bound the session.
        self.credit = {role: (window.start, 3 * cadence(ticket.profile, role)) for role in ROLES}
        self.peers = {}
        self.counts = dict(received=0, wrong_source=0, before_start=0, after_end=0,
                           wrong_peer=0, rate_limited=0, invalid=0, replay=0,
                           accepted=0, replied=0, send_blocked=0, reply_cancelled=0)

        self.by_role = {role: dict.fromkeys(self.counts, 0) for role in ROLES}

    def count(self, name, role):
        self.counts[name] += 1
        if role in self.by_role:
            self.by_role[role][name] += 1

    def reply(self, packet, source):
        now = self.window.clock()
        role = self.sources.get(source[0])
        self.count("received", role)
        if role is None:
            self.count("wrong_source", role)
            return None
        if source != self.peers.get(role, source):
            self.count("wrong_peer", role)
            return None
        if now < self.window.start:
            self.count("before_start", role)
            return None
        if not self.window.available():
            self.count("after_end", role)
            return None
        interval = cadence(self.ticket.profile, role)
        history = self.recent[role]
        while history and history[0] <= now - SECOND:
            history.popleft()
        previous, credit = self.credit[role]
        credit = min(3 * interval, credit + now - previous)
        if len(history) >= SECOND // interval + 2 or credit < interval:
            self.count("rate_limited", role)
            return None
        decoded = self.ticket.decode(packet, role, 0)
        if decoded is None:
            self.count("invalid", role)
            return None
        sequence, nonce = decoded
        if sequence in self.used[role]:
            self.count("replay", role)
            return None
        self.peers[role] = source
        self.used[role].add(sequence)
        history.append(now)
        self.credit[role] = now, credit - interval
        self.count("accepted", role)
        return self.ticket.packet(role, 1, sequence, nonce)


class ClockAnchors:
    def __init__(self, boot, clock=boot_time, utc=time.time_ns, monotonic=time.monotonic_ns):
        self.boot, self.clock, self.utc, self.monotonic = boot, clock, utc, monotonic
        self.anchors = []
        self.suspend_offset = clock() - monotonic()

    def suspended(self):
        return abs(self.clock() - self.monotonic() - self.suspend_offset) > 10 * MS

    def capture(self):
        first = self.clock()
        wall = self.utc()
        second = self.clock()
        now = (first + second) // 2
        previous = self.anchors[-1] if self.anchors else None
        epoch = previous["epoch"] if previous else 0
        bracket = (second - first + 1) // 2 + 1
        if previous and abs((wall - previous["utc_ns"]) - (now - previous["mono_ns"])) > (
                5 * MS + bracket + previous["pairing_ns"]):
            epoch += 1
        self.anchors.append({"mono_ns": now, "utc_ns": wall, "pairing_ns": bracket, "epoch": epoch})


class LinuxInterface:
    def __init__(self, interface, role, ess, bssids):
        if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,14}", interface):
            raise ValueError("Invalid Linux interface name")
        self.interface, self.role, self.ess, self.bssids = interface, role, ess, bssids
        self.path = Path("/sys/class/net") / interface
        self.index = socket.if_nametoindex(interface)
        self.iw = "/usr/sbin/iw" if Path("/usr/sbin/iw").is_file() else "/usr/bin/iw"

    def check(self, source):
        try:
            if socket.if_nametoindex(self.interface) != self.index:
                return False
            # Require the selected address to remain the interface's primary IPv4.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                address = fcntl.ioctl(control, 0x8915, struct.pack("256s", self.interface.encode()))
            if socket.inet_ntoa(address[20:24]) != source:
                return False
            wireless = (self.path / "phy80211").exists()
            if self.role != "wlan":
                return (not wireless and not (self.path / "wireless").exists()
                        and (self.path / "device").exists() and (self.path / "type").read_text().strip() == "1"
                        and (self.path / "carrier").read_text().strip() == "1")
            if not wireless:
                return False
            result = subprocess.run([self.iw, "dev", self.interface, "link"], capture_output=True, timeout=0.1,
                                    env={"LC_ALL": "C"}, check=True)
            lines = result.stdout.decode("utf-8").splitlines()
            connected = re.fullmatch(r"Connected to (" + MAC.pattern + r") \(on ([^)]+)\)", lines[0]) if lines else None
            return bool(connected and connected[2] == self.interface and connected[1].lower() in self.bssids
                        and [line.strip() for line in lines if line.lstrip().startswith("SSID:")] == ["SSID: " + self.ess])
        except (OSError, UnicodeError, subprocess.SubprocessError):
            return False

    def listen(self, source, port=0):
        if not self.check(source):
            raise ValueError("The selected interface does not have the allowed link")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode() + b"\0")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_DONTROUTE, 1)
            sock.bind((source, port))
            sock.setblocking(False)
            return sock
        except BaseException:
            sock.close()
            raise


class Foreground:
    def __init__(self):
        if not sys.stdin.isatty() or not self.active():
            raise ValueError("Start this command in an interactive foreground terminal")
        self.stopped = False
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGTSTP):
            signal.signal(signum, self.stop)

    def stop(self, *_):
        self.stopped = True

    def active(self):
        try:
            return os.tcgetpgrp(sys.stdin.fileno()) == os.getpgrp()
        except OSError:
            return False


def reflect(ticket, window, interface, control):
    echo = Echo(ticket, window)
    next_check = window.clock()
    with interface.listen(ticket.reflector, ticket.port) as sock:
        while window.available() and not control.stopped and control.active():
            if window.clock() >= next_check:
                if not interface.check(ticket.reflector):
                    break
                next_check = window.clock() + 100 * MS
            if select.select([sock], [], [], 0.02)[0]:
                data, peer = sock.recvfrom(PACKET_BYTES + 1)
                response = echo.reply(data, peer)
                if response is not None and window.available() and not control.stopped:
                    try:
                        sock.sendto(response, peer)
                        echo.count("replied", echo.sources.get(peer[0]))
                    except BlockingIOError:
                        echo.count("send_blocked", echo.sources.get(peer[0]))
                elif response is not None:
                    echo.count("reply_cancelled", echo.sources.get(peer[0]))
    print("ROAMWATCH_REFLECTOR " + json.dumps(
        dict(echo.counts, by_role=echo.by_role), sort_keys=True), flush=True)


def sample(ticket, role, window, sock, check, control, anchors, useful_ms, lost_ms, calibration=None,
           poll=select.select, nonce_source=secrets.token_bytes):
    interval, loss = cadence(ticket.profile, role), lost_ms * MS
    attempts, nonces = [], {}
    duplicates = reordered = 0
    received_top = -1
    marker = None
    pacer = SendPacer(interval)
    binding_checks = dict(count=0, total_ns=0, max_ns=0)
    next_check = window.clock()
    # Reserve time to observe the last request without extending the local deadline.
    send_end = window.end - loss
    stop = "deadline"
    while window.available():
        now = window.clock()
        if control.stopped or not control.active() or anchors.suspended():
            stop = "operator" if control.stopped else "foreground" if not control.active() else "suspend"
            break
        if now >= next_check:
            check_start = window.clock()
            valid = check()
            now = window.clock()
            elapsed = now - check_start
            binding_checks["count"] += 1
            binding_checks["total_ns"] += elapsed
            binding_checks["max_ns"] = max(binding_checks["max_ns"], elapsed)
            if not valid:
                stop = "binding"
                break
            next_check = now + 100 * MS
        # A synchronous interface check may finish after the session deadline.
        # Do not poll, send, or process another event in an expired session.
        if not window.available():
            break
        if not anchors.anchors or now - anchors.anchors[-1]["mono_ns"] >= SECOND:
            anchors.capture()
        due = window.start + len(attempts) * interval
        if due < send_end and due <= now:
            while due < send_end and min(due + interval, send_end) <= now:
                attempts.append([due, None, None])
                due += interval
            ready = pacer.ready(due) if due < send_end else window.end
            if ready <= now and now < send_end and window.available() and not control.stopped and control.active():
                sequence = len(attempts)
                nonce = nonce_source(8)
                packet = ticket.packet(role, 0, sequence, nonce)
                sent_at = window.clock()
                if sent_at >= min(due + interval, send_end) or control.stopped:
                    continue
                try:
                    sock.send(packet)
                except OSError:
                    stop = "socket"
                    break
                attempts.append([due, sent_at, None])
                nonces[sequence] = nonce
                pacer.record(sent_at)
                continue
        else:
            ready = due if due < send_end else window.end
        slot_end = min(due + interval, send_end) if due < send_end else window.end
        future = min(max(now, ready), next_check, slot_end, window.end)
        try:
            if not window.available():
                break
            timeout = max(0.0, min(0.02, (future - window.clock()) / SECOND))
            readable = poll([sock, sys.stdin], [], [], timeout)[0]
            if sys.stdin in readable:
                command = os.read(sys.stdin.fileno(), 4096)
                if not command:
                    stop = "foreground"
                    break
                if b"\n" in command and marker is None and window.start <= window.clock() < window.end:
                    marker = window.clock()
            if sock in readable:
                packet = sock.recv(PACKET_BYTES + 1)
                arrived = window.clock()
                decoded = ticket.decode(packet, role, 1)
                if decoded is None:
                    stop = "authentication"
                    break
                if arrived < window.end and window.utc() < window.expires:
                    sequence, nonce = decoded
                    if sequence in nonces and hmac.compare_digest(nonce, nonces[sequence]):
                        row = attempts[sequence]
                        if row[2] is not None:
                            duplicates += 1
                        else:
                            reordered += sequence < received_top
                            received_top = max(received_top, sequence)
                            row[2] = arrived
        except OSError:
            stop = "socket"
            break
    ended = min(window.clock(), window.end)
    anchors.capture()
    return {"version": 2, "session": ticket.session, "role": role, "profile": ticket.profile,
            "binding_checks": binding_checks,
            "duration": ticket.duration, "start_ns": window.start, "ended_ns": ended, "marker_ns": marker,
            "boot": anchors.boot, "capture": "linux-boottime-userspace", "anchors": anchors.anchors,
            "calibration": calibration, "useful_ms": useful_ms, "lost_ms": lost_ms, "stop": stop,
            "duplicates": duplicates, "reordered": reordered, "samples": attempts}


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue")
    for option in ("ess", "reflector", "wlan", "reference"):
        issue.add_argument("--" + option, required=True)
    issue.add_argument("--bssid", dest="bssids", action="append", required=True)
    issue.add_argument("--port", type=int, default=19016)
    issue.add_argument("--duration", type=int)
    issue.add_argument("--ft", action="store_true")
    issue.add_argument("ticket", type=Path)
    for command in ("reflect", "wlan", "reference"):
        run = commands.add_parser(command)
        run.add_argument("--interface", required=True)
        run.add_argument("ticket", type=Path)
        if command != "reflect":
            run.add_argument("--confirm-ft", action="store_true")
            run.add_argument("--useful-ms", type=int, default=100)
            run.add_argument("--lost-ms", type=int, default=1000)
            run.add_argument("--calibration", type=Path)
            run.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "issue":
            values = vars(args) | {"session": uuid.uuid4().hex, "key": secrets.token_hex(32),
                                   "starts_ns": time.time_ns() + 45 * SECOND,
                                   "duration": args.duration if args.duration is not None else (60 if args.ft else 120),
                                   "profile": "ft" if args.ft else "standard"}
            ticket = Ticket.create(values)
            write_private(args.ticket, {key: values[key] for key in vars(ticket)})
            return
        with args.ticket.open("rb") as file:
            metadata = os.fstat(file.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077:
                raise ValueError("Restrict ticket access to its owner")
            ticket = Ticket.create(read_json(file, 4096))
        if args.command != "reflect" and ticket.profile == "ft" and not args.confirm_ft:
            raise ValueError("Explicitly confirm FT with --confirm-ft")
        window = Window(ticket)
        control = Foreground()
        if args.command != "reflect":
            checked_int(args.useful_ms, 1, 1000)
            checked_int(args.lost_ms, args.useful_ms, 5000)
            if args.report.exists():
                raise ValueError("Report already exists")
            anchors = ClockAnchors(Path("/proc/sys/kernel/random/boot_id").read_text().strip())
            calibration = None
            if args.calibration:
                from wlan_results import validate_calibration
                with args.calibration.open("rb") as file:
                    calibration = validate_calibration(read_json(file, 4096), anchors.boot)
        consume_ticket(ticket.session, args.command)
        if not window.available() or control.stopped or not control.active():
            raise ValueError("Start interrupted or expired. Issue a new ticket.")
        interface = LinuxInterface(args.interface, args.command, ticket.ess, ticket.bssids)
        if args.command == "reflect":
            reflect(ticket, window, interface, control)
            return
        with interface.listen(getattr(ticket, args.command)) as sock:
            sock.connect((ticket.reflector, ticket.port))
            print("Press Enter at the episode under test. Ctrl-C stops the session.", flush=True)
            binding = lambda: interface.check(getattr(ticket, args.command))
            report = sample(ticket, args.command, window, sock, binding, control,
                            anchors, args.useful_ms, args.lost_ms, calibration)
        write_private(args.report, report)
    except (OSError, TypeError, KeyError, ValueError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    cli()
