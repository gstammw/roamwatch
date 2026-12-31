"""Typed jobs for the explicitly enrolled AP maintenance channel."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import time
from pathlib import Path


ACTION = "ap.reboot"
PROTOCOL = "maintenance_v1"
MAX_TARGETS = 128
PROBE_TIMEOUT = 30
CONFIRM_TIMEOUT = 25
RECONNECT_TIMEOUT = 120
JOB_ID = re.compile(r"[0-9a-f]{32}")
BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
PIN = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
JOB_FIELDS = {"id", "op", "ap", "observer", "generation", "pin", "expires", "expires_ns"}


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def canonical_ap(value):
    if not isinstance(value, str):
        raise ValueError("Invalid AP IPv4 address")
    address = ipaddress.IPv4Address(value)
    if address.is_unspecified or address.is_loopback or address.is_multicast or str(address) != value:
        raise ValueError("Invalid AP IPv4 address")
    return value


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate enrollment field")
    return fields


class Enrollment:
    def __init__(self, channel_enabled):
        opt_in = os.environ.get("AP_REBOOT", "0")
        if opt_in not in ("0", "1") or (opt_in == "1" and not channel_enabled):
            raise ValueError("Set AP_REBOOT to 0 or use AP_REBOOT=1 with the private Observer channel")
        self.enabled = opt_in == "1"
        self.path = Path(os.environ.get("AP_REBOOT_TARGETS", "/config/ap-reboot-targets.json"))

    def read(self):
        if not self.enabled:
            return {}
        limit = 32768
        try:
            with self.path.open("rb") as stream:
                data = stream.read(limit + 1)
            if len(data) > limit:
                return {}
            targets = json.loads(data, object_pairs_hook=unique_fields)
            if not isinstance(targets, dict) or len(targets) > MAX_TARGETS:
                return {}
            pins = set()
            for ap, entry in targets.items():
                canonical_ap(ap)
                if (not isinstance(entry, dict) or set(entry) != {"generation", "pin"}
                        or not matches(NAME, entry["generation"]) or not matches(PIN, entry["pin"])
                        or entry["pin"] in pins):
                    return {}
                pins.add(entry["pin"])
            return targets
        except (OSError, ValueError, RecursionError):
            return {}


def fingerprint(key):
    # OpenSSH's Ed25519 host public key is two length-prefixed SSH strings.
    prefix = b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
    raw = base64.b64decode(key, validate=True)
    if len(raw) != len(prefix) + 32 or not raw.startswith(prefix):
        raise ValueError("Invalid Ed25519 host key")
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def valid_job(job):
    if not isinstance(job, dict) or job.get("op") not in ("probe", "reboot"):
        return False
    expected = JOB_FIELDS | {"boot_id"} if job["op"] == "reboot" else JOB_FIELDS
    if (set(job) != expected or not matches(JOB_ID, job["id"])
            or not matches(NAME, job["observer"]) or not matches(NAME, job["generation"])
            or not matches(PIN, job["pin"]) or type(job["expires"]) is not int
            or not 0 < job["expires"] < 2**53
            or type(job["expires_ns"]) is not int or not 0 < job["expires_ns"] < 2**64
            or ("boot_id" in job and not matches(BOOT_ID, job["boot_id"]))):
        return False
    try:
        canonical_ap(job["ap"])
    except ValueError:
        return False
    return True


def expired(job):
    return time.time() >= job["expires"] or time.monotonic_ns() >= job["expires_ns"]


def valid_result(result):
    if not isinstance(result, dict) or set(result) != {"job", "outcome", "dispatch", "boot_id", "sampled_ns"}:
        return False
    job = result["job"]
    if not valid_job(job) or type(result["sampled_ns"]) is not int or not 0 < result["sampled_ns"] <= time.monotonic_ns():
        return False
    outcome, dispatch, boot = result["outcome"], result["dispatch"], result["boot_id"]
    if job["op"] == "probe":
        return dispatch == "none" and ((outcome == "probe" and matches(BOOT_ID, boot))
                                       or (outcome == "not_sent" and boot is None))
    if outcome == "not_sent":
        return dispatch in ("none", "refused") and boot is None
    if dispatch not in ("accepted", "uncertain"):
        return False
    return ((outcome == "observed" and matches(BOOT_ID, boot) and boot != job["boot_id"])
            or (outcome == "unknown" and boot is None))
