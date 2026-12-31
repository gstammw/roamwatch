"""Install the bundled telemetry collector using the observer's VLAN connection."""
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import stat
import subprocess
import tarfile
from collections import deque
from pathlib import Path

from observer_channel import OBSERVER
from observer_actions import configured_actions, observer_supports
from wifi import GENERATIONS, neighbor_report, station_security

APP_DIR = Path(__file__).parent
SSH_DIR = Path("/run/deploy-ssh")
OBSERVER_ID = OBSERVER[0]
RECENT_JOBS = 128
BTM_CACHE_MAX_AGE_MS = 86_400_000
BTM_CACHE_TIMING_MARGIN_MS = 1000


def ssh_readiness(directory=None):
    """Check the immutable runtime generation, never the enrollment directory."""
    directory = SSH_DIR if directory is None else directory
    owner = (OBSERVER_ID, OBSERVER_ID)
    if (os.geteuid(), os.getegid()) != owner:
        return "SSH disabled: unexpected observer identity."
    try:
        folder = directory.lstat()
        if (not stat.S_ISDIR(folder.st_mode) or stat.S_IMODE(folder.st_mode) != 0o700
                or (folder.st_uid, folder.st_gid) != owner):
            return "SSH disabled: check runtime directory owner, mapping and mode 0700."
        if not os.statvfs(directory).f_flag & os.ST_RDONLY:
            return "SSH disabled: runtime directory must be mounted read-only."
        required = {"id_ed25519", "known_hosts"}
        if set(os.listdir(directory)) != required:
            return "SSH disabled: runtime directory must contain only the key and host pins."
        for name in sorted(required):
            path = directory / name
            meta = path.lstat()
            if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
                    or (meta.st_uid, meta.st_gid) != owner or not meta.st_size
                    or stat.S_IMODE(meta.st_mode) not in (0o400, 0o600)):
                return f"SSH disabled: check {name} type, ownership and private permissions."
            if not os.access(path, os.R_OK):
                return f"SSH disabled: {name} is unreadable."
    except OSError:
        return "SSH disabled: runtime files inaccessible. Check mapping and filesystem ACLs."
    return "ready"


def telemetry_archive(app_dir):
    archive = io.BytesIO()
    version = hashlib.sha256()
    with tarfile.open(fileobj=archive, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
        for name in ("ap-station-telemetry.sh", "ap-station-telemetry.init"):
            data = (app_dir / name).read_bytes()
            # Match the digest of the two sha256sum lines emitted on the AP.
            version.update(hashlib.sha256(data).hexdigest().encode() + b"\n")
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            bundle.addfile(entry, io.BytesIO(data))
    return archive.getvalue(), version.hexdigest()


def station_btm_cache(usteer):
    """Classify the cached response by age and reported association duration."""
    response = usteer.get("bss-transition-response")
    if not isinstance(response, dict):
        return {"state": "unknown"}
    age, code = response.get("age"), response.get("status-code")
    # usteer reports zero both for a missing timestamp and for a response in this millisecond.
    if type(age) is not int or age <= 0 or type(code) is not int or not 0 <= code <= 255:
        return {"state": "unknown"}
    if age > BTM_CACHE_MAX_AGE_MS:
        return {"state": "expired"}
    # nl80211 reports whole seconds. An unset connected_since can also yield
    # a positive duration based on the AP's monotonic clock.
    connected = usteer.get("connected")
    if type(connected) is not int or connected <= 0:
        state = "timing_unknown"
    elif age + BTM_CACHE_TIMING_MARGIN_MS < connected:
        state = "compatible"
    elif age > connected + BTM_CACHE_TIMING_MARGIN_MS:
        state = "older"
    else:
        state = "boundary"
    return {"state": state, "code": code, "age_ms": age}


def station_btm_capability(station, usteer):
    """Keep the current advertisement separate from the asynchronous usteer flag."""
    caps = station.get("extended_capabilities")
    assoc = station.get("assoc")
    if type(assoc) not in (int, bool) or assoc != 1:
        state = "not_associated"
    elif "extended_capabilities" not in station:
        state = "missing"
    elif (not isinstance(caps, list) or len(caps) > 255
          or not all(type(byte) is int and 0 <= byte <= 255 for byte in caps)):
        state = "invalid"
    elif len(caps) < 3:
        state = "short"
    else:
        state = "advertised" if caps[2] & 8 else "not_advertised"

    flag = usteer.get("bss-transition-management")
    cached = bool(flag) if type(flag) in (bool, int) and flag in (0, 1) else None
    comparison = "unknown"
    if state in ("advertised", "not_advertised") and cached is not None:
        comparison = "agree" if cached == (state == "advertised") else "different"
    return {"hostapd": state, "usteer": cached, "comparison": comparison}


MEASUREMENT_CACHE_LIMIT = 512
MEASUREMENT_MAX_AGE_MS = 86_400_000
MEASUREMENT_MARGIN_MS = 2000
STATION_IFACE = re.compile(r"[A-Za-z0-9_.-]{1,32}")


def measurement_scope(node, iface):
    """Classify a reported node name only. No topology or ESS is implied."""
    if not isinstance(node, str) or len(node) > 96:
        return "unknown"
    origin, sep, radio = node.rpartition("#")
    if not radio.startswith("hostapd.") or not STATION_IFACE.fullmatch(radio[8:]):
        return "unknown"
    if not sep:
        return "serving" if radio[8:] == iface else "other_local"
    try:
        # Keep zone identifiers and non-IP prefixes out of the recognised format.
        if "%" in origin:
            return "unknown"
        address = ipaddress.ip_address(origin)
    except ValueError:
        return "unknown"
    if address.is_multicast or address.is_unspecified or address.is_loopback:
        return "unknown"
    return "remote_hint"


def measurement_age_ms(row):
    age = row.get("age") if isinstance(row, dict) else None
    return age if type(age) is int and 0 <= age <= MEASUREMENT_MAX_AGE_MS else None


def station_measurement_cache(station, usteer, iface):
    """Summarise the per-station usteer cache without exporting identifiers or RF values."""
    rows = usteer.get("measurements")
    if rows is None:
        return {"state": "unavailable"}
    if not isinstance(rows, list) or len(rows) > MEASUREMENT_CACHE_LIMIT:
        return {"state": "invalid"}
    if (type(station.get("assoc")) not in (int, bool) or station["assoc"] != 1
            or not isinstance(iface, str) or not STATION_IFACE.fullmatch(iface)):
        return {"state": "unbound"}
    if not rows:
        return {"state": "empty"}

    connected = usteer.get("connected")
    result = dict(state="present", serving=0, other_local=0, remote_hint=0, unknown=0,
                  timing_uncertain=0, signal_uncertain=0, newest_ms=None)
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            return {"state": "invalid"}
        node = row.get("node")
        scope = measurement_scope(node, iface)
        if scope != "unknown":
            if node in seen:  # usteer stores a single record per station and node
                return {"state": "invalid"}
            seen.add(node)
        result[scope] += 1
        age = measurement_age_ms(row)
        if age is not None and (result["newest_ms"] is None or age < result["newest_ms"]):
            result["newest_ms"] = age
        if (age is None or type(connected) is not int or not 0 < connected <= 2**63 - 1
                or age + MEASUREMENT_MARGIN_MS >= connected):
            result["timing_uncertain"] += 1
        # Diagnostic flags only. In particular, RSNI zero can change the
        # conversion used by usteer. Never use the derived RSSI as a pair.
        rcpi, rsni = row.get("rcpi"), row.get("rsni")
        if (type(rcpi) is not int or not 1 <= rcpi <= 219
                or type(rsni) is not int or not 1 <= rsni <= 254):
            result["signal_uncertain"] += 1
    return result


def station_actions(station, usteer, iface=None):
    capability = station_btm_capability(station, usteer)
    result = {"btm_capability": capability, "measurement_cache": station_measurement_cache(station, usteer, iface)}
    if capability["hostapd"] in ("advertised", "not_advertised"):
        result["btm"] = capability["hostapd"] == "advertised"
    if type(station.get("assoc")) in (int, bool) and station["assoc"] == 1:
        rrm = station.get("rrm")
        if (isinstance(rrm, list) and 1 <= len(rrm) <= 5
                and all(type(value) is int and 0 <= value <= 255 for value in rrm)):
            result["rrm"] = [name for bit, name in (
                (0, "Link measurement"), (1, "Neighbor report"), (4, "Passive beacon report"),
                (5, "Active beacon report"), (6, "Beacon table report")
            ) if rrm[0] & (1 << bit)]
    # Legacy observers and monitors exchange the minimum age in whole seconds.
    if isinstance(measurements := usteer.get("measurements"), list):
        ages = (measurement_age_ms(row) for row in measurements)
        youngest = min((age for age in ages if age is not None), default=None)
        if youngest is not None:
            result["measurement_age"] = youngest // 1000
    cache = station_btm_cache(usteer)
    result["btm_cache"] = cache
    if cache["state"] == "compatible":
        result["btm_response"] = {"age": cache["age_ms"] // 1000, "code": cache["code"]}
    return result


def json_object(raw):
    if not raw.strip():
        return {}
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else {}


def parse_station(output, mac, iface=None):
    observed, _, local_usteer = output.lstrip("\n").partition("\nUSTEER\n")
    source, _, raw = observed.partition("\n")
    if source == "STA":
        raw, _, local_station = raw.partition("\nUBUS\n")
    else:
        local_station = raw if source == "UBUS" else ""
    station = json_object(local_station)
    try:
        usteer = json_object(local_usteer)
    except json.JSONDecodeError:
        usteer = {}
    actions = station_actions(station, usteer, iface)
    if source == "STA":
        lines = raw.splitlines()
        if not lines or lines[0].lower() != mac:
            return None
        fields = dict(line.split("=", 1) for line in lines[1:] if "=" in line)
        flags = fields.get("flags", "")
        if "[ASSOC]" not in flags:
            return None
        generation = next((name for flag, name in GENERATIONS.items() if f"[{flag}]" in flags), "Legacy")
        security = station_security(fields.get("wpa"), fields.get("AKMSuiteSelector"),
                                    fields.get("dot11RSNAStatsSelectedPairwiseCipher"))
        return {"source": "Hostapd station details", "generation": generation,
                **security, "pmf": "[MFP]" in flags, **actions}
    if source == "UBUS" and station.get("assoc") == 1:
        generation = next((name for key, name in (("eht", "Wi-Fi 7"), ("he", "Wi-Fi 6+"),
                                                   ("vht", "Wi-Fi 5"), ("ht", "Wi-Fi 4"))
                           if station.get(key) == 1), "Legacy")
        return {"source": "Hostapd ubus (limited details)", "generation": generation,
                "pmf": station["mfp"] == 1 if "mfp" in station else None, **actions}
    return None


def ssh_command(address, command, *, directory=None):
    directory = SSH_DIR if directory is None else directory
    return ["ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-o", "PreferredAuthentications=publickey", "-o", "IdentityAgent=none",
            "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"UserKnownHostsFile={directory / 'known_hosts'}", "-o", "IdentitiesOnly=yes",
            "-i", str(directory / "id_ed25519"), f"root@{address}", command]


class TelemetryWorker:
    def __init__(self, executor):
        self.executor = executor
        self.future = None
        self.station_future = None
        self.deploy_ids = deque(maxlen=RECENT_JOBS)
        self.station_ids = deque(maxlen=RECENT_JOBS)
        self.version = None
        self.status = "Deployment worker disabled"
        self.actions = configured_actions(os.environ.get("TELEMETRY_DEPLOY") == "1")
        if "deploy" not in self.actions:
            return
        try:
            address = ipaddress.IPv4Address(os.environ.get("TELEMETRY_COLLECTOR_IP") or os.environ.get("OBSERVER_IP", ""))
            port = int(os.environ.get("TELEMETRY_COLLECTOR_PORT") or os.environ.get("OBSERVER_SYSLOG_PORT", "0"))
            interval = int(os.environ.get("TELEMETRY_INTERVAL", "8"))
            if not 1 <= port <= 65535 or not 1 <= interval <= 86400:
                raise ValueError("Invalid port or collection interval")
        except ValueError:
            self.status = "Check TELEMETRY_COLLECTOR_IP, TELEMETRY_COLLECTOR_PORT and TELEMETRY_INTERVAL."
            return
        self.remote_command = f"roamwatch-deploy {address} {port} {interval}"
        self.archive, self.version = telemetry_archive(APP_DIR)
        self.status = "ready"

    def availability(self):
        return ssh_readiness() if self.status == "ready" else self.status

    def report(self):
        ssh_status = ssh_readiness() if self.actions else None
        status = ssh_status if self.status == "ready" else self.status
        capabilities = self.actions if ssh_status == "ready" else frozenset()
        if status != "ready":
            capabilities = capabilities - {"deploy"}
        done = self.future is not None and self.future.done()
        station_done = self.station_future is not None and self.station_future.done()
        snapshot = {"deploy_status": status, "deploy_idle": self.future is None or done,
                    "deploy_version": self.version, "station_idle": self.station_future is None or station_done,
                    "station_steering": "steer" in capabilities, "action_capabilities": sorted(capabilities)}
        if done:
            snapshot["deploy_result"] = self.future.result()
        if station_done:
            snapshot["station_result"] = self.station_future.result()
        return snapshot

    def receive(self, sent, job, station=None):
        if self.future is not None and self.future.done() and sent.get("deploy_result") == self.future.result():
            self.future = None
        if self.future is None and isinstance(job, dict) and set(job) == {"id", "ap"}:
            self.future = self.submit_once(sent, job, "deploy", self.deploy_ids, self.install)
        if (self.station_future is not None and self.station_future.done()
                and sent.get("station_result") == self.station_future.result()):
            self.station_future = None
        if self.station_future is None and isinstance(station, dict):
            fields = {"id", "ap", "iface", "mac"}
            if set(station) == fields:
                self.station_future = self.submit_once(sent, station, "station.read", self.station_ids, self.read_station)
            elif set(station) == fields | {"steer"} and isinstance(station["steer"], dict):
                self.station_future = self.submit_once(sent, station, "steer", self.station_ids, self.read_station)

    def submit_once(self, sent, job, action, recent_ids, execute):
        request_id = job["id"]
        if (action not in self.actions or not observer_supports(sent, action)
                or not isinstance(request_id, str) or not 0 < len(request_id) <= 64
                or request_id in recent_ids):
            return None
        future = self.executor.submit(execute, job)
        recent_ids.append(request_id)
        return future

    def install(self, job):
        result = {"id": job["id"], "ok": False, "version": self.version}
        status = self.availability()
        if status != "ready":
            return {**result, "detail": status, "confirmed_finished": True}
        try:
            address = ipaddress.IPv4Address(job["ap"])
            completed = subprocess.run(ssh_command(address, self.remote_command), input=self.archive,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=35)
            result["ok"] = completed.returncode == 0
            # Older AP dispatchers can return 1 after an interrupted install.
            # Accept success, explicit refusals and the restricted dispatcher's final error status.
            result["confirmed_finished"] = completed.returncode in (0, 64, 65, 66, 127)
            result["detail"] = ("Installer completed. Check the reported running version to verify telemetry."
                                if result["ok"] else "AP installation failed.")
            if completed.returncode == 255:
                result["detail"] = "SSH failed. Check connectivity, host pin and key authorization before retrying."
            if completed.returncode == 64:
                result["detail"] = "AP rejected the deployment command or archive. Check enrollment."
            if completed.returncode == 65:
                result["detail"] = "Another operation holds the AP lock."
            if completed.returncode == 66:
                result["detail"] = "AP installer exited with an error."
            if completed.returncode == 127:
                result["detail"] = "Re-enroll this AP as an administrator to install the restricted SSH command."
        except subprocess.TimeoutExpired:
            result["detail"] = "SSH timed out. Check the service on the AP before retrying."
        except (OSError, ValueError):
            result["detail"] = "Could not start SSH deployment. Check the target and runtime configuration."
        return result

    def read_station(self, job):
        result = {"id": job["id"]}
        action = "steer" if "steer" in job else "station.read"
        if action not in self.actions:
            return {**result, "error": "This station action is disabled."}
        status = ssh_readiness()
        if status != "ready":
            return {**result, "error": status}
        try:
            address = ipaddress.IPv4Address(job["ap"])
            iface, mac = job["iface"], job["mac"]
            if not STATION_IFACE.fullmatch(iface) or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                raise ValueError("Invalid station query")
            args = ["roamwatch-station", iface, mac]
            if action == "steer":
                steer = job["steer"]
                source, target, report = (steer[key] for key in ("source_bssid", "target_bssid", "nr"))
                if (not all(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", item) for item in (source, target))
                        or source == target or not neighbor_report(report, target)):
                    raise ValueError("Invalid roaming request")
                args = ["roamwatch-steer", iface, mac, source, target, report.lower()]
            command = shlex.join(args)
            completed = subprocess.run(ssh_command(address, command), stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, errors="replace", timeout=10)
            if completed.returncode == 255:
                result["error"] = "SSH connection to this AP failed. Check the management IP and SSH host key."
            elif completed.returncode in (64, 127):
                result["error"] = "Re-enroll this AP as an administrator to approve the restricted SSH command."
            elif action == "steer":
                if completed.returncode == 0:
                    result["sent"] = True
                else:
                    result["error"] = {
                        3: "The source BSSID changed. Reopen Station details.",
                        4: "The client is no longer authorized on the source AP.",
                        5: "The AP could not confirm 802.11v BSS transition support.",
                        6: "The AP did not confirm local acceptance of the BSS transition request.",
                        7: "The AP could not reserve a BSS transition dialog token.",
                        8: "The AP does not advertise an integer BSS transition dialog token.",
                    }.get(completed.returncode, "Could not send the roaming request.")
            elif details := parse_station(completed.stdout, mac, iface):
                result["details"] = details
            else:
                result["error"] = "No station details available. The client may have left this AP."
        except subprocess.TimeoutExpired:
            result["error"] = "SSH timed out. Check the client association before retrying."
        except (KeyError, OSError, TypeError, ValueError):
            result["error"] = "Could not access this station on the AP."
        return result
