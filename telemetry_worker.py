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
from pathlib import Path

from wifi import GENERATIONS, neighbor_report, station_security

APP_DIR = Path(__file__).parent
SSH_DIR = Path("/run/deploy-ssh")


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


def station_actions(station, usteer):
    result = {}
    if station.get("assoc") == 1:
        rrm, caps = station.get("rrm"), station.get("extended_capabilities")
        if isinstance(rrm, list) and rrm and type(rrm[0]) is int:
            result["rrm"] = [name for bit, name in (
                (0, "Link measurement"), (1, "Neighbor report"), (4, "Passive beacon report"),
                (5, "Active beacon report"), (6, "Beacon table report")
            ) if rrm[0] & (1 << bit)]
        if isinstance(caps, list) and (len(caps) <= 2 or type(caps[2]) is int):
            result["btm"] = len(caps) > 2 and bool(caps[2] & 8)
    if isinstance(measurements := usteer.get("measurements"), list):
        ages = [m.get("age") for m in measurements if isinstance(m, dict)]
        valid_ages = [age for age in ages if type(age) is int and 0 <= age <= 86_400_000]
        if valid_ages:
            result["measurement_age"] = min(valid_ages) // 1000
    response = usteer.get("bss-transition-response")
    if isinstance(response, dict):
        age, code = response.get("age"), response.get("status-code")
        if type(age) is int and type(code) is int and 0 < age <= 86_400_000 and 0 <= code <= 255:
            result["btm_response"] = {"age": age // 1000, "code": code}
    return result


def json_object(raw):
    if not raw.strip():
        return {}
    parsed = json.loads(raw)
    return parsed if isinstance(parsed, dict) else {}


def parse_station(output, mac):
    observed, _, local_usteer = output.lstrip("\n").partition("\nUSTEER\n")
    source, _, raw = observed.partition("\n")
    if source == "STA":
        raw, _, local_station = raw.partition("\nUBUS\n")
    else:
        local_station = raw if source == "UBUS" else ""
    station = json_object(local_station)
    actions = station_actions(station, json_object(local_usteer))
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


def ssh_command(address, command):
    return ["ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"UserKnownHostsFile={SSH_DIR / 'known_hosts'}", "-o", "IdentitiesOnly=yes",
            "-i", str(SSH_DIR / "id_ed25519"), f"root@{address}", command]


class TelemetryWorker:
    def __init__(self, executor):
        self.executor = executor
        self.future = None
        self.station_future = None
        self.version = None
        self.status = "Deployment worker disabled"
        if os.environ.get("TELEMETRY_DEPLOY") != "1":
            return
        try:
            address = ipaddress.IPv4Address(os.environ.get("OBSERVER_IP", ""))
            port = int(os.environ.get("OBSERVER_SYSLOG_PORT", "0"))
            interval = int(os.environ.get("TELEMETRY_INTERVAL", "8"))
            if not 1 <= port <= 65535 or not 1 <= interval <= 86400:
                raise ValueError("Invalid port or collection interval")
        except ValueError:
            self.status = "Set OBSERVER_IP, OBSERVER_SYSLOG_PORT and a positive TELEMETRY_INTERVAL"
            return
        self.remote_command = f"roamwatch-deploy {address} {port} {interval}"
        self.archive, self.version = telemetry_archive(APP_DIR)
        self.status = "ready"

    def report(self):
        status = self.status
        if status == "ready":
            try:
                key_mode = (SSH_DIR / "id_ed25519").stat().st_mode
                if stat.S_IMODE(key_mode) & 0o077 or not stat.S_ISREG(key_mode):
                    raise ValueError("invalid key permissions")
                for name in ("id_ed25519", "known_hosts"):
                    if not (SSH_DIR / name).is_file() or not os.access(SSH_DIR / name, os.R_OK):
                        raise ValueError("missing SSH file")
            except (OSError, ValueError):
                status = "SSH files missing or unreadable. Use mode 600 for id_ed25519."
        done = self.future is not None and self.future.done()
        station_done = self.station_future is not None and self.station_future.done()
        snapshot = {"deploy_status": status, "deploy_idle": self.future is None or done,
                    "deploy_version": self.version, "station_idle": self.station_future is None or station_done,
                    "station_steering": True}
        if done:
            snapshot["deploy_result"] = self.future.result()
        if station_done:
            snapshot["station_result"] = self.station_future.result()
        return snapshot

    def receive(self, sent, job, station=None):
        if "deploy_result" in sent:
            self.future = None
        if job and sent["deploy_status"] == "ready" and self.future is None:
            self.future = self.executor.submit(self.install, job)
        if "station_result" in sent:
            self.station_future = None
        if station and sent["deploy_status"] == "ready" and self.station_future is None:
            self.station_future = self.executor.submit(self.read_station, station)

    def install(self, job):
        result = {"id": job["id"], "ok": False, "version": self.version}
        try:
            address = ipaddress.IPv4Address(job["ap"])
            completed = subprocess.run(ssh_command(address, self.remote_command), input=self.archive,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=35)
            result["ok"] = completed.returncode == 0
            result["detail"] = completed.stdout[-2500:].decode(errors="replace").strip()
            if completed.returncode == 127:
                result["detail"] = "Re-enroll this AP as an administrator to install the restricted SSH command."
        except subprocess.TimeoutExpired:
            result["detail"] = "SSH timed out. Check the service on the AP before retrying."
        except (OSError, ValueError) as error:
            result["detail"] = str(error)
        return result

    def read_station(self, job):
        result = {"id": job["id"]}
        steer = job.get("steer")
        try:
            address = ipaddress.IPv4Address(job["ap"])
            iface, mac = job["iface"], job["mac"]
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", iface) or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                raise ValueError("Invalid station query")
            args = ["roamwatch-station", iface, mac]
            if steer:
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
            elif steer:
                if completed.returncode == 0:
                    result["sent"] = True
                else:
                    result["error"] = {
                        3: "The source BSSID changed. Reopen Station details.",
                        4: "The client is no longer authorized on the source AP.",
                        5: "The client has not advertised 802.11v BSS transition support.",
                        6: "Hostapd could not send a BSS transition request.",
                    }.get(completed.returncode, "Could not send the roaming request.")
            elif details := parse_station(completed.stdout, mac):
                result["details"] = details
            else:
                result["error"] = "No station details available. The client may have left this AP."
        except subprocess.TimeoutExpired:
            result["error"] = "SSH timed out. Check the client association before retrying."
        except (KeyError, OSError, TypeError, ValueError):
            result["error"] = "Could not access this station on the AP."
        return result
