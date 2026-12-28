"""Validate Wi-Fi telemetry and interpret negotiated WPA suites."""
import ipaddress
import re

GENERATIONS = {"EHT": "Wi-Fi 7", "HE": "Wi-Fi 6", "VHT": "Wi-Fi 5", "HT": "Wi-Fi 4"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256",
        8: "SAE", 9: "FT-SAE", 11: "Suite-B", 12: "Suite-B-192", 13: "FT-802.1X-SHA384",
        14: "FILS-SHA256", 15: "FILS-SHA384", 16: "FT-FILS-SHA256", 17: "FT-FILS-SHA384",
        18: "OWE", 19: "FT-PSK-SHA384", 20: "PSK-SHA384", 21: "PASN",
        22: "FT-802.1X-SHA384-Unrestricted", 23: "802.1X-SHA384", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY"}
CIPHERS = {0: "None", 1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 8: "GCMP-128",
           9: "GCMP-256", 10: "CCMP-256"}
POLICY_FLAGS = ("syslog", "local_mode", "ipv6", "probe_steering", "assoc_steering", "load_kick_enabled")
POLICY_NUMBERS = ("debug_level", "remote_update_interval", "remote_node_timeout", "local_sta_update",
                  "max_neighbor_reports", "signal_diff_threshold", "roam_scan_snr", "roam_trigger_snr",
                  "roam_kick_delay", "roam_trigger_interval", "band_steering_interval", "band_steering_min_snr",
                  "band_steering_threshold", "max_retry_band", "link_measurement_interval",
                  "measurement_report_timeout", "steer_reject_timeout", "min_snr", "min_connect_snr",
                  "load_balancing_threshold")
KICK_SETTINGS = {"roam_scan_snr": 0, "roam_trigger_snr": 0, "min_snr": 0, "load_kick_enabled": False}


def signed_signal(value):
    if type(value) is not int:
        return None
    if 2**31 <= value < 2**32:
        value -= 2**32
    return value if -150 <= value < 0 else None


def valid_ssid(value):
    return value if isinstance(value, str) and 0 < len(value.encode(errors="replace")) <= 32 else None


def reported_ssid(row, bssid):
    """Use a named neighbor report only when it describes this same BSS."""
    raw = row.get("ssid")
    if ssid := valid_ssid(raw):
        return ssid, "usteer"
    report = row.get("rrm_nr")
    if (raw in (None, "") and bssid and isinstance(report, list) and len(report) >= 3
            and isinstance(report[0], str) and report[0].lower() == bssid
            and neighbor_report(report[2], bssid) and (ssid := valid_ssid(report[1])) and ssid.isprintable()):
        return ssid, "neighbor_report"
    return None, None


def neighbor_report(value, bssid):
    return (isinstance(value, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}){13,255}", value) is not None
            and value[:12].lower() == bssid.replace(":", ""))


def ip_string(value):
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def normalize_system_inventory(row):
    """Allowlisted, versioned read-only AP report; not a device authorization."""
    if type(row.get("version")) is not int or row["version"] != 1:
        return None
    if type(row.get("period")) is not int or row["period"] != 300:
        return None
    if not isinstance(row.get("ap_ip"), str):
        return None
    try:
        address = str(ipaddress.IPv4Address(row["ap_ip"]))
    except (ipaddress.AddressValueError, TypeError):
        return None
    fields = {}
    for key in ("system_hostname", "model", "board_name", "kernel", "release", "revision", "target"):
        value = row.get(key)
        if isinstance(value, str) and 0 < len(value.encode(errors="replace")) <= 160 and value.isprintable():
            fields[key] = value
    if not fields:
        return None
    uptime = row.get("uptime")
    if type(uptime) is int and 0 <= uptime <= 999999999:
        fields["uptime"] = uptime
    boot = row.get("boot_id")
    if isinstance(boot, str) and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", boot):
        fields["boot_id"] = boot
    return {"ap_ip": address, "period": 300, **fields}


def normalize_policy(row):
    """Keep only additive, bounded fields from a known policy protocol."""
    config = row.get("config")
    period = row.get("period")
    if type(row.get("version")) is not int or row["version"] != 1 or not isinstance(config, dict):
        return None
    if type(period) is not int or not 1 <= period <= 3600:
        return None
    settings = {}
    for key in POLICY_FLAGS:
        value = config.get(key)
        if type(value) in (bool, int) and value in (0, 1):
            settings[key] = bool(value)
    for key in POLICY_NUMBERS:
        value = config.get(key)
        if type(value) is int:
            if (key.endswith("_snr") and 2**31 <= value < 2**32):
                value -= 2**32
            if (-150 if key.endswith("_snr") else 0) <= value < 2**31:
                settings[key] = value
    policy = {"config": settings, "period": period, "ap_ip": ip_string(row.get("ap_ip"))}
    package = row.get("package")
    if isinstance(package, str) and re.fullmatch(r"[a-zA-Z0-9._+~:-]{1,100}", package):
        policy["package"] = package
    for owner, values, fields in (
        (settings, config, (("ssid_list", 64, valid_ssid),
                            ("interfaces", 64, lambda v: isinstance(v, str) and re.fullmatch(r"[\w.-]{1,32}", v)),
                            ("event_log_types", 64, lambda v: isinstance(v, str) and re.fullmatch(r"[\w.-]{1,64}", v)))),
        (policy, row, (("peers", 128, ip_string),
                       ("managed_bssids", 128, lambda v: isinstance(v, str) and re.fullmatch(
                           r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", v)))),
    ):
        for key, limit, valid in fields:
            items = values.get(key)
            if isinstance(items, list) and len(items) <= limit and all(valid(item) for item in items):
                owner[key] = sorted(set(item.lower() if key == "managed_bssids" else item for item in items))
    devices = row.get("devices")
    if isinstance(devices, dict) and len(devices) <= 16:
        policy["devices"] = {
            name: {key: status[key] for key in ("up", "present") if type(status.get(key)) is bool}
            for name, status in devices.items()
            if re.fullmatch(r"[\w.-]{1,32}", name) and isinstance(status, dict)
        }
    return policy


def suite_name(value, names):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{2}-[0-9a-f]{2}-[0-9a-f]{2}-[0-9]{1,3}", value):
        return None
    oui, number = value.rsplit("-", 1)
    return names.get(int(number), value) if oui in ("00-0f-ac", "00-50-f2") else value


def station_security(wpa, akm_selector, cipher_selector):
    akm = suite_name(akm_selector, AKMS)
    cipher = suite_name(cipher_selector, CIPHERS)
    protocol = {"1": "WPA", "2": "RSN"}.get(wpa) if isinstance(wpa, str) else None
    if akm in ("SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"):
        protocol = "WPA3"
    elif akm == "OWE":
        protocol = "Enhanced Open"
    return {"protocol": protocol, "akm": akm, "cipher": cipher}
