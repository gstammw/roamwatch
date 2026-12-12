"""Summarize observed BSS changes and authentication diagnostics."""
import os
from collections import defaultdict

ROAM_WINDOW = int(os.environ.get("ROAM_WINDOW_SECONDS", "900"))
if ROAM_WINDOW < 1:
    raise ValueError("ROAM_WINDOW_SECONDS must be positive.")
ACK_PATTERN = "%did not acknowledge authentication response%"
KEY_PATTERN = "%key addition failed%"


def log_comment(row):
    if row["service"] != "hostapd":
        return None
    if row["kind"] == "connected":
        return {
            "ft": "802.11r fast transition completed.",
            "open": "Open-system authentication. WPA encryption may still be in use. This connection used regular authentication.",
            "sae": "WPA3-Personal password authentication via SAE. This connection used regular authentication.",
            "shared": "The client connected using 802.11 shared-key authentication.",
            "fils": "The client connected using FILS authentication.",
        }.get(row["auth"], "The client connected. The authentication method was not reported.")
    message = row["message"].lower()
    if ACK_PATTERN.strip("%") in message:
        return "The AP received no acknowledgement for its authentication response."
    if KEY_PATTERN.strip("%") in message:
        return "The AP could not install an encryption key."
    if "disassociated due to inactivity" in message:
        return "The AP ended the association after its inactivity timeout."
    if "eapol-4way-hs-completed" in message or "pairwise key handshake completed" in message:
        return "The client and AP completed the four-way handshake to establish encryption keys."
    if row["kind"] == "disconnected":
        return "The previous connection to this AP ended."
    if "bss transition response" in message or "bss-transition-response" in message:
        return "The client replied to a request to move to another Wi-Fi radio."
    return None


def build_statistics(rows):
    clients = defaultdict(lambda: {"switches": 0, "ft": 0, "non_ft": 0, "ack": 0, "key": 0})
    networks = defaultdict(lambda: {"connections": 0, "switches": 0, "ft": 0, "non_ft": 0})
    last = {}
    for row in rows:
        mac = row["mac"]
        bss = row["bssid"] or (row["ap"].lower(), row["bss"])
        if row["kind"] != "connected":
            text = row["message"].lower()
            if "did not acknowledge authentication response" in text:
                clients[mac]["ack"] += 1
            if "key addition failed" in text:
                clients[mac]["key"] += 1
            continue
        ssid = row["ssid"]
        network = networks[ssid or "Unknown SSID"]
        network["connections"] += 1
        if row["auth"] == "ft":
            clients[mac]["ft"] += 1
            network["ft"] += 1
        if not ssid:
            continue
        clients[mac]["ssid"] = ssid
        previous = last.get((mac, ssid))
        last[(mac, ssid)] = (bss, row["at"])
        if not previous or previous[0] == bss or row["at"] - previous[1] > ROAM_WINDOW:
            continue
        clients[mac]["switches"] += 1
        network["switches"] += 1
        if row["auth"] in ("open", "sae", "shared", "fils"):
            network["non_ft"] += 1
            if row["ft_enabled"] == 1:
                clients[mac]["non_ft"] += 1

    top = [
        {"mac": mac, **row} for mac, row in clients.items()
        if row["switches"] or row["ft"]
    ]
    issues = [
        {"mac": mac, **row} for mac, row in clients.items()
        if row["non_ft"] or row["ack"] or row["key"]
    ]
    top.sort(key=lambda row: (-row["switches"], -row["ft"], row["mac"]))
    issues.sort(key=lambda row: (-(row["non_ft"] + row["ack"] + row["key"]), row["mac"]))
    return {
        "roam_window_seconds": ROAM_WINDOW,
        "top": top[:20],
        "issues": issues[:30],
        "ssids": [{"ssid": ssid, **row} for ssid, row in sorted(networks.items())],
    }
