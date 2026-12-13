"""Summarize observed BSS changes and authentication diagnostics."""
import os
import re
from collections import defaultdict

ROAM_WINDOW = int(os.environ.get("ROAM_WINDOW_SECONDS", "900"))
if ROAM_WINDOW < 1:
    raise ValueError("ROAM_WINDOW_SECONDS must be positive.")
ACK_PATTERN = "%did not acknowledge authentication response%"
KEY_PATTERN = "%key addition failed%"
BTM_RESPONSE = re.compile(r"\b(?:BSS-TM-RESP|BSS[- ]transition[- ]response)\b.*?\bstatus[_ -]code(?:=|\s+)(\d{1,3})(?!\d)", re.I)
KICK_EVENT = re.compile(r"\b(?:signal_kick|load_kick_client)\b")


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
    if "bss transition response" in message or "bss-transition-response" in message or "bss-tm-resp" in message:
        return "The client replied to a request to move to another Wi-Fi radio."
    return None


def build_statistics(rows, since=float("-inf")):
    clients = defaultdict(lambda: {"switches": 0, "ft": 0, "non_ft": 0, "ack": 0, "key": 0})
    networks = defaultdict(lambda: {"connections": 0, "switches": 0, "ft": 0, "non_ft": 0,
                                    "ft_switches": 0, "ft_sae": 0, "ft_psk": 0, "ft_other": 0,
                                    "ft_akm_unknown": 0, "auth_unknown": 0})
    last = {}
    seen = set()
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
        event = mac, bss, ssid, row["at"], row["auth"]
        if event in seen:
            continue
        seen.add(event)
        previous = last.get((mac, ssid))
        if ssid:
            last[mac, ssid] = (bss, row["at"])
        if row["at"] < since:
            continue
        network = networks[ssid or "Unknown SSID"]
        network["connections"] += 1
        if row["auth"] == "ft":
            clients[mac]["ft"] += 1
            network["ft"] += 1
        if not ssid:
            continue
        clients[mac]["ssid"] = ssid
        if not previous or previous[0] == bss or row["at"] - previous[1] > ROAM_WINDOW:
            continue
        clients[mac]["switches"] += 1
        network["switches"] += 1
        if row["auth"] == "ft":
            network["ft_switches"] += 1
            akm = row["akm"] if "akm" in row.keys() else None
            if akm in ("FT-SAE", "FT-SAE-EXT-KEY"):
                network["ft_sae"] += 1
            elif akm in ("FT-PSK", "FT-PSK-SHA384"):
                network["ft_psk"] += 1
            else:
                network["ft_other" if akm else "ft_akm_unknown"] += 1
        elif row["auth"] in ("open", "sae", "shared", "fils"):
            network["non_ft"] += 1
            if row["ft_enabled"] == 1:
                clients[mac]["non_ft"] += 1
        else:
            network["auth_unknown"] += 1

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
        "ssids": [{"ssid": ssid, **row, "classified": row["ft_switches"] + row["non_ft"]}
                  for ssid, row in sorted(networks.items())],
    }


def steering_observations(logs, sent):
    """Independent event totals. A reply is not evidence that a station moved."""
    counts = {"manual_requests_sent": sent, "accepted_replies": 0, "rejected_replies": 0,
              "usteer_signal_or_load_kicks": 0}
    for service, message in logs:
        if service == "hostapd" and (match := BTM_RESPONSE.search(message)):
            code = int(match[1])
            if code <= 255:
                counts["accepted_replies" if code == 0 else "rejected_replies"] += 1
        elif service == "usteer" and KICK_EVENT.search(message):
            counts["usteer_signal_or_load_kicks"] += 1
    return counts
