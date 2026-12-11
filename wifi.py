"""Interpret hostapd station flags and negotiated WPA suite selectors."""
import re

GENERATIONS = {"EHT": "Wi-Fi 7", "HE": "Wi-Fi 6", "VHT": "Wi-Fi 5", "HT": "Wi-Fi 4"}
AKMS = {1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK", 5: "802.1X-SHA256", 6: "PSK-SHA256",
        8: "SAE", 9: "FT-SAE", 11: "Suite-B", 12: "Suite-B-192", 13: "FT-802.1X-SHA384",
        14: "FILS-SHA256", 15: "FILS-SHA384", 16: "FT-FILS-SHA256", 17: "FT-FILS-SHA384",
        18: "OWE", 19: "FT-PSK-SHA384", 20: "PSK-SHA384", 21: "PASN",
        22: "FT-802.1X-SHA384-Unrestricted", 23: "802.1X-SHA384", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY"}
CIPHERS = {0: "None", 1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104", 8: "GCMP-128",
           9: "GCMP-256", 10: "CCMP-256"}


def signed_signal(value):
    if type(value) is not int:
        return None
    if 2**31 <= value < 2**32:
        value -= 2**32
    return value if -150 <= value <= 150 else None


def neighbor_report(value, bssid):
    return (isinstance(value, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2}){13,255}", value) is not None
            and value[:12].lower() == bssid.replace(":", ""))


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
