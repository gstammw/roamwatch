"""Client enrichment from IEEE, FRITZ!Box and AP station samples."""
import gzip
import ipaddress
import json
import logging
import math
import os
import re
import ssl
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from xml.sax.saxutils import escape

from wifi import GENERATIONS, signed_signal, station_security

LOG = logging.getLogger("wifi-monitor")
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
TELEMETRY = "wifi-monitor-telemetry"
HOSTS = "urn:dslforum-org:service:Hosts:1"
MAX_HOSTLIST = 5 * 1024 * 1024
METRIC_TTL = int(os.environ.get("TELEMETRY_STALE_SECONDS", "30"))
if METRIC_TTL < 1:
    raise ValueError("TELEMETRY_STALE_SECONDS must be positive.")
LIVE_GENERATIONS = GENERATIONS | {"legacy": "Legacy", "HE+": "Wi-Fi 6+"}


def canonical_mac(value):
    value = str(value).lower()
    return value if re.fullmatch(MAC, value) else None


class VendorLookup:
    def __init__(self):
        self.prefixes = {}
        for path in (Path("/config/ieee-vendors.json.gz"),
                     Path(__file__).with_name("data") / "ieee-vendors.json.gz"):
            if path.is_file():
                with gzip.open(path, "rt", encoding="utf-8") as file:
                    self.prefixes = json.load(file)
                break

    def lookup(self, mac):
        mac = canonical_mac(mac)
        if not mac:
            return {}
        if int(mac[:2], 16) & 2:
            return {"local_mac": True}
        address = mac.replace(":", "").upper()
        vendor = next((self.prefixes[prefix] for size in (9, 7, 6)
                       if (prefix := address[:size]) in self.prefixes), None)
        return {"vendor": vendor} if vendor else {}


def xml_fields(item):
    return {child.tag.rsplit("}", 1)[-1]: (child.text or "").strip() for child in item}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class FritzConfigurationError(ValueError):
    pass


def fritz_failure(error):
    if isinstance(error, HTTPError):
        code = error.code
        error.close()
        return ("access_denied" if code in (401, 403) else "http_error"), code
    reason = error.reason if isinstance(error, URLError) else error
    if isinstance(reason, ssl.SSLError):
        return "tls_error", None
    if isinstance(reason, TimeoutError):
        return "timeout", None
    if isinstance(error, FritzConfigurationError):
        return "configuration_error", None
    if isinstance(error, (ValueError, ET.ParseError)):
        return "invalid_response", None
    return "unreachable", None


class FritzBox:
    def __init__(self, entry):
        self.url = entry["url"].rstrip("/")
        base = urlsplit(self.url)
        if base.scheme not in ("http", "https") or not base.hostname or base.username or base.password or base.path or base.query or base.fragment:
            raise ValueError("FRITZ!Box URL must be an HTTP(S) origin")
        self.origin = (base.scheme, base.netloc)
        self.allowed_ssids = set(entry.get("ssids") or [])
        self.ca_file = entry.get("ca_file")
        self.username = entry["username"]
        self.password_file = Path(entry["password_file"])

    def request(self, opener, path, payload=None, action=None):
        target = urljoin(self.url, path)
        url = urlsplit(target)
        if (url.scheme, url.netloc) != self.origin or url.username or url.password:
            raise ValueError("Host list points outside the configured router")
        headers = {} if action is None else {
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPACTION": f'"{HOSTS}#{action}"',
        }
        request = urllib.request.Request(target, data=payload, headers=headers)
        with opener.open(request, timeout=5) as response:
            data = response.read(MAX_HOSTLIST + 1)
        if len(data) > MAX_HOSTLIST:
            raise ValueError("FRITZ!Box response too large")
        return ET.fromstring(data)

    def read_hosts(self):
        try:
            password = self.password_file.read_text().strip()
        except (OSError, UnicodeError) as error:
            raise FritzConfigurationError("Cannot read the TR-064 password file") from error
        if not password:
            raise FritzConfigurationError("The TR-064 password file is empty")
        manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        manager.add_password(None, self.url + "/", self.username, password)
        try:
            tls = ssl.create_default_context(cafile=self.ca_file) if self.origin[0] == "https" else None
        except (OSError, ValueError, TypeError) as error:
            raise FritzConfigurationError("Cannot load the TR-064 CA file") from error
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPDigestAuthHandler(manager),
            urllib.request.HTTPSHandler(context=tls),
        )
        action = "X_AVM-DE_GetHostListPath"
        # Read-only call, followed by the list URL advertised by the router.
        soap = (f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
                f'<s:Body><u:{action} xmlns:u="{escape(HOSTS)}"/></s:Body></s:Envelope>').encode()
        reply = self.request(opener, "/upnp/control/hosts", soap, action)
        path = next((e.text for e in reply.iter()
                     if e.tag.rsplit("}", 1)[-1] == "NewX_AVM-DE_HostListPath" and e.text), None)
        if not path:
            raise ValueError("FRITZ!Box omitted the host-list path")
        hosts = {}
        for item in self.request(opener, path.strip()).iter():
            if item.tag.rsplit("}", 1)[-1] != "Item":
                continue
            row = xml_fields(item)
            mac = canonical_mac(row.get("MACAddress"))
            if not mac:
                continue
            active = row.get("Active") in ("1", "true")
            hostname = row.get("HostName") or row.get("X_AVM-DE_FriendlyName") or None
            try:
                address = ipaddress.ip_address(row.get("IPAddress", ""))
            except ValueError:
                address = None
            if address and (address.is_unspecified or address.is_link_local):
                address = None
            if not address and not hostname:
                continue
            info = hosts.get(mac)
            if info is None or (active and not info["active"]):
                info = hosts[mac] = {"hostname": hostname, "addresses": [], "active": active}
            if info["active"] != active:
                continue
            info["hostname"] = info["hostname"] or hostname
            if address and str(address) not in info["addresses"]:
                info["addresses"].append(str(address))
        return hosts


class FritzInventory:
    def __init__(self, path, interval):
        self.interval = interval
        self.routers = []
        self.configuration_error = False
        try:
            rows = json.loads(Path(path).read_text())
            if not isinstance(rows, list):
                raise ValueError("Expected an array of FRITZ!Boxes")
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            self.configuration_error = True
            LOG.warning("Could not load the FRITZ!Box configuration")
        else:
            for index, row in enumerate(rows, start=1):
                try:
                    self.routers.append(FritzBox(row))
                except (ValueError, KeyError, TypeError, AttributeError):
                    self.configuration_error = True
                    LOG.warning("Invalid FRITZ!Box configuration in entry %d", index)
        self.snapshots = {}
        self.checks = {}

    def refresh_router(self, router):
        try:
            hosts = router.read_hosts()
        except (OSError, ValueError, ET.ParseError) as error:
            state, http_status = fritz_failure(error)
            LOG.warning("Could not read FRITZ!Box hosts from %s (%s%s)", router.url, state,
                        f", HTTP {http_status}" if http_status is not None else "")
        else:
            self.snapshots[router] = (time.monotonic(), hosts)
            state, http_status = "ok", None
        checked_at = time.time()
        last_success = checked_at if state == "ok" else self.checks.get(router, {}).get("last_success")
        self.checks[router] = {"state": state, "checked_at": checked_at,
                               "last_success": last_success, "http_status": http_status}

    def refresh(self, stop):
        while not stop.is_set():
            for router in self.routers:
                self.refresh_router(router)
            stop.wait(self.interval)

    def status(self):
        return {"configuration_error": self.configuration_error, "routers": [
            {"router": router.origin[1], **self.checks.get(router, {"state": "pending"})}
            for router in self.routers
        ]}

    def lookup(self, mac, ssid, *, include_inactive=False):
        fresh = [hosts[mac] for router, (seen, hosts) in self.snapshots.copy().items()
                 if time.monotonic() - seen < self.interval * 3
                 and (ssid is None or not router.allowed_ssids or ssid in router.allowed_ssids)
                 and mac in hosts]
        active = [entry for entry in fresh if entry["active"]]
        candidates = active or (fresh if include_inactive else [])
        if len(candidates) != 1:
            return {}
        result = candidates[0]
        return {"hostname": result["hostname"], "addresses": result["addresses"],
                "last_known": not result["active"]}


def nonnegative(value):
    return (value if isinstance(value, (int, float)) and not isinstance(value, bool)
            and 0 <= value <= 1e20 and math.isfinite(value) else None)


def integer_text(value, digits):
    return int(value) if isinstance(value, str) and re.fullmatch(rf"[0-9]{{1,{digits}}}", value) else None


class StationMetrics:
    def __init__(self):
        self._entries = {}
        self._links = {}
        self._bsses = {}
        self._associations = {}
        self._lock = threading.Lock()

    def accept(self, bssid, mac, row, now=None):
        now = time.monotonic() if now is None else now
        counters = tuple(nonnegative(row.get(k)) for k in ("tx_bytes", "rx_bytes"))
        value = {key: nonnegative(row.get(key)) for key in ("tx_rate", "rx_rate", "tx_width", "rx_width")}
        value["signal"] = signed_signal(row.get("signal"))
        for field in ("tx_packets", "tx_retries", "tx_failed"):
            counter = row.get(field)
            if type(counter) is int and 0 <= counter < 2**64:
                value[field] = counter
        for key in ("tx_width", "rx_width"):
            if row.get(key) == "80+80":
                value[key] = "80+80"
        key = (bssid, mac)
        with self._lock:
            prev = self._entries.get(key)
            if prev:
                before, previous_counters, _ = prev
                seconds = now - before
                if 1 <= seconds <= METRIC_TTL:
                    for direction, new, old in zip(("down", "up"), counters, previous_counters):
                        if new is not None and old is not None and new >= old:
                            value[direction] = round((new - old) * 8 / seconds / 1_000_000, 2)
            self._entries[key] = (now, counters, value)

    def lookup(self, bssid, mac):
        with self._lock:
            entry = self._entries.get((bssid, mac))
        if entry and time.monotonic() - entry[0] <= METRIC_TTL:
            return {k: v for k, v in entry[2].items() if v is not None}
        return {}

    def client_macs(self):
        cutoff = time.monotonic() - METRIC_TTL
        with self._lock:
            return ({mac for (_, mac), (seen, _, _) in self._entries.items() if seen >= cutoff}
                    | {mac for seen, _, members in self._associations.values()
                       if seen >= cutoff for mac in members})

    def accept_link(self, bssid, mac, row):
        generation = row.get("generation")
        if not isinstance(generation, str) or generation not in LIVE_GENERATIONS:
            return
        security = station_security(row.get("wpa"), row.get("akm"), row.get("cipher"))
        with self._lock:
            self._links[bssid, mac] = (time.monotonic(), {"generation": LIVE_GENERATIONS[generation], **security})

    def link(self, bssid, mac):
        with self._lock:
            entry = self._links.get((bssid, mac))
        return entry[1] if entry and time.monotonic() - entry[0] <= METRIC_TTL else None

    def accept_bss(self, ap, bss, bssid, ssid, row):
        state = row.get("state")
        freq = integer_text(row.get("freq"), 6)
        if state and not isinstance(state, str):
            return
        if not state and not freq:  # Old inventory-only messages carry no live state.
            return
        generation, width, phy = (row.get(key) for key in ("generation", "ap_width", "phy"))
        try:
            ap_ip = str(ipaddress.IPv4Address(row.get("ap_ip")))
        except ipaddress.AddressValueError:
            ap_ip = None
        radio = {
            "ap": ap, "bss": bss, "bssid": bssid, "ssid": ssid, "freq": freq or None,
            "ap_ip": ap_ip,
            "channel": integer_text(row.get("channel"), 3) or None,
            "phy": phy if isinstance(phy, str) and re.fullmatch(r"[\w.-]{1,32}", phy) else None,
            "active": state == "ENABLED" if state else bool(freq),
            "ap_width": "80+80" if width == "80+80" else integer_text(width, 4) or None,
            "generation": LIVE_GENERATIONS.get(generation) if isinstance(generation, str) else None,
        }
        domain, ft_iface, pmf, akms = (row.get(key) for key in ("mobility_domain", "ft_iface", "pmf", "ft_akms"))
        radio["mobility_domain"] = domain.lower() if isinstance(domain, str) and re.fullmatch(r"[a-fA-F0-9]{4}", domain) else None
        radio["ft_iface"] = ft_iface if isinstance(ft_iface, str) and re.fullmatch(r"[\w.-]{1,32}", ft_iface) else None
        radio["pmf"] = int(pmf) if isinstance(pmf, str) and pmf in ("0", "1", "2") else None
        radio["ft_akms"] = (akms.split(",") if isinstance(akms, str) and len(akms) <= 128
                            and re.fullmatch(r"FT-[A-Z0-9-]+(?:,FT-[A-Z0-9-]+)*", akms) else None)
        received = row.get("received", 0)
        with self._lock:
            old = self._bsses.get(bssid)
            if not old or old[1]["observed_at"] <= received:
                radio["observed_at"] = received
                self._bsses[bssid] = (time.monotonic(), radio)

    def accept_associations(self, ap, bssid, row, received):
        members = row.get("members")
        if type(row.get("version")) is not int or row["version"] != 1 or not isinstance(members, list) or len(members) > 512:
            return
        members = frozenset(canonical_mac(mac) for mac in members)
        if None in members:
            return
        with self._lock:
            key = ap, bssid
            previous = self._associations.get(key)
            if not previous or previous[1] <= received:
                self._associations[key] = (time.monotonic(), received, members)

    def associations(self):
        cutoff = time.monotonic() - METRIC_TTL
        with self._lock:
            inventories = []
            for bssid, (seen, bss) in self._bsses.items():
                if seen < cutoff:
                    continue
                if not bss["active"]:
                    inventories.append((bss, bss["observed_at"], frozenset()))
                    continue
                report = self._associations.get((bss["ap"], bssid))
                if report and report[0] >= cutoff:
                    inventories.append((bss, report[1], report[2]))
            return inventories

    def ap_width(self, bssid, freq):
        with self._lock:
            entry = self._bsses.get(bssid)
        if entry and time.monotonic() - entry[0] <= METRIC_TTL:
            bss = entry[1]
            if bss["active"] and bss["freq"] == freq:
                return bss["ap_width"]
        return None

    def bsses(self):
        cutoff = time.monotonic() - METRIC_TTL
        with self._lock:
            return {bssid: bss for bssid, (seen, bss) in self._bsses.items() if seen >= cutoff}

    def expire(self):
        cutoff = time.monotonic() - METRIC_TTL
        with self._lock:
            self._entries = {key: val for key, val in self._entries.items() if val[0] >= cutoff}
            self._links = {key: val for key, val in self._links.items() if val[0] >= cutoff}
            self._bsses = {key: val for key, val in self._bsses.items() if val[0] >= cutoff}
            self._associations = {key: val for key, val in self._associations.items() if val[0] >= cutoff}
