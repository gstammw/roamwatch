"""Central OpenWrt syslog and usteer dashboard."""
import argparse
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socketserver
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo

from clients import METRIC_TTL, TELEMETRY, FritzInventory, StationMetrics, VendorLookup, canonical_mac, integer_text
from deployments import (SIGHTING_MAX_AGE, STATION_TIMEOUT, Deployments, agent_reports, agent_version, connected_nodes,
                         deployment_action, initialize_deployments, station_candidates, steering_block_reason)
from roaming import ACK_PATTERN, KEY_PATTERN, build_statistics, log_comment
from syslog_server import LimitedSyslogServer
from wifi import signed_signal

LOG = logging.getLogger("wifi-monitor")
DB = os.environ.get("MONITOR_DB", "/data/monitor.sqlite3")
TIMEZONE = ZoneInfo(os.environ.get("AP_TIMEZONE", "Europe/Berlin"))
RETENTION = int(os.environ.get("RETENTION_DAYS", "30"))
MAX_LOG_ROWS = int(os.environ.get("SYSLOG_MAX_ROWS", "250000"))
MAX_DB_MIB = int(os.environ.get("SQLITE_MAX_MIB", "512"))
STALE_SECONDS = int(os.environ.get("OBSERVER_STALE_SECONDS", "90"))
ACTION_MAX_AGE = int(os.environ.get("OBSERVER_ACTION_MAX_AGE_SECONDS", "15"))
if min(RETENTION, STALE_SECONDS, ACTION_MAX_AGE) < 1:
    raise ValueError("RETENTION_DAYS, OBSERVER_STALE_SECONDS and OBSERVER_ACTION_MAX_AGE_SECONDS must be positive.")
if MAX_LOG_ROWS < 1 or MAX_DB_MIB < 1:
    raise ValueError("SYSLOG_MAX_ROWS and SQLITE_MAX_MIB must be positive.")
MAX_LOG_BYTES = 16384
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
HOSTAP = re.compile(
    rf"^(?P<bss>\S+):\s+AP-STA-(?P<kind>CONNECTED|DISCONNECTED)\s+"
    rf"(?P<mac>{MAC})(?:\s+auth_alg=(?P<auth>\w+))?", re.I
)
REMOTE_LOG = re.compile(
    r"^(?:<(?P<priority>\d{1,3})>)?(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} "
    r"\d\d:\d\d:\d\d)\s+(?:\[\d+\.\d+\]\s+)?(?P<ap>[\w.-]+)\s+(?P<message>.+)$"
)
LOCAL_LOG = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2} "
    r"\d\d:\d\d:\d\d\s+\d{4})\s+(?P<priority>\w+\.\w+)\s+(?P<message>.+)$"
)
SERVICE = re.compile(r"^(?P<service>[\w./-]+)(?:\[\d+\])?:\s*(?P<body>.*)$")
DASHBOARD = Path(__file__).with_name("dashboard.html")
CONTENT_POLICY = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
METRICS = StationMetrics()


def dashboard_policy(document):
    directives = [CONTENT_POLICY, "connect-src 'self'", "img-src 'self'"]
    for tag in ("script", "style"):
        blocks = re.findall(rf"<{tag}>(.*?)</{tag}>", document, re.DOTALL)
        hashes = [base64.b64encode(hashlib.sha256(block.encode()).digest()).decode() for block in blocks]
        if hashes:
            directives.append(f"{tag}-src " + " ".join(f"'sha256-{digest}'" for digest in hashes))
    return "; ".join(directives)


@contextmanager
def database():
    conn = sqlite3.connect(DB, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        conn.execute(f"PRAGMA max_page_count = {MAX_DB_MIB * 1024 * 1024 // page_size}")
        with conn:
            yield conn
    finally:
        conn.close()


def initialize():
    Path(DB).parent.mkdir(parents=True, exist_ok=True)
    with database() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY, at REAL NOT NULL, received REAL NOT NULL,
                ap TEXT NOT NULL COLLATE NOCASE, source TEXT NOT NULL,
                service TEXT NOT NULL, priority TEXT, message TEXT NOT NULL,
                mac TEXT, bss TEXT, kind TEXT, auth TEXT, freq INTEGER
            );
            CREATE INDEX IF NOT EXISTS logs_time ON logs(at);
            CREATE INDEX IF NOT EXISTS logs_received ON logs(received);
            CREATE INDEX IF NOT EXISTS logs_ap ON logs(ap, at);
            CREATE INDEX IF NOT EXISTS logs_client ON logs(mac, at);
            CREATE INDEX IF NOT EXISTS logs_events ON logs(at) WHERE kind IS NOT NULL;
            CREATE TABLE IF NOT EXISTS observer (
                id INTEGER PRIMARY KEY CHECK(id = 1), received REAL NOT NULL,
                snapshot TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS radios (
                ap TEXT NOT NULL COLLATE NOCASE, bss TEXT NOT NULL,
                bssid TEXT NOT NULL, ssid TEXT NOT NULL, ft_enabled INTEGER, freq INTEGER,
                PRIMARY KEY (ap, bss)
            );
        """)
        for table in ("logs", "radios"):
            if "freq" not in {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN freq INTEGER")
        initialize_deployments(conn)


def parse_log(line, source, received, import_ap=None, timezone=TIMEZONE):
    if any(ord(c) < 32 and c != "\t" for c in line):
        line = "".join(c if ord(c) >= 32 or c == "\t" else " " for c in line)
    line = line.strip()
    if not line:
        return None
    capture = (LOCAL_LOG if import_ap else REMOTE_LOG).match(line)
    if capture:
        fields = capture.groupdict()
        message = fields["message"]
        ap = (import_ap or fields["ap"]).lower()
        priority = fields["priority"]
        try:
            if import_ap:
                stamp = datetime.strptime(fields["stamp"], "%a %b %d %H:%M:%S %Y")
            else:
                now = datetime.fromtimestamp(received, timezone)
                stamp = datetime.strptime(
                    f'{now.year} {fields["stamp"]}', "%Y %b %d %H:%M:%S"
                )
                if stamp > now.replace(tzinfo=None) + timedelta(days=1):
                    stamp = stamp.replace(year=stamp.year - 1)
            at = stamp.replace(tzinfo=timezone).timestamp()
        except ValueError:
            at = received
    elif import_ap:
        return None
    else:
        # Accept a legacy message without a timestamp, preserving its source.
        ap, at, priority, message = source, received, None, line
    service_match = SERVICE.match(message)
    service = service_match["service"] if service_match else ""
    event = HOSTAP.match(service_match["body"]) if service == "hostapd" else None
    mac_match = re.search(MAC, message, re.I)
    mac = event["mac"].lower() if event else mac_match[0].lower() if mac_match else None
    return (
        at, received, ap, source, service, priority, message, mac,
        event["bss"] if event else None,
        event["kind"].lower() if event else None,
        (event["auth"] or "").lower() if event else None,
    )


LOG_COLUMNS = "at, received, ap, source, service, priority, message, mac, bss, kind, auth"
INSERT_LOG = f"""
    INSERT INTO logs ({LOG_COLUMNS})
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""
INSERT_LIVE_LOG = f"""
    WITH incoming ({LOG_COLUMNS}) AS (VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?))
    INSERT INTO logs ({LOG_COLUMNS}, freq)
    SELECT incoming.*, radios.freq FROM incoming
    LEFT JOIN radios ON radios.ap = incoming.ap AND radios.bss = incoming.bss
"""


def append_logs(conn, rows, statement):
    if not rows:
        return
    rows = rows[-MAX_LOG_ROWS:]
    # Reserve room for the incoming batch and let SQLite reuse old pages.
    conn.execute("DELETE FROM logs WHERE id <= (SELECT max(id) FROM logs) - ?", (MAX_LOG_ROWS - len(rows),))
    conn.executemany(statement, rows)


def store_received(rows):
    logs = []
    radios = []
    agents = []
    for row in rows:
        if row is None:
            continue
        if row[4] != TELEMETRY:
            logs.append(row)
            continue
        try:
            sample = json.loads(SERVICE.match(row[6])["body"])
        except (ValueError, RecursionError):
            continue
        if not isinstance(sample, dict):
            continue
        if sample.get("kind") == "agent":
            version = agent_version(sample.get("version"))
            period = sample.get("period")
            if not version or not isinstance(period, str) or not re.fullmatch(r"[0-9]{1,5}", period):
                continue
            try:
                address = str(ipaddress.IPv4Address(sample.get("ip")))
            except ipaddress.AddressValueError:
                continue
            if 1 <= int(period) <= 86400:
                agents.append((address, version, row[1], int(period), row[2]))
            continue
        if not (bssid := canonical_mac(sample.get("bssid"))):
            continue
        kind = sample.get("kind")
        if kind in ("station", "station_link") and (mac := canonical_mac(sample.get("mac"))):
            if kind == "station":
                METRICS.accept(bssid, mac, sample)
            else:
                METRICS.accept_link(bssid, mac, sample)
        elif kind == "bss":
            bss, ssid = sample.get("bss"), sample.get("ssid")
            if isinstance(bss, str) and re.fullmatch(r"[\w.-]{1,32}", bss) and isinstance(ssid, str) and 0 < len(ssid.encode(errors="replace")) <= 32:
                ft = sample.get("ft_enabled")
                freq = sample.get("freq")
                freq = int_or_none(freq) or integer_text(freq, 6)
                radios.append((row[2], bss, bssid, ssid, int(ft) if ft in ("0", "1") else None,
                               freq if freq and 0 < freq <= 100_000 else None))
                METRICS.accept_bss(row[2], bss, bssid, ssid, sample)
    if logs or radios or agents:
        with database() as conn:
            conn.executemany("""
                INSERT INTO radios (ap, bss, bssid, ssid, ft_enabled, freq) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (ap, bss) DO UPDATE SET
                    bssid=excluded.bssid, ssid=excluded.ssid, ft_enabled=excluded.ft_enabled,
                    freq=CASE WHEN radios.bssid = excluded.bssid AND radios.ssid = excluded.ssid
                              THEN coalesce(excluded.freq, radios.freq) ELSE excluded.freq END
                WHERE radios.bssid != excluded.bssid OR radios.ssid != excluded.ssid
                    OR radios.ft_enabled IS NOT excluded.ft_enabled
                    OR (excluded.freq IS NOT NULL AND radios.freq IS NOT excluded.freq)
                """, radios)
            append_logs(conn, logs, INSERT_LIVE_LOG)
            conn.executemany("""
                INSERT INTO telemetry_agents (ap, version, seen, period, hostname) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ap) DO UPDATE SET version=excluded.version, seen=excluded.seen,
                    period=excluded.period, hostname=excluded.hostname
                WHERE excluded.seen >= telemetry_agents.seen
                """, agents)


class SyslogHandler(socketserver.BaseRequestHandler):
    last_full_warning = float("-inf")

    def handle(self):
        pending = b""
        self.request.settimeout(900)
        try:
            while chunk := self.request.recv(8192):
                pending += chunk
                # OpenWrt sends newline or NUL terminated TCP messages.
                frames = pending.replace(b"\0", b"\n").split(b"\n")
                pending = frames.pop()
                if len(pending) > MAX_LOG_BYTES:
                    return
                received = time.time()
                messages = [
                    parse_log(frame.decode("utf-8", errors="replace"), self.client_address[0], received)
                    for frame in frames if 0 < len(frame) <= MAX_LOG_BYTES
                ]
                store_received(messages)
        except (TimeoutError, ConnectionError):
            pass
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode != sqlite3.SQLITE_FULL:
                raise
            now = time.monotonic()
            if now - SyslogHandler.last_full_warning >= 60:
                SyslogHandler.last_full_warning = now
                LOG.warning("SQLite storage limit reached. Check retention and SQLITE_MAX_MIB.")


def int_or_none(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def observer_state(snapshot, received, aliases, radio_names):
    nodes = {}
    for name, row in snapshot["remote_info"].items():
        if not isinstance(row, dict):
            continue
        # usteer names remote nodes "<AP-IP>#<ubus object>".
        origin, sep, radio = name.partition("#")
        ap_ip = origin if sep else None
        bssid = canonical_mac(row.get("bssid"))
        ap = aliases.get(origin) or radio_names.get(bssid) or ap_ip or name
        nodes[name] = {
            "node": name, "ap": ap, "ap_ip": ap_ip, "radio": radio or name,
            "ssid": row.get("ssid"), "bssid": bssid,
            "freq": int_or_none(row.get("freq")), "associated": int_or_none(row.get("n_assoc")),
        }
    clients = []
    for mac, associations in snapshot["get_clients"].items():
        if not re.fullmatch(MAC, mac, re.I) or not isinstance(associations, dict):
            continue
        for name, row in associations.items():
            if name in nodes and isinstance(row, dict) and row.get("connected") == 1:
                clients.append({
                    **nodes[name], "mac": mac.lower(), "signal": signed_signal(row.get("signal")),
                    "seen_ms": int_or_none(row.get("seen_ms")),
                })
    counts = {}
    for client in clients:
        mac = client["mac"]
        counts[mac] = counts.get(mac, 0) + 1
    for client in clients:
        client["ambiguous"] = counts[client["mac"]] > 1
    return {
        "received": received, "stale": time.time() - received > STALE_SECONDS,
        "unique_clients": len(counts), "stale_after_seconds": STALE_SECONDS,
        "nodes": sorted(nodes.values(), key=lambda row: (row["ap"], row["radio"])),
        "clients": sorted(clients, key=lambda row: (row["ap"], row["mac"])),
    }


def access_point_inventory(conn, syslog, nodes, radio_names, aliases, deployments, targets):
    now = time.time()
    reports = {row["ap"]: row for row in conn.execute("SELECT * FROM telemetry_agents")}
    available = deployments.observer_status(conn, now)[1] if deployments.enabled else None
    versions = {}
    if available:
        versions = dict(conn.execute("SELECT ap, version FROM telemetry_installs")) | agent_reports(conn, now)

    radio_labels = {}
    for node in nodes:
        ip = node["ap_ip"]
        if not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        label = radio_names.get(node["bssid"])
        if label or ip not in radio_labels:
            radio_labels[ip] = label

    addresses = aliases.keys() | targets.keys() | reports.keys() | radio_labels.keys()
    log_names = {row["ap"].casefold(): row["ap"] for row in syslog}
    matched_logs = set()
    entries = []
    for ip in sorted(addresses):
        report = reports.get(ip)
        hostname = report["hostname"] if report else None
        labels = (hostname, radio_labels.get(ip), aliases.get(ip), targets.get(ip), ip)
        matched = [name.casefold() for name in labels if name and name.casefold() in log_names]
        log_ap = log_names[matched[0]] if matched else next(name for name in labels if name)
        matched_logs.update(matched)
        state = "unreported"
        if report:
            state = "reporting" if now - report["seen"] <= max(30, report["period"] * 3) else "overdue"
        entries.append({
            "name": targets.get(ip) or aliases.get(ip) or hostname or radio_labels.get(ip) or ip,
            "ip": ip, "log_ap": log_ap,
            "state": state, "seen": report["seen"] if report else None,
            "running_version": report["version"] if state == "reporting" else None,
            "update_required": deployment_action(versions, ip, available) == "update",
        })
    for row in syslog:
        if row["ap"].casefold() not in matched_logs:
            entries.append({"name": row["ap"], "ip": None, "log_ap": row["ap"],
                            "state": "unreported", "seen": None, "update_required": False})
    return sorted(entries, key=lambda row: (row["name"].casefold(), row["ip"] or ""))


def wireless_topology(access_points, observer):
    groups, by_ip, by_name = {}, {}, {}
    for ap in access_points:
        key = ap["log_ap"].casefold()
        group = groups.setdefault(key, {"name": ap["name"], "ips": [], "radios": []})
        if ap["ip"]:
            group["ips"].append(ap["ip"])
            by_ip[ap["ip"]] = group
        by_name[ap["name"].casefold()] = group

    live_bsses = METRICS.bsses()
    nodes = observer["nodes"] if observer else []
    nodes_by_bssid = {node["bssid"]: node for node in nodes if node["bssid"]}
    for bssid, bss in live_bsses.items():
        node = nodes_by_bssid.get(bssid, {})
        hostname = bss["ap"]
        group = by_ip.get(node.get("ap_ip")) or groups.get(hostname) or by_name.get(hostname)
        if group is None:
            group = groups.setdefault(hostname, {"name": hostname, "ips": [], "radios": []})
        if bss["active"]:
            group["radios"].append(bss)
    if observer and not observer["stale"]:
        for node in nodes:
            bssid, ssid = node["bssid"], node["ssid"]
            if bssid and (bssid in live_bsses or nodes_by_bssid.get(bssid) is not node):
                continue
            if not isinstance(ssid, str) or not ssid:
                continue
            group = by_ip.get(node["ap_ip"]) or groups.get(node["ap"].casefold()) or by_name.get(node["ap"].casefold())
            if group is not None:
                group["radios"].append({
                    "bss": node["radio"].removeprefix("hostapd."), "bssid": bssid,
                    "ssid": ssid, "freq": node["freq"],
                })
    for group in groups.values():
        group["radios"].sort(key=lambda row: (row["freq"] or 0, row.get("phy") or "", row["ssid"].casefold(), row["bss"]))
    return sorted(groups.values(), key=lambda group: (group["name"].casefold(), group["ips"]))


def read_overview(aliases, observer_enabled, fritz, vendors, deployments, *, include_clients=True, include_topology=False):
    include_client_names = not include_clients and not include_topology
    targets, _ = deployments.read_targets() if deployments.enabled else ({}, None)
    with database() as conn:
        logs = conn.execute(
            "SELECT ap, MAX(received) AS received, COUNT(*) AS logs FROM logs GROUP BY ap ORDER BY ap"
        ).fetchall()
        snapshot = conn.execute(
            "SELECT received, snapshot FROM observer WHERE id=1"
        ).fetchone() if observer_enabled else None
        radios = conn.execute("SELECT bssid, ap, ssid FROM radios").fetchall()
        radio_names = {row["bssid"]: row["ap"] for row in radios}
        if include_client_names:
            known_macs = {row["mac"].lower() for row in conn.execute("SELECT DISTINCT mac FROM logs WHERE mac IS NOT NULL")}
        observer = None
        if snapshot:
            payload = json.loads(snapshot["snapshot"])
            if not include_clients:
                if include_client_names:
                    known_macs.update(mac.lower() for mac in payload["get_clients"] if re.fullmatch(MAC, mac, re.I))
                payload["get_clients"] = {}
            observer = observer_state(payload, snapshot["received"], aliases, radio_names)
        access_points = access_point_inventory(conn, logs, observer["nodes"] if observer else [],
                                               radio_names, aliases, deployments, targets)
    if include_topology:
        return {"access_points": wireless_topology(access_points, observer)}
    ssids = {row["ssid"] for row in radios if row["ssid"]}
    if observer:
        now = time.time()
        fresh = not observer["stale"] and now - snapshot["received"] <= deployments.freshness
        ssids.update(node["ssid"] for node in observer["nodes"] if isinstance(node["ssid"], str) and node["ssid"])
        for client in observer["clients"]:
            mac, bssid = client["mac"], client["bssid"]
            client.update(vendors.lookup(mac))
            client.update(fritz.lookup(mac, client["ssid"], include_inactive=True))
            client["rates"] = METRICS.lookup(bssid, mac)
            client["ap_width"] = METRICS.ap_width(bssid, client["freq"])
            client["wifi_security"] = METRICS.link(bssid, mac)
            node = client["node"]
            if fresh and not steering_block_reason(payload, node, mac, targets):
                candidates = station_candidates(payload, snapshot["received"], node, mac, now)
                client["roam_targets"] = sum(candidate["nr"] is not None for candidate in candidates)
    status = {
        "aps": [dict(row) for row in logs],
        "access_points": access_points,
        "ssids": sorted(ssids, key=lambda name: (name.casefold(), name)),
        "observer_enabled": observer_enabled,
        "observer": observer,
    }
    if include_client_names:
        status["client_macs"] = sorted(known_macs | METRICS.client_macs())
        status["client_hostnames"] = {
            mac: hostname for mac in status["client_macs"]
            if (hostname := fritz.lookup(mac, None, include_inactive=True).get("hostname"))
        }
    return status


def radio_inventory(conn, aliases):
    radios = {(row["ap"].lower(), row["bss"]): dict(row) for row in conn.execute("SELECT * FROM radios")}
    if not aliases and all(radio["freq"] is not None for radio in radios.values()):
        return radios
    snapshot = conn.execute("""
        SELECT received, json_extract(snapshot, '$.remote_info') AS remote_info FROM observer WHERE id=1
    """).fetchone()
    if snapshot:
        payload = {"remote_info": json.loads(snapshot["remote_info"]), "get_clients": {}}
        current = observer_state(payload, snapshot["received"], aliases, {})
        frequencies = {}
        for node in current["nodes"]:
            ssid, bssid = node["ssid"], node["bssid"]
            if not isinstance(ssid, str) or not ssid:
                continue
            bss = node["radio"].removeprefix("hostapd.")
            if bssid and node["freq"]:
                frequencies[bssid, bss, ssid] = node["freq"]
            if node["ap_ip"] in aliases:
                radios.setdefault((node["ap"].lower(), bss), node)
        for (_, bss), radio in radios.items():
            if radio["freq"] is None:
                radio["freq"] = frequencies.get((radio["bssid"], bss, radio["ssid"]))
    return radios


def discover_deployment_aps(nodes, targets):
    known = {target["ip"] for target in targets}
    discovered = {}
    for node in nodes:
        ip = node["ap_ip"]
        try:
            address = ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            continue
        if ip not in known and (address not in discovered or node["ap"] != ip):
            discovered[address] = {"ip": ip, "name": node["ap"]}
    return [discovered[address] for address in sorted(discovered)]


def deployment_overview(conn, aliases, deployments, observer_enabled):
    status = deployments.status(conn)
    targets = status.get("targets", [])
    names = dict(conn.execute("SELECT bssid, ap FROM radios"))
    syslog = conn.execute("SELECT DISTINCT ap FROM logs").fetchall()
    snapshot = conn.execute("SELECT received, snapshot FROM observer WHERE id=1").fetchone() if observer_enabled else None
    nodes = []
    if snapshot:
        payload = dict(json.loads(snapshot["snapshot"]), get_clients={})
        nodes = observer_state(payload, snapshot["received"], aliases, names)["nodes"]
    status["access_points"] = access_point_inventory(
        conn, syslog, nodes, names, aliases, deployments, {ap["ip"]: ap["name"] for ap in targets})
    if status["enabled"]:
        status["setup_required"] = discover_deployment_aps(nodes, targets)
    return status


def find_logs(query, events_only, aliases):
    where = []
    values = []
    if events_only:
        where.append("kind IS NOT NULL")
    for name in ("ap", "mac"):
        value = query.get(name, [""])[0].strip().lower()
        if value:
            if name == "mac" and not re.fullmatch(MAC, value):
                raise ValueError("Enter a complete MAC address.")
            where.append(f"{name} = ?")
            values.append(value)
    search = query.get("q", [""])[0].strip()[:200]
    if search:
        where.append("instr(lower(message), lower(?)) > 0")
        values.append(search)
    for name, operator in (("since", ">="), ("until", "<=")):
        value = query.get(name, [""])[0]
        if value:
            where.append(f"at {operator} ?")
            values.append(float(value))
    limit = min(500, max(1, int(query.get("limit", ["250"])[0])))
    ssid = query.get("ssid", [""])[0]
    with database() as conn:
        radios = radio_inventory(conn, aliases)
        if ssid:
            matches = [address for address, radio in radios.items() if radio["ssid"] == ssid]
            if not matches:
                return []
            # Match the same AP and BSS used to display the SSID, before applying the limit.
            where.append("(ap, bss) IN (SELECT json_extract(value, '$[0]'), json_extract(value, '$[1]') FROM json_each(?))")
            values.append(json.dumps(matches))
        clause = " WHERE " + " AND ".join(where) if where else ""
        rows = conn.execute(
            f"SELECT * FROM logs{clause} ORDER BY at DESC, id DESC LIMIT ?", (*values, limit)
        ).fetchall()
    results = []
    for row in rows:
        radio = radios.get((row["ap"].lower(), row["bss"]), {})
        results.append(dict(row, ssid=radio.get("ssid"), freq=row["freq"] or radio.get("freq"),
                            comment=log_comment(row)))
    return results


def read_statistics(hours, aliases):
    if hours not in (1, 24, 168):
        raise ValueError("Choose a 1-hour, 24-hour or 7-day window.")
    with database() as conn:
        radios = radio_inventory(conn, aliases)
        rows = conn.execute("""
            SELECT ap, bss, mac, kind, at, auth, message FROM logs
            WHERE at >= ? AND mac IS NOT NULL AND service = 'hostapd'
                AND (kind = 'connected' OR message LIKE ? OR message LIKE ?)
            ORDER BY at, id
            """, (time.time() - hours * 3600, ACK_PATTERN, KEY_PATTERN)).fetchall()
    return build_statistics(rows, radios)


class WebHandler(BaseHTTPRequestHandler):
    server_version = "OpenWrt-WiFi-Monitor"

    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def authorize(self):
        try:
            scheme, encoded = self.headers.get("Authorization", "").split(" ", 1)
            if scheme.lower() == "basic":
                auth = base64.b64decode(encoded, validate=True)
                if hmac.compare_digest(auth, self.server.credentials):
                    return True
        except (ValueError, binascii.Error):
            pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="WLAN Monitor", charset="UTF-8"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def send_data(self, status, content_type, content, *, policy=CONTENT_POLICY):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", policy)
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status, obj):
        self.send_data(status, "application/json; charset=utf-8", json.dumps(obj).encode())

    def do_GET(self):
        if not self.authorize():
            return
        url = urlsplit(self.path)
        if url.path == "/":
            document = DASHBOARD.read_text(encoding="utf-8")
            self.send_data(200, "text/html; charset=utf-8", document.encode(), policy=dashboard_policy(document))
        elif url.path == "/api/status":
            query = parse_qs(url.query)
            topology = query.get("view") == ["aps"]
            self.send_json(200, read_overview(self.server.aliases, self.server.observer_auth is not None,
                                              self.server.fritz, self.server.vendors, self.server.deployments,
                                              include_clients=not topology and query.get("clients") != ["0"],
                                              include_topology=topology))
        elif url.path == "/api/deployments":
            with database() as conn:
                status = deployment_overview(conn, self.server.aliases, self.server.deployments,
                                             self.server.observer_auth is not None)
            status["fritzbox"] = self.server.fritz.status()
            self.send_json(200, status)
        elif url.path == "/api/station-details":
            self.station_details(parse_qs(url.query))
        elif url.path == "/api/statistics":
            try:
                stats = read_statistics(int(parse_qs(url.query).get("hours", ["24"])[0]), self.server.aliases)
            except ValueError as error:
                self.send_json(400, {"error": str(error)})
            else:
                for client in stats["top"] + stats["issues"]:
                    client.update(self.server.vendors.lookup(client["mac"]))
                    client.update(self.server.fritz.lookup(client["mac"], client.get("ssid"), include_inactive=True))
                self.send_json(200, stats)
        elif url.path in ("/api/logs", "/api/events"):
            try:
                rows = find_logs(parse_qs(url.query), url.path == "/api/events", self.server.aliases)
            except ValueError as error:
                self.send_json(400, {"error": str(error)})
            else:
                for row in rows:
                    row.update(self.server.vendors.lookup(row.get("mac")))
                    if row["mac"]:
                        row.update(self.server.fritz.lookup(row["mac"], row["ssid"], include_inactive=True))
                self.send_json(200, rows)
        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        self.close_connection = True
        if self.path == "/api/deployments":
            self.enqueue_deployment()
            return
        if self.path == "/api/station-details":
            self.enqueue_station_details()
            return
        if self.path != "/api/observer" or self.server.observer_auth is None:
            self.send_json(404, {"error": "Not found"})
            return
        if not hmac.compare_digest(
            self.headers.get("Authorization", "").encode(), self.server.observer_auth
        ):
            self.send_json(401, {"error": "Invalid observer token"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_SNAPSHOT_BYTES:
                raise ValueError("Invalid request size")
            payload = self.rfile.read(length)
            snapshot = json.loads(payload)
            if not isinstance(snapshot, dict) or not all(
                isinstance(snapshot.get(k), dict) for k in ("remote_info", "get_clients")
            ):
                raise ValueError("Invalid snapshot format")
        except (ValueError, UnicodeError, TimeoutError):
            self.send_json(400, {"error": "Invalid snapshot"})
            return
        now = time.time()
        with database() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO observer (id, received, snapshot) VALUES (1, ?, ?)",
                (now, json.dumps(snapshot)),
            )
            job = self.server.deployments.exchange(conn, snapshot, now)
            station = self.server.deployments.exchange_station_query(conn, snapshot, now)
        self.send_json(200, {"ok": True, "deployment": job, "station_query": station})

    def station_details(self, query):
        deployments = self.server.deployments
        request_id = query.get("id", [None])[0]
        if request_id is not None:
            with database() as conn:
                row = conn.execute("SELECT created, result, mac, steer FROM station_queries WHERE id = ?", (request_id,)).fetchone()
                report = conn.execute("SELECT received, snapshot FROM observer WHERE id = 1").fetchone() if row and row["steer"] else None
            now = time.time()
            if not row or now - row["created"] > STATION_TIMEOUT:
                self.send_json(404, {"error": "The station query expired."})
            else:
                result = json.loads(row["result"]) if row["result"] else {"pending": True}
                if result.get("sent") and report and now - report["received"] <= deployments.freshness:
                    snapshot = json.loads(report["snapshot"])
                    goal = json.loads(row["steer"])
                    target = snapshot["remote_info"].get(goal["target"])
                    result["roamed"] = (
                        connected_nodes(snapshot, row["mac"]) == [goal["target"]]
                        and isinstance(target, dict) and canonical_mac(target.get("bssid")) == goal["target_bssid"]
                    )
                self.send_json(200, result)
            return
        mac = query.get("mac", [""])[0].lower()
        if not re.fullmatch(MAC, mac):
            self.send_json(400, {"error": "Invalid client MAC."})
            return
        node = query.get("node", [""])[0]
        result = {"csrf": deployments.csrf, "can_query": deployments.enabled, "identity": {},
                  "candidates": [], "previous_sightings": [], "unobserved_radios": [],
                  "can_steer": False, "sighting_max_age_seconds": SIGHTING_MAX_AGE,
                  "steering_block_reason": "No observer snapshot is available."}
        with database() as conn:
            row = conn.execute("""
                SELECT at, ap, bss FROM logs WHERE mac = ? AND kind = 'connected' AND auth = 'ft'
                ORDER BY at DESC, id DESC LIMIT 1
            """, (mac,)).fetchone()
            result["last_ft"] = dict(row) if row else None
            report = conn.execute("SELECT received, snapshot FROM observer WHERE id = 1").fetchone() if node else None
            now = time.time()
            if report:
                snapshot = json.loads(report["snapshot"])
                source = snapshot["remote_info"].get(node)
                ssid = source.get("ssid") if isinstance(source, dict) else None
                if isinstance(ssid, str) and ssid:
                    result["identity"] = self.server.fritz.lookup(mac, ssid, include_inactive=True)
                age = max(0, now - report["received"])
                if age > deployments.freshness:
                    result["steering_block_reason"] = f"The observer snapshot is {int(age)} s old. Roaming requires a fresh snapshot."
                else:
                    targets, _ = deployments.read_targets() if deployments.enabled else ({}, None)
                    result["steering_block_reason"] = steering_block_reason(snapshot, node, mac, targets)
                    result["can_steer"] = result["steering_block_reason"] is None
                if isinstance(ssid, str) and ssid and node in connected_nodes(snapshot, mac):
                    candidates = station_candidates(snapshot, report["received"], node, mac, now, include_old=True)
                    names = dict(conn.execute("SELECT bssid, ap FROM radios"))
                    nodes = observer_state(dict(snapshot, get_clients={}), report["received"], self.server.aliases, names)["nodes"]
                    radios = {radio["node"]: dict(radio, ap_width=METRICS.ap_width(radio["bssid"], radio["freq"]))
                              for radio in nodes if radio["ssid"] == ssid and radio["bssid"]
                              and radio["node"] != node and radio["bssid"] != canonical_mac(source.get("bssid"))}
                    for candidate in candidates:
                        radio = radios.pop(candidate["node"])
                        radio.update(signal=candidate["signal"], age=candidate["age"],
                                     eligible=candidate["recent"] and candidate["nr"] is not None)
                        result["candidates" if candidate["recent"] else "previous_sightings"].append(radio)
                    result["unobserved_radios"] = list(radios.values())
        self.send_json(200, result)

    def enqueue_station_details(self):
        if not self.authorize():
            return
        deployments = self.server.deployments
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", "").encode(), deployments.csrf.encode()):
            self.send_json(403, {"error": "Invalid station query token."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 512 or self.headers.get_content_type() != "application/json":
                raise ValueError("Invalid request")
            payload = json.loads(self.rfile.read(length))
            if (not isinstance(payload, dict) or set(payload) not in ({"node", "mac"}, {"node", "mac", "target"})
                    or not all(isinstance(val, str) for val in payload.values())):
                raise ValueError("Invalid station query")
            mac = payload["mac"].lower()
            if not re.fullmatch(MAC, mac):
                raise ValueError("Invalid client MAC")
        except (ValueError, UnicodeError, TimeoutError):
            self.send_json(400, {"error": "Invalid station query."})
            return
        with database() as conn:
            status, result = deployments.enqueue_station_query(conn, payload["node"], mac, payload.get("target"))
        self.send_json(status, result)

    def enqueue_deployment(self):
        if not self.authorize():
            return
        deployments = self.server.deployments
        if not deployments.enabled:
            self.send_json(404, {"error": "Telemetry deployment disabled"})
            return
        if not hmac.compare_digest(self.headers.get("X-CSRF-Token", "").encode(), deployments.csrf.encode()):
            self.send_json(403, {"error": "Invalid deployment token. Refresh the page."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 512 or self.headers.get_content_type() != "application/json":
                raise ValueError("Invalid request")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict) or set(payload) != {"ap"}:
                raise ValueError("Invalid deployment request")
        except (ValueError, UnicodeError, TimeoutError):
            self.send_json(400, {"error": "Invalid deployment request"})
            return
        with database() as conn:
            status, result = deployments.enqueue(conn, payload["ap"])
        self.send_json(status, result)

    def log_message(self, fmt, *args):
        # Browser polling and snapshots would otherwise dominate container logs.
        if len(args) >= 2 and str(args[1]).startswith(("4", "5")):
            super().log_message(fmt, *args)


def cleanup(stop):
    while not stop.is_set():
        with database() as conn:
            conn.execute("DELETE FROM logs WHERE received < ?", (time.time() - RETENTION * 86400,))
        stop.wait(3600)


def expire_metrics(stop):
    while not stop.wait(METRIC_TTL):
        METRICS.expire()


def serve():
    password = os.environ["WEB_PASSWORD"]
    username = os.environ.get("WEB_USER", "admin")
    token = os.environ.get("OBSERVER_TOKEN", "")
    if len(password) < 12:
        raise SystemExit("WEB_PASSWORD muss mindestens 12 Zeichen haben.")
    if token and len(token) < 32:
        raise SystemExit("OBSERVER_TOKEN muss mindestens 32 Zeichen haben.")
    alias_path = Path(os.environ.get("AP_ALIASES", "/config/access-points.json"))
    aliases = json.loads(alias_path.read_bytes()) if alias_path.is_file() else {}
    for address, name in aliases.items():
        ipaddress.ip_address(address)
        if not isinstance(name, str) or not name.strip():
            raise ValueError("AP-Alias muss ein Name sein.")
    syslog_port = int(os.environ.get("SYSLOG_PORT", "5514"))
    http_port = int(os.environ.get("HTTP_PORT", "8080"))
    bind = os.environ.get("MONITOR_BIND", "0.0.0.0")
    vendors = VendorLookup()
    fritz = FritzInventory(os.environ.get("FRITZBOX_CONFIG", "/config/fritzboxes.json"),
                           max(30, int(os.environ.get("FRITZBOX_INTERVAL", "90"))))
    stop = threading.Event()
    with LimitedSyslogServer(
        (bind, syslog_port), SyslogHandler,
        allowed_sources=os.environ.get("SYSLOG_ALLOWED_SOURCES", ""),
        max_connections=int(os.environ.get("SYSLOG_MAX_CONNECTIONS", "128")),
    ) as syslog, ThreadingHTTPServer(
        (bind, http_port), WebHandler
    ) as web:
        web.credentials = f"{username}:{password}".encode()
        web.observer_auth = f"Bearer {token}".encode() if token else None
        web.deployments = Deployments(bool(token) and os.environ.get("TELEMETRY_DEPLOY") == "1", ACTION_MAX_AGE)
        web.aliases = aliases
        web.vendors = vendors
        web.fritz = fritz
        threading.Thread(target=syslog.serve_forever, daemon=True).start()
        threading.Thread(target=cleanup, args=(stop,), daemon=True).start()
        threading.Thread(target=expire_metrics, args=(stop,), daemon=True).start()
        if fritz.routers:
            threading.Thread(target=fritz.refresh, args=(stop,), daemon=True).start()
        LOG.info("WLAN-Monitor hört auf HTTP %s und Syslog/TCP %s", http_port, syslog_port)
        try:
            web.serve_forever()
        finally:
            stop.set()
            syslog.shutdown()


def main():
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser()
    imports = parser.add_subparsers(dest="command")
    old_logs = imports.add_parser("import-logread")
    old_logs.add_argument("--ap", required=True)
    old_logs.add_argument("--timezone", default=str(TIMEZONE))
    old_logs.add_argument("file", nargs="?", default="-")
    args = parser.parse_args()
    initialize()
    if args.command == "import-logread":
        import sys

        with (sys.stdin if args.file == "-" else open(args.file, encoding="utf-8")) as file:
            zone = ZoneInfo(args.timezone)
            now = time.time()
            imported = 0
            rows = []
            for line in file:
                if len(line) <= MAX_LOG_BYTES and (row := parse_log(line, "import", now, args.ap, zone)):
                    rows.append(row)
                if len(rows) >= 256:
                    with database() as conn:
                        append_logs(conn, rows, INSERT_LOG)
                    imported += len(rows)
                    rows.clear()
            with database() as conn:
                append_logs(conn, rows, INSERT_LOG)
            imported += len(rows)
        print(f"{imported} Logzeilen importiert")
    else:
        try:
            serve()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
