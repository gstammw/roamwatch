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
                         deployment_action, initialize_deployments, prune_actions, record_action, station_candidates,
                         steering_block_reason, target_association_observed)
from roaming import ACK_PATTERN, KEY_PATTERN, ROAM_WINDOW, build_statistics, log_comment, steering_observations
from syslog_server import BoundedRequests, LimitedSyslogServer, RELAY_SOCKET, local_relay
from wifi import KICK_SETTINGS, normalize_policy, reported_ssid, signed_signal, station_security, valid_ssid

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
STORAGE_LOCK = threading.Lock()
STORAGE = {"dropped": 0, "evicted_for_space": 0, "last_pressure": None, "last_error": None}


def record_storage(*, dropped=0, evicted=0, error=None):
    now = time.time()
    with STORAGE_LOCK:
        previous = STORAGE["last_pressure"] or 0
        STORAGE["dropped"] += dropped
        STORAGE["evicted_for_space"] += evicted
        STORAGE["last_pressure"] = now
        if error:
            STORAGE["last_error"] = error
    if now - previous >= 60:
        LOG.warning("SQLite storage pressure. Check the dashboard and available disk space.")


def storage_status():
    with STORAGE_LOCK:
        status = dict(STORAGE)
    try:
        usage = os.statvfs(Path(DB).parent)
        status["free_bytes"] = usage.f_bavail * usage.f_frsize
        status["wal_bytes"] = Path(DB + "-wal").stat().st_size
    except OSError:
        pass
    return status


def is_storage_error(error):
    return getattr(error, "sqlite_errorcode", 0) & 0xFF in (
        sqlite3.SQLITE_FULL, sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_IOERR
    )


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
        page_budget = MAX_DB_MIB * 1024 * 1024 // page_size
        conn.execute(f"PRAGMA max_page_count = {page_budget}")
        conn.execute("PRAGMA journal_size_limit = 16777216")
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
                mac TEXT, bss TEXT, kind TEXT, auth TEXT, freq INTEGER,
                ssid TEXT, bssid TEXT, ft_enabled INTEGER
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
                bssid TEXT NOT NULL, ssid TEXT NOT NULL, ft_enabled INTEGER, freq INTEGER, seen REAL, reported_at REAL,
                PRIMARY KEY (ap, bss)
            );
            CREATE TABLE IF NOT EXISTS usteer_policy (
                ap TEXT PRIMARY KEY COLLATE NOCASE, received REAL NOT NULL, snapshot TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS association_akm (
                ap TEXT COLLATE NOCASE, bssid TEXT, mac TEXT, started REAL, akm TEXT, reported REAL NOT NULL,
                PRIMARY KEY (ap, bssid, mac, started, akm)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS association_akm_reported ON association_akm(reported);
        """)
        # Old rows retain their stored frequency and have unknown SSID/BSSID/FT.
        for table, columns in (
            ("logs", {"freq": "INTEGER", "ssid": "TEXT", "bssid": "TEXT", "ft_enabled": "INTEGER"}),
            ("radios", {"freq": "INTEGER", "seen": "REAL", "reported_at": "REAL"}),
        ):
            existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            for column, kind in columns.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        conn.execute("CREATE INDEX IF NOT EXISTS logs_ssid ON logs(ssid, at) WHERE ssid IS NOT NULL")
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
    INSERT INTO logs ({LOG_COLUMNS}, freq, ssid, bssid, ft_enabled)
    SELECT incoming.*, radios.freq, radios.ssid, radios.bssid, radios.ft_enabled FROM incoming
    LEFT JOIN radios ON radios.ap = incoming.ap AND radios.bss = incoming.bss
        AND radios.seen BETWEEN incoming.received - {METRIC_TTL} AND incoming.received
        AND radios.reported_at <= incoming.at
"""


UPSERT_RADIO = """
    INSERT INTO radios (ap, bss, bssid, ssid, ft_enabled, freq, seen, reported_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (ap, bss) DO UPDATE SET
        bssid=excluded.bssid, ssid=excluded.ssid, ft_enabled=excluded.ft_enabled,
        freq=CASE WHEN radios.bssid = excluded.bssid AND radios.ssid = excluded.ssid
                  THEN coalesce(excluded.freq, radios.freq) ELSE excluded.freq END,
        seen=excluded.seen, reported_at=excluded.reported_at
    WHERE radios.seen IS NULL OR excluded.seen >= radios.seen
"""


def append_logs(conn, rows, statement):
    if not rows:
        return
    rows = rows[-MAX_LOG_ROWS:]
    # Reserve room for the incoming batch and let SQLite reuse old pages.
    conn.execute("DELETE FROM logs WHERE id <= (SELECT max(id) FROM logs) - ?", (MAX_LOG_ROWS - len(rows),))
    conn.executemany(statement, rows)


def trim_for_storage(conn):
    """Free reusable pages within the current transaction, with bounded work."""
    page_size = conn.execute("PRAGMA page_size").fetchone()[0]
    budget = MAX_DB_MIB * 1024 * 1024 // page_size
    # Room for two maximum snapshots plus SQLite bookkeeping at normal budgets.
    reserve = min(budget // 4, (2 * MAX_SNAPSHOT_BYTES + 1024 * 1024) // page_size)
    used = conn.execute("PRAGMA page_count").fetchone()[0] - conn.execute("PRAGMA freelist_count").fetchone()[0]
    if used <= budget - reserve:
        return 0
    return evict_old_logs(conn)


def evict_old_logs(conn):
    evidence = conn.execute("""
        DELETE FROM association_akm WHERE (ap, bssid, mac, started, akm) IN (
            SELECT ap, bssid, mac, started, akm FROM association_akm ORDER BY reported LIMIT 128
        )
    """).rowcount
    return evidence + conn.execute("""
        DELETE FROM logs WHERE id IN (SELECT id FROM logs ORDER BY id LIMIT 256)
    """).rowcount


def write_received(write, count, *, strict=False):
    """Apply a batch atomically. Once, reclaim old log pages and retry a full database."""
    for attempt in range(2):
        try:
            with database() as conn:
                conn.execute("BEGIN IMMEDIATE")
                evicted = trim_for_storage(conn)
                write(conn)
            if evicted:
                record_storage(evicted=evicted)
            return True
        except sqlite3.OperationalError as error:
            if not is_storage_error(error):
                raise
            if error.sqlite_errorcode == sqlite3.SQLITE_FULL and not attempt:
                try:
                    with database() as conn:
                        removed = evict_old_logs(conn)
                except sqlite3.OperationalError as cleanup_error:
                    if not is_storage_error(cleanup_error):
                        raise
                else:
                    if removed:
                        record_storage(evicted=removed)
                        continue
            record_storage(dropped=count, error=error.sqlite_errorname)
            if strict:
                raise
            return False


def store_received(rows):
    logs = []
    changes = []
    agents = []
    policies = []
    association_akms = []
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
        if sample.get("kind") == "usteer_policy":
            if policy := normalize_policy(sample):
                policies.append((row[2], row[1], json.dumps(policy)))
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
                seconds = sample.get("connected_seconds")
                if type(seconds) is int and 0 <= seconds <= RETENTION * 86400:
                    akm = station_security(sample.get("wpa"), sample.get("akm"), None)["akm"]
                    if akm in ("FT-SAE", "FT-SAE-EXT-KEY", "FT-PSK", "FT-PSK-SHA384", "FT-802.1X",
                               "FT-802.1X-SHA384", "FT-802.1X-SHA384-Unrestricted", "FT-FILS-SHA256", "FT-FILS-SHA384"):
                        association_akms.append((row[2], bssid, mac, row[0] - seconds, akm, row[0]))
        elif kind == "associations":
            METRICS.accept_associations(row[2], bssid, sample, row[1])
        elif kind == "bss":
            bss, ssid = sample.get("bss"), sample.get("ssid")
            if isinstance(bss, str) and re.fullmatch(r"[\w.-]{1,32}", bss) and (valid_ssid(ssid) or ssid == ""):
                ft = sample.get("ft_enabled")
                freq = sample.get("freq")
                freq = int_or_none(freq) or integer_text(freq, 6)
                if logs:
                    changes.append((INSERT_LIVE_LOG, logs))
                    logs = []
                changes.append((UPSERT_RADIO, [(row[2], bss, bssid, ssid, int(ft) if ft in ("0", "1") else None,
                                                freq if freq and 0 < freq <= 100_000 else None, row[1], row[0])]))
                METRICS.accept_bss(row[2], bss, bssid, ssid or None, dict(sample, received=row[1]))
    if logs:
        changes.append((INSERT_LIVE_LOG, logs))
    if changes or agents or policies or association_akms:
        def write(conn):
            for statement, batch in changes:
                if statement == INSERT_LIVE_LOG:
                    append_logs(conn, batch, statement)
                else:
                    conn.executemany(statement, batch)
            conn.executemany("""
                INSERT INTO telemetry_agents (ap, version, seen, period, hostname) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ap) DO UPDATE SET version=excluded.version, seen=excluded.seen,
                    period=excluded.period, hostname=excluded.hostname
                WHERE excluded.seen >= telemetry_agents.seen
                """, agents)
            conn.executemany("""
                INSERT INTO usteer_policy VALUES (?, ?, ?)
                ON CONFLICT(ap) DO UPDATE SET received=excluded.received, snapshot=excluded.snapshot
                WHERE excluded.received >= usteer_policy.received
                """, policies)
            conn.executemany("INSERT OR IGNORE INTO association_akm VALUES (?, ?, ?, ?, ?, ?)", association_akms)

        write_received(write, sum(len(batch) for _, batch in changes) + len(agents) + len(policies) + len(association_akms))


class SyslogHandler(socketserver.BaseRequestHandler):
    def handle(self):
        pending = b""
        source = self.client_address[0] if isinstance(self.client_address, tuple) else "observer"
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
                    parse_log(frame.decode("utf-8", errors="replace"), source, received)
                    for frame in frames if 0 < len(frame) <= MAX_LOG_BYTES
                ]
                store_received(messages)
        except (TimeoutError, ConnectionError):
            pass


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
        ssid, ssid_source = reported_ssid(row, bssid)
        freq = int_or_none(row.get("freq"))
        nodes[name] = {
            "node": name, "ap": ap, "ap_ip": ap_ip, "radio": radio or name,
            "ssid": ssid, "ssid_source": ssid_source, "bssid": bssid,
            "freq": freq if freq and 0 < freq <= 100_000 else None,
            "associated": int_or_none(row.get("n_assoc")), "noise": signed_signal(row.get("noise")),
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
    clients = list({(client["mac"], client["node"]): client for client in clients}.values())
    counts = {}
    for client in clients:
        mac = client["mac"]
        counts[mac] = counts.get(mac, 0) + 1
    for client in clients:
        client["ambiguous"] = counts[client["mac"]] > 1
    relay = snapshot.get("syslog_relay")
    return {
        "received": received, "stale": time.time() - received > STALE_SECONDS,
        "syslog_relay": relay if relay in ("disabled", "reachable", "unreachable") else "unknown",
        "unique_clients": len(counts), "stale_after_seconds": STALE_SECONDS,
        "nodes": sorted(nodes.values(), key=lambda row: (row["ap"], row["radio"])),
        "clients": sorted(clients, key=lambda row: (row["ap"], row["mac"])),
    }


def live_associations(observer, aliases):
    """Merge complete local association lists with the observer's current BSS view."""
    fresh_observer = observer is not None and not observer["stale"]
    direct = METRICS.associations()
    now = time.time()
    nodes = {node["node"]: node for node in observer["nodes"]} if fresh_observer else {}
    reports = {}
    by_bssid = {}
    for node in nodes.values():
        if node["bssid"]:
            by_bssid.setdefault(node["bssid"], []).append(node)
    if fresh_observer:
        for client in observer["clients"]:
            age = client["seen_ms"]
            signal = client["signal"] if age is not None and 0 <= age / 1000 <= STALE_SECONDS - (
                max(0, now - observer["received"])) else None
            reports[client["mac"], client["node"]] = dict(client, source="usteer", signal=signal,
                                                         signal_source="usteer" if signal is not None else None,
                                                         observed_at=observer["received"], observer_node=client["node"])
    direct_membership = {}
    for bss, received, members in direct:
        bssid, ap_ip = bss["bssid"], bss["ap_ip"]
        names = {bss["ap"].casefold(), (aliases.get(ap_ip) or bss["ap"]).casefold()}
        matches = [node for node in by_bssid.get(bssid, ())
                   if (ap_ip and ap_ip == node["ap_ip"]) or node["ap"].casefold() in names]
        match = matches[0] if len(matches) == 1 else None
        node_key = match["node"] if match else f'{ap_ip or bss["ap"]}#hostapd.{bss["bss"]}'
        if node_key in nodes and not match:
            node_key = f"agent:{node_key}:{bssid}"
        old_node = match or {}
        ap = aliases.get(ap_ip) or (old_node.get("ap") if match else None) or bss["ap"]
        node = {**old_node, **bss, "node": node_key, "radio": "hostapd." + bss["bss"],
                "ap": ap, "ap_ip": ap_ip or old_node.get("ap_ip"), "ssid_source": "hostapd" if bss["ssid"] else None,
                "ssid": bss["ssid"] or old_node.get("ssid"), "freq": bss["freq"] or old_node.get("freq")}
        if not bss["ssid"]:
            node["ssid_source"] = old_node.get("ssid_source")
        if bss["active"]:
            nodes[node_key] = node
        else:
            nodes.pop(node_key, None)
        direct_membership[node_key] = members
        for mac in members:
            older = reports.get((mac, node_key), {})
            local = METRICS.lookup(bssid, mac).get("signal")
            remote_signal = older.get("signal") if older.get("freq") == node["freq"] else None
            reports[mac, node_key] = {
                **node, "mac": mac, "source": "hostapd", "observed_at": received, "seen_ms": None,
                "signal": local if local is not None else remote_signal,
                "signal_source": "iw" if local is not None else "usteer" if remote_signal is not None else None,
                "observer_node": older.get("observer_node") if node["ssid"] == old_node.get("ssid") else None,
            }
    clients = [client for (mac, node), client in reports.items()
               if node not in direct_membership or mac in direct_membership[node]]
    counts = {}
    for client in clients:
        counts[client["mac"]] = counts.get(client["mac"], 0) + 1
    for client in clients:
        client["ambiguous"] = counts[client["mac"]] > 1
        signal, noise = client["signal"], client.get("noise")
        if client["signal_source"] == "usteer" and signal is not None and noise is not None:
            client["estimated_snr"] = signal - noise
    return {
        "clients": sorted(clients, key=lambda row: (row["ap"], row["mac"], row["node"])),
        "nodes": sorted(nodes.values(), key=lambda row: (row["ap"], row["radio"])),
        "unique_clients": len(counts), "has_data": fresh_observer or bool(direct),
        "observer_received": observer["received"] if fresh_observer else None,
        "observer_stale_seconds": STALE_SECONDS, "agent_stale_seconds": METRIC_TTL,
        "direct_bsses": len(direct),
    }


def connection_health(observer, enabled):
    online = observer is not None and not observer["stale"]
    return {
        "observer": "online" if online else "offline" if enabled else "disabled",
        "syslog_mode": syslog_mode(),
        "syslog_relay": observer["syslog_relay"] if online else "unknown",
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
        group = groups.setdefault(key, {"name": ap["name"], "ips": [], "radios": [], "usteer": ap.get("usteer")})
        if ap.get("usteer"):
            group["usteer"] = ap["usteer"]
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
        group = by_ip.get(bss["ap_ip"]) or groups.get(hostname) or by_name.get(hostname) or by_ip.get(node.get("ap_ip"))
        if group is None:
            group = groups.setdefault(hostname, {"name": hostname, "ips": [], "radios": []})
        if bss["active"]:
            policy = group.get("usteer")
            membership = None
            if policy and policy["fresh"]:
                managed = policy.get("managed_bssids")
                allowlist = policy["config"].get("ssid_list")
                if managed is not None and bssid in managed:
                    membership = "managed"
                elif allowlist and bss["ssid"] and bss["ssid"] not in allowlist:
                    membership = "excluded"
            radio = dict(bss, usteer=membership, ssid=bss["ssid"] or node.get("ssid"),
                         ssid_source="hostapd" if bss["ssid"] else node.get("ssid_source"),
                         noise=node.get("noise") if observer and not observer["stale"]
                         and bss["freq"] == node.get("freq") else None)
            radio.pop("observed_at")
            group["radios"].append(radio)
    if observer and not observer["stale"]:
        for node in nodes:
            bssid, ssid = node["bssid"], node["ssid"]
            if bssid and (bssid in live_bsses or nodes_by_bssid.get(bssid) is not node):
                continue
            if not ssid and not bssid:
                continue
            group = by_ip.get(node["ap_ip"]) or groups.get(node["ap"].casefold()) or by_name.get(node["ap"].casefold())
            if group is not None:
                group["radios"].append({
                    "bss": node["radio"].removeprefix("hostapd."), "bssid": bssid,
                    "ssid": ssid, "freq": node["freq"], "ssid_source": node["ssid_source"], "noise": node["noise"],
                })
    for group in groups.values():
        group["radios"].sort(key=lambda row: (row["freq"] or 0, row.get("phy") or "",
                                             (row["ssid"] or "").casefold(), row["bss"]))
    return sorted(groups.values(), key=lambda group: (group["name"].casefold(), group["ips"]))


def site_inventory():
    """Read optional site names and expected usteer fields from enrollment inventory."""
    try:
        inventory = json.loads(Path("/config/sites.json").read_bytes())
    except (OSError, ValueError):
        return {}
    if not isinstance(inventory, dict):
        return {}
    sites, aps = inventory.get("sites"), inventory.get("access_points")
    if not isinstance(sites, dict) or not isinstance(aps, list):
        return {}
    entries = {}
    for ap in aps:
        if not isinstance(ap, dict):
            continue
        name, site = ap.get("name"), ap.get("site")
        if not isinstance(name, str) or not isinstance(site, str):
            continue
        definition = sites.get(site)
        if not isinstance(definition, dict):
            continue
        expected = normalize_policy({"config": definition.get("expected_usteer"), "version": 1, "period": 60})
        entries[name.casefold()] = (site, expected["config"] if expected else {})
    return entries


def policy_status(conn, access_points, now):
    rows = conn.execute("SELECT ap, received, snapshot FROM usteer_policy")
    policies = {}
    sites = site_inventory()
    for ap, received, raw in rows:
        policy = json.loads(raw)
        settings = policy["config"]
        missing = [key for key in KICK_SETTINGS if key not in settings]
        deviations = [key for key, value in KICK_SETTINGS.items() if key in settings and settings[key] != value]
        policy.update(received=received, fresh=now - received <= policy["period"] * 3,
                      kick_settings="deviation" if deviations else "unknown" if missing else "non_enforcing",
                      kick_deviations=deviations)
        policies[ap.casefold()] = policy

    for ap in access_points:
        policy = policies.pop(ap["log_ap"].casefold(), None) or policies.pop(ap["name"].casefold(), None)
        if policy:
            ap["usteer"] = policy
    for name, policy in policies.items():
        access_points.append({"name": name, "log_ap": name, "ip": policy["ap_ip"], "state": "unreported",
                              "seen": None, "update_required": False, "usteer": policy})
    for ap in access_points:
        if not (policy := ap.get("usteer")):
            continue
        site, expected = sites.get(ap["name"].casefold()) or sites.get(ap["log_ap"].casefold(), (None, {}))
        if expected:
            observed = policy["config"]
            policy["expected"] = {
                "site": site,
                "missing": sorted(set(expected) - observed.keys()),
                "different": sorted(key for key in expected.keys() & observed.keys()
                                    if expected[key] != observed[key]),
            }
    access_points.sort(key=lambda row: (row["name"].casefold(), row["ip"] or ""))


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
        historical_ssids = {row[0] for row in conn.execute("SELECT DISTINCT ssid FROM logs WHERE ssid IS NOT NULL")} \
            if include_client_names else set()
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
            policy_status(conn, access_points, time.time())
    health = connection_health(observer, observer_enabled)
    if include_topology:
        return {"access_points": wireless_topology(access_points, observer), "health": health}
    ssids = {row["ssid"] for row in radios if row["ssid"]} | historical_ssids
    if observer:
        ssids.update(node["ssid"] for node in observer["nodes"] if isinstance(node["ssid"], str) and node["ssid"])
    live = live_associations(observer, aliases) if include_clients else None
    if live:
        now = time.time()
        fresh = observer and not observer["stale"] and now - snapshot["received"] <= deployments.freshness
        ssids.update(node["ssid"] for node in live["nodes"] if node["ssid"])
        enrichment = {}
        legacy_clients = observer["clients"] if observer else []
        for client in live["clients"] + legacy_clients:
            mac, bssid = client["mac"], client["bssid"]
            key = mac, bssid, client["ssid"], client["freq"]
            if key not in enrichment:
                details = vendors.lookup(mac) | fritz.lookup(mac, client["ssid"], include_inactive=True)
                enrichment[key] = dict(details, rates=METRICS.lookup(bssid, mac),
                                       ap_width=METRICS.ap_width(bssid, client["freq"]),
                                       wifi_security=METRICS.link(bssid, mac))
            client.update(enrichment[key])
            node = client.get("observer_node", client["node"])
            if node and fresh and not client["ambiguous"] and not steering_block_reason(payload, node, mac, targets):
                candidates = station_candidates(payload, snapshot["received"], node, mac, now,
                                                allowed_bssids=deployments.allowed_bssids)
                client["roam_targets"] = sum(candidate["nr"] is not None for candidate in candidates)
    status = {
        "aps": [dict(row) for row in logs],
        "access_points": access_points,
        "ssids": sorted(ssids, key=lambda name: (name.casefold(), name)),
        "observer_enabled": observer_enabled,
        "observer": observer,
        "live": live,
        "health": health,
        "storage": storage_status(),
    }
    if include_client_names:
        status["client_macs"] = sorted(known_macs | METRICS.client_macs())
        status["client_hostnames"] = {
            mac: hostname for mac in status["client_macs"]
            if (hostname := fritz.lookup(mac, None, include_inactive=True).get("hostname"))
        }
    return status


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
    observer = None
    if snapshot:
        payload = dict(json.loads(snapshot["snapshot"]), get_clients={})
        observer = observer_state(payload, snapshot["received"], aliases, names)
    nodes = observer["nodes"] if observer else []
    status["health"] = connection_health(observer, observer_enabled)
    status["access_points"] = access_point_inventory(
        conn, syslog, nodes, names, aliases, deployments, {ap["ip"]: ap["name"] for ap in targets})
    policy_status(conn, status["access_points"], time.time())
    status["history"] = [dict(row) for row in conn.execute("""
        SELECT at, ap, action, result FROM action_history ORDER BY id DESC LIMIT 20
    """)]
    if status["enabled"]:
        status["setup_required"] = discover_deployment_aps(nodes, targets)
    return status


def find_logs(query, events_only, aliases=None):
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
    if ssid:
        where.extend(("ssid IS NOT NULL", "ssid = ?"))
        values.append(ssid)
    clause = " WHERE " + " AND ".join(where) if where else ""
    with database() as conn:
        rows = conn.execute(
            f"SELECT * FROM logs{clause} ORDER BY at DESC, id DESC LIMIT ?", (*values, limit)
        ).fetchall()
    return [dict(row, comment=log_comment(row)) for row in rows]


def read_statistics(hours, aliases=None):
    if hours not in (1, 24, 168):
        raise ValueError("Choose a 1-hour, 24-hour or 7-day window.")
    since = time.time() - hours * 3600
    with database() as conn:
        rows = conn.execute("""
            SELECT l.ap, l.bss, l.mac, l.kind, l.at, l.auth, l.message, l.ssid, l.bssid, l.ft_enabled,
                   CASE WHEN l.kind = 'connected' AND l.auth = 'ft' THEN (
                       SELECT CASE WHEN count(DISTINCT e.akm) = 1 THEN min(e.akm) END
                       FROM association_akm e
                       WHERE e.ap = l.ap AND e.bssid = l.bssid AND e.mac = l.mac
                         AND e.started BETWEEN l.at - 2 AND l.at + 2 AND e.reported >= l.at
                         AND (SELECT count(DISTINCT other.at || '/' || coalesce(other.auth, '')) FROM logs other
                              WHERE other.mac = e.mac AND other.ap = e.ap AND other.bssid = e.bssid
                                AND other.kind = 'connected' AND other.at BETWEEN e.started - 2 AND e.started + 2) = 1
                   ) END AS akm
            FROM logs l
            WHERE l.at >= ? AND l.mac IS NOT NULL AND l.service = 'hostapd'
                AND (l.kind = 'connected' OR (l.at >= ? AND (l.message LIKE ? OR l.message LIKE ?)))
            ORDER BY l.at, l.id
            """, (since - ROAM_WINDOW, since, ACK_PATTERN, KEY_PATTERN)).fetchall()
        actions = dict(conn.execute("""
            SELECT result, count(*) FROM action_history WHERE at >= ? AND action = 'Steering' GROUP BY result
            """, (since,)))
        observations = steering_observations(conn.execute("""
            SELECT service, message FROM logs WHERE at >= ? AND (
                (service = 'hostapd' AND (message LIKE '%BSS-TM-RESP%' OR message LIKE '%BSS%transition%response%'))
                OR (service = 'usteer' AND (message LIKE '%signal_kick%' OR message LIKE '%load_kick_client%')))
            """, (since,)), actions.get("Request sent", 0))
        observations["manual_targets_observed"] = actions.get("Target association observed", 0)
    return dict(build_statistics(rows, since=since), steering_observations=observations)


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
        elif url.path == "/favicon.ico":
            self.send_data(204, "image/x-icon", b"")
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
            status["storage"] = storage_status()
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
        try:
            self.handle_post()
        except sqlite3.OperationalError as error:
            if not is_storage_error(error):
                raise
            record_storage(error=error.sqlite_errorname)
            self.send_json(503, {"error": "Database temporarily unavailable."})

    def handle_post(self):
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
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
            self.send_json(400, {"error": "Invalid snapshot"})
            return
        now = time.time()
        retained = {key: value for key, value in snapshot.items() if key not in ("station_result", "deploy_result")}
        with database() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO observer (id, received, snapshot) VALUES (1, ?, ?)",
                (now, json.dumps(retained, ensure_ascii=False, separators=(",", ":"))),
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
                if result.get("sent") and not result.get("roamed") and report and now - report["received"] <= deployments.freshness:
                    snapshot = json.loads(report["snapshot"])
                    result["roamed"] = target_association_observed(snapshot, json.loads(row["steer"]), row["mac"])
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
                    candidates = station_candidates(snapshot, report["received"], node, mac, now, include_old=True,
                                                    allowed_bssids=deployments.allowed_bssids)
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
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
            self.send_json(400, {"error": "Invalid station query."})
            return
        with database() as conn:
            conn.execute("BEGIN IMMEDIATE")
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
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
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
        delay = 60
        try:
            now = time.time()
            with database() as conn:
                conn.execute("BEGIN IMMEDIATE")
                expired = conn.execute("""
                    DELETE FROM logs WHERE id IN (
                        SELECT id FROM logs WHERE received < ? ORDER BY received LIMIT 5000
                    )
                """, (now - RETENTION * 86400,)).rowcount
                timed_out = conn.execute("""
                    SELECT ap FROM station_queries WHERE created < ? AND result IS NULL AND steer IS NOT NULL
                """, (now - 300,)).fetchall()
                for row in timed_out:
                    record_action(conn, now, row["ap"], "Steering", "Result not received")
                conn.execute("DELETE FROM station_queries WHERE created < ?", (now - 300,))
                prune_actions(conn, now)
                conn.execute("DELETE FROM observer WHERE received < ?", (now - max(3600, STALE_SECONDS),))
                conn.execute("DELETE FROM usteer_policy WHERE received < ?", (now - RETENTION * 86400,))
                conn.execute("DELETE FROM association_akm WHERE reported < ?", (now - RETENTION * 86400,))
                conn.execute("DELETE FROM radios WHERE seen < ?", (now - RETENTION * 86400,))
                conn.execute("DELETE FROM telemetry_agents WHERE seen < ?", (now - RETENTION * 86400,))
            if expired < 5000:
                delay = 300
        except sqlite3.Error as error:
            record_storage(error=getattr(error, "sqlite_errorname", "cleanup"))
            LOG.warning("SQLite cleanup deferred: %s", error)
        stop.wait(delay)


def expire_metrics(stop):
    while not stop.wait(METRIC_TTL):
        METRICS.expire()


def syslog_mode():
    mode = os.environ.get("SYSLOG_MODE", "direct")
    if mode == "auto":
        mode = "relay" if int(os.environ.get("OBSERVER_SYSLOG_PORT", "0")) else "direct"
    return mode


@contextmanager
def syslog_receiver():
    mode = syslog_mode()
    limit = int(os.environ.get("SYSLOG_MAX_CONNECTIONS", "128"))
    if mode == "relay":
        if os.environ.get("SYSLOG_ALLOWED_SOURCES", "").strip():
            raise ValueError("For relay mode, configure OBSERVER_SYSLOG_ALLOWED_SOURCES at the observer")
        receiver = local_relay(RELAY_SOCKET, SyslogHandler, limit)
    elif mode == "direct":
        receiver = LimitedSyslogServer(
            (os.environ.get("SYSLOG_BIND", os.environ.get("MONITOR_BIND", "0.0.0.0")),
             int(os.environ.get("SYSLOG_PORT", "5514"))),
            SyslogHandler, allowed_sources=os.environ.get("SYSLOG_ALLOWED_SOURCES", ""),
            max_connections=limit,
        )
    else:
        raise ValueError("SYSLOG_MODE must be direct, relay, or auto")
    with receiver as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        LOG.info("Syslog receiver started in %s mode", mode)
        try:
            yield server
        finally:
            server.shutdown()


class WebServer(BoundedRequests, ThreadingHTTPServer):
    pass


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
    http_port = int(os.environ.get("HTTP_PORT", "8080"))
    bind = os.environ.get("WEB_BIND", os.environ.get("MONITOR_BIND", "0.0.0.0"))
    vendors = VendorLookup()
    fritz = FritzInventory(os.environ.get("FRITZBOX_CONFIG", "/config/fritzboxes.json"),
                           max(30, int(os.environ.get("FRITZBOX_INTERVAL", "90"))))
    stop = threading.Event()
    with syslog_receiver(), WebServer(
        (bind, http_port), WebHandler, max_connections=int(os.environ.get("WEB_MAX_CONNECTIONS", "32"))
    ) as web:
        web.credentials = f"{username}:{password}".encode()
        web.observer_auth = f"Bearer {token}".encode() if token else None
        web.deployments = Deployments(bool(token) and os.environ.get("TELEMETRY_DEPLOY") == "1", ACTION_MAX_AGE)
        web.aliases = aliases
        web.vendors = vendors
        web.fritz = fritz
        threading.Thread(target=cleanup, args=(stop,), daemon=True).start()
        threading.Thread(target=expire_metrics, args=(stop,), daemon=True).start()
        if fritz.routers:
            threading.Thread(target=fritz.refresh, args=(stop,), daemon=True).start()
        LOG.info("Web dashboard listening on %s:%s", bind, http_port)
        try:
            web.serve_forever()
        finally:
            stop.set()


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
                    write_received(lambda conn: append_logs(conn, rows, INSERT_LOG), len(rows), strict=True)
                    imported += len(rows)
                    rows.clear()
            if rows:
                write_received(lambda conn: append_logs(conn, rows, INSERT_LOG), len(rows), strict=True)
            imported += len(rows)
        print(f"{imported} Logzeilen importiert")
    else:
        try:
            serve()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
