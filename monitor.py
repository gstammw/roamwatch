"""Central OpenWrt syslog and usteer dashboard."""
import argparse
import base64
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
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from zoneinfo import ZoneInfo

import ap_ingress
import btm_dialogs
from browser_security import BrowserPolicy, Principal, unique_object
from command_audit import APActionBusy, AuditUnavailable, CommandAudit
import observer_channel
import roam_events
import roam_diagnostics
import wlan_probe
import wlan_results
from observer_actions import observer_supports, valid_action_capabilities
from clients import METRIC_TTL, TELEMETRY, FritzInventory, StationMetrics, VendorLookup, canonical_mac, integer_text
from ap_maintenance import ACTION as AP_REBOOT, JOB_ID as REBOOT_JOB_ID, PROTOCOL as MAINTENANCE_PROTOCOL, canonical_ap, matches
from ap_reboot_requests import RebootRequests
from deployments import (HOSTAPD_INTERFACE, SIGHTING_MAX_AGE, STATION_TIMEOUT, Deployments, agent_reports, agent_version, connected_nodes,
                         deployment_action, initialize_deployments, prune_actions, read_observer, record_action, station_candidates,
                         steering_block_reason, target_association_observed)
from roaming import ACK_PATTERN, KEY_PATTERN, ROAM_WINDOW, build_statistics, log_comment, steering_observations
from syslog_server import BoundedRequests, LimitedSyslogServer, RELAY_SOCKET, local_relay
from wifi import KICK_SETTINGS, normalize_policy, normalize_system_inventory, reported_ssid, signed_signal, station_security, valid_ssid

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
MAX_LOG_BYTES = ap_ingress.MAX_FRAME
MAX_SNAPSHOT_BYTES = observer_channel.MAX_SNAPSHOT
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
                ssid TEXT, bssid TEXT, ft_enabled INTEGER, usteer_site TEXT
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
            CREATE TABLE IF NOT EXISTS ap_system_inventory (
                ip TEXT PRIMARY KEY, hostname TEXT NOT NULL, received REAL NOT NULL,
                snapshot TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS association_akm (
                ap TEXT COLLATE NOCASE, bssid TEXT, mac TEXT, started REAL, akm TEXT, reported REAL NOT NULL,
                PRIMARY KEY (ap, bssid, mac, started, akm)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS association_akm_reported ON association_akm(reported);
        """)
        # Old rows retain their stored frequency and have unknown SSID/BSSID/FT.
        for table, columns in (
            ("observer", {"sampled_ns": "INTEGER"}),
            ("logs", {"freq": "INTEGER", "ssid": "TEXT", "bssid": "TEXT", "ft_enabled": "INTEGER",
                      "usteer_site": "TEXT"}),
            ("radios", {"freq": "INTEGER", "seen": "REAL", "reported_at": "REAL"}),
        ):
            existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            for column, kind in columns.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        conn.execute("CREATE INDEX IF NOT EXISTS logs_ssid ON logs(ssid, at) WHERE ssid IS NOT NULL")
        initialize_deployments(conn)
        roam_events.initialize(conn)
        btm_dialogs.initialize(conn)
        roam_diagnostics.initialize(conn)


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
    INSERT INTO logs ({LOG_COLUMNS}, freq, ssid, bssid, ft_enabled, usteer_site)
    SELECT incoming.*, radios.freq, radios.ssid, radios.bssid, radios.ft_enabled, ? FROM incoming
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
    evicted = (roam_diagnostics.evict(conn) or roam_events.evict(conn) or btm_dialogs.evict(conn)) if used * 5 >= budget * 4 else 0
    if used <= budget - reserve:
        return evicted
    if evicted:
        used = conn.execute("PRAGMA page_count").fetchone()[0] - conn.execute("PRAGMA freelist_count").fetchone()[0]
    return evicted + (evict_old_logs(conn) if used > budget - reserve else 0)


def evict_old_logs(conn):
    evidence = conn.execute("""
        DELETE FROM association_akm WHERE (ap, bssid, mac, started, akm) IN (
            SELECT ap, bssid, mac, started, akm FROM association_akm ORDER BY reported LIMIT 128
        )
    """).rowcount
    return evidence + conn.execute("""
        DELETE FROM logs WHERE id IN (SELECT id FROM logs ORDER BY id LIMIT 256)
    """).rowcount


def write_received(write, count, *, strict=False, analytics=False):
    """Apply a batch atomically. Once, reclaim old log pages and retry a full database."""
    for attempt in range(2):
        try:
            with database() as conn:
                conn.execute("BEGIN IMMEDIATE")
                evicted = trim_analytics(conn) if analytics else trim_for_storage(conn)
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
                        removed = (roam_diagnostics.evict(conn) or roam_events.evict(conn) or btm_dialogs.evict(conn))
                        if not removed and not analytics:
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


def trim_analytics(conn):
    page_size = conn.execute("PRAGMA page_size").fetchone()[0]
    used = conn.execute("PRAGMA page_count").fetchone()[0] - conn.execute("PRAGMA freelist_count").fetchone()[0]
    return (roam_diagnostics.evict(conn) or roam_events.evict(conn) or btm_dialogs.evict(conn)) if used * page_size * 5 >= MAX_DB_MIB * 1024 * 1024 * 4 else 0


def store_received(rows, *, with_context=False):
    logs = []
    changes = []
    agents = []
    policies = []
    inventories = []
    association_akms = []
    events, samples, btm, diagnostics = [], [], [], []
    for item in rows:
        row, endpoint = item if with_context else (item, None)
        if row is None:
            continue
        if row[4] != TELEMETRY:
            logs.append((row, endpoint))
            continue
        try:
            sample = json.loads(SERVICE.match(row[6])["body"])
        except (ValueError, RecursionError):
            continue
        if not isinstance(sample, dict):
            continue
        if sample.get("kind") in ("station", "diagnostic_sample"):
            if diagnostic := roam_diagnostics.sample(sample, endpoint, round(row[0] * roam_events.SECOND),
                                                      round(row[1] * roam_events.SECOND)):
                diagnostics.append(diagnostic)
            if sample["kind"] == "diagnostic_sample":
                continue
        if sample.get("kind") == "roam_event":
            if endpoint and (event := roam_events.structured(sample, endpoint, round(row[1] * roam_events.SECOND))):
                events.append(event)
            continue
        if sample.get("kind") == "btm_event":
            if endpoint and (event := btm_dialogs.structured(sample, endpoint, round(row[1] * roam_events.SECOND))):
                btm.append(event)
            continue
        if sample.get("kind") == "system_inventory":
            if len(row[2]) <= 253 and (inventory := normalize_system_inventory(sample)):
                inventory["trust"] = endpoint.trust if endpoint else "unverified"
                inventories.append((inventory["ap_ip"], row[2], row[1], json.dumps(inventory)))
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
                if history_sample := roam_events.radio_sample(row, sample, endpoint):
                    samples.append(history_sample)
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
    inferred = []
    if changes or agents or policies or inventories or association_akms:
        def write(conn):
            inferred.clear()
            for statement, batch in changes:
                if statement == INSERT_LIVE_LOG:
                    batch = batch[-MAX_LOG_ROWS:]
                    # Bind usteer to the authenticated sender's site at receipt. Its text cannot prove an ESS.
                    live_rows = []
                    for row, endpoint in batch:
                        site = endpoint.site if row[4] == "usteer" and endpoint and endpoint.trust == "mtls" else None
                        live_rows.append((*row, site))
                    append_logs(conn, live_rows, statement)
                    if any(row[9] is not None for row, _ in batch):
                        last_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
                        first_id = last_id - len(batch) + 1
                        for identifier, bssid in conn.execute(
                            "SELECT id, bssid FROM logs WHERE id BETWEEN ? AND ? AND kind IS NOT NULL ORDER BY id",
                            (first_id, last_id),
                        ):
                            row, endpoint = batch[identifier - first_id]
                            if event := roam_events.legacy_event(row, endpoint, identifier, bssid):
                                inferred.append(event)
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
            conn.executemany("""
                INSERT INTO ap_system_inventory VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET hostname=excluded.hostname, received=excluded.received,
                    snapshot=excluded.snapshot
                WHERE excluded.received >= ap_system_inventory.received
                """, inventories)
            if inventories:
                conn.execute("""
                    DELETE FROM ap_system_inventory WHERE ip IN (
                        SELECT ip FROM ap_system_inventory ORDER BY received DESC, ip LIMIT -1 OFFSET 2048
                    )
                """)
            conn.executemany("INSERT OR IGNORE INTO association_akm VALUES (?, ?, ?, ?, ?, ?)", association_akms)

        if write_received(write, sum(len(batch) for _, batch in changes) + len(agents) + len(policies)
                          + len(inventories) + len(association_akms)):
            events.extend(inferred)
    for offset in range(0, max(len(events), len(samples), len(btm), len(diagnostics)), roam_events.BATCH_LIMIT):
        end = offset + roam_events.BATCH_LIMIT
        new_events, new_samples, new_btm = events[offset:end], samples[offset:end], btm[offset:end]

        def write_history(conn):
            roam_events.store(conn, new_events, new_samples)
            roam_diagnostics.store(conn, diagnostics[offset:end])
            stations = btm_dialogs.store(conn, new_btm) | btm_dialogs.relevant_clients(conn, new_events)
            if new_btm:
                stations |= btm_dialogs.trim(conn, max(item.received_us for item in new_btm))
            btm_dialogs.refresh(conn, stations)

        write_received(write_history, len(new_events) + len(new_samples) + len(new_btm) + len(diagnostics[offset:end]), analytics=True)


def consume_frames(frames, source, registry, peer):
    if registry is not None:
        rows = registry.filter(frames, source, peer, parse_log, SERVICE, with_context=True)
    else:
        received = time.time()
        rows = [parse_log(frame.decode("utf-8", errors="replace"), source, received)
                for frame in frames if 0 < len(frame) <= MAX_LOG_BYTES]
    if rows:
        store_received(rows, with_context=registry is not None)


class SyslogHandler(socketserver.BaseRequestHandler):
    def handle(self):
        source = self.client_address[0] if isinstance(self.client_address, tuple) else "observer"
        try:
            ap_ingress.receive_frames(self.request, source, consume_frames,
                                      registry=getattr(self.server, "registry", None))
        except (OSError, ValueError):
            return


def guard_ingress(registry):
    # A missing overlay must never silently re-enable unrestricted plaintext.
    with database() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE IF NOT EXISTS ingress_guard (id INTEGER PRIMARY KEY CHECK(id=1))")
        if registry is not None:
            conn.execute("INSERT OR IGNORE INTO ingress_guard VALUES (1)")
        elif conn.execute("SELECT 1 FROM ingress_guard").fetchone():
            raise ValueError("Restore the AP TLS overlay and inventory before starting")


@contextmanager
def ap_receivers():
    with ap_ingress.listener(consume_frames) as registry:
        guard_ingress(registry)
        with syslog_receiver(registry):
            yield registry


def int_or_none(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def observer_state(snapshot, received, aliases, radio_names, *, age):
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
        "received": received, "age_seconds": age, "stale": age > STALE_SECONDS,
        "syslog_relay": relay if relay in ("disabled", "reachable", "unreachable") else "unknown",
        "unique_clients": len(counts), "stale_after_seconds": STALE_SECONDS,
        "nodes": sorted(nodes.values(), key=lambda row: (row["ap"], row["radio"])),
        "clients": sorted(clients, key=lambda row: (row["ap"], row["mac"])),
    }


def live_associations(observer, aliases):
    """Merge complete local association lists with the observer's current BSS view."""
    fresh_observer = observer is not None and not observer["stale"]
    direct = METRICS.associations()
    nodes = {node["node"]: node for node in observer["nodes"]} if fresh_observer else {}
    reports = {}
    by_bssid = {}
    for node in nodes.values():
        if node["bssid"]:
            by_bssid.setdefault(node["bssid"], []).append(node)
    if fresh_observer:
        for client in observer["clients"]:
            age = client["seen_ms"]
            signal = (client["signal"] if age is not None and
                      0 <= age / 1000 <= STALE_SECONDS - observer["age_seconds"] else None)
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
    inventories = {row["ip"]: row for row in conn.execute("SELECT * FROM ap_system_inventory")}
    available = deployments.observer_status(conn)[1] if deployments.enabled else None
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

    addresses = aliases.keys() | targets.keys() | reports.keys() | radio_labels.keys() | inventories.keys()
    log_names = {row["ap"].casefold(): row["ap"] for row in syslog}
    matched_logs = set()
    entries = []
    for ip in sorted(addresses):
        report = reports.get(ip)
        inventory = inventories.get(ip)
        hostname = report["hostname"] if report else inventory["hostname"] if inventory else None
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
        if inventory and hostname and hostname.casefold() == inventory["hostname"].casefold():
            system = json.loads(inventory["snapshot"])
            system.update(received=inventory["received"],
                          fresh=0 <= now - inventory["received"] <= system["period"] * 3)
            entries[-1]["system_inventory"] = system
    for row in syslog:
        if row["ap"].casefold() not in matched_logs:
            entries.append({"name": row["ap"], "ip": None, "log_ap": row["ap"],
                            "state": "unreported", "seen": None, "update_required": False})
    return sorted(entries, key=lambda row: (row["name"].casefold(), row["ip"] or ""))


def usteer_coverage(bssid, hostapd_ssid, policy):
    if not policy:
        return None, "no_policy"
    if not policy["fresh"]:
        return None, "stale"

    inventory = policy.get("managed_bssids")
    allowlist = policy["config"].get("ssid_list")
    filtered = allowlist and hostapd_ssid and hostapd_ssid not in allowlist
    if inventory is not None and bssid in inventory:
        return (None, "conflict") if filtered else ("managed", "listed")
    if filtered:
        return "excluded", "ssid_filter"
    return None, "no_inventory" if inventory is None else "not_listed"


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
            if len(group["ips"]) == 1 and ap.get("system_inventory"):
                group["system_inventory"] = ap["system_inventory"]
            elif len(group["ips"]) > 1:
                group.pop("system_inventory", None)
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
            membership, reason = usteer_coverage(bssid, bss["ssid"], group.get("usteer"))
            radio = dict(bss, usteer=membership, usteer_reason=reason, ssid=bss["ssid"] or node.get("ssid"),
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


def read_overview(aliases, observer_enabled, fritz, vendors, deployments, *, include_clients=True,
                  include_topology=False, include_client_names=True, can_offer_target=None):
    include_client_names = include_client_names and not include_clients and not include_topology
    targets, _ = deployments.read_targets() if deployments.actions else ({}, None)
    with database() as conn:
        logs = conn.execute(
            "SELECT ap, MAX(received) AS received, COUNT(*) AS logs FROM logs GROUP BY ap ORDER BY ap"
        ).fetchall()
        snapshot, age = read_observer(conn) if observer_enabled else (None, None)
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
            observer = observer_state(payload, snapshot["received"], aliases, radio_names, age=age)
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
        fresh = observer and not observer["stale"] and age <= deployments.freshness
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
            if (node and fresh and deployments.steering_enabled and can_offer_target and not client["ambiguous"]
                    and not steering_block_reason(payload, node, mac, targets)):
                candidates = station_candidates(payload, age, node, mac,
                                                allowed_bssids=deployments.allowed_bssids)
                client["roam_targets"] = sum(
                    1 for candidate in candidates if candidate["nr"] is not None
                    and can_offer_target(payload, node, candidate["node"])
                )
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
    snapshot, age = read_observer(conn) if observer_enabled else (None, None)
    observer = None
    if snapshot:
        payload = dict(json.loads(snapshot["snapshot"]), get_clients={})
        observer = observer_state(payload, snapshot["received"], aliases, names, age=age)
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
            f"SELECT id, {LOG_COLUMNS}, freq, ssid, bssid, ft_enabled FROM logs{clause} "
            "ORDER BY at DESC, id DESC LIMIT ?", (*values, limit)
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


DEFAULT_BROWSER_POLICY = BrowserPolicy()


class WebHandler(BaseHTTPRequestHandler):
    server_version = "RoamWatch"

    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def authorize(self):
        self.policy = getattr(self.server, "browser_policy", DEFAULT_BROWSER_POLICY)
        self.audit = getattr(self.server, "command_audit", None)
        self.principal, self.assertion = self.policy.verify(
            self.headers, self.client_address[0], self.command, self.path, self.server.credentials)
        if self.principal is not None:
            return True
        self.send_response(401)
        if self.policy.mode != "proxy":
            self.send_header("WWW-Authenticate", 'Basic realm="WLAN Monitor", charset="UTF-8"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def denied(self, action, reason="permission_required", *, command=False, target=None):
        if command and self.audit is not None:
            self.audit.deny(self.principal, action, reason, target)
        self.send_json(403, {"error": "Permission denied."})

    def check_origin_and_csrf(self, action):
        origin = self.headers.get_all("Origin", [])
        csrf = self.headers.get_all("X-CSRF-Token", [])
        expected = self.policy.csrf(self.principal).encode()
        if (self.policy.origin is None or origin != [self.policy.origin] or len(csrf) != 1
                or not hmac.compare_digest(csrf[0].encode(), expected)):
            self.denied(action, "origin_or_csrf", command=True)
            return False
        return True

    def command_payload(self):
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or self.headers.get_all("Transfer-Encoding"):
            raise ValueError("Invalid body framing")
        length = int(lengths[0])
        if not 0 < length <= 512 or self.headers.get_content_type() != "application/json":
            raise ValueError("Invalid request")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Invalid body length")
        if self.assertion and not hmac.compare_digest(self.assertion[0], hashlib.sha256(raw).hexdigest()):
            raise PermissionError("Invalid request binding")
        return json.loads(raw, object_pairs_hook=unique_object)

    def can(self, action, scope=None, *, write=False):
        if scope is None:
            return self.policy.allowed(self.principal, action, write=write)
        return self.policy.allows_scope(self.principal, action, scope, write=write)

    def save_approval(self, action, commands):
        if self.audit is None:
            raise AuditUnavailable("No command audit configured")
        if commands:
            self.audit.approve(self.principal, action, commands, self.assertion[1] if self.assertion else None)

    def station_scope(self, snapshot, node):
        return self.policy.station_scope(snapshot, node)

    def can_offer_target(self, snapshot, source, target):
        # Presentation only. Authorization is checked again on submission and handoff.
        scopes = [self.station_scope(snapshot, node) for node in (source, target)]
        return (all(scope is not None and self.can("station.read", scope)
                    and self.can("steer", scope, write=True) for scope in scopes)
                and (self.policy.mode != "proxy" or
                     (scopes[0]["site"] == scopes[1]["site"] and scopes[0]["ess"] == scopes[1]["ess"])))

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
        if self.path.partition("?")[0] == "/api/observer":
            self.send_json(404, {"error": "Not found"})
            return
        if not self.authorize():
            return
        url = urlsplit(self.path)
        if self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Length", []) not in ([], ["0"]):
            self.send_json(400, {"error": "Unexpected request body."})
            return
        if url.path == "/api/session":
            self.send_json(200, {"csrf": self.policy.csrf(self.principal)})
            return
        if url.path == "/api/station-details":
            self.station_details(parse_qs(url.query))
            return
        if url.path == "/api/ap-reboots":
            try:
                query = parse_qs(url.query, keep_blank_values=True, max_num_fields=4)
            except ValueError:
                self.send_json(400, {"error": "Invalid AP reboot status request."})
            else:
                self.reboot_status(query)
            return
        action = ("station.read" if url.path in {"/api/btm-dialogs", "/api/roam-diagnostics", "/api/wlan-measurements",
                                                "/api/statistics", "/api/logs", "/api/events"}
                  else "view")
        if not self.can(action):
            self.denied(action)
            return
        if url.path == "/":
            document = DASHBOARD.read_text(encoding="utf-8")
            self.send_data(200, "text/html; charset=utf-8", document.encode(), policy=dashboard_policy(document))
        elif url.path == "/favicon.ico":
            self.send_data(204, "image/x-icon", b"")
        elif url.path == "/api/ingress":
            registry = getattr(self.server, "registry", None)
            self.send_json(200, {"enabled": registry is not None,
                                 "counters": registry.summary() if registry else []})
        elif url.path == "/api/status":
            query = parse_qs(url.query)
            topology = query.get("view") == ["aps"]
            station_read = self.can("station.read")
            status = read_overview(self.server.aliases, self.server.observer_enabled,
                                   self.server.fritz, self.server.vendors, self.server.deployments,
                                   include_clients=station_read and not topology and query.get("clients") != ["0"],
                                   include_topology=topology, include_client_names=station_read,
                                   can_offer_target=self.can_offer_target)
            maintenance = getattr(self.server, "maintenance", None)
            if topology and maintenance is not None and maintenance.enrollment.enabled:
                targets = set(maintenance.available(self.principal, self.reboot_snapshot()))
                for ap in status["access_points"]:
                    if len(ap["ips"]) == 1 and ap["ips"][0] in targets:
                        ap["can_reboot"] = True
            self.send_json(200, status)
        elif url.path == "/api/deployments":
            with database() as conn:
                status = deployment_overview(conn, self.server.aliases, self.server.deployments,
                                             self.server.observer_enabled)
            status["fritzbox"] = self.server.fritz.status()
            status["storage"] = storage_status()
            status["csrf"] = self.policy.csrf(self.principal)
            targets = status.get("targets", [])
            for target in targets:
                scope = self.policy.deploy_scope(target["ip"])
                target["can_deploy"] = scope is not None and self.can("deploy", scope, write=True)
            status["can_deploy_all"] = self.can("deploy", write=True) and all(ap["can_deploy"] for ap in targets)
            self.send_json(200, status)
        elif url.path == "/api/btm-dialogs":
            query = parse_qs(url.query, keep_blank_values=True)
            try:
                with database() as conn:
                    dialogs = btm_dialogs.read(conn, query.get("mac", [""])[0],
                                               round(time.time() * roam_events.SECOND),
                                               query.get("initiator", [None])[0])
            except ValueError as error:
                self.send_json(400, {"error": str(error)})
            else:
                self.send_json(200, dialogs)
        elif url.path == "/api/roam-diagnostics":
            query = parse_qs(url.query, keep_blank_values=True)
            try:
                configuration = roam_diagnostics.policy()
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                self.send_json(503, {"error": "Invalid roaming diagnostics configuration."})
                return
            try:
                with database() as conn:
                    conn.execute("BEGIN")
                    result = roam_diagnostics.read(conn, query.get("mac", [""])[0],
                                                   round(time.time() * roam_events.SECOND),
                                                   query.get("site", [None])[0], query.get("ess", [None])[0],
                                                   configuration)
            except ValueError as error:
                self.send_json(400, {"error": str(error)})
            else:
                self.send_json(200, result)
        elif url.path == "/api/wlan-measurements":
            try:
                query = parse_qs(url.query, keep_blank_values=True, max_num_fields=1)
                if query and set(query) != {"session"}:
                    raise ValueError("Invalid measurement query")
                selected = wlan_probe.session_id(query["session"][0]) if query else None
                runs = wlan_results.read(wlan_results.storage_path(DB))
                run = next((item for item in runs if item["session"] == selected), None) if selected else None
                if run and run["wlan"] and run.get("station"):
                    run["track_window"] = wlan_results.track_window(run["wlan"])
                    with database() as conn:
                        run["tracks"] = wlan_results.tracks(conn, run["station"], run["track_window"], run["wlan"])
                self.send_json(200, {"sessions": runs if not selected else [], "selected": run})
            except ValueError as error:
                self.send_json(400, {"error": str(error)})
            except sqlite3.Error:
                self.send_json(503, {"error": "Measurement data temporarily unavailable."})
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
        except AuditUnavailable:
            LOG.warning("Browser command rejected because audit storage is unavailable or the request was already recorded")
            self.send_json(503, {"error": "Command not accepted. Check audit storage and current command status."})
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
        if self.path == "/api/ap-reboots":
            self.enqueue_reboot()
            return
        self.send_json(404, {"error": "Not found"})

    def reboot_snapshot(self):
        with database() as conn:
            row, age = read_observer(conn)
            if row is not None and age <= min(15, self.server.deployments.freshness):
                return json.loads(row["snapshot"])
        return {}

    def reboot_service(self):
        maintenance = getattr(self.server, "maintenance", None)
        if maintenance is None or not maintenance.enrollment.enabled:
            self.send_json(404, {"error": "AP reboot is disabled."})
            return None
        return maintenance

    def reboot_status(self, query):
        maintenance = self.reboot_service()
        if maintenance is None:
            return
        if not query:
            self.send_json(200, {"targets": maintenance.available(self.principal, self.reboot_snapshot())})
            return
        if (set(query) != {"ap", "id"} or any(len(values) != 1 for values in query.values())
                or not matches(REBOOT_JOB_ID, query["id"][0])):
            self.send_json(400, {"error": "Invalid AP reboot status request."})
            return
        scope = self.policy.reboot_scope(self.principal, query["ap"][0])
        if scope is None:
            self.denied(AP_REBOOT)
            return
        try:
            status, body = maintenance.status(self.principal, scope, query["id"][0], self.reboot_snapshot())
        except AuditUnavailable:
            self.send_json(503, {"error": "AP reboot status is temporarily unavailable."})
        else:
            if body.get("state") == "ready":
                body["name"] = self.server.aliases.get(scope["ap"])
            self.send_json(status, body)

    def enqueue_reboot(self):
        if not self.authorize() or not self.check_origin_and_csrf(AP_REBOOT):
            return
        maintenance = self.reboot_service()
        if maintenance is None:
            return
        try:
            payload = self.command_payload()
            if not isinstance(payload, dict) or set(payload) not in ({"ap"}, {"ap", "confirm"}):
                raise ValueError("Invalid AP reboot request")
            ap = canonical_ap(payload["ap"])
            if "confirm" in payload and not matches(REBOOT_JOB_ID, payload["confirm"]):
                raise ValueError("Invalid AP reboot confirmation")
        except PermissionError:
            self.denied(AP_REBOOT, "request_binding", command=True)
            return
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
            self.send_json(400, {"error": "Invalid AP reboot request."})
            return
        scope = self.policy.reboot_scope(self.principal, ap)
        if scope is None:
            self.denied(AP_REBOOT, command=True, target={"ap": ap})
            return
        snapshot = self.reboot_snapshot()
        try:
            if "confirm" in payload:
                status, body = maintenance.confirm(self.principal, scope, payload["confirm"], snapshot, self.assertion[1])
            else:
                status, body = maintenance.prepare(self.principal, scope, snapshot)
        except APActionBusy:
            status, body = 409, {"error": "An AP already has a reserved or unresolved operation."}
        if status != 202:
            self.audit.deny(self.principal, AP_REBOOT, "reboot_unavailable", scope)
        self.send_json(status, body)

    def station_details(self, query):
        deployments = self.server.deployments
        request_id = query.get("id", [None])[0]
        if request_id is not None:
            try:
                command = self.audit.get(request_id) if self.audit is not None else None
            except AuditUnavailable:
                self.send_json(503, {"error": "Command status unavailable."})
                return
            if (not command or command["actor"] != self.principal.actor or command["profile"] != self.principal.profile
                    or command["action"] not in {"station.read", "steer"}):
                self.send_json(404, {"error": "The station query expired."})
                return
            binding = json.loads(command["target"])
            if not all(self.can(command["action"], scope, write=True)
                       and (self.policy.mode != "proxy" or self.policy.radios.get(scope["node"]) == scope)
                       for scope in binding["scopes"]):
                self.send_json(404, {"error": "The station query expired."})
                return
            with database() as conn:
                row = conn.execute("SELECT created, result, mac, steer FROM station_queries WHERE id = ?", (request_id,)).fetchone()
                report, age = (read_observer(conn) if row and row["steer"] and self.server.observer_enabled
                               else (None, None))
            now = time.time()
            if not row or now - row["created"] > STATION_TIMEOUT:
                self.send_json(404, {"error": "The station query expired."})
            else:
                result = json.loads(row["result"]) if row["result"] else {"pending": True}
                if result.get("sent") and not result.get("roamed") and report and age <= deployments.freshness:
                    snapshot = json.loads(report["snapshot"])
                    result["roamed"] = target_association_observed(snapshot, json.loads(row["steer"]), row["mac"])
                self.send_json(200, result)
            return
        mac = query.get("mac", [""])[0].lower()
        if not re.fullmatch(MAC, mac):
            self.send_json(400, {"error": "Invalid client MAC."})
            return
        node = query.get("node", [""])[0]
        result = {"csrf": self.policy.csrf(self.principal), "can_query": False, "identity": {},
                  "candidates": [], "previous_sightings": [], "unobserved_radios": [],
                  "can_steer": False, "sighting_max_age_seconds": SIGHTING_MAX_AGE,
                  "steering_block_reason": "No observer snapshot is available."}
        with database() as conn:
            report, age = read_observer(conn) if node and self.server.observer_enabled else (None, None)
            snapshot = json.loads(report["snapshot"]) if report else {}
            scope = self.station_scope(snapshot, node) if node else None
            global_read = self.can("station.read")
            if not global_read and (scope is None or not self.can("station.read", scope)
                                    or not report or age > deployments.freshness
                                    or connected_nodes(snapshot, mac) != [node]):
                self.denied("station.read")
                return
            result["last_ft"] = None
            if global_read:
                row = conn.execute("""
                    SELECT at, ap, bss FROM logs WHERE mac = ? AND kind = 'connected' AND auth = 'ft'
                    ORDER BY at DESC, id DESC LIMIT 1
                """, (mac,)).fetchone()
                result["last_ft"] = dict(row) if row else None
            if report and scope is not None and self.can("station.read", scope):
                source = snapshot["remote_info"].get(node)
                ssid = source.get("ssid") if isinstance(source, dict) else None
                # The FRITZ!Box inventory matches MAC and SSID across sites and ESSes.
                if global_read and isinstance(ssid, str) and ssid:
                    result["identity"] = self.server.fritz.lookup(mac, ssid, include_inactive=True)
                if age > deployments.freshness:
                    result["steering_block_reason"] = f"The observer snapshot is {int(age)} s old. Roaming requires a fresh snapshot."
                else:
                    targets, _ = deployments.read_targets() if deployments.actions else ({}, None)
                    result["can_query"] = (deployments.station_read_enabled and self.can("station.read", scope, write=True)
                                           and observer_supports(snapshot, "station.read")
                                           and node.partition("#")[0] in targets)
                    result["steering_block_reason"] = (steering_block_reason(snapshot, node, mac, targets)
                                                       if deployments.steering_enabled else "Steering is disabled.")
                    result["can_steer"] = result["steering_block_reason"] is None and self.can("steer", scope, write=True)
                    if not result["can_steer"] and result["steering_block_reason"] is None:
                        result["steering_block_reason"] = "Steering is unavailable for this account."
                if isinstance(ssid, str) and ssid and node in connected_nodes(snapshot, mac):
                    candidates = station_candidates(snapshot, age, node, mac, include_old=True,
                                                    allowed_bssids=deployments.allowed_bssids)
                    names = dict(conn.execute("SELECT bssid, ap FROM radios"))
                    nodes = observer_state(dict(snapshot, get_clients={}), report["received"],
                                           self.server.aliases, names, age=age)["nodes"]
                    radios = {radio["node"]: dict(radio, ap_width=METRICS.ap_width(radio["bssid"], radio["freq"]))
                              for radio in nodes if radio["ssid"] == ssid and radio["bssid"]
                              and radio["node"] != node and radio["bssid"] != canonical_mac(source.get("bssid"))}
                    for radio_node in list(radios):
                        radio_scope = self.station_scope(snapshot, radio_node)
                        if radio_scope is None or not self.can("station.read", radio_scope):
                            radios.pop(radio_node)
                    for candidate in candidates:
                        radio = radios.pop(candidate["node"], None)
                        if radio is None:
                            continue
                        radio.update(signal=candidate["signal"], age=candidate["age"],
                                     eligible=result["can_steer"] and candidate["recent"]
                                     and candidate["nr"] is not None
                                     and self.can_offer_target(snapshot, node, candidate["node"]))
                        result["candidates" if candidate["recent"] else "previous_sightings"].append(radio)
                    result["unobserved_radios"] = list(radios.values())
        self.send_json(200, result)

    def enqueue_station_details(self):
        if not self.authorize():
            return
        deployments = self.server.deployments
        action = "station.read"
        try:
            payload = self.command_payload()
            if (not isinstance(payload, dict) or set(payload) not in ({"node", "mac"}, {"node", "mac", "target"})
                    or not all(isinstance(val, str) and 0 < len(val) <= 128 for val in payload.values())):
                raise ValueError("Invalid station query")
            mac = payload["mac"].lower()
            if not re.fullmatch(MAC, mac):
                raise ValueError("Invalid client MAC")
            for key in ("node", "target"):
                if key in payload:
                    ap, _, interface = payload[key].partition("#")
                    if str(ipaddress.IPv4Address(ap)) != ap or not HOSTAPD_INTERFACE.fullmatch(interface):
                        raise ValueError("Invalid radio identifier")
            action = "steer" if "target" in payload else "station.read"
        except PermissionError:
            self.denied(action, "request_binding", command=True)
            return
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
            if not self.check_origin_and_csrf(action):
                return
            self.send_json(400, {"error": "Invalid station query."})
            return
        if not self.check_origin_and_csrf(action):
            return
        with database() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row, _ = read_observer(conn)
            snapshot = json.loads(row["snapshot"]) if row else {}
            scopes = [self.station_scope(snapshot, payload[key]) for key in ("node", "target") if key in payload]
            binding = {"scopes": scopes, "station": mac}
            if any(scope is None or not self.can(action, scope, write=True) for scope in scopes):
                self.denied(action, command=True, target=binding)
                return
            if action == "steer" and self.policy.mode == "proxy" and (
                    scopes[0]["ess"] != scopes[1]["ess"] or scopes[0]["site"] != scopes[1]["site"]):
                self.denied(action, "target_ess_or_site_mismatch", command=True, target=binding)
                return
            status, result = deployments.enqueue_station_query(
                conn, payload["node"], mac, payload.get("target"),
                on_enqueue=lambda command_id: self.save_approval(action, [(command_id, binding, "browser_request")]))
            if status != 202 and self.audit is not None:
                self.audit.deny(self.principal, action, "station_action_unavailable", binding)
        self.send_json(status, result)

    def enqueue_deployment(self):
        if not self.authorize() or not self.check_origin_and_csrf("deploy"):
            return
        deployments = self.server.deployments
        try:
            payload = self.command_payload()
            if (not isinstance(payload, dict) or set(payload) != {"ap"}
                    or not isinstance(payload["ap"], str)):
                raise ValueError("Invalid deployment request")
            ap = payload["ap"]
            if ap != "all" and str(ipaddress.IPv4Address(ap)) != ap:
                raise ValueError("Invalid deployment AP")
        except PermissionError:
            self.denied("deploy", "request_binding", command=True)
            return
        except (ValueError, UnicodeError, TimeoutError, RecursionError):
            self.send_json(400, {"error": "Invalid deployment request"})
            return
        scope = self.policy.deploy_scope(ap) if ap != "all" else {"site": None, "ess": None}
        if scope is None or not self.can("deploy", scope, write=True):
            self.denied("deploy", command=True, target=scope)
            return
        if not deployments.enabled:
            self.send_json(404, {"error": "Telemetry deployment disabled"})
            return

        def approve(commands):
            bindings = [(command_id, self.policy.deploy_scope(address)) for command_id, address in commands]
            if any(scope is None or not self.can("deploy", scope, write=True) for _, scope in bindings):
                raise PermissionError("At least one AP lacks deployment permission")
            self.save_approval("deploy", [(command_id, scope, "browser_request") for command_id, scope in bindings])

        try:
            with database() as conn:
                conn.execute("BEGIN IMMEDIATE")
                status, result = deployments.enqueue(conn, ap, on_enqueue=approve)
                if status != 202 and self.audit is not None:
                    self.audit.deny(self.principal, "deploy", "deployment_unavailable", scope)
        except APActionBusy:
            if self.audit is not None:
                self.audit.deny(self.principal, "deploy", "ap_operation_reserved", scope)
            self.send_json(409, {"error": "An AP already has a reserved or unresolved operation."})
            return
        except PermissionError:
            self.denied("deploy", command=True)
            return
        self.send_json(status, result)

    def log_message(self, fmt, *args):
        # Browser polling would otherwise dominate container logs.
        if len(args) >= 2 and str(args[1]).startswith(("4", "5")):
            LOG.info("Browser HTTP request returned %s", args[1])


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
                conn.execute("DELETE FROM ap_system_inventory WHERE received < ?", (now - RETENTION * 86400,))
                conn.execute("DELETE FROM association_akm WHERE reported < ?", (now - RETENTION * 86400,))
                conn.execute("DELETE FROM radios WHERE seen < ?", (now - RETENTION * 86400,))
                conn.execute("DELETE FROM telemetry_agents WHERE seen < ?", (now - RETENTION * 86400,))
                roam_diagnostics.trim(conn, round(now * roam_events.SECOND))
                roam_events.trim(conn, round(now * roam_events.SECOND))
                btm_dialogs.refresh(conn, btm_dialogs.trim(conn, round(now * roam_events.SECOND)))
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
def syslog_receiver(registry=None):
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
        server.registry = registry
        threading.Thread(target=server.serve_forever, daemon=True).start()
        LOG.info("Syslog receiver started in %s mode", mode)
        try:
            yield server
        finally:
            server.shutdown()


class WebServer(BoundedRequests, ThreadingHTTPServer):
    pass


def authorize_handoff(audit, policy, snapshot, job, action):
    try:
        command = audit.get(job["id"])
        if not command or command["action"] != action or command["state"] != "approved":
            return False
        if command["expires"] <= time.time():
            audit.transition(job["id"], "approved", "blocked", "approval_expired")
            return False
        binding = json.loads(command["target"])
        principal = Principal(command["actor"], "", command["profile"])
        if action == "deploy":
            scope = policy.deploy_scope(job["ap"])
            valid = binding == scope and policy.allows_scope(principal, action, scope, write=True)
        else:
            node = f'{job["ap"]}#hostapd.{job["iface"]}'
            nodes = [node, job["steer"]["target"]] if action == "steer" else [node]
            scopes = [policy.station_scope(snapshot, target) for target in nodes]
            connected = connected_nodes(snapshot, job["mac"])
            valid = (binding == {"scopes": scopes, "station": job["mac"]} and node in connected
                     and all(policy.allows_scope(principal, action, scope, write=True) for scope in scopes)
                     and (policy.mode != "proxy" or connected == [node]))
            if valid and action == "steer" and policy.mode == "proxy":
                valid = scopes[0]["ess"] == scopes[1]["ess"] and scopes[0]["site"] == scopes[1]["site"]
        if not valid:
            audit.transition(job["id"], "approved", "blocked", "target_or_permission_changed")
            return False
        # A committed handoff is never repeated, even if the Observer misses this reply.
        return audit.transition(job["id"], "approved", "handed_off", "observer_handoff")
    except AuditUnavailable:
        LOG.warning("Command handoff blocked by unavailable audit storage")
        return False


def record_observer_audit(audit, command_id, state, *, observed=False):
    try:
        if observed:
            audit.transition(command_id, "success", "observed", "target_association", "target_association_observed")
        else:
            audit.transition(command_id, "handed_off", state, "observer_result")
    except AuditUnavailable:
        LOG.warning("Observer result could not be recorded in the command audit")


def record_deployment_audit(audit, result):
    command = audit.get(result["id"])
    if not command or command["action"] != "deploy":
        return
    if result.get("confirmed_finished", result["ok"]) is True:
        state = "success" if result["ok"] else "error"
        previous = "error" if command["state"] == "error" else "handed_off"
        audit.transition(result["id"], previous, state, "observer_result", "confirmed_finished")
    else:
        audit.transition(result["id"], "handed_off", "handed_off", "observer_result_uncertain", "unknown")


def observer_exchange(deployments, snapshot, sampled, *, audit=None, policy=None, maintenance=None):
    if (not all(isinstance(snapshot.get(k), dict) for k in ("remote_info", "get_clients"))
            or not valid_action_capabilities(snapshot.get("action_capabilities"))):
        raise ValueError("Invalid snapshot")
    retained = {k: v for k, v in snapshot.items() if k not in (
        "station_result", "deploy_result", "maintenance_result")}
    payload = json.dumps(retained, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    result_audit_error = None
    try:
        with database() as conn:
            conn.execute("PRAGMA busy_timeout=1500")
            conn.execute("BEGIN IMMEDIATE")
            age = (time.monotonic_ns() - sampled) / 1e9
            if not 0 <= age <= min(15, deployments.freshness):
                raise ValueError("Expired snapshot")
            now = time.time()
            conn.execute(
                "INSERT OR REPLACE INTO observer (id, received, snapshot, sampled_ns) VALUES (1, ?, ?, ?)",
                (now - age, payload, sampled),
            )
            authorize = None
            on_deploy_result = None
            on_station_result = None
            if audit is not None:
                authorize = lambda job, action: authorize_handoff(audit, policy, snapshot, job, action)
                on_deploy_result = lambda result: record_deployment_audit(audit, result)
                on_station_result = lambda command_id, state, **kwargs: record_observer_audit(
                    audit, command_id, state, **kwargs)
            try:
                job = deployments.exchange(conn, snapshot, now, authorize=authorize, on_result=on_deploy_result)
                station = deployments.exchange_station_query(
                    conn, snapshot, now, sample_age=age, authorize=authorize, on_result=on_station_result)
                reply = {"ok": True, "deployment": job, "station_query": station}
                if snapshot.get(MAINTENANCE_PROTOCOL) is True:
                    reply["maintenance"] = maintenance.exchange(snapshot, now) if maintenance is not None else None
                observer_channel.encode(reply, observer_channel.MAX_REPLY)
            except AuditUnavailable as error:
                # The authenticated observation is useful even while the result audit is unavailable.
                result_audit_error = error
    except sqlite3.OperationalError as error:
        if is_storage_error(error):
            record_storage(error=error.sqlite_errorname)
        raise
    if result_audit_error is not None:
        # No acknowledgement or new job. The Observer retains the result for a later exchange.
        raise OSError("AP action audit unavailable") from result_audit_error
    return reply


def reset_observer(name):
    # A cached pre-upgrade snapshot cannot authorize new jobs. Bind pending work
    # to one configured identity and preserve claims across same-name restarts.
    with database() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE IF NOT EXISTS observer_binding (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        old = conn.execute("SELECT name FROM observer_binding WHERE id = 1").fetchone()
        conn.execute("DELETE FROM observer")
        if old is None or old["name"] != name:
            conn.execute("INSERT OR REPLACE INTO observer_binding VALUES (1, ?)", (name,))
            reason = "Observer binding changed. Check the AP before retrying."
            for row in conn.execute("""
                UPDATE telemetry_deployments SET state = 'error', detail = ?, updated = ?
                WHERE state IN ('queued', 'running') RETURNING ap
            """, (reason, time.time())).fetchall():
                record_action(conn, time.time(), row["ap"], "Deployment", "Observer binding changed")
            conn.execute("UPDATE station_queries SET result = ? WHERE result IS NULL",
                         (json.dumps({"error": reason}),))


def serve():
    policy = BrowserPolicy.load(os.environ.get("WEB_ACCESS_CONFIG", "/config/web-access.json"))
    password = os.environ.get("WEB_PASSWORD", "")
    username = os.environ.get("WEB_USER", "admin")
    audit = CommandAudit(os.environ.get("COMMAND_AUDIT_DB", "/audit/commands.sqlite3"),
                         int(os.environ.get("COMMAND_AUDIT_MAX_MIB", "32")))
    try:
        audit.initialize()
    except AuditUnavailable:
        LOG.warning("Command audit startup unavailable. Browser commands remain blocked until audit is available.")
    mode = os.environ.get("OBSERVER_CHANNEL", "off")
    if mode not in ("off", "unix") or os.environ.get("OBSERVER_TOKEN") or os.environ.get("OBSERVER_URL"):
        raise SystemExit("Use OBSERVER_CHANNEL=unix with a separate key volume. HTTP observer input was removed.")
    enabled = mode == "unix"
    if not enabled and os.environ.get("TELEMETRY_DEPLOY") == "1":
        raise SystemExit("AP actions require the private observer channel.")
    if policy.mode != "proxy" and len(password) < 12:
        raise SystemExit("WEB_PASSWORD muss mindestens 12 Zeichen haben.")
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
    deployments = Deployments(enabled and os.environ.get("TELEMETRY_DEPLOY") == "1", ACTION_MAX_AGE)
    maintenance = RebootRequests(enabled, observer_channel.identity().decode("ascii") if enabled else "", audit, policy)
    channel = (observer_channel.listener(lambda data, stamp: observer_exchange(
                                             deployments, data, stamp, audit=audit, policy=policy, maintenance=maintenance),
                                         on_start=reset_observer) if enabled else nullcontext())
    with channel, ap_receivers() as registry, WebServer(
        (bind, http_port), WebHandler, max_connections=int(os.environ.get("WEB_MAX_CONNECTIONS", "32"))
    ) as web:
        web.credentials = f"{username}:{password}".encode()
        web.browser_policy = policy
        web.command_audit = audit
        web.registry = registry
        web.observer_enabled = enabled
        web.deployments = deployments
        web.maintenance = maintenance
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
    export = imports.add_parser("export-command-audit")
    export.add_argument("--after", type=int, default=0)
    export.add_argument("--limit", type=int, default=500)
    for action in ("deployment", "reboot"):
        listing = imports.add_parser(f"list-unresolved-{action}s", help=f"List unresolved AP {action} jobs")
        kind = "deploy" if action == "deployment" else AP_REBOOT
        listing.set_defaults(reconcile_action=kind, list_unresolved=True)
        reconcile = imports.add_parser(
            f"reconcile-{action}", allow_abbrev=False, help=f"Close one unresolved AP {action} offline",
            description="Use the same audit and private channel volumes. Stop the Monitor and stop or exclusively "
                        "isolate the Observer so it cannot deliver pending work, then independently verify AP idleness.")
        reconcile.set_defaults(reconcile_action=kind, list_unresolved=False)
        reconcile.add_argument("--ap", required=True, help="Exact AP IPv4 address from the conflict list")
        reconcile.add_argument("--job-id", required=True, help="Exact job ID from the conflict list")
        reconcile.add_argument("--confirm-offline", action="store_true", required=True,
                               help="Confirm the Monitor is stopped and the Observer cannot deliver pending work")
        reconcile.add_argument("--confirm-ap-idle", action="store_true", required=True,
                               help="Confirm an independent check found no pending or running AP maintenance")
    old_logs = imports.add_parser("import-logread")
    old_logs.add_argument("--ap", required=True)
    old_logs.add_argument("--timezone", default=str(TIMEZONE))
    old_logs.add_argument("file", nargs="?", default="-")
    measurement = imports.add_parser("import-wlan-measurement")
    measurement.add_argument("--station")
    measurement.add_argument("file", type=argparse.FileType("rb"))
    args = parser.parse_args()
    if args.command == "export-command-audit":
        audit = CommandAudit(os.environ.get("COMMAND_AUDIT_DB", "/audit/commands.sqlite3"))
        for event in audit.export(args.after, args.limit):
            print(event)
        return
    if hasattr(args, "reconcile_action"):
        try:
            audit = CommandAudit(os.environ.get("COMMAND_AUDIT_DB", "/audit/commands.sqlite3"),
                                 int(os.environ.get("COMMAND_AUDIT_MAX_MIB", "32")))
            if args.list_unresolved:
                for operation in audit.unresolved_deployments(action=args.reconcile_action):
                    print(json.dumps(operation, ensure_ascii=True))
            else:
                with observer_channel.lock_listener_directory():
                    audit.reconcile_deployment(args.ap, args.job_id, operator=f"local-uid:{os.geteuid()}",
                                               offline=args.confirm_offline, ap_idle=args.confirm_ap_idle,
                                               action=args.reconcile_action)
                action = "reboot" if args.reconcile_action == AP_REBOOT else "deployment"
                print(f"Reconciled {action} {args.job_id} for {args.ap}")
        except BlockingIOError:
            parser.error("The Observer channel is in use. Stop the Monitor before reconciling.")
        except (AuditUnavailable, OSError, ValueError) as error:
            parser.error(str(error))
        return
    if args.command == "import-wlan-measurement":
        try:
            with args.file as file:
                report = wlan_probe.read_json(file)
            wlan_results.store(wlan_results.storage_path(DB), report, args.station)
        except (OSError, sqlite3.Error, TypeError, KeyError, ValueError) as error:
            parser.error(str(error))
        return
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
