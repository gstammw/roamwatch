"""Telemetry rollout queue shared by the dashboard and the observer."""
import ipaddress
import json
import os
import re
import secrets
import time
from pathlib import Path

from clients import canonical_mac
from wifi import neighbor_report, signed_signal

SCHEMA = """
    CREATE TABLE IF NOT EXISTS telemetry_deployments (
        ap TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, state TEXT NOT NULL,
        updated REAL NOT NULL, detail TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS telemetry_installs (
        ap TEXT PRIMARY KEY, version TEXT
    );
    CREATE TABLE IF NOT EXISTS telemetry_agents (
        ap TEXT PRIMARY KEY, version TEXT NOT NULL, seen REAL NOT NULL, period INTEGER NOT NULL, hostname TEXT
    );
    CREATE TABLE IF NOT EXISTS action_history (
        id INTEGER PRIMARY KEY, at REAL NOT NULL, ap TEXT NOT NULL, action TEXT NOT NULL, result TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS station_queries (
        id TEXT PRIMARY KEY, ap TEXT NOT NULL, iface TEXT NOT NULL, mac TEXT NOT NULL,
        created REAL NOT NULL, claimed INTEGER NOT NULL DEFAULT 0, result TEXT, steer TEXT
    );
"""
STATION_TIMEOUT = 25
SIGHTING_MAX_AGE = int(os.environ.get("ROAM_CANDIDATE_MAX_AGE_SECONDS", "30"))
if SIGHTING_MAX_AGE < 1:
    raise ValueError("ROAM_CANDIDATE_MAX_AGE_SECONDS must be positive.")
ACTION_HISTORY_DAYS = int(os.environ.get("ACTION_HISTORY_DAYS", "7"))
ACTION_HISTORY_LIMIT = 500
if not 1 <= ACTION_HISTORY_DAYS <= 90:
    raise ValueError("ACTION_HISTORY_DAYS must be between 1 and 90")
HOSTAPD_INTERFACE = re.compile(r"hostapd\.[A-Za-z0-9_.-]{1,32}")


def initialize_deployments(conn):
    conn.executescript(SCHEMA)
    if "hostname" not in {row[1] for row in conn.execute("PRAGMA table_info(telemetry_agents)")}:
        conn.execute("ALTER TABLE telemetry_agents ADD COLUMN hostname TEXT")
    if "steer" not in {row[1] for row in conn.execute("PRAGMA table_info(station_queries)")}:
        conn.execute("ALTER TABLE station_queries ADD COLUMN steer TEXT")
    conn.execute("""
        INSERT OR IGNORE INTO telemetry_installs (ap)
        SELECT ap FROM telemetry_deployments WHERE state = 'success'
    """)


def agent_version(value):
    return value if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) else None


def deployment_action(installs, ap, available):
    if ap not in installs:
        return "deploy"
    installed = installs[ap]
    if installed and available and installed != available:
        return "update"
    return "redeploy"


def agent_reports(conn, now):
    return dict(conn.execute("""
        SELECT a.ap, a.version FROM telemetry_agents AS a
        LEFT JOIN telemetry_deployments AS d USING (ap)
        LEFT JOIN telemetry_installs AS i USING (ap)
        WHERE a.seen >= ? - max(30, a.period * 3)
          AND NOT coalesce(d.state = 'success' AND d.updated > a.seen AND i.version <> a.version, 0)
    """, (now,)))


def station_associations(snapshot, mac):
    # Some peers serialize a MAC with uppercase hexadecimal digits.
    clients = snapshot["get_clients"]
    lower, upper = clients.get(mac.lower()), clients.get(mac.upper())
    if not isinstance(upper, dict):
        return lower if isinstance(lower, dict) else {}
    if not isinstance(lower, dict) or upper is lower:
        return upper
    combined = dict(upper)
    for node, row in lower.items():
        previous = combined.get(node)
        if not isinstance(previous, dict) or previous.get("connected") != 1:
            combined[node] = row
    return combined


def connected_nodes(snapshot, mac):
    return [node for node, row in station_associations(snapshot, mac).items()
            if isinstance(row, dict) and row.get("connected") == 1]


def target_association_observed(snapshot, goal, mac):
    target = goal["target"]
    remote = snapshot["remote_info"].get(target)
    return (connected_nodes(snapshot, mac) == [target] and isinstance(remote, dict)
            and canonical_mac(remote.get("bssid")) == goal["target_bssid"])


def allowed_steering_targets(value):
    targets = set()
    for entry in value.split(","):
        if not entry.strip():
            continue
        if not (bssid := canonical_mac(entry.strip())):
            raise ValueError("ROAM_TARGET_BSSIDS must contain only comma-separated BSSIDs")
        targets.add(bssid)
    return frozenset(targets)


def prune_actions(conn, now):
    conn.execute("DELETE FROM action_history WHERE at < ?", (now - ACTION_HISTORY_DAYS * 86400,))
    conn.execute("""
        DELETE FROM action_history WHERE id <= (SELECT max(id) FROM action_history) - ?
    """, (ACTION_HISTORY_LIMIT,))


def record_action(conn, now, ap, action, result):
    conn.execute("INSERT INTO action_history (at, ap, action, result) VALUES (?, ?, ?, ?)",
                 (now, ap, action, result))
    prune_actions(conn, now)


def station_candidates(snapshot, received, node, mac, now, *, include_old=False, allowed_bssids=()):
    source = snapshot["remote_info"].get(node)
    if not isinstance(source, dict) or node not in connected_nodes(snapshot, mac):
        return []
    ssid = source.get("ssid")
    if not isinstance(ssid, str) or not ssid:
        return []
    source_bssid = canonical_mac(source.get("bssid"))
    candidates = []
    for name, seen in station_associations(snapshot, mac).items():
        remote = snapshot["remote_info"].get(name)
        if name == node or not isinstance(seen, dict) or not isinstance(remote, dict) or remote.get("ssid") != ssid:
            continue
        bssid = canonical_mac(remote.get("bssid"))
        signal, elapsed = signed_signal(seen.get("signal")), seen.get("seen_ms")
        if not bssid or bssid == source_bssid or signal is None or not -120 <= signal < 0:
            continue
        age = elapsed / 1000 + max(0, now - received) if type(elapsed) is int and elapsed >= 0 else None
        recent = age is not None and age <= SIGHTING_MAX_AGE
        if not recent and not include_old:
            continue
        report = remote.get("rrm_nr")
        nr = None
        if ((not allowed_bssids or bssid in allowed_bssids) and isinstance(report, list) and len(report) >= 3 and canonical_mac(report[0]) == bssid
                and report[1] == ssid and neighbor_report(report[2], bssid)):
            nr = report[2].lower()
        candidates.append({"node": name, "bssid": bssid, "signal": signal,
                           "age": int(age) if age is not None else None, "recent": recent, "nr": nr})
    return sorted(candidates, key=lambda target: (
        -target["signal"], target["age"] if target["age"] is not None else float("inf"), target["node"]))


def steering_source_bssid(snapshot, node, mac):
    if connected_nodes(snapshot, mac) != [node]:
        return None
    source = snapshot["remote_info"].get(node)
    return canonical_mac(source.get("bssid")) if isinstance(source, dict) else None


def steering_block_reason(snapshot, node, mac, targets):
    ap, _, interface = node.partition("#")
    if ap not in targets or not HOSTAPD_INTERFACE.fullmatch(interface):
        return "The source AP is not enrolled for telemetry deployment."
    if (snapshot.get("deploy_status") != "ready" or snapshot.get("station_steering") is not True
            or "station_idle" not in snapshot):
        return "The observer is unavailable for roaming requests."
    associations = connected_nodes(snapshot, mac)
    if node not in associations:
        return "The client is no longer reported on this source radio. Reopen Station details from its current row."
    if len(associations) > 1:
        return "Multiple radios report this client as connected. The current source is ambiguous."
    if not steering_source_bssid(snapshot, node, mac):
        return "The source radio has no reported BSSID."
    return None


def steer_payload(snapshot, received, node, mac, target, now, allowed_bssids=()):
    source_bssid = steering_source_bssid(snapshot, node, mac)
    if not source_bssid:
        return None
    for candidate in station_candidates(snapshot, received, node, mac, now, allowed_bssids=allowed_bssids):
        if candidate["node"] == target and candidate["nr"]:
            return {"node": node, "target": target, "source_bssid": source_bssid,
                    "target_bssid": candidate["bssid"], "nr": candidate["nr"]}
    return None


class Deployments:
    def __init__(self, enabled, freshness, config="/config/deploy-targets.json"):
        self.enabled = enabled
        self.freshness = freshness
        self.csrf = secrets.token_urlsafe(32)
        self.config = Path(config)
        self.allowed_bssids = allowed_steering_targets(os.environ.get("ROAM_TARGET_BSSIDS", ""))

    def read_targets(self):
        try:
            targets = json.loads(self.config.read_bytes())
            if not isinstance(targets, dict):
                raise ValueError("Expected a JSON object mapping IPv4 addresses to AP names")
            for address, name in targets.items():
                ipaddress.IPv4Address(address)
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("Deploy target must have an AP name")
        except FileNotFoundError:
            return {}, None
        except (OSError, ValueError) as error:
            return {}, f"Could not load {self.config.name}. {error}"
        return targets, None

    def expire(self, conn, now):
        expired = conn.execute("""
            UPDATE telemetry_deployments SET state = 'error', updated = ?, detail =
              CASE state WHEN 'running' THEN 'Result missing. Check the AP before retrying.'
                         ELSE 'Observer did not pick up the job.' END
            WHERE (state = 'running' AND updated < ?) OR (state = 'queued' AND updated < ?)
            RETURNING ap
        """, (now, now - 90, now - 1800)).fetchall()
        for row in expired:
            record_action(conn, now, row["ap"], "Deployment", "Expired")

    def observer_status(self, conn, now):
        row = conn.execute("SELECT received, snapshot FROM observer WHERE id = 1").fetchone()
        if row is None or row["received"] < now - self.freshness:
            return "Observer offline", None
        snapshot = json.loads(row["snapshot"])
        return snapshot.get("deploy_status", "Deployment worker disabled"), agent_version(snapshot.get("deploy_version"))

    def status(self, conn):
        if not self.enabled:
            return {"enabled": False}
        now = time.time()
        self.expire(conn, now)
        jobs = {row["ap"]: dict(row) for row in conn.execute(
            "SELECT ap, state, detail, updated FROM telemetry_deployments"
        )}
        installs = dict(conn.execute("SELECT ap, version FROM telemetry_installs"))
        reports = agent_reports(conn, now)
        versions = installs | reports
        worker, available = self.observer_status(conn, now)
        targets, error = self.read_targets()
        return {
            "enabled": True, "csrf": self.csrf, "worker": error or worker, "available_version": available,
            "targets": [
                {"ip": ip, "name": name, **jobs.get(ip, {}), "installed": ip in versions,
                 "installed_version": installs.get(ip), "running_version": reports.get(ip),
                 "action": deployment_action(versions, ip, available)}
                for ip, name in targets.items()
            ],
        }

    def enqueue(self, conn, target):
        targets, error = self.read_targets()
        if error:
            return 409, {"error": error}
        if target != "all" and (not isinstance(target, str) or target not in targets):
            return 400, {"error": "Unknown AP"}
        now = time.time()
        self.expire(conn, now)
        worker, available = self.observer_status(conn, now)
        if worker != "ready":
            return 409, {"error": "Deployment worker unavailable"}
        aps = (target,)
        if target == "all":
            installs = dict(conn.execute("SELECT ap, version FROM telemetry_installs"))
            versions = installs | agent_reports(conn, now)
            aps = [ap for ap in targets if deployment_action(versions, ap, available) != "redeploy"]
        count = 0
        for ap in aps:
            cursor = conn.execute("""
                INSERT INTO telemetry_deployments (ap, id, state, updated) VALUES (?, ?, 'queued', ?)
                ON CONFLICT(ap) DO UPDATE SET id = excluded.id, state = excluded.state,
                    updated = excluded.updated, detail = ''
                WHERE telemetry_deployments.state NOT IN ('queued', 'running')
            """, (ap, secrets.token_hex(16), now))
            count += cursor.rowcount
        return 202, {"queued": count}

    def enqueue_station_query(self, conn, node, mac, target=None):
        now = time.time()
        targets, _ = self.read_targets()
        ap, _, radio = node.partition("#")
        if not self.enabled or ap not in targets:
            return 409, {"error": "Station details require an AP configured for telemetry deployment."}
        if not HOSTAPD_INTERFACE.fullmatch(radio):
            return 400, {"error": "Invalid access point interface."}
        row = conn.execute("SELECT received, snapshot FROM observer WHERE id = 1").fetchone()
        if not row or now - row["received"] > self.freshness:
            return 409, {"error": "The observer snapshot is stale."}
        snapshot = json.loads(row["snapshot"])
        if snapshot.get("deploy_status") != "ready" or "station_idle" not in snapshot:
            return 409, {"error": "The observer is unavailable for station queries."}
        if node not in snapshot["remote_info"] or node not in connected_nodes(snapshot, mac):
            return 409, {"error": "This client is no longer reported on the selected AP."}
        steer = None
        if target is not None:
            if snapshot.get("station_steering") is not True:
                return 409, {"error": "The observer does not support roaming requests."}
            if not (steer := steer_payload(snapshot, row["received"], node, mac, target, now, self.allowed_bssids)):
                return 409, {"error": "The source or target is no longer eligible. Refresh the candidate list."}
            steer = json.dumps(steer)
        pending = conn.execute("""
            SELECT id, ap, iface, mac, steer FROM station_queries WHERE created >= ? AND result IS NULL LIMIT 1
        """, (now - STATION_TIMEOUT,)).fetchone()
        iface = radio.removeprefix("hostapd.")
        if pending:
            if (pending["ap"], pending["iface"], pending["mac"], pending["steer"]) == (ap, iface, mac, steer):
                return 202, {"id": pending["id"]}
            return 409, {"error": "A station query is already in progress. Try again in a few seconds."}
        request_id = secrets.token_hex(16)
        conn.execute("INSERT INTO station_queries (id, ap, iface, mac, created, steer) VALUES (?, ?, ?, ?, ?, ?)",
                     (request_id, ap, iface, mac, now, steer))
        return 202, {"id": request_id}

    def exchange_station_query(self, conn, snapshot, now):
        if not self.enabled:
            return None
        result = snapshot.get("station_result")
        if isinstance(result, dict) and isinstance(result.get("id"), str):
            serialized = json.dumps(result)
            if len(serialized) <= 2048:
                completed = conn.execute("""
                    UPDATE station_queries SET result = ? WHERE id = ? AND claimed = 1 AND result IS NULL
                    RETURNING ap, steer
                """, (serialized, result["id"])).fetchone()
                if completed and completed["steer"]:
                    record_action(conn, now, completed["ap"], "Steering",
                                  "Request sent" if result.get("sent") is True else "Failed")
        for row in conn.execute("""
            SELECT id, ap, mac, steer, result FROM station_queries
            WHERE created >= ? AND steer IS NOT NULL AND result IS NOT NULL
            """, (now - STATION_TIMEOUT,)).fetchall():
            saved = json.loads(row["result"])
            if (saved.get("sent") is True and not saved.get("roamed")
                    and target_association_observed(snapshot, json.loads(row["steer"]), row["mac"])):
                saved["roamed"] = True
                conn.execute("UPDATE station_queries SET result = ? WHERE id = ?", (json.dumps(saved), row["id"]))
                record_action(conn, now, row["ap"], "Steering", "Target association observed")
        if snapshot.get("deploy_status") != "ready" or snapshot.get("station_idle") is not True:
            return None
        targets, _ = self.read_targets()
        for row in conn.execute("""
            SELECT id, ap, iface, mac, steer FROM station_queries
            WHERE created >= ? AND claimed = 0 AND result IS NULL ORDER BY created
        """, (now - STATION_TIMEOUT,)):
            if row["ap"] in targets:
                conn.execute("UPDATE station_queries SET claimed = 1 WHERE id = ?", (row["id"],))
                job = dict(row)
                if queued := job.pop("steer"):
                    steer = json.loads(queued)
                    fresh = steer_payload(snapshot, now, steer["node"], row["mac"], steer["target"], now, self.allowed_bssids)
                    if snapshot.get("station_steering") is not True or fresh != steer:
                        error = json.dumps({"error": "The association or candidate changed before sending the request."})
                        conn.execute("UPDATE station_queries SET result = ? WHERE id = ?", (error, row["id"]))
                        record_action(conn, now, row["ap"], "Steering", "Candidate changed")
                        continue
                    job["steer"] = steer
                return job
        return None

    def exchange(self, conn, snapshot, now):
        if not self.enabled:
            return None
        self.expire(conn, now)
        result = snapshot.get("deploy_result")
        if (isinstance(result, dict) and isinstance(result.get("id"), str)
                and isinstance(result.get("ok"), bool) and isinstance(result.get("detail"), str)):
            completed = conn.execute("""
                UPDATE telemetry_deployments SET state = ?, updated = ?, detail = ?
                WHERE id = ? AND state = 'running'
                RETURNING ap
            """, ("success" if result["ok"] else "error", now, result["detail"][-2500:], result["id"])).fetchone()
            if completed:
                record_action(conn, now, completed["ap"], "Deployment", "Installed" if result["ok"] else "Failed")
            if completed and result["ok"]:
                conn.execute("""
                    INSERT INTO telemetry_installs (ap, version) VALUES (?, ?)
                    ON CONFLICT(ap) DO UPDATE SET version = excluded.version
                """, (completed["ap"], agent_version(result.get("version"))))
        if snapshot.get("deploy_status") != "ready" or snapshot.get("deploy_idle") is not True:
            return None
        if conn.execute("SELECT 1 FROM telemetry_deployments WHERE state = 'running'").fetchone():
            return None
        targets, _ = self.read_targets()
        for row in conn.execute("SELECT id, ap FROM telemetry_deployments WHERE state = 'queued' ORDER BY updated, rowid"):
            if row["ap"] in targets:
                conn.execute("UPDATE telemetry_deployments SET state = 'running', updated = ? WHERE id = ?",
                             (now, row["id"]))
                return dict(row)
        return None
