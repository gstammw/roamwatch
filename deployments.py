"""Telemetry rollout queue shared by the dashboard and the observer."""
import ipaddress
import json
import os
import re
import secrets
import time
from pathlib import Path

from clients import canonical_mac
from command_audit import APActionBusy
from observer_actions import configured_actions, observer_supports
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


def read_observer(conn):
    """Return one sample and its conservative age, or no usable sample."""
    row = conn.execute("SELECT received, sampled_ns, snapshot FROM observer WHERE id = 1").fetchone()
    if (row is None or type(row["sampled_ns"]) is not int or row["sampled_ns"] < 0
            or not isinstance(row["received"], (int, float))):
        return None, None
    # reset_observer discards the cache before a new monitor starts serving.
    wall_age = time.time() - row["received"]
    elapsed_ns = time.monotonic_ns() - row["sampled_ns"]
    if not (0 <= wall_age < float("inf") and elapsed_ns >= 0):
        return None, None
    return row, max(wall_age, elapsed_ns / 1e9)


def station_candidates(snapshot, sample_age, node, mac, *, include_old=False, allowed_bssids=()):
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
        age = elapsed / 1000 + sample_age if type(elapsed) is int and elapsed >= 0 else None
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
        return "The source AP is not enrolled for station actions."
    if not observer_supports(snapshot, "steer"):
        return "The observer is unavailable for roaming requests."
    associations = connected_nodes(snapshot, mac)
    if node not in associations:
        return "The client is no longer reported on this source radio. Reopen Station details from its current row."
    if len(associations) > 1:
        return "Multiple radios report this client as connected. The current source is ambiguous."
    if not steering_source_bssid(snapshot, node, mac):
        return "The source radio has no reported BSSID."
    return None


def steer_payload(snapshot, sample_age, node, mac, target, allowed_bssids=()):
    source_bssid = steering_source_bssid(snapshot, node, mac)
    if not source_bssid:
        return None
    for candidate in station_candidates(snapshot, sample_age, node, mac, allowed_bssids=allowed_bssids):
        if candidate["node"] == target and candidate["nr"]:
            return {"node": node, "target": target, "source_bssid": source_bssid,
                    "target_bssid": candidate["bssid"], "nr": candidate["nr"]}
    return None


class Deployments:
    def __init__(self, enabled, freshness, config="/config/deploy-targets.json"):
        self.actions = configured_actions(enabled)
        self.enabled = "deploy" in self.actions
        self.station_read_enabled = "station.read" in self.actions
        self.steering_enabled = "steer" in self.actions
        self.freshness = freshness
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

    def observer_status(self, conn):
        row, age = read_observer(conn)
        if row is None or age > self.freshness:
            return "Observer offline", None
        snapshot = json.loads(row["snapshot"])
        status = snapshot.get("deploy_status", "Deployment worker disabled")
        if not observer_supports(snapshot, "deploy"):
            return ("Deployment worker unavailable" if status == "ready" else status), None
        return status, agent_version(snapshot.get("deploy_version"))

    def status(self, conn):
        capabilities = {"enabled": self.enabled, "station_read_enabled": self.station_read_enabled,
                        "steering_enabled": self.steering_enabled}
        if not self.enabled:
            return capabilities
        now = time.time()
        self.expire(conn, now)
        jobs = {row["ap"]: dict(row) for row in conn.execute(
            "SELECT ap, state, detail, updated FROM telemetry_deployments"
        )}
        installs = dict(conn.execute("SELECT ap, version FROM telemetry_installs"))
        reports = agent_reports(conn, now)
        versions = installs | reports
        worker, available = self.observer_status(conn)
        targets, error = self.read_targets()
        return {
            **capabilities, "worker": error or worker, "available_version": available,
            "targets": [
                {"ip": ip, "name": name, **jobs.get(ip, {}), "installed": ip in versions,
                 "installed_version": installs.get(ip), "running_version": reports.get(ip),
                 "action": deployment_action(versions, ip, available)}
                for ip, name in targets.items()
            ],
        }

    def enqueue(self, conn, target, *, on_enqueue=None):
        if not self.enabled:
            return 409, {"error": "Telemetry deployment disabled"}
        targets, error = self.read_targets()
        if error:
            return 409, {"error": error}
        if target != "all" and (not isinstance(target, str) or target not in targets):
            return 400, {"error": "Unknown AP"}
        now = time.time()
        self.expire(conn, now)
        worker, available = self.observer_status(conn)
        if worker != "ready":
            return 409, {"error": "Deployment worker unavailable"}
        aps = (target,)
        if target == "all":
            installs = dict(conn.execute("SELECT ap, version FROM telemetry_installs"))
            versions = installs | agent_reports(conn, now)
            aps = [ap for ap in targets if deployment_action(versions, ap, available) != "redeploy"]
        commands = []
        for ap in aps:
            command_id = secrets.token_hex(16)
            cursor = conn.execute("""
                INSERT INTO telemetry_deployments (ap, id, state, updated) VALUES (?, ?, 'queued', ?)
                ON CONFLICT(ap) DO UPDATE SET id = excluded.id, state = excluded.state,
                    updated = excluded.updated, detail = ''
                WHERE telemetry_deployments.state NOT IN ('queued', 'running')
            """, (ap, command_id, now))
            if cursor.rowcount:
                commands.append((command_id, ap))
        if on_enqueue is not None:
            if len(commands) != len(aps):
                raise APActionBusy("An AP already has a queued or running deployment")
            on_enqueue(commands)
        return 202, {"queued": len(commands)}

    def enqueue_station_query(self, conn, node, mac, target=None, *, on_enqueue=None):
        action = "station.read" if target is None else "steer"
        if action not in self.actions:
            return 409, {"error": "This station action is disabled."}
        now = time.time()
        targets, _ = self.read_targets()
        ap, _, radio = node.partition("#")
        if ap not in targets:
            return 409, {"error": "Station actions require an enrolled AP."}
        if not HOSTAPD_INTERFACE.fullmatch(radio):
            return 400, {"error": "Invalid access point interface."}
        row, age = read_observer(conn)
        if row is None or age > self.freshness:
            return 409, {"error": "The observer snapshot is stale."}
        snapshot = json.loads(row["snapshot"])
        if not observer_supports(snapshot, action):
            return 409, {"error": "The observer is unavailable for this station action."}
        if node not in snapshot["remote_info"] or node not in connected_nodes(snapshot, mac):
            return 409, {"error": "This client is no longer reported on the selected AP."}
        steer = None
        if target is not None:
            if not (steer := steer_payload(snapshot, age, node, mac, target, self.allowed_bssids)):
                return 409, {"error": "The source or target is no longer eligible. Refresh the candidate list."}
            steer = json.dumps(steer)
        pending = conn.execute("""
            SELECT id, ap, iface, mac, steer FROM station_queries WHERE created >= ? AND result IS NULL LIMIT 1
        """, (now - STATION_TIMEOUT,)).fetchone()
        iface = radio.removeprefix("hostapd.")
        if pending:
            if on_enqueue is None and (pending["ap"], pending["iface"], pending["mac"], pending["steer"]) == (ap, iface, mac, steer):
                return 202, {"id": pending["id"]}
            return 409, {"error": "A station query is already in progress. Try again in a few seconds."}
        request_id = secrets.token_hex(16)
        conn.execute("INSERT INTO station_queries (id, ap, iface, mac, created, steer) VALUES (?, ?, ?, ?, ?, ?)",
                     (request_id, ap, iface, mac, now, steer))
        if on_enqueue is not None:
            on_enqueue(request_id)
        return 202, {"id": request_id}

    def exchange_station_query(self, conn, snapshot, now, *, sample_age=0, authorize=None, on_result=None):
        result = snapshot.get("station_result")
        if isinstance(result, dict) and isinstance(result.get("id"), str):
            serialized = json.dumps(result)
            if len(serialized) <= 2048:
                completed = conn.execute("""
                    UPDATE station_queries SET result = ? WHERE id = ? AND claimed = 1 AND result IS NULL
                    RETURNING ap, steer
                """, (serialized, result["id"])).fetchone()
                if completed and on_result is not None:
                    successful = result.get("sent") is True if completed["steer"] else not result.get("error")
                    on_result(result["id"], "success" if successful else "error")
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
                if on_result is not None:
                    on_result(row["id"], "observed", observed=True)
        disabled = json.dumps({"error": "This station action is disabled."})
        conn.execute("""
            UPDATE station_queries SET result = ?
            WHERE claimed = 0 AND result IS NULL
              AND ((steer IS NULL AND NOT ?) OR (steer IS NOT NULL AND NOT ?))
        """, (disabled, self.station_read_enabled, self.steering_enabled))
        if snapshot.get("station_idle") is not True:
            return None
        targets, _ = self.read_targets()
        for row in conn.execute("""
            SELECT id, ap, iface, mac, steer FROM station_queries
            WHERE created >= ? AND claimed = 0 AND result IS NULL ORDER BY created
        """, (now - STATION_TIMEOUT,)):
            queued = row["steer"]
            action = "station.read" if queued is None else "steer"
            if row["ap"] not in targets or not observer_supports(snapshot, action):
                continue
            if not conn.execute("""
                UPDATE station_queries SET claimed = 1 WHERE id = ? AND claimed = 0 AND result IS NULL
            """, (row["id"],)).rowcount:
                continue
            job = dict(row)
            job.pop("steer")
            if queued is not None:
                steer = json.loads(queued)
                fresh = steer_payload(snapshot, sample_age, steer["node"], row["mac"], steer["target"],
                                      self.allowed_bssids)
                if fresh != steer:
                    error = json.dumps({"error": "The association or candidate changed before sending the request."})
                    conn.execute("UPDATE station_queries SET result = ? WHERE id = ?", (error, row["id"]))
                    record_action(conn, now, row["ap"], "Steering", "Candidate changed")
                    continue
                job["steer"] = steer
            if authorize is not None and not authorize(job, action):
                conn.execute("UPDATE station_queries SET result = ? WHERE id = ?",
                             (json.dumps({"error": "Command approval unavailable or no longer valid."}), row["id"]))
                continue
            return job
        return None

    def exchange(self, conn, snapshot, now, *, authorize=None, on_result=None):
        self.expire(conn, now)
        result = snapshot.get("deploy_result")
        if (isinstance(result, dict) and isinstance(result.get("id"), str)
                and isinstance(result.get("ok"), bool) and isinstance(result.get("detail"), str)
                and isinstance(result.get("confirmed_finished", True), bool)
                and (not result["ok"] or result.get("confirmed_finished", True))):
            if on_result is not None:
                # The audit reservation can outlive an expired monitoring row.
                on_result(result)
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
        if not self.enabled:
            conn.execute("""
                UPDATE telemetry_deployments SET state = 'error', updated = ?, detail = 'Telemetry deployment disabled'
                WHERE state = 'queued'
            """, (now,))
            return None
        if (snapshot.get("deploy_status") != "ready" or snapshot.get("deploy_idle") is not True
                or not observer_supports(snapshot, "deploy")):
            return None
        if conn.execute("SELECT 1 FROM telemetry_deployments WHERE state = 'running'").fetchone():
            return None
        targets, _ = self.read_targets()
        for row in conn.execute("SELECT id, ap FROM telemetry_deployments WHERE state = 'queued' ORDER BY updated, rowid"):
            if row["ap"] in targets and conn.execute("""
                UPDATE telemetry_deployments SET state = 'running', updated = ? WHERE id = ? AND state = 'queued'
            """, (now, row["id"])).rowcount:
                job = dict(row)
                if authorize is not None and not authorize(job, "deploy"):
                    conn.execute("""
                        UPDATE telemetry_deployments SET state = 'error', detail = ? WHERE id = ?
                    """, ("Command approval unavailable or no longer valid.", row["id"]))
                    continue
                return job
        return None
