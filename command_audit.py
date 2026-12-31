"""Durable browser command decisions and bounded, sanitized audit events."""
import ipaddress
import json
import logging
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from ap_maintenance import ACTION as REBOOT

LOG = logging.getLogger("wifi-monitor.audit")
AP_EXCLUSIVE_ACTIONS = frozenset({"deploy", REBOOT})
UNRESOLVED_AP_ACTION = "(state = 'handed_off' OR (state = 'error' AND effect = 'unobserved'))"
SCHEMA = f"""
CREATE TABLE IF NOT EXISTS browser_request (
    id TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS command (
    id TEXT PRIMARY KEY, actor TEXT NOT NULL, profile TEXT NOT NULL, request_key TEXT,
    action TEXT NOT NULL, target TEXT NOT NULL, created INTEGER NOT NULL,
    expires INTEGER NOT NULL, state TEXT NOT NULL, effect TEXT NOT NULL DEFAULT 'unobserved',
    UNIQUE (request_key, action, target)
);
CREATE TABLE IF NOT EXISTS ap_reservation (
    ap TEXT PRIMARY KEY NOT NULL, command_id TEXT UNIQUE NOT NULL REFERENCES command(id)
);
CREATE INDEX IF NOT EXISTS command_unresolved_ap_action ON command(action)
    WHERE {UNRESOLVED_AP_ACTION};
CREATE TABLE IF NOT EXISTS audit_event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, command_id TEXT,
    actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    decision TEXT NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL, effect TEXT NOT NULL
);
"""


class AuditUnavailable(Exception):
    pass


class APActionBusy(Exception):
    pass


def _ap_target(scope):
    ap = scope.get("ap") if isinstance(scope, dict) else None
    if not isinstance(ap, str):
        raise AuditUnavailable("AP action requires an IPv4 target")
    try:
        return str(ipaddress.IPv4Address(ap))
    except ipaddress.AddressValueError as error:
        raise AuditUnavailable("AP action requires an IPv4 target") from error


def _stored_ap(target):
    try:
        return _ap_target(json.loads(target))
    except ValueError as error:
        raise AuditUnavailable("Stored AP action target is invalid") from error


class CommandAudit:
    def __init__(self, path, budget_mib=32):
        self.path = Path(path)
        if not 1 <= budget_mib <= 1024:
            raise ValueError("Audit budget must be between 1 and 1024 MiB")
        self.bytes = budget_mib * 1024 * 1024

    @contextmanager
    def transaction(self, *, create=True):
        path = self.path if create else self.path.resolve().as_uri() + "?mode=rw"
        try:
            with closing(sqlite3.connect(path, uri=not create, timeout=0.25)) as conn:
                conn.row_factory = sqlite3.Row
                if conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                    raise AuditUnavailable("Audit rollback journal is unavailable")
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("PRAGMA foreign_keys=ON")
                # Leave space for the rollback journal. Provision the volume independently.
                pages = self.bytes // (2 * conn.execute("PRAGMA page_size").fetchone()[0])
                if conn.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] != pages:
                    raise AuditUnavailable("Audit database already exceeds its configured budget")
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    yield conn
        except sqlite3.Error as error:
            raise AuditUnavailable("Audit storage unavailable") from error

    def initialize(self):
        with self.transaction() as conn:
            for statement in SCHEMA.strip().split(";"):
                if statement.strip():
                    conn.execute(statement)

    @staticmethod
    def event(conn, command_id, actor, action, target, decision, reason, state, effect="unobserved"):
        conn.execute("INSERT INTO audit_event VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (int(time.time()), command_id, actor, action, target, decision, reason, state, effect))

    def deny(self, principal, action, reason, target=None):
        try:
            with self.transaction() as conn:
                encoded = json.dumps(target or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                self.event(conn, None, principal.actor, action, encoded, "denied", reason, "rejected")
        except AuditUnavailable:
            LOG.warning("Could not record browser command denial")

    def _record_state(self, conn, row, state, reason, effect="unobserved"):
        conn.execute("UPDATE command SET state = ?, effect = ? WHERE id = ?", (state, effect, row["id"]))
        self.event(conn, row["id"], row["actor"], row["action"], row["target"],
                   "blocked" if state == "blocked" else "recorded", reason, state, effect)

    @staticmethod
    def _release_ap(conn, command_id):
        conn.execute("DELETE FROM ap_reservation WHERE command_id = ?", (command_id,))

    @staticmethod
    def _unreserved_ap_claims(conn):
        # A pre-reservation Observer could report a lost SSH exchange as an ordinary error.
        placeholders = ", ".join("?" for _ in AP_EXCLUSIVE_ACTIONS)
        rows = conn.execute(f"""
            SELECT command.target FROM command LEFT JOIN ap_reservation ON ap_reservation.command_id = command.id
            WHERE {UNRESOLVED_AP_ACTION} AND command.action IN ({placeholders}) AND ap_reservation.command_id IS NULL
        """, tuple(AP_EXCLUSIVE_ACTIONS))
        return {_stored_ap(row["target"]) for row in rows}

    def _reserve_ap(self, conn, ap, command_id, now, unreserved_claims):
        if ap in unreserved_claims:
            return False
        owner = conn.execute("""
            SELECT command.* FROM ap_reservation JOIN command ON command.id = ap_reservation.command_id
            WHERE ap_reservation.ap = ?
        """, (ap,)).fetchone()
        if owner is not None:
            if owner["id"] == command_id:
                return True
            if owner["state"] != "approved" or owner["expires"] > now:
                return False
            self._record_state(conn, owner, "blocked", "approval_expired")
            self._release_ap(conn, owner["id"])
        conn.execute("INSERT INTO ap_reservation VALUES (?, ?)", (ap, command_id))
        return True

    def approve(self, principal, action, commands, request_key):
        created = int(time.time())
        expiry = created + (1800 if action == "deploy" else 25)
        if principal.expires:
            expiry = min(expiry, principal.expires)
        with self.transaction() as conn:
            reserves_ap = action in AP_EXCLUSIVE_ACTIONS
            unreserved_claims = self._unreserved_ap_claims(conn) if reserves_ap else ()
            if request_key is not None:
                conn.execute("INSERT INTO browser_request VALUES (?)", (request_key,))
            for command_id, scope, reason in commands:
                target = json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                conn.execute("INSERT INTO command (id, actor, profile, request_key, action, target, created, expires, state) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'approved')",
                             (command_id, principal.actor, principal.profile, request_key, action, target, created, expiry))
                if reserves_ap:
                    ap = _ap_target(scope)
                    if not self._reserve_ap(conn, ap, command_id, time.time(), unreserved_claims):
                        raise APActionBusy(ap)
                self.event(conn, command_id, principal.actor, action, target, "allowed", reason, "approved")

    def get(self, command_id):
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25)) as conn:
                conn.row_factory = sqlite3.Row
                return conn.execute("SELECT * FROM command WHERE id = ?", (command_id,)).fetchone()
        except sqlite3.Error as error:
            raise AuditUnavailable("Audit storage unavailable") from error

    def open_commands(self):
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25)) as conn:
                conn.row_factory = sqlite3.Row
                return conn.execute(
                    "SELECT * FROM command WHERE state IN ('approved', 'handed_off') ORDER BY created, id"
                ).fetchall()
        except sqlite3.Error as error:
            raise AuditUnavailable("Open command status unavailable") from error

    def _handoff_ap(self, conn, row):
        now = time.time()
        if row["expires"] <= now:
            reason = "approval_expired"
        elif not self._reserve_ap(conn, _stored_ap(row["target"]), row["id"], now, self._unreserved_ap_claims(conn)):
            reason = "ap_action_busy"
        else:
            return True
        self._record_state(conn, row, "blocked", reason)
        self._release_ap(conn, row["id"])
        return False

    def transition(self, command_id, previous, state, reason, effect="unobserved"):
        with self.transaction() as conn:
            row = conn.execute("SELECT * FROM command WHERE id = ? AND state = ?", (command_id, previous)).fetchone()
            if row is None:
                return False
            if row["action"] in AP_EXCLUSIVE_ACTIONS:
                if previous == "approved" and state == "handed_off":
                    if not self._handoff_ap(conn, row):
                        return False
                elif previous == "approved" and state == "blocked":
                    self._release_ap(conn, command_id)
                elif previous == "handed_off" and state == "handed_off" and effect == "unknown":
                    if row["effect"] == effect:
                        return True
                elif (row["action"] == REBOOT and previous == "handed_off"
                      and (state, effect) in {("success", "boot_changed"), ("error", "not_started")}):
                    self._release_ap(conn, command_id)
                elif (row["action"] == "deploy" and state in ("success", "error") and effect == "confirmed_finished"
                      and (previous == "handed_off" or (previous == "error" and row["effect"] == "unobserved"))):
                    self._release_ap(conn, command_id)
                else:
                    return False
            self._record_state(conn, row, state, reason, effect)
            return True

    def export(self, after=0, limit=500):
        """Read a bounded NDJSON batch for an operator-supplied local receiver."""
        if after < 0 or not 1 <= limit <= 500:
            raise ValueError("Invalid export bounds")
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25)) as conn:
                conn.row_factory = sqlite3.Row
                return [json.dumps(dict(row), ensure_ascii=True) for row in conn.execute(
                    "SELECT * FROM audit_event WHERE seq > ? ORDER BY seq LIMIT ?", (after, limit))]
        except sqlite3.Error as error:
            raise AuditUnavailable("Audit export unavailable") from error

    def unresolved_deployments(self, action="deploy"):
        """List one class of AP actions that still block their target."""
        if action not in AP_EXCLUSIVE_ACTIONS:
            raise ValueError("Invalid AP action")
        try:
            with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25)) as conn:
                conn.row_factory = sqlite3.Row
                return [{"ap": _stored_ap(row["target"]), "job_id": row["id"], "state": row["state"],
                         "effect": row["effect"], "created": row["created"], "reserved": row["ap"] is not None}
                        for row in conn.execute(f"""
                            SELECT command.*, ap_reservation.ap FROM command
                            LEFT JOIN ap_reservation ON ap_reservation.command_id = command.id
                            WHERE action = ? AND {UNRESOLVED_AP_ACTION}
                            ORDER BY created, id
                        """, (action,))]
        except sqlite3.Error as error:
            raise AuditUnavailable("Unresolved deployment status unavailable") from error

    def reconcile_deployment(self, ap, command_id, *, operator, offline, ap_idle, action="deploy"):
        """Close one unresolved deployment after the local operator verifies both conditions."""
        if action not in AP_EXCLUSIVE_ACTIONS:
            raise ValueError("Invalid AP action")
        if offline is not True or ap_idle is not True:
            raise ValueError("Offline dispatch and AP idleness must be confirmed separately")
        ap = _ap_target({"ap": ap})
        with self.transaction(create=False) as conn:
            row = conn.execute(f"""
                SELECT command.*, ap_reservation.ap FROM command
                LEFT JOIN ap_reservation ON ap_reservation.command_id = command.id
                WHERE id = ? AND action = ? AND {UNRESOLVED_AP_ACTION}
            """, (command_id, action)).fetchone()
            if row is None or _stored_ap(row["target"]) != ap:
                name = "deployment" if action == "deploy" else "reboot"
                raise ValueError(f"No unresolved {name} matches this AP and job ID")
            if row["ap"] is not None and row["ap"] != ap:
                raise AuditUnavailable("AP reservation does not match the stored target")
            # Keep the deployment effect unknown and distinguish this decision from an Observer result.
            conn.execute("UPDATE command SET state = 'reconciled', effect = 'unknown' WHERE id = ?", (command_id,))
            self.event(conn, command_id, operator, action, row["target"], "reconciled",
                       "operator_confirmed_ap_idle_offline", "reconciled", "unknown")
            self._release_ap(conn, command_id)


def record_disconnect_test(audit, policy, principal, command_id, scope, request_key):
    """Exercise the authorization and journal without invoking any action transport."""
    if principal.profile != "proxy" or not policy.allows_scope(principal, "disconnect", scope, write=True):
        audit.deny(principal, "disconnect", "permission_required")
        return False
    audit.approve(principal, "disconnect", [(command_id, scope, "synthetic_test")], request_key)
    return audit.transition(command_id, "approved", "test_complete", "test_adapter", "no_effect")
