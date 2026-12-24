"""Durable browser command decisions and bounded, sanitized audit events."""
import json
import logging
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

LOG = logging.getLogger("wifi-monitor.audit")
SCHEMA = """
CREATE TABLE IF NOT EXISTS browser_request (
    id TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS command (
    id TEXT PRIMARY KEY, actor TEXT NOT NULL, profile TEXT NOT NULL, request_key TEXT,
    action TEXT NOT NULL, target TEXT NOT NULL, created INTEGER NOT NULL,
    expires INTEGER NOT NULL, state TEXT NOT NULL, effect TEXT NOT NULL DEFAULT 'unobserved',
    UNIQUE (request_key, action, target)
);
CREATE TABLE IF NOT EXISTS audit_event (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, command_id TEXT,
    actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    decision TEXT NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL, effect TEXT NOT NULL
);
"""


class AuditUnavailable(Exception):
    pass


class CommandAudit:
    def __init__(self, path, budget_mib=32):
        self.path = Path(path)
        if not 1 <= budget_mib <= 1024:
            raise ValueError("Audit budget must be between 1 and 1024 MiB")
        self.bytes = budget_mib * 1024 * 1024

    @contextmanager
    def transaction(self):
        try:
            with closing(sqlite3.connect(self.path, timeout=0.25)) as conn:
                conn.row_factory = sqlite3.Row
                if conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                    raise AuditUnavailable("Audit rollback journal is unavailable")
                conn.execute("PRAGMA synchronous=FULL")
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

    def approve(self, principal, action, commands, request_key):
        created = int(time.time())
        expiry = created + (1800 if action == "deploy" else 25)
        if principal.expires:
            expiry = min(expiry, principal.expires)
        with self.transaction() as conn:
            if request_key is not None:
                conn.execute("INSERT INTO browser_request VALUES (?)", (request_key,))
            for command_id, scope, reason in commands:
                target = json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                conn.execute("INSERT INTO command (id, actor, profile, request_key, action, target, created, expires, state) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'approved')",
                             (command_id, principal.actor, principal.profile, request_key, action, target, created, expiry))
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

    def transition(self, command_id, previous, state, reason, effect="unobserved"):
        with self.transaction() as conn:
            row = conn.execute("UPDATE command SET state = ?, effect = ? WHERE id = ? AND state = ? "
                               "RETURNING actor, action, target", (state, effect, command_id, previous)).fetchone()
            if row is None:
                return False
            self.event(conn, command_id, row["actor"], row["action"], row["target"],
                       "blocked" if state == "blocked" else "recorded", reason, state, effect)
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


def record_disconnect_test(audit, policy, principal, command_id, scope, request_key):
    """Exercise the authorization and journal without invoking any action transport."""
    if principal.profile != "proxy" or not policy.allows_scope(principal, "disconnect", scope, write=True):
        audit.deny(principal, "disconnect", "permission_required")
        return False
    audit.approve(principal, "disconnect", [(command_id, scope, "synthetic_test")], request_key)
    return audit.transition(command_id, "approved", "test_complete", "test_adapter", "no_effect")
