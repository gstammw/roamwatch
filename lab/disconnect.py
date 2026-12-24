"""Private lab. No SSH, ubus, AP action endpoint or real station adapter."""
import hashlib
import json
import math
import re
import secrets
import threading
import time
from contextlib import contextmanager

from cryptography.exceptions import InvalidSignature

from browser_security import Principal

DOMAIN = b"RoamWatch/simulated-assertion/v1\0"
REASONS = {"lab_roaming", "lab_recovery", "lab_support"}
IDENTIFIER = re.compile(r"[a-zA-Z0-9_-]{1,64}")
STATUS = "/api/v2/disconnect-commands/"
SCHEMA = """
CREATE TABLE IF NOT EXISTS simulation (
 id TEXT PRIMARY KEY, actor TEXT, session TEXT, created REAL, binding TEXT, reason TEXT, digest TEXT,
 ap TEXT, client TEXT, confirmed REAL, session_end INTEGER, request_id TEXT, state TEXT, effect TEXT DEFAULT 'unobserved',
 UNIQUE(actor, request_id)
);
CREATE INDEX IF NOT EXISTS sim_window ON simulation(confirmed);
CREATE TABLE IF NOT EXISTS simulation_permit (
 id TEXT PRIMARY KEY, ap TEXT NOT NULL, boot TEXT NOT NULL, epoch TEXT NOT NULL
);
"""


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


class Refusal(Exception):
    def __init__(self, status, code, retry=None):
        super().__init__(code)
        self.status, self.code, self.retry = status, code, retry


class Simulation:
    """One local monitor, one isolated simulator and one disposable audit database."""

    def __init__(self, audit, policy, keys, enabled=False, clock=time.time, mono=time.monotonic):
        self.audit, self.policy, self.keys, self.enabled = audit, policy, keys, enabled
        self.clock, self.mono = clock, mono
        self.anchor = (clock(), mono())
        self.snapshots, self.sequences, self.used = {}, {}, set()
        self.wake = threading.Condition()
        self.process = secrets.token_hex(16)
        with audit.transaction() as conn:
            for sql in SCHEMA.split(";"):
                if sql.strip():
                    conn.execute(sql)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS simulation_conflict BEFORE INSERT ON command
                WHEN NEW.action IN ('deploy','steer') AND EXISTS (
                    SELECT 1 FROM simulation s WHERE state IN ('queued','claimed')
                    AND (s.ap=json_extract(NEW.target, '$.ap') OR s.client=json_extract(NEW.target, '$.station')
                      OR EXISTS (SELECT 1 FROM json_each(NEW.target, '$.scopes') r
                                 WHERE json_extract(r.value, '$.node') LIKE s.ap||'#%')))
                BEGIN SELECT RAISE(ABORT, 'simulation in progress'); END
            """)
            for row in conn.execute("SELECT * FROM simulation WHERE state IN ('preview','queued','claimed')").fetchall():
                self.change(conn, row, "unknown" if row["state"] == "claimed" else "cancelled", "restart")

    def now(self):
        value = self.clock()
        if abs(value - self.anchor[0] - (self.mono() - self.anchor[1])) > .25:
            raise Refusal(503, "clock_step")
        return value

    def observe(self, statement, signature):
        """Accept only a pinned, simulated AP's complete, current snapshot for one test client."""
        with self.wake:
            raw = encode(statement)
            try:
                self.keys[statement["node"].split("#")[0]].verify(signature, DOMAIN + raw)
            except (KeyError, InvalidSignature):
                raise Refusal(403, "invalid_ap_proof")
            data = json.loads(raw)
            seq, mac, at = data.pop("seq"), data.get("client"), data.pop("at")
            expected = self.policy.radios.get(data["node"])
            if (not expected or any(data.get(k) != v for k, v in expected.items())
                    or data.pop("challenge") != self.process or type(seq) is not int
                    or seq <= self.sequences.get(data["node"], 0) or type(at) not in (float, int)
                    or not 0 <= self.now() - at <= 6 or not isinstance(mac, str)
                    or not re.fullmatch(r"02:00:00:00:[0-9a-f]{2}:[0-9a-f]{2}", mac)):
                raise Refusal(409, "untrusted_or_old_snapshot")
            allowed = set(expected) | {"association", "generation", "boot", "epoch", "client", "band",
                                       "capable", "authorized", "associated", "continuous", "protected",
                                       "admin", "infra", "mesh", "iot", "mlo"}
            if set(data) - allowed:
                raise Refusal(400, "unknown_field")
            if mac in self.snapshots and self.snapshots[mac][0] >= at:
                raise Refusal(409, "out_of_order")
            previous = self.snapshots.get(mac, (None, {}))[1]
            link = tuple(data.get(k) for k in ("association", "node", "boot", "epoch", "generation"))
            if link != tuple(previous.get(k) for k in ("association", "node", "boot", "epoch", "generation")):
                if (mac, link) in self.used:
                    self.snapshots.pop(mac, None)
                    raise Refusal(409, "retired_generation")
                self.used.add((mac, link))
            self.sequences[data["node"]] = seq
            self.snapshots[mac] = at, data

    def permit(self, principal, target):
        if (principal.profile != "proxy" or (principal.expires and principal.expires <= self.now())
                or not self.policy.allows_scope(principal, "disconnect", target, write=True)):
            raise Refusal(403, "permission_required")

    def current(self, principal, association):
        if not self.enabled:
            raise Refusal(404, "disabled")
        entries = [(at, data) for at, data in self.snapshots.values() if data.get("association") == association]
        if len(entries) != 1:
            raise Refusal(409, "association_unknown")
        at, target = entries[0]
        self.permit(principal, target)
        age = self.now() - at
        radio = self.policy.radios.get(target["node"])
        if (not 0 <= age <= 6 or not radio or any(target.get(k) != v for k, v in radio.items())
                or target.get("band") not in ("2.4", "5", "6")
                or any(not isinstance(target.get(k), str) or not IDENTIFIER.fullmatch(target[k])
                       for k in ("association", "generation", "boot", "epoch"))
                or any(target.get(k) is not True for k in ("capable", "authorized", "associated", "continuous"))
                or any(target.get(k) is not False for k in ("protected", "admin", "infra", "mesh", "iot", "mlo"))):
            raise Refusal(409, "unsafe_or_stale")
        return target, age

    @contextmanager
    def transaction(self, principal):
        try:
            with self.wake, self.audit.transaction() as conn:
                self.expire(conn)
                yield conn
        except Refusal as error:
            self.audit.deny(principal, "disconnect.simulated", error.code)
            raise

    def change(self, conn, row, state, reason, effect="unobserved"):
        if state not in ("queued", "claimed"):
            conn.execute("DELETE FROM simulation_permit WHERE id=?", (row["id"],))
        conn.execute("UPDATE simulation SET state=?,effect=? WHERE id=?", (state, effect, row["id"]))
        self.audit.event(conn, row["id"], row["actor"], "disconnect.simulated", row["binding"],
                         "simulation", reason, state, effect)

    def expire(self, conn):
        now = self.now()
        for row in conn.execute("""
            SELECT * FROM simulation WHERE (state='preview' AND created<=?)
              OR (state='queued' AND confirmed<=?) OR (state='claimed' AND confirmed<=?)
        """, (now - 20, now - 3, now - 10)).fetchall():
            self.change(conn, row, "unknown" if row["state"] == "claimed" else "expired", "deadline")

    def preview(self, principal, association, reason):
        with self.transaction(principal) as conn:
            if (not isinstance(reason, str) or reason not in REASONS or not isinstance(association, str)
                    or not IDENTIFIER.fullmatch(association)):
                raise Refusal(400, "invalid_intent")
            target, age = self.current(principal, association)
            uid = secrets.token_hex(16)
            pin = digest([uid, target, reason, principal.actor, principal.session])
            conn.execute("""INSERT INTO simulation
                (id,actor,session,created,binding,reason,digest,ap,client,state)
                VALUES (?,?,?,?,?,?,?,?,?,'preview')""",
                         (uid, principal.actor, digest(principal.session), self.now(), encode(target).decode(),
                          reason, pin, target["node"].split("#")[0], target["client"]))
            row = conn.execute("SELECT * FROM simulation WHERE id=?", (uid,)).fetchone()
            self.change(conn, row, "preview", reason)
            return dict(intent=uid, digest=pin, reason=reason, target=target, age_s=round(age, 3),
                        effect="Simulation only. A real disassociation would interrupt the connection.")

    def owned(self, conn, principal, uid):
        row = conn.execute("SELECT * FROM simulation WHERE id=? AND actor=? AND session=?",
                           (uid, principal.actor, digest(principal.session))).fetchone()
        if not row:
            raise Refusal(404, "not_found")
        self.permit(principal, json.loads(row["binding"]))
        return row

    @staticmethod
    def busy(conn, row):
        for other in conn.execute("SELECT target FROM command WHERE action IN ('deploy','steer') "
                                  "AND state IN ('approved','handed_off')"):
            target = json.loads(other["target"])
            if (target.get("ap") == row["ap"] or target.get("station") == row["client"]
                    or any(scope["node"].partition("#")[0] == row["ap"] for scope in target.get("scopes", ()))):
                return True
        return False

    def confirm(self, principal, uid, pin, key):
        with self.transaction(principal) as conn:
            row = self.owned(conn, principal, uid)
            if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{16,96}", key):
                raise Refusal(400, "idempotency_key_required")
            if row["digest"] != pin or (row["request_id"] and row["request_id"] != key):
                raise Refusal(409, "changed_confirmation")
            result = {"id": uid, "status": STATUS + uid}
            if row["request_id"]:
                return result
            if (row["state"] != "preview" or conn.execute(
                    "SELECT 1 FROM simulation WHERE actor=? AND request_id=?", (principal.actor, key)).fetchone()):
                raise Refusal(409, "expired_or_reused")
            target = json.loads(row["binding"])
            if target != self.current(principal, target["association"])[0] or self.busy(conn, row):
                raise Refusal(409, "target_changed_or_busy")
            now = self.now()
            recent = conn.execute("SELECT * FROM simulation WHERE confirmed>? ORDER BY confirmed", (now - 60,)).fetchall()
            retry = 0
            for field, cap in (("client", 1), ("ap", 2), ("actor", 3), (None, 5)):
                hits = [item["confirmed"] for item in recent if not field or item[field] == row[field]]
                if len(hits) >= cap:
                    retry = max(retry, math.ceil(hits[-cap] + 60 - now))
            if retry:
                raise Refusal(429, "rate_limit", retry)
            conn.execute("UPDATE simulation SET confirmed=?,session_end=?,request_id=? WHERE id=?",
                         (now, principal.expires, key, uid))
            # Issue exactly once. A missing permit must never be reconstructed from a claim.
            conn.execute("INSERT INTO simulation_permit (id,ap,boot,epoch) VALUES (?,?,?,?)",
                         (uid, row["ap"], target["boot"], target["epoch"]))
            self.change(conn, row, "queued", row["reason"])
            self.wake.notify_all()
            return result

    def status(self, principal, uid):
        with self.transaction(principal) as conn:
            row = self.owned(conn, principal, uid)
            return {k: row[k] for k in ("id", "state", "effect")}

    def stop(self, principal):
        with self.wake:
            self.permit(principal, {"site": None, "ess": None})
            self.enabled = False
            self.wake.notify_all()
            with self.audit.transaction() as conn:
                self.audit.event(conn, None, principal.actor, "disconnect.simulated", "{}", "allowed", "stop", "disabled")
                for row in conn.execute("SELECT * FROM simulation WHERE state IN ('queued','preview')").fetchall():
                    self.change(conn, row, "cancelled", "operator_stop")

    def poll(self, seconds=1):
        """One outbound call from the synthetic Observer. Return only after a committed claim."""
        end = time.monotonic() + min(2, seconds)
        with self.wake:
            while self.enabled:
                with self.audit.transaction() as conn:
                    self.expire(conn)
                    row = conn.execute("SELECT * FROM simulation WHERE state='queued' ORDER BY confirmed LIMIT 1").fetchone()
                    if row:
                        target = json.loads(row["binding"])
                        try:
                            principal = Principal(row["actor"], "", "proxy", row["session_end"])
                            fresh, _ = self.current(principal, target["association"])
                            if fresh != target or self.busy(conn, row):
                                raise Refusal(409, "target_changed_or_busy")
                        except Refusal as error:
                            self.change(conn, row, "cancelled", error.code)
                            continue
                        self.change(conn, row, "claimed", "observer_claim")
                        return {"id": row["id"], "expires": row["confirmed"] + 10, "target": target}
                wait = end - time.monotonic()
                if wait <= 0:
                    break
                self.wake.wait(wait)
        return None

    def result(self, uid, state):
        if state not in ("simulated", "aborted"):
            raise Refusal(400, "invalid_result")
        with self.wake, self.audit.transaction() as conn:
            row = conn.execute("SELECT * FROM simulation WHERE id=?", (uid,)).fetchone()
            if not row or row["state"] not in (state, "unknown", "claimed"):
                raise Refusal(409, "unexpected_result")
            if row["state"] != state:
                self.change(conn, row, state, "observer_result", "no_effect")

    def exchange(self, channel):
        """Dedicated socketpair with ephemeral per-run channel keys, no snapshot traffic."""
        request, tag, stamp = channel.read(b"", None)
        if request == {"op": "poll"}:
            reply = {"job": self.poll()}
        elif set(request) == {"op", "id", "state"} and request["op"] == "result":
            self.result(request["id"], request["state"])
            reply = {"recorded": True}
        else:
            raise Refusal(400, "invalid_operation")
        channel.write(reply, stamp, tag, time.monotonic() + 2)
        channel.seq += 1


class MockObserver:
    def __init__(self, channel):
        self.channel = channel

    def call(self, body):
        stamp = time.time_ns()
        deadline = time.monotonic() + 3
        tag = self.channel.write(body, stamp, b"", deadline)
        response, _, echo = self.channel.read(tag, deadline)
        if echo != stamp:
            raise ValueError("Wrong simulated reply")
        self.channel.seq += 1
        return response

    def tick(self, adapter):
        job = self.call({"op": "poll"})["job"]
        if job:
            state = adapter.consume(job)
            return self.call({"op": "result", "id": job["id"], "state": state})


class MockAP:
    """The entire simulated effect is a set insertion. No production transport."""
    def __init__(self, sim):
        self.sim, self.executions = sim, set()

    def consume(self, job):
        sim = self.sim
        with sim.wake:
            with sim.audit.transaction() as conn:
                row = conn.execute("SELECT * FROM simulation WHERE id=?", (job["id"],)).fetchone()
                if not row or row["state"] != "claimed":
                    raise Refusal(409, "no_retry")
                target = json.loads(row["binding"])
                principal = Principal(row["actor"], "", "proxy", row["session_end"])
                deadline = row["confirmed"] + 10
                try:
                    current, _ = sim.current(principal, target["association"])
                    if (current != target or current != job["target"] or job["expires"] != deadline
                            or sim.now() >= deadline or sim.busy(conn, row)):
                        return "aborted"
                except Refusal:
                    return "aborted"
                deleted = conn.execute("DELETE FROM simulation_permit WHERE id=? AND ap=? AND boot=? AND epoch=?",
                                       (row["id"], target["node"].partition("#")[0], target["boot"], target["epoch"]))
                if deleted.rowcount != 1:
                    raise Refusal(409, "no_retry")
                sim.audit.event(conn, row["id"], row["actor"], "disconnect.simulated", row["binding"],
                                "simulation", "permit_consumed", "claimed")
            # The transaction must commit before any effect. A crash here forfeits the attempt.
            try:
                if sim.now() >= deadline or sim.current(principal, target["association"])[0] != target:
                    return "aborted"
            except Refusal:
                return "aborted"
            self.executions.add(row["id"])  # Observation only, never the replay guard.
            return "simulated"
