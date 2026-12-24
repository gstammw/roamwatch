"""Authenticated BTM evidence and conservative per-station dialog reconstruction."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
import re

import roam_events as roam

RESPONSE = 3 * roam.SECOND
MOVEMENT = 10 * roam.SECOND
GRACE = 5 * roam.SECOND
TOKEN_HOLD = MOVEMENT + GRACE
QUERY_WINDOW = RESPONSE
DISPLAY_LIMIT = 50
STATION_LIMIT = 512
EVENT_LIMIT = 16_000
REQUEST_KINDS = {"attempt", "accepted", "failed"}
USTEER = {"usteer_policy", "usteer_query", "usteer_band"}
INITIATORS = {"manual", "unknown"} | USTEER
AUTO_ID = re.compile(r"[0-9a-f]{16}-[1-9a-f][0-9a-f]{0,15}-[1-9a-f][0-9a-f]{0,15}")
HEX = re.compile(r"(?:[a-fA-F0-9]{2}){1,512}")
FIELDS = {
    "kind", "version", "bss", "bssid", "mac", "boot_id", "stream_id", "seq", "sent_us",
    "monotonic_us", "uncertainty_us", "event_type", "token", "status", "reason", "delay", "target_bssid",
    "candidate_hex", "generation", "initiator", "ess", "ssid", "site", "ap_id", "ip", "ap_ip",
    "hostname", "iface", "interface", "managed_bssids",
}


@dataclass(frozen=True)
class Event:
    endpoint: roam.Endpoint
    kind: str
    client: str
    boot: str
    stream: str
    seq: int
    token: int
    sent_us: int
    received_us: int
    monotonic_us: int
    uncertainty_us: int | None
    status: int | None
    reason: int | None
    delay: int | None
    target: str | None
    candidate_hex: str | None
    generation: str | None
    initiator: str | None


def structured(sample, endpoint, received):
    def identifier(field):
        value = sample.get(field)
        return value if isinstance(value, str) and roam.TOKEN.fullmatch(value) else None

    def integer(field, upper):
        value = sample.get(field)
        return value if type(value) is int and 0 <= value <= upper else None

    if (endpoint.trust != "mtls" or not all((endpoint.site, endpoint.ess, endpoint.bssid, endpoint.iface))
            or set(sample) - FIELDS or sample.get("kind") != "btm_event"
            or type(sample.get("version")) is not int or sample["version"] != 1
            or sample.get("bss") != endpoint.iface or roam.address(sample.get("bssid")) != endpoint.bssid):
        return None
    kind = sample.get("event_type")
    if not isinstance(kind, str) or kind not in REQUEST_KINDS | {"query", "response"}:
        return None
    client = roam.address(sample.get("mac"))
    boot, stream, generation = (identifier(key) for key in ("boot_id", "stream_id", "generation"))
    seq = integer("seq", 2**63 - 1)
    token = integer("token", 255)
    sent = integer("sent_us", 253402300799999999)
    mono = integer("monotonic_us", 2**63 - 1)
    uncertainty = integer("uncertainty_us", 86400 * roam.SECOND)
    target = roam.address(sample.get("target_bssid"))
    candidates = sample.get("candidate_hex")
    initiator = sample.get("initiator")
    typed = {
        "status": integer("status", 255), "delay": integer("delay", 255),
        "reason": integer("reason", 255), "uncertainty_us": uncertainty,
        "target_bssid": target, "generation": generation,
    }
    if (not all((client, boot, stream, seq)) or None in (token, sent, mono)
            or any(key in sample and value is None for key, value in typed.items())
            or ("candidate_hex" in sample and (not isinstance(candidates, str) or not HEX.fullmatch(candidates)))):
        return None
    if kind in REQUEST_KINDS:
        if not generation or seq != (1 if kind == "attempt" else 2):
            return None
        if initiator == "manual":
            if not token or stream.startswith("u-"):
                return None
        elif isinstance(initiator, str) and initiator in USTEER:
            # The pinned usteer records an RPC argument. Token zero is not
            # evidence of the token used on air. Query replies echo the token.
            if (not AUTO_ID.fullmatch(generation) or stream != "u-" + generation
                    or any(key in sample for key in ("target_bssid", "status", "reason", "delay"))
                    or (initiator == "usteer_policy" and token != 1)
                    or (initiator == "usteer_band" and token != 0)):
                return None
        else:
            return None
    elif "initiator" in sample or "generation" in sample or stream.startswith("u-"):
        return None
    if not -roam.REPLAY_AGE <= received - sent <= roam.REPLAY_AGE:
        return None
    return Event(endpoint, kind, client, boot, stream, seq, token, sent, received, mono, uncertainty,
                 typed["status"], typed["reason"], typed["delay"], target,
                 candidates.lower() if candidates else None, generation, initiator)


def initialize(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS btm_event (
            id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, content_hash TEXT NOT NULL,
            site TEXT NOT NULL, ess TEXT NOT NULL, ap TEXT NOT NULL, boot TEXT NOT NULL, bssid TEXT NOT NULL,
            iface TEXT NOT NULL, client TEXT NOT NULL, stream TEXT NOT NULL, seq INTEGER NOT NULL,
            token INTEGER NOT NULL, kind TEXT NOT NULL, sent_us INTEGER NOT NULL, received_us INTEGER NOT NULL,
            monotonic_us INTEGER NOT NULL, uncertainty_us INTEGER, status INTEGER, reason INTEGER, delay INTEGER,
            target_bssid TEXT, candidate_hex TEXT, generation TEXT, initiator TEXT,
            conflict INTEGER NOT NULL DEFAULT 0, gapped INTEGER NOT NULL DEFAULT 0,
            UNIQUE(ap, boot, stream, seq)
        );
        CREATE INDEX IF NOT EXISTS btm_event_station ON btm_event(client, site, ess, sent_us);
        CREATE INDEX IF NOT EXISTS btm_event_received ON btm_event(received_us);
        CREATE TABLE IF NOT EXISTS btm_dialog (
            id TEXT PRIMARY KEY, client TEXT NOT NULL, at_us INTEGER NOT NULL,
            payload TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS btm_dialog_station ON btm_dialog(client, at_us);
    """)


def store(conn, events):
    touched = set()
    for event in events:
        ep = event.endpoint
        if ep.trust != "mtls":
            continue
        stream = (ep.ap, event.boot, event.stream)
        values = (ep.site, ep.ess, ep.ap, event.boot, ep.bssid, ep.iface, event.client, event.stream, event.seq,
                  event.token, event.kind, event.sent_us, event.received_us, event.monotonic_us,
                  event.uncertainty_us, event.status, event.reason, event.delay, event.target,
                  event.candidate_hex, event.generation, event.initiator)
        digest = roam.fingerprint(*stream, event.seq)
        content = roam.fingerprint(*values[:12], *values[13:])
        existing = conn.execute("SELECT content_hash, client FROM btm_event WHERE digest = ?", (digest,)).fetchone()
        if existing:
            if existing["content_hash"] != content:
                conn.execute("UPDATE btm_event SET conflict = 1 WHERE digest = ?", (digest,))
                touched.add(existing["client"])
            continue
        if event.initiator in USTEER:
            # One request stream can never describe two different calls, even
            # when its second record arrives before the first.
            peer = conn.execute("""
                SELECT client, site, ess, iface, bssid, token, initiator, candidate_hex
                FROM btm_event WHERE ap = ? AND boot = ? AND stream = ? AND seq = ?
            """, (*stream, 3 - event.seq)).fetchone()
            inconsistent = peer is not None and tuple(peer) != (
                event.client, ep.site, ep.ess, ep.iface, ep.bssid, event.token, event.initiator, event.candidate_hex)
            if inconsistent:
                conn.execute("UPDATE btm_event SET conflict = 1 WHERE ap = ? AND boot = ? AND stream = ?", stream)
                touched.add(peer["client"])
        else:
            inconsistent = False
        older = conn.execute("""
            SELECT seq, monotonic_us FROM btm_event WHERE ap = ? AND boot = ? AND stream = ? AND seq < ?
            ORDER BY seq DESC LIMIT 1
        """, (*stream, event.seq)).fetchone()
        newer = conn.execute("""
            SELECT seq, monotonic_us, client FROM btm_event WHERE ap = ? AND boot = ? AND stream = ? AND seq > ?
            ORDER BY seq LIMIT 1
        """, (*stream, event.seq)).fetchone()
        conflict = (inconsistent or (older and older["monotonic_us"] > event.monotonic_us)
                    or (newer and newer["monotonic_us"] < event.monotonic_us))
        conn.execute("""
            INSERT INTO btm_event(digest, content_hash, site, ess, ap, boot, bssid, iface, client, stream, seq,
                token, kind, sent_us, received_us, monotonic_us, uncertainty_us, status, reason, delay,
                target_bssid, candidate_hex, generation, initiator, conflict, gapped)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (digest, content, *values, int(bool(conflict)), int(event.seq > (older["seq"] if older else 0) + 1)))
        if newer and newer["seq"] == event.seq + 1:
            conn.execute("UPDATE btm_event SET gapped = 0 WHERE ap = ? AND boot = ? AND stream = ? AND seq = ?",
                         (*stream, newer["seq"]))
            touched.add(newer["client"])
        touched.add(event.client)
    return touched


def trim(conn, now):
    removed = conn.execute("""
        DELETE FROM btm_event WHERE received_us < ? OR id <= (SELECT max(id) FROM btm_event) - ?
        RETURNING client
    """, (now - roam.HISTORY_AGE, EVENT_LIMIT)).fetchall()
    conn.execute("DELETE FROM btm_dialog WHERE at_us < ?", (now - roam.HISTORY_AGE,))
    return {row["client"] for row in removed}


def evict(conn):
    removed = conn.execute("DELETE FROM btm_dialog WHERE id IN (SELECT id FROM btm_dialog ORDER BY at_us LIMIT 256)")
    if removed.rowcount:
        return removed.rowcount
    return conn.execute("DELETE FROM btm_event WHERE id IN (SELECT id FROM btm_event ORDER BY id LIMIT 256)").rowcount


def request_key(row):
    return tuple(row[key] for key in ("site", "ap", "boot", "bssid", "client", "token"))


def response_key(row):
    # Narrow the join without changing the public IDs of retained dialogs.
    return (row["ess"], row["iface"], *request_key(row))


def evidence(row):
    return {key: row[key] for key in ("digest", "kind", "ap", "boot", "bssid", "stream", "seq", "sent_us",
                                     "received_us", "monotonic_us", "uncertainty_us")}


def neighbors(raw):
    """Decode a Neighbor Report element list. Preserve malformed bytes in source evidence."""
    data = bytes.fromhex(raw)
    result = []
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            return []
        element, length = data[pos:pos + 2]
        end = pos + 2 + length
        if element != 52 or length < 13 or end > len(data):
            return []
        bssid = roam.address(data[pos + 2:pos + 8].hex(":"))
        if not bssid:
            return []
        preference = None
        pos += 15
        while pos < end:
            if pos + 2 > end:
                return []
            subelement, size = data[pos:pos + 2]
            pos += 2
            if pos + size > end or (subelement == 3 and size != 1):
                return []
            if subelement == 3:
                preference = data[pos]
            pos += size
        result.append({"bssid": bssid, "preference": preference})
    return result


def same_boot_delta(start, event):
    return event["monotonic_us"] - start["monotonic_us"]


def window(start, event, first, last):
    """A cross-AP interval must fit wholly inside the requested event-time window."""
    if start["ap"] == event["ap"]:
        if start["boot"] != event["boot"]:
            return "other_boot", None, None
        delay = same_boot_delta(start, event)
        return ("inside" if first <= delay <= last else "outside"), delay, 0
    delay = event["sent_us"] - start["sent_us"]
    clocks = start["uncertainty_us"], event["uncertainty_us"]
    if None in clocks:
        return ("uncertain" if first <= delay <= last else "outside"), None, None
    error = sum(clocks)
    if delay + error < first or delay - error > last:
        return "outside", delay, error
    return ("inside" if first <= delay - error <= delay + error <= last else "uncertain"), delay, error


def capture_stream(start):
    """Automatic request IDs share a process and epoch with the BTM capture stream."""
    if start["initiator"] in USTEER:
        return "b-" + start["generation"].rsplit("-", 1)[0]
    return None


def request_dialog(rows):
    initial = next((row for row in rows if row["kind"] == "attempt"), None)
    if not initial:
        initial = rows[0]
    outcomes = [row for row in rows if row["kind"] != "attempt"]
    invalid = any(row["conflict"] for row in rows) or len({row["stream"] for row in rows}) > 1
    invalid |= any(row["initiator"] != initial["initiator"] for row in rows)
    if initial["initiator"] in USTEER:
        invalid |= any(row["candidate_hex"] != initial["candidate_hex"] for row in rows)
    invalid |= len(outcomes) > 1 or sum(row["kind"] == "attempt" for row in rows) > 1
    outcome = outcomes[0] if len(outcomes) == 1 else None
    if outcome is not None:
        both_targets = initial["target_bssid"] and outcome["target_bssid"]
        invalid |= bool(both_targets and initial["target_bssid"] != outcome["target_bssid"]
                        or same_boot_delta(initial, outcome) < 0)
    candidates = neighbors(initial["candidate_hex"]) if initial["candidate_hex"] else []
    if initial["target_bssid"] and not any(item["bssid"] == initial["target_bssid"] for item in candidates):
        candidates.insert(0, {"bssid": initial["target_bssid"], "preference": None})
    state = "conflict" if invalid else outcome["kind"] if outcome else "attempt"
    attempted = initial["kind"] == "attempt"
    dialog = {
        "id": roam.fingerprint(*request_key(initial), initial["generation"]), "at_us": initial["sent_us"],
        "site": initial["site"], "ess": initial["ess"], "source_bssid": initial["bssid"],
        "ap": initial["ap"], "boot": initial["boot"], "token": initial["token"], "initiator": initial["initiator"],
        "generation": initial["generation"], "send": state, "attempt_observed": attempted,
        "candidates": candidates, "reported_target": None, "authorized_target": None,
        "response_status": None, "response": "unknown", "movement": "unknown", "candidate_hit": None,
        "reported_target_match": None, "quality": "conflict" if invalid else "incomplete",
        "coverage": "partial", "response_window": "unverified", "response_us": None,
        "movement_us": None, "movement_uncertainty_us": None, "movement_clock": None,
        "sources": [evidence(row) | {"target_bssid": row["target_bssid"], "status": row["status"],
                                    "candidate_hex": row["candidate_hex"]} for row in rows],
        "close_us": max(initial["sent_us"], initial["received_us"]) + MOVEMENT + GRACE,
        "response_close_us": max(initial["sent_us"], initial["received_us"]) + RESPONSE + GRACE,
    }
    if not invalid and initial["initiator"] in USTEER and not initial["token"]:
        dialog["quality"] = "rpc_token_zero"
    return initial, dialog


def independent(row, response):
    result = evidence(row) | {"status": row["status"], "reason": row["reason"], "delay": row["delay"],
                              "target_bssid": row["target_bssid"], "candidate_hex": row["candidate_hex"]}
    return {
        "id": row["digest"], "at_us": row["sent_us"], "site": row["site"], "ess": row["ess"], "ap": row["ap"],
        "source_bssid": row["bssid"], "boot": row["boot"], "token": row["token"], "initiator": "unknown",
        "generation": None, "send": "unknown", "attempt_observed": False,
        "reported_target": row["target_bssid"], "authorized_target": None,
        "response_status": row["status"], "response": response, "movement": "unknown", "candidates": [],
        "candidate_hit": None, "reported_target_match": None, "quality": response, "coverage": "partial",
        "response_window": "unverified", "response_us": None, "movement_us": None,
        "movement_uncertainty_us": None, "movement_clock": None, "response_close_us": None,
        "sources": [result], "close_us": max(row["sent_us"], row["received_us"]) + MOVEMENT + GRACE,
    }



def bracket_response_window(start, observations):
    """Look for continuous captured evidence around the window. Coverage remains partial."""
    candidates = defaultdict(list)
    stream = capture_stream(start)
    for row in observations:
        if stream and stream != row["stream"]:
            continue
        if all(start[key] == row[key] for key in ("site", "ess", "ap", "boot", "bssid", "iface", "client")):
            candidates[row["stream"]].append(row)
    for rows in candidates.values():
        first = None
        for row in sorted(rows, key=lambda event: event["seq"]):
            delay = same_boot_delta(start, row)
            if delay <= 0:
                first = None if row["conflict"] else row
            elif row["gapped"] or row["conflict"]:
                first = None
            elif first is not None and delay >= RESPONSE:
                return first, row
    return ()

def query_evidence(start, queries, until):
    relevant = [row for row in queries if -QUERY_WINDOW <= same_boot_delta(start, row) <= until]
    # One preceding Query in the same capture epoch is expected on this RPC
    # path. A second Query, a later Query or damaged evidence remains ambiguous.
    if start["initiator"] == "usteer_query" and len(relevant) == 1:
        row = relevant[0]
        if (row["stream"] == capture_stream(start) and not row["conflict"]
                and not row["gapped"] and same_boot_delta(start, row) <= 0):
            return row, False
    return None, bool(relevant)


def link_responses(requests, observations):
    dialogs = []
    matches = defaultdict(list)
    by_token = defaultdict(list)
    unverified_tokens = defaultdict(list)
    for start, dialog in requests:
        key = response_key(start)
        by_token[key].append((start, dialog))
        if start["initiator"] in USTEER and not start["token"] and dialog["attempt_observed"]:
            unverified_tokens[key[:-1]].append(start)

    # A zero RPC token could be replaced on air. It can therefore also
    # compete with another request whose observed token is nonzero.
    for start, dialog in requests:
        if start["token"] and dialog["quality"] != "conflict" and any(
                abs(same_boot_delta(start, other)) <= RESPONSE
                for other in unverified_tokens[response_key(start)[:-1]]):
            dialog["quality"] = "unverified_competitor"

    for same_token in by_token.values():
        for index, (start, dialog) in enumerate(same_token):
            if any(abs(same_boot_delta(start, other)) < TOKEN_HOLD
                   for other, _ in same_token[:index] + same_token[index + 1:]):
                if dialog["quality"] not in {"conflict", "rpc_token_zero"}:
                    dialog["quality"] = "token_collision"

    queries = defaultdict(list)
    for row in observations:
        if row["kind"] == "query":
            queries[response_key(row)].append(row)
    preceding = {dialog["id"]: query_evidence(start, queries[response_key(start)], 0)[0]
                 for start, dialog in requests}
    for row in observations:
        key = response_key(row)
        related = by_token[key]
        if row["kind"] == "query":
            dialogs.append(independent(row, "query"))
            for start, dialog in related:
                if -QUERY_WINDOW <= same_boot_delta(start, row) <= 0:
                    trigger = preceding[dialog["id"]]
                    dialog["sources"].append(evidence(row) | {"possible_competitor": trigger is None,
                                                               "consistent_query": trigger is row, "reason": row["reason"]})
            continue
        possible = [(start, dialog) for start, dialog in related if dialog["attempt_observed"]
                    and dialog["send"] != "failed" and 0 <= same_boot_delta(start, row) <= RESPONSE]
        if not possible:
            dialogs.append(independent(row, "orphan_response"))
            continue
        start, dialog = possible[0]
        _, competing_query = query_evidence(start, queries[key], same_boot_delta(start, row))
        epoch = capture_stream(start)
        zero_competes = any(0 <= same_boot_delta(other, row) <= RESPONSE
                            for other in unverified_tokens[key[:-1]])
        if (len(possible) != 1 or row["conflict"] or competing_query or zero_competes
                or (epoch and epoch != row["stream"])
                or dialog["quality"] in {"token_collision", "conflict", "rpc_token_zero"}):
            dialogs.append(independent(row, "ambiguous_response"))
            for _, affected in possible:
                if affected["quality"] not in {"conflict", "rpc_token_zero"}:
                    affected["quality"] = "ambiguous_response"
            continue
        matches[dialog["id"]].append(row)

    for start, dialog in requests:
        rows = matches[dialog["id"]]
        if len(rows) > 1 or rows and dialog["quality"] == "ambiguous_response":
            dialog["quality"] = "ambiguous_response"
            dialogs.extend(independent(row, "ambiguous_response") for row in rows)
        elif rows:
            row = rows[0]
            status = row["status"]
            response = "accepted" if status == 0 else "rejected" if status in range(1, 9) else "unknown_status"
            dialog.update(response=response, response_status=status,
                          quality="unique_observed_gapped" if row["gapped"] else "unique_observed",
                          reported_target=row["target_bssid"], response_us=same_boot_delta(start, row))
            dialog["sources"].append(evidence(row) | {"status": status, "delay": row["delay"],
                                                       "candidate_hex": row["candidate_hex"]})
        elif dialog["send"] == "failed":
            dialog["response"] = "not_expected"
        elif (dialog["send"] == "accepted" and dialog["attempt_observed"] and dialog["quality"] == "incomplete"
              and (bracket := bracket_response_window(start, observations))):
            dialog["response_window"] = "sequenced"
            dialog["sources"].extend(evidence(row) | {"window_bound": True} for row in bracket)
        dialogs.append(dialog)
    return dialogs


def link_authorizations(requests, associations):
    scopes = defaultdict(list)
    for start, dialog in requests:
        if dialog["attempt_observed"] and dialog["send"] in {"attempt", "accepted"}:
            scopes[start["site"], start["ess"]].append((start, dialog))
    movements, source_seen = defaultdict(list), defaultdict(list)
    ambiguous = set()
    for row in associations:
        possible = []
        for start, dialog in scopes[row["site"], row["ess"]]:
            if row["bssid"] == start["bssid"]:
                certainty, delay, _ = window(start, row, MOVEMENT, MOVEMENT + GRACE)
                if certainty == "inside":
                    source_seen[dialog["id"]].append((delay, row))
                continue
            certainty, delay, error = window(start, row, 0, MOVEMENT)
            if certainty in ("inside", "uncertain"):
                possible.append((dialog, row, delay, error, certainty))
        competitors = sum(dialog["response"] != "rejected" for dialog, *_ in possible) > 1
        for dialog, row, delay, error, certainty in possible:
            if certainty == "uncertain" or competitors and dialog["response"] != "rejected":
                ambiguous.add(dialog["id"])
            else:
                movements[dialog["id"]].append((delay, error, row))

    for start, dialog in requests:
        key = dialog["id"]
        candidates = sorted(movements[key], key=lambda item: (item[0], item[2]["digest"]))
        if candidates:
            delay, error, row = candidates[0]
            ambiguous_target = any(other["bssid"] != row["bssid"] and later - later_error <= delay + error
                                   for later, later_error, other in candidates[1:])
            if ambiguous_target:
                ambiguous.add(key)
            if key not in ambiguous:
                target = row["bssid"]
                rejected = dialog["response"] == "rejected"
                dialog.update(movement="independent" if rejected else "moved", authorized_target=target,
                              movement_us=delay, movement_uncertainty_us=error,
                              movement_clock="monotonic" if start["ap"] == row["ap"] else "wall_clock")
                if not rejected:
                    if dialog["candidates"]:
                        dialog["candidate_hit"] = any(item["bssid"] == target for item in dialog["candidates"])
                    if dialog["reported_target"]:
                        dialog["reported_target_match"] = dialog["reported_target"] == target
                dialog["sources"].append(evidence(row) | {"trust": row["trust"], "authorized": True})
        if key in ambiguous:
            dialog["movement"] = "ambiguous"
        elif not candidates and source_seen[key]:
            _, row = min(source_seen[key], key=lambda item: (item[0], item[1]["digest"]))
            dialog.update(movement="source_observed", authorized_target=row["bssid"])
            dialog["sources"].append(evidence(row) | {"trust": row["trust"], "authorized": True})


def project(conn, client):
    rows = conn.execute("""
        SELECT * FROM btm_event WHERE client = ? ORDER BY sent_us DESC, id DESC LIMIT ?
    """, (client, STATION_LIMIT)).fetchall()
    if not rows:
        return []
    requests, observations = defaultdict(list), []
    for row in reversed(rows):
        if row["kind"] in REQUEST_KINDS:
            requests[(*request_key(row), row["generation"])].append(row)
        else:
            observations.append(row)
    dialogs_by_request = [request_dialog(group) for group in requests.values()]
    dialogs = link_responses(dialogs_by_request, observations)
    for site, ess in {(start["site"], start["ess"]) for start, _ in dialogs_by_request}:
        anchors = [start["sent_us"] for start, _ in dialogs_by_request if (start["site"], start["ess"]) == (site, ess)]
        # Same-boot clock steps may move wall time across this margin. Those observations
        # can remain usable within the same boot while received close to their source.
        rows = conn.execute("""
            SELECT event.* FROM roam_event AS event
            LEFT JOIN roam_stream AS stream USING (ap, boot, stream)
            WHERE site = ? AND client = ? AND ess = ? AND sent_us BETWEEN ? AND ?
                AND source = 'ap-event' AND trust = 'mtls' AND kind = 'associated' AND authorized = 1
                AND eligible = 1 AND mlo = 0 AND coverage != 'conflict' AND coalesce(stream.conflicts, 0) = 0
            ORDER BY sent_us DESC, id DESC LIMIT ?
        """, (site, client, ess, min(anchors) - roam.REPLAY_AGE,
              max(anchors) + TOKEN_HOLD + roam.REPLAY_AGE, STATION_LIMIT + 1)).fetchall()
        group = [(start, dialog) for start, dialog in dialogs_by_request
                 if (start["site"], start["ess"]) == (site, ess)]
        if len(rows) <= STATION_LIMIT:
            link_authorizations(group, rows)
        else:
            for _, dialog in group:
                dialog["movement"] = "incomplete_history"
    return dialogs


def refresh(conn, clients):
    for client in clients:
        dialogs = project(conn, client)
        existing = {row["id"] for row in conn.execute("SELECT id FROM btm_dialog WHERE client = ?", (client,))}
        conn.executemany("DELETE FROM btm_dialog WHERE id = ?", ((key,) for key in existing - {d["id"] for d in dialogs}))
        conn.executemany("""
            INSERT INTO btm_dialog (id, client, at_us, payload) VALUES (?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, at_us = excluded.at_us, revision = revision + 1
            WHERE payload != excluded.payload
        """, ((d["id"], client, d["at_us"], json.dumps(d, separators=(",", ":"), sort_keys=True)) for d in dialogs))


def relevant_clients(conn, events):
    touched = set()
    for event in events:
        ep = event.endpoint
        if not (event.client and event.kind == "associated" and event.authorized is True and ep.trust == "mtls"):
            continue
        if conn.execute("""
            SELECT 1 FROM btm_event WHERE client = ? AND site = ? AND ess = ?
                AND kind = 'attempt' AND sent_us BETWEEN ? AND ? LIMIT 1
        """, (event.client, ep.site, ep.ess, event.sent_us - TOKEN_HOLD - roam.REPLAY_AGE,
              event.sent_us + roam.REPLAY_AGE)).fetchone():
            touched.add(event.client)
    return touched


def read(conn, client, now, initiator=None):
    if not roam.address(client) or initiator is not None and initiator not in INITIATORS:
        raise ValueError("Invalid station or initiator")
    all_dialogs = []
    for row in conn.execute("""
        SELECT payload, revision FROM btm_dialog WHERE client = ? AND at_us >= ? ORDER BY at_us DESC, id
    """, (roam.address(client), now - roam.HISTORY_AGE)):
        dialog = json.loads(row["payload"])
        if initiator is not None and dialog["initiator"] != initiator:
            continue
        close = dialog.pop("close_us")
        response_close = dialog.pop("response_close_us")
        dialog["pending"] = now < close and dialog["attempt_observed"]
        if dialog["response_window"] == "sequenced" and now >= response_close:
            dialog["response"] = "no_response_observed"
        dialog["revision"] = row["revision"]
        all_dialogs.append(dialog)
    counts = Counter(dialog["response"] for dialog in all_dialogs)
    complete = [d for d in all_dialogs if d["send"] == "accepted" and not d["pending"]]
    known = counts["accepted"] + counts["rejected"]
    targets = [d["candidate_hit"] for d in all_dialogs if d["response"] == "accepted"
               and d["candidate_hit"] is not None]
    recognized = {"accepted", "rejected", "unknown_status"}
    return {
        "dialogs": all_dialogs[:DISPLAY_LIMIT], "dialog_count": len(all_dialogs), "display_limit": DISPLAY_LIMIT,
        "metrics": {
            "response": {"observed": sum(d["response"] in recognized for d in complete), "total": len(complete),
                         "unknown": sum(d["response"] not in recognized for d in complete)},
            "acceptance": {"accepted": counts["accepted"], "total": known, "unknown": counts["unknown_status"]},
            "target": {"hits": sum(targets), "total": len(targets), "unknown": counts["accepted"] - len(targets)},
            "orphan_responses": counts["orphan_response"], "ambiguous_responses": counts["ambiguous_response"],
        },
    }
