"""Conservative analysis and bounded local storage for WLAN probe reports."""
from contextlib import closing
import json
import math
from pathlib import Path
import re
import sqlite3
import time

from wlan_probe import (MAX_CALIBRATION_AGE, MS, PROFILES, ROLES, SECOND, STOP_REASONS,
                        cadence, checked_int, session_id)

MAX_RUNS = 24
MAX_AGE = 7 * 86400
MAX_INTEGER = 2**63 - 1
MAX_SPANS = 32
COVERAGE_BASIS = "observed-sends-v1"


def validate_calibration(calibration, boot):
    if (not isinstance(calibration, dict) or set(calibration) !=
            {"boot", "mono_ns", "offset_ns", "uncertainty_ns", "drift_ppb", "method"}
            or calibration["boot"] != boot
            or calibration["method"] not in ("external-clock-bound", "four-timestamp-bound")):
        raise ValueError("Calibration needs an explicit same-boot external error bound")
    checked_int(calibration["mono_ns"], 0, MAX_INTEGER)
    checked_int(calibration["offset_ns"], -86400 * SECOND, 86400 * SECOND)
    checked_int(calibration["uncertainty_ns"], 1, SECOND)
    checked_int(calibration["drift_ppb"], 1, 1_000_000)
    return calibration


def validate(report):
    expected = {"version", "session", "role", "profile", "duration", "start_ns", "ended_ns", "marker_ns",
                "boot", "capture", "anchors", "calibration", "useful_ms", "lost_ms", "stop",
                "duplicates", "reordered", "samples"}
    version = report.get("version") if isinstance(report, dict) else None
    if version == 2:
        expected.add("binding_checks")
    if (not isinstance(report, dict) or set(report) != expected or type(version) is not int
            or version not in (1, 2) or report["role"] not in ROLES or report["profile"] not in PROFILES
            or report["stop"] not in STOP_REASONS or report["capture"] != "linux-boottime-userspace"
            or not isinstance(report["boot"], str) or not re.fullmatch(r"[a-f0-9-]{36}", report["boot"])):
        raise ValueError("Invalid measurement report")
    session_id(report["session"])
    step = cadence(report["profile"], report["role"])
    maximum = PROFILES[report["profile"]][1]
    duration = checked_int(report["duration"], 1, maximum) * SECOND
    start = checked_int(report["start_ns"], -60 * SECOND, MAX_INTEGER - duration)
    end = checked_int(report["ended_ns"], max(0, start - 60 * SECOND), start + duration)
    if report["marker_ns"] is not None:
        checked_int(report["marker_ns"], max(0, start), end)
    useful = checked_int(report["useful_ms"], 1, 1000)
    loss = checked_int(report["lost_ms"], useful, 5000) * MS
    checked_int(report["duplicates"], 0, MAX_INTEGER)
    checked_int(report["reordered"], 0, 6000)
    anchors = report["anchors"]
    if not isinstance(anchors, list) or not 1 <= len(anchors) <= maximum + 65:
        raise ValueError("Invalid clock anchors")
    prior_mono, prior_epoch = -1, 0
    for anchor in anchors:
        if not isinstance(anchor, dict) or set(anchor) != {"mono_ns", "utc_ns", "epoch", "pairing_ns"}:
            raise ValueError("Invalid clock anchor")
        checked_int(anchor["mono_ns"], prior_mono + 1, MAX_INTEGER)
        checked_int(anchor["utc_ns"], 0, MAX_INTEGER)
        checked_int(anchor["pairing_ns"], 1, SECOND)
        checked_int(anchor["epoch"], prior_epoch, prior_epoch + 1)
        prior_mono, prior_epoch = anchor["mono_ns"], anchor["epoch"]
    if report["calibration"] is not None:
        validate_calibration(report["calibration"], report["boot"])
    if version == 2:
        checks = report["binding_checks"]
        if not isinstance(checks, dict) or set(checks) != {"count", "total_ns", "max_ns"}:
            raise ValueError("Invalid binding check statistics")
        count = checked_int(checks["count"], 0, MAX_INTEGER)
        total = checked_int(checks["total_ns"], 0, MAX_INTEGER)
        maximum = checked_int(checks["max_ns"], 0, total)
        if total > count * maximum:
            raise ValueError("Inconsistent binding check statistics")
    rows = report["samples"]
    if not isinstance(rows, list) or len(rows) > duration // step:
        raise ValueError("Invalid measurement sample count")
    prior_sent = None
    recent = []
    limit = SECOND // step
    gap = step if version == 1 else step // 2
    for sequence, row in enumerate(rows):
        if not isinstance(row, list) or len(row) != 3:
            raise ValueError("Invalid measurement sample")
        due, sent, received = row
        checked_int(due, start + sequence * step, start + sequence * step)
        checked_int(due, 0, min(end, start + duration - loss - 1))
        if sent is not None:
            earliest = max(due, (prior_sent + gap) if prior_sent is not None else due)
            if version == 2 and len(recent) >= limit:
                earliest = max(earliest, recent[-limit] + SECOND)
            latest = min(end, due + step - 1)
            if version == 2:
                latest = min(latest, start + duration - loss - 1)
            checked_int(sent, earliest, latest)
            if version == 2:
                recent.append(sent)
            prior_sent = sent
        if received is not None:
            if sent is None:
                raise ValueError("Received a reply to an unsent sample")
            checked_int(received, sent, end)
    return report


def clock_state(report, ns, nearest):
    """Check the supplied rate bound against observed UTC minus BOOTTIME changes."""
    anchors, calibration = report["anchors"], report["calibration"]
    if any(anchor["epoch"] for anchor in anchors) or report["stop"] == "suspend":
        return "clock_step"
    if not calibration:
        return "uncalibrated"
    if abs(ns - calibration["mono_ns"]) > MAX_CALIBRATION_AGE:
        return "expired"
    if abs(nearest["mono_ns"] - ns) > SECOND or calibration["mono_ns"] > anchors[-1]["mono_ns"]:
        return "anchor_gap"
    # Propagate the feasible range through *all* anchors. Adjacent pairs alone
    # can each look consistent while admitting no common trajectory.
    low = high = None
    for anchor in anchors:
        offset = anchor["utc_ns"] - anchor["mono_ns"]
        a, b = offset - anchor["pairing_ns"], offset + anchor["pairing_ns"]
        if low is not None:
            drift = ((anchor["mono_ns"] - previous) * calibration["drift_ppb"] + SECOND - 1) // SECOND
            a, b = max(a, low - drift), min(b, high + drift)
            if a > b:
                return "inconsistent"
        low, high, previous = a, b, anchor["mono_ns"]
    return "bounded"


def at(report, ns):
    """Project a monotonic timestamp only with an operator-provided error bound."""
    nearest = min(report["anchors"], key=lambda anchor: abs(anchor["mono_ns"] - ns))
    calibration = report["calibration"]
    result = {"observed_utc_ns": nearest["utc_ns"] + ns - nearest["mono_ns"], "epoch": nearest["epoch"],
              "mono_ns": str(ns), "clock_state": clock_state(report, ns, nearest), "utc_interval_ns": None}
    if result["clock_state"] != "bounded":
        return result
    age = abs(ns - calibration["mono_ns"])
    anchor_age = abs(nearest["mono_ns"] - ns)
    uncertainty = calibration["uncertainty_ns"] + nearest["pairing_ns"] + (
        (age + anchor_age) * calibration["drift_ppb"] + SECOND - 1) // SECOND
    estimate = result["observed_utc_ns"] - calibration["offset_ns"]
    result["utc_interval_ns"] = [estimate - uncertainty, estimate + uncertainty]
    return result


def utc_delta(first, second):
    if first is None or second is None:
        return None
    return [second[0] - first[1], second[1] - first[0]]


def reference_window(report):
    """Conservative UTC bounds of a fully sampled wired run, independent of its own marker."""
    if report["role"] != "reference" or report["stop"] != "deadline":
        return None
    rows = report["samples"]
    start = report["start_ns"]
    send_end = start + report["duration"] * SECOND - report["lost_ms"] * MS
    # validate() checks each slot in order. A truncated prefix can still pass that check.
    expected = range(start, send_end, cadence(report["profile"], "reference"))
    if not rows or len(rows) != len(expected):
        return None
    if any(sent is None or sent >= send_end or received is None for _, sent, received in rows):
        return None
    first = at(report, rows[0][1])["utc_interval_ns"]
    last = at(report, rows[-1][1])["utc_interval_ns"]
    if not first or not last or first[1] > last[0]:
        return None
    return [first[1], last[0]]


def episode_covered(report):
    """Require consecutive resolved slots between actual sends bracketing the local marker."""
    marker = report["marker_ns"]
    end = report["ended_ns"]
    if marker is None or end < marker + 15 * SECOND:
        return False
    first, last = marker - 10 * SECOND, marker + 15 * SECOND
    loss = report["lost_ms"] * MS
    started = False
    for _, sent, received in report["samples"]:
        if sent is None or (received is None and end - sent < loss):
            started = False
        elif sent <= first:
            started = True
        elif sent >= last:
            return started
    return False


def episode(report):
    """Summarize missed useful deadlines within the marker window of a validated report."""
    result = {"state": "no_marker", "bursts": 0, "unbracketed": 0, "example": None}
    marker = report["marker_ns"]
    if marker is None:
        return result

    complete = episode_covered(report)
    lower, upper = marker - 10 * SECOND, marker + 15 * SECOND
    useful, loss = report["useful_ms"] * MS, report["lost_ms"] * MS
    end = report["ended_ns"]
    before = first_miss = last_miss = None
    lost = late = 0
    best = None
    # A final boundary closes any burst that reaches the end of the report.
    for _, sent, received in (*report["samples"], (None, None, None)):
        outcome = None
        if sent is not None and lower <= sent <= upper:
            if received is None:
                if end - sent >= loss:
                    outcome = "lost"
            else:
                delay = received - sent
                if delay <= useful:
                    outcome = "usable"
                elif delay <= loss:
                    outcome = "late"
                else:
                    outcome = "lost"
        if outcome in ("lost", "late"):
            if first_miss is None:
                first_miss = sent
            last_miss = sent
            lost += outcome == "lost"
            late += outcome == "late"
            continue

        if first_miss is not None:
            result["bursts"] += 1
            if before is None or outcome != "usable":
                result["unbracketed"] += 1
            elif complete:
                span = last_miss - first_miss
                distance = max(first_miss - marker, marker - last_miss, 0)
                rank = (lost + late, span, -distance)
                if best is None or rank > best:
                    best = rank
                    result["example"] = {"first_ms": (first_miss - marker) / MS,
                                         "last_ms": (last_miss - marker) / MS, "span_ms": span / MS,
                                         "gap_ms": (sent - before) / MS, "missed": lost + late,
                                         "lost": lost, "late": late, "before_ns": before, "after_ns": sent}
            first_miss = None
            lost = late = 0
        before = sent if outcome == "usable" else None

    if not complete:
        result["state"] = "incomplete"
    else:
        result["state"] = "observed" if result["bursts"] else "clear"
    return result


def analysis(report):
    useful, lost = (report[key] * MS for key in ("useful_ms", "lost_ms"))
    end = report["ended_ns"]
    marker = report["marker_ns"]
    rows = report["samples"]
    rtt = []
    failures, late, lost_count, censored, sent_late, skipped = 0, 0, 0, 0, 0, 0
    first_failure = previous_success = None
    failure_streak = max_failure_streak = 0
    longest_success_gap, longest_failure_span = None, 0
    spans = []
    for due, sent, received in rows:
        if sent is None:
            skipped += 1
            previous_success = None
            first_failure = None
            failure_streak = 0
            continue
        sent_late += sent > due
        delay = received - sent if received is not None else None
        if delay is not None and delay <= lost:
            rtt.append(delay)
        if delay is None or delay > lost:
            if end - sent >= lost:
                lost_count += 1
            else:
                censored += 1
        elif delay > useful:
            late += 1
        if delay is not None and delay <= useful:
            if previous_success is not None:
                longest_success_gap = max(longest_success_gap or 0, sent - previous_success)
            previous_success = sent
            first_failure = None
            failure_streak = 0
        elif end - sent >= useful:
            failures += 1
            if first_failure is None:
                first_failure = sent
                if len(spans) < MAX_SPANS:
                    spans.append([sent, sent])
            if spans and spans[-1][0] == first_failure:
                spans[-1][1] = sent
            failure_streak += 1
            max_failure_streak = max(max_failure_streak, failure_streak)
            longest_failure_span = max(longest_failure_span, sent - first_failure)
    rtt.sort()
    start_stamp = at(report, report["start_ns"])
    marker_stamp = at(report, marker) if marker is not None else None
    anchor = marker_stamp or start_stamp
    interval = anchor["utc_interval_ns"]
    quality = {"state": anchor["clock_state"],
               "bound_ms": (interval[1] - interval[0]) / (2 * MS) if interval else None}
    detail = episode(report) if report["role"] == "wlan" else None
    if detail and detail["example"]:
        example = detail["example"]
        for side in ("before", "after"):
            example[side + "_utc_ns"] = at(report, example.pop(side + "_ns"))["utc_interval_ns"]
    measured = len(rows) - skipped
    return {**({"binding_checks": report["binding_checks"]} if report["version"] == 2 else {}),
            "role": report["role"], "profile": report["profile"], "duration_s": report["duration"],
            "stop": report["stop"], "boot": report["boot"], "capture": report["capture"],
            "clock_epochs": len({anchor["epoch"] for anchor in report["anchors"]}),
            "start": start_stamp, "end": at(report, end),
            "marker": marker_stamp, "clock_quality": quality, "episode": detail,
            "marker_offset_ms": (marker - report["start_ns"]) // MS if marker is not None else None,
            "coverage_complete": episode_covered(report), "coverage_basis": COVERAGE_BASIS,
            "reference_window_utc_ns": reference_window(report),
            "useful_ms": report["useful_ms"], "lost_ms": report["lost_ms"],
            "scheduled": len(rows), "sent": measured, "sent_late": sent_late,
            "skipped": skipped, "censored": censored, "late": late, "lost": lost_count,
            "loss_ratio": lost_count / (measured - censored) if measured > censored else None,
            "missed_useful": failures, "failure_streak": max_failure_streak, "duplicates": report["duplicates"], "reordered": report["reordered"],
            "rtt_ms": {f"p{p}": rtt[math.ceil(len(rtt) * p / 100) - 1] / MS if rtt else None
                       for p in (50, 95, 99)},
            "success_gap_ms": longest_success_gap / MS if longest_success_gap is not None else None,
            "failure_span_ms": longest_failure_span / MS if failures else None,
            "failure_spans_ms": [[(a - report["start_ns"]) / MS, (b - report["start_ns"]) / MS] for a, b in spans]}


def reference_status(wlan, reference):
    if reference is None:
        return "missing"
    if reference["missed_useful"] or reference["lost"]:
        return "disturbed"
    if wlan is None or wlan["profile"] != reference["profile"] or wlan["useful_ms"] != reference["useful_ms"]:
        return "unaligned"
    wlan_start, wlan_end = wlan["start"]["utc_interval_ns"], wlan["end"]["utc_interval_ns"]
    lan_start, lan_end = reference["start"]["utc_interval_ns"], reference["end"]["utc_interval_ns"]
    if (not wlan_start or not wlan_end or not lan_start or not lan_end or
            wlan["clock_epochs"] > 1 or reference["clock_epochs"] > 1):
        return "unaligned"
    marker = wlan["marker"]["utc_interval_ns"] if wlan["marker"] else None
    # Older summaries have no evidence of the actual first and last sends.
    window = reference.get("reference_window_utc_ns")
    if (not marker or not window or reference["skipped"] or reference["censored"] or reference["stop"] != "deadline"
            or max(lan_start[1], window[0]) > marker[0] - 10 * SECOND
            or min(lan_end[0] - reference["lost_ms"] * MS, window[1]) < marker[1] + 15 * SECOND):
        return "incomplete"
    return "available"


def storage_path(monitor_db):
    return Path(monitor_db).with_name("wlan-measurements.sqlite3")


def store(path, report, station=None, now=None):
    if station is not None and (not isinstance(station, str)
                                or not re.fullmatch(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}", station)):
        raise ValueError("Use a lowercase station MAC")
    summary = analysis(validate(report))
    imported = int(time.time()) if now is None else now
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("PRAGMA max_page_count = 512")
        db.execute("""CREATE TABLE IF NOT EXISTS measurement (
            session TEXT NOT NULL, role TEXT NOT NULL, imported INTEGER NOT NULL,
            station TEXT, summary TEXT NOT NULL, PRIMARY KEY(session, role)
        ) WITHOUT ROWID""")
        db.execute("DELETE FROM measurement WHERE imported < ?", (imported - MAX_AGE,))
        db.execute("INSERT OR IGNORE INTO measurement VALUES (?, ?, ?, ?, ?)",
                   (report["session"], report["role"], imported, station, json.dumps(summary)))
        db.execute("""DELETE FROM measurement WHERE session NOT IN
                      (SELECT session FROM measurement GROUP BY session ORDER BY max(imported) DESC, session DESC LIMIT ?)""",
                   (MAX_RUNS,))


def read(path, now=None):
    if not path.is_file():
        return []
    cutoff = (int(time.time()) if now is None else now) - MAX_AGE
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            rows = db.execute("""SELECT session, role, imported, station, summary FROM measurement
                                 WHERE imported >= ? ORDER BY imported DESC, session DESC LIMIT ?""",
                              (cutoff, MAX_RUNS * len(ROLES))).fetchall()
    except sqlite3.OperationalError as error:
        if error.sqlite_errorname == "SQLITE_ERROR" and str(error) == "no such table: measurement":
            return []
        raise
    sessions = {}
    for session, role, imported, station, summary in rows:
        run = sessions.setdefault(session, {"session": session, "imported": imported, "wlan": None, "reference": None})
        run[role] = json.loads(summary)
        if run[role].get("coverage_basis") != COVERAGE_BASIS:
            # Earlier versions credited the entire last interval after an early stop.
            run[role]["coverage_complete"] = False
        if role == "wlan":
            run["station"] = station
    for run in sessions.values():
        run["reference_status"] = reference_status(run["wlan"], run["reference"])
    return list(sessions.values())


def track_window(wlan):
    """Select by monitor receipt time. Only the client has a possible UTC bound."""
    anchor = "marker" if wlan["marker"] is not None else "start"
    stamp = wlan[anchor]
    interval = stamp.get("utc_interval_ns")
    if interval is None:
        lower = upper = stamp["observed_utc_ns"]
    else:
        lower, upper = interval
    return {"anchor": anchor, "client_calibrated": interval is not None, "monitor_clock": "unverified",
            "start_utc_ns": lower - 60 * SECOND, "end_utc_ns": upper + 60 * SECOND}


def align_event(event, wlan, sent_us, uncertainty_us):
    """Compare source clocks directly. The monitor's receipt clock only selects rows."""
    if not wlan or not wlan.get("marker") or wlan["marker"].get("clock_state") != "bounded":
        return
    marker = wlan["marker"]["utc_interval_ns"]
    if not marker or type(uncertainty_us) is not int or not 0 < uncertainty_us <= 86400 * 1_000_000:
        return
    stamp = [(sent_us - uncertainty_us) * 1000, (sent_us + uncertainty_us) * 1000]
    event["utc_interval_ns"] = stamp
    low, high = utc_delta(marker, stamp)
    # Compute signed differences before JSON serialization and round outwards.
    event["marker_delta_us"] = [low // 1000, -(-high // 1000)]
    example = (wlan.get("episode") or {}).get("example")
    if not example:
        return
    before, after = example.get("before_utc_ns"), example.get("after_utc_ns")
    if not before or not after:
        return
    relation = "uncertain"
    if stamp[1] < before[0]:
        relation = "before"
    elif stamp[0] > after[1]:
        relation = "after"
    elif before[1] < stamp[0] and stamp[1] < after[0]:
        relation = "inside"
    event["probe_relation"] = relation


def tracks(conn, station, window, wlan=None):
    """Select by receipt time, then compare independently bounded source clocks."""
    if station is None:
        return {}
    start, end = window["start_utc_ns"], window["end_utc_ns"]
    # BETWEEN is inclusive. Round inward to representable whole microseconds.
    start_us, end_us = -(-start // 1000), end // 1000
    result = {}
    result["usteer"] = [
        {"ap": row[0], "site": row[3] or None, "ess": None,
         "received_utc_ms": round(row[1] * 1000), "capture": "syslog", "event": row[2],
         "ap_clock_quality": {"state": "context_only", "bound_us": None}}
        for row in conn.execute("""SELECT ap, received, substr(message, 1, 200), usteer_site FROM logs
                                  WHERE service = 'usteer' AND mac = ? AND received BETWEEN ? AND ?
                                  ORDER BY received LIMIT 12""", (station, start / SECOND, end / SECOND))
    ]
    # Only the structured, authenticated event paths can supply a source bound.
    for lane, table, condition, authenticated_source, trusted in (
            ("btm", "btm_event", "1", "1", "conflict = 0 AND gapped = 0"),
            ("authorization", "roam_event", "kind = 'associated' AND authorized = 1",
             "source = 'ap-event' AND trust = 'mtls'",
             """eligible = 1 AND coverage = 'sequenced'
                AND mlo = 0 AND EXISTS (SELECT 1 FROM roam_stream s WHERE s.ap = roam_event.ap
                    AND s.boot = roam_event.boot AND s.stream = roam_event.stream
                    AND s.gaps = 0 AND s.conflicts = 0)""")):
        result[lane] = []
        rows = conn.execute(f"""SELECT ap, kind, received_us, sent_us, monotonic_us, boot, site, ess,
                                       uncertainty_us, ({trusted}), ({authenticated_source})
                                FROM {table} WHERE client = ? AND received_us BETWEEN ? AND ? AND {condition}
                                ORDER BY received_us, id LIMIT 12""", (station, start_us, end_us))
        for ap, kind, received, sent, mono, boot, site, ess, error, usable, authenticated in rows:
            event = {"ap": ap, "site": site or None, "ess": ess or None, "event": kind,
                     "received_utc_ms": received // 1000, "observed_utc_ms": sent // 1000,
                     "mono_us": str(mono) if mono is not None else None, "boot": boot, "utc_interval_ns": None,
                     "capture": "authenticated-ap-event" if authenticated else "context-only"}
            # A running NTP service or a narrow local clock-pair bracket is not
            # an absolute UTC bound. Only a clean authenticated source may
            # supply an advisory positive bound; the stock sender omits it.
            qualified = usable and authenticated and site and ess and boot and mono is not None
            bound = error if qualified and type(error) is int and 0 < error <= 86400 * 1_000_000 else None
            state = "context_only" if not qualified else ("reported_bound" if bound is not None else "unknown")
            event["ap_clock_quality"] = {"state": state, "bound_us": bound}
            if bound is not None:
                align_event(event, wlan, sent, bound)
            result[lane].append(event)
    return result
