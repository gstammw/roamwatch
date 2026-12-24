#!/usr/bin/env python3
"""Summarize sticky measurement coverage from a standalone local SQLite backup."""

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    import roam_diagnostics as diag
    import roam_events as roam
except (ImportError, ValueError):
    raise SystemExit("Could not load roaming diagnostics.") from None

CLIENT_LIMIT = 128
CLASS_FILE_LIMIT = 65_536
CLASS_LABEL = re.compile(r"[a-z][a-z0-9_-]{0,15}")
MAC_LABEL = re.compile(r"(?:[a-f0-9]{2}[-_]?){5}[a-f0-9]{2}")
MAX_AT_US = 253402300799999999
STATES = {"available", "no_active_weak_phase", "unavailable"}
PHASE_COUNTS = ("phases", "comparable_phases", "qualified_phases")
COUNTS = ("clients", "available_clients", "no_active_weak_phase_clients", "unavailable_clients",
          "analysis_limit_clients", *PHASE_COUNTS)


class ReportError(Exception):
    """An error safe to display without including private inputs."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error("Supply a local snapshot, an integer --at-us and the site and ESS IDs.")


def load_policy(path):
    if path is None:
        return {}, []
    try:
        if not path.is_file():
            raise ValueError
        return diag.policy(path)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise ReportError("Could not read the diagnostics policy file.") from None


def load_classes(path):
    if path is None:
        return {}

    def class_labels(pairs):
        labels = {}
        for key, label in pairs:
            client = roam.address(key)
            if (not client or client in labels or not isinstance(label, str)
                    or not CLASS_LABEL.fullmatch(label) or MAC_LABEL.fullmatch(label)):
                raise ValueError
            labels[client] = label
        return labels

    try:
        if not path.is_file():
            raise ValueError
        with path.open("rb") as file:
            data = file.read(CLASS_FILE_LIMIT + 1)
        if len(data) > CLASS_FILE_LIMIT:
            raise ValueError
        labels = json.loads(data, object_pairs_hook=class_labels)
        if isinstance(labels, dict):
            return labels
    except (OSError, ValueError, RecursionError):
        pass
    raise ReportError("Supply device classes as a JSON object mapping MACs to short opaque labels.")


def snapshot_identity(path):
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or not info.st_size:
        raise ReportError("Supply a nonempty local SQLite backup file.")
    sidecars = (path.with_name(path.name + suffix) for suffix in ("-wal", "-shm", "-journal"))
    if any(sidecar.exists() or sidecar.is_symlink() for sidecar in sidecars):
        raise ReportError("Supply a standalone SQLite backup without journal sidecars.")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def recent_clients(conn, now, site, ess):
    cutoff = now - roam.RAW_AGE
    rows = conn.execute("""
        SELECT client FROM (
            SELECT client FROM roam_diagnostic_sample
            WHERE site = ? AND ess = ? AND capture_us BETWEEN ? AND ?
            UNION
            SELECT a.client FROM roam_association AS a JOIN roam_event AS e ON e.digest = a.start_event
            WHERE a.site = ? AND a.ess = ? AND a.start_us <= ?
                AND (a.end_us IS NULL OR a.end_us >= ? OR a.start_us >= ?)
                AND e.source = 'ap-event' AND e.trust = 'mtls'
        ) ORDER BY client LIMIT ?
    """, (site, ess, cutoff, now, site, ess, now, cutoff, cutoff, CLIENT_LIMIT + 1)).fetchall()
    if len(rows) > CLIENT_LIMIT:
        raise ReportError(f"More than {CLIENT_LIMIT} clients in the selected scope and retention window.")
    return [row["client"] for row in rows]


def with_ratios(counts):
    phases = counts["phases"]
    return {key: counts[key] for key in COUNTS} | {
        "comparable_ratio": counts["comparable_phases"] / phases if phases else None,
        "qualified_ratio": counts["qualified_phases"] / phases if phases else None,
    }


def aggregate(conn, now, site, ess, configuration, labels):
    groups = defaultdict(Counter)
    totals = Counter()
    for client in recent_clients(conn, now, site, ess):
        result = diag.read(conn, client, now, site, ess, configuration)
        sticky = next((scope["sticky"] for scope in result["scopes"]
                       if (scope["site"], scope["ess"]) == (site, ess)), None)
        coverage = sticky["measurement_coverage"] if sticky else {
            "state": "unavailable", "method": None, "freq": None,
        }
        state, method, freq = coverage["state"], coverage["method"], coverage["freq"]
        if (state not in STATES or method is not None and method not in diag.METHODS
                or freq is not None and diag.bounded(freq, 2400, 7125) is None):
            raise ReportError("Invalid measurement coverage in the diagnostics response.")
        counts = Counter({"clients": 1, f"{state}_clients": 1})
        if state == "available":
            phases, comparable, qualified = (coverage[key] for key in PHASE_COUNTS)
            if (any(type(count) is not int for count in (phases, comparable, qualified))
                    or not 0 <= qualified <= comparable <= phases):
                raise ReportError("Invalid phase counts in the diagnostics response.")
            counts.update(phases=phases, comparable_phases=comparable, qualified_phases=qualified)
        elif state == "unavailable" and sticky and sticky.get("rule") == "analysis_limit":
            counts["analysis_limit_clients"] = 1
        groups[method, freq, labels.get(client, "unknown")].update(counts)
        totals.update(counts)

    order = sorted(groups, key=lambda group: (group[0] or "", group[1] or 0, group[2]))
    rules, _ = configuration[0].get((site, ess), (diag.StickyRules(), diag.ReturnRules()))
    horizon = (2 * rules.sustained + rules.recovery + rules.gap) * diag.S
    return {
        "at_us": now, "retention_us": roam.RAW_AGE, "sticky_horizon_us": horizon, "totals": with_ratios(totals),
        "groups": [{"method": method, "freq": freq, "band": diag.band(freq), "device_class": label}
                   | with_ratios(groups[method, freq, label]) for method, freq, label in order],
    }


def read_snapshot(path, now, site, ess, configuration, labels):
    path = path.resolve(strict=True)
    identity = snapshot_identity(path)
    uri = path.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA temp_store = MEMORY")
        conn.execute("BEGIN")
        result = aggregate(conn, now, site, ess, configuration, labels)
    if snapshot_identity(path) != identity:
        raise ReportError("The SQLite backup changed during the read.")
    return result


def main(argv=None):
    parser = Parser(prog="sticky-coverage.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("--database", required=True, type=Path, help="Standalone local SQLite backup")
    parser.add_argument("--at-us", required=True, type=int, help="Report time in Unix microseconds")
    parser.add_argument("--site", required=True, help="Enrolled site ID")
    parser.add_argument("--ess", required=True, help="Enrolled ESS ID")
    parser.add_argument("--policy", type=Path, help="Optional local roaming diagnostics policy file")
    parser.add_argument("--classes", type=Path, help="Optional local JSON map of MACs to opaque device classes")
    args = parser.parse_args(argv)
    try:
        if not 0 <= args.at_us <= MAX_AT_US:
            raise ReportError("Supply --at-us as a supported Unix timestamp in microseconds.")
        if not diag.ID.fullmatch(args.site) or not diag.ID.fullmatch(args.ess):
            raise ReportError("Supply valid enrolled site and ESS IDs.")
        configuration = load_policy(args.policy)
        labels = load_classes(args.classes)
        result = read_snapshot(args.database, args.at_us, args.site, args.ess, configuration, labels)
    except ReportError as error:
        print(error, file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, RuntimeError):
        print("Could not calculate coverage from the SQLite backup.", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
