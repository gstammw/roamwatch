"""Read-only WLAN diagnostics over bounded, authenticated evidence."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import asdict, dataclass, fields, replace
import json
from pathlib import Path
import re
from statistics import median

import btm_dialogs
import roam_events as roam
from wifi import signed_signal

S = roam.SECOND
EVIDENCE_LIMIT = 1024
ROW_LIMIT = 48_000
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
CONFIG = Path("/config/roam-diagnostics.json")
METHODS = {"iw_station", "data_frame", "probe_frame"}


@dataclass(frozen=True)
class StickyRules:
    dwell: int = 30
    measurements: int = 4
    weak_percent: int = 75
    weak_rssi: int = -72
    weak_snr: int = 18
    gap: int = 12
    pairs: int = 3
    pair_span: int = 20
    candidate_age: int = 5
    pair_gap: int = 3
    advantage: int = 10
    candidate_rssi: int = -67
    max_load: int = 80
    sustained: int = 120
    recovery: int = 15
    recovery_rssi: int = -68
    recovery_advantage: int = 6


@dataclass(frozen=True)
class ReturnRules:
    fast: int = 30
    slow: int = 120
    warning_cycles: int = 2
    warning_window: int = 300
    continuity: int = 5


def initialize(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS roam_diagnostic_sample (
            id INTEGER PRIMARY KEY,
            site TEXT NOT NULL, ess TEXT NOT NULL, client TEXT NOT NULL,
            ap TEXT NOT NULL, bssid TEXT NOT NULL, iface TEXT NOT NULL, boot TEXT,
            method TEXT NOT NULL, capture_us INTEGER NOT NULL, received_us INTEGER NOT NULL,
            observed_us INTEGER NOT NULL, measurement_id TEXT, stable INTEGER NOT NULL, uncertainty_us INTEGER,
            signal INTEGER NOT NULL, noise INTEGER, freq INTEGER, load INTEGER, usable INTEGER,
            activity INTEGER, rx_bytes INTEGER, tx_bytes INTEGER, retries INTEGER
        );
        CREATE INDEX IF NOT EXISTS roam_diagnostic_client
            ON roam_diagnostic_sample(client, capture_us);
        CREATE INDEX IF NOT EXISTS roam_diagnostic_capture ON roam_diagnostic_sample(capture_us);
    """)


def bounded(value, low, high):
    return value if type(value) is int and low <= value <= high else None


def band(freq):
    if freq is not None:
        for start, end, name in ((2400, 2500, "2.4 GHz"), (4900, 5895, "5 GHz"), (5925, 7125, "6 GHz")):
            if start <= freq <= end:
                return name
    return None


def sample(payload, endpoint, sent, received):
    if not (endpoint and endpoint.trust == "mtls" and endpoint.site and endpoint.ess and endpoint.iface
            and endpoint.bssid and endpoint.bssid == roam.address(payload.get("bssid"))):
        return None
    signal, client = signed_signal(payload.get("signal")), roam.address(payload.get("mac"))
    if not client or signal is None or not -120 <= signal < 0:
        return None
    method = "iw_station"
    stable = measurement_id = uncertainty = frequency = noise = load = usable = activity = boot = None
    seen = bounded(payload.get("inactive_ms"), 0, 600_000)
    if payload.get("kind") == "diagnostic_sample":
        method = payload.get("method")
        seen = bounded(payload.get("seen_ms"), 0, 600_000)
        frequency = bounded(payload.get("freq"), 2400, 7125)
        stable = bounded(payload.get("measurement_us"), 0, 253402300799999999)
        claimed_id = payload.get("measurement_id")
        if isinstance(claimed_id, str) and roam.TOKEN.fullmatch(claimed_id):
            measurement_id = claimed_id
        sent = bounded(payload.get("sent_us"), 0, 253402300799999999)
        uncertainty = bounded(payload.get("uncertainty_us"), 0, 5 * S)
        if (type(payload.get("version")) is not int or payload["version"] != 1
                or method not in ("data_frame", "probe_frame") or payload.get("direction") != "ap_rx"
                or sent is None or (stable is None and seen is None)
                or stable is not None and not 0 <= sent - stable <= 600 * S or not band(frequency)):
            return None
        noise_value = signed_signal(payload.get("noise"))
        noise_time = bounded(payload.get("noise_us"), 0, 253402300799999999)
        observed = stable if stable is not None else sent - seen * 1000
        if (noise_value is not None and -130 <= noise_value < signal and noise_time is not None
                and abs(noise_time - observed) <= S and payload.get("noise_freq") == frequency):
            noise = noise_value
        load = bounded(payload.get("load_percent"), 0, 100)
        usable = payload.get("usable") if type(payload.get("usable")) is bool else None
        activity = payload.get("data_active") if type(payload.get("data_active")) is bool else None
    else:
        frequency = bounded(payload.get("freq"), 2400, 7125)
        if seen is None:
            return None
    claimed_boot = payload.get("boot_id")
    if isinstance(claimed_boot, str) and roam.TOKEN.fullmatch(claimed_boot):
        boot = claimed_boot
    if abs(sent - received) > 5 * S:
        return None
    observed = stable if stable is not None else sent - seen * 1000
    return (endpoint.site, endpoint.ess, client, endpoint.ap, endpoint.bssid, endpoint.iface,
            boot, method, sent, received, observed, measurement_id, int(stable is not None), uncertainty,
            signal, noise, frequency, load, usable, activity,
            *(bounded(payload.get(key), 0, 2**63 - 1) for key in ("rx_bytes", "tx_bytes", "tx_retries")))


def store(conn, samples):
    if not samples:
        return
    conn.executemany("""
        INSERT INTO roam_diagnostic_sample (
            site, ess, client, ap, bssid, iface, boot, method, capture_us, received_us, observed_us,
            measurement_id, stable, uncertainty_us, signal, noise, freq, load, usable, activity, rx_bytes, tx_bytes, retries
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, samples)
    latest = conn.execute("SELECT max(id) FROM roam_diagnostic_sample").fetchone()[0]
    conn.execute("DELETE FROM roam_diagnostic_sample WHERE id <= ?", (latest - ROW_LIMIT,))


def trim(conn, now):
    conn.execute("DELETE FROM roam_diagnostic_sample WHERE capture_us < ?", (now - roam.RAW_AGE,))


def evict(conn):
    return conn.execute("""
        DELETE FROM roam_diagnostic_sample WHERE id IN (
            SELECT id FROM roam_diagnostic_sample ORDER BY capture_us LIMIT 512
        )
    """).rowcount


def policy(path=None):
    path = CONFIG if path is None else path
    if not path.is_file():
        return {}, []
    with path.open(encoding="utf-8") as file:
        raw = json.loads(file.read(65_537))
    if not isinstance(raw, dict) or set(raw) - {"scopes", "exclusions"}:
        raise ValueError("Invalid roaming diagnostics configuration.")
    scopes = {}
    for item in raw.get("scopes", []):
        site, ess = item["site"], item["ess"]
        if not ID.fullmatch(site) or not ID.fullmatch(ess) or (site, ess) in scopes:
            raise ValueError("Invalid or duplicate diagnostics site and ESS.")
        rules = []
        for key, defaults in (("sticky", StickyRules()), ("ping_pong", ReturnRules())):
            changes = item.get(key, {})
            for name, value in changes.items():
                if name not in {field.name for field in fields(defaults)} or type(value) is not int:
                    raise ValueError("Invalid diagnostics threshold.")
                limits = (-120, -1) if "rssi" in name else (1, 100) if name in ("weak_percent", "max_load") else (1, 900)
                if not limits[0] <= value <= limits[1]:
                    raise ValueError("Diagnostics threshold is out of range.")
            rules.append(replace(defaults, **changes))
        sticky, returns = rules
        if (sticky.sustained < sticky.dwell or sticky.recovery_rssi <= sticky.weak_rssi
                or sticky.recovery_advantage >= sticky.advantage or returns.fast >= returns.slow
                or returns.slow > returns.warning_window):
            raise ValueError("Inconsistent diagnostics thresholds.")
        scopes[site, ess] = rules
    exclusions = raw.get("exclusions", [])
    for entry in exclusions:
        if (not ID.fullmatch(entry["site"]) or not ID.fullmatch(entry["ess"])
                or entry.get("reason") not in ("maintenance", "dfs", "manual")
                or not bounded(entry.get("start"), 1, 253402300799)
                or not bounded(entry.get("end"), entry["start"] + 1, 253402300799)
                or entry.get("bssid") and not roam.address(entry["bssid"])):
            raise ValueError("Invalid diagnostics exclusion.")
    return scopes, [entry | {"bssid": roam.address(entry.get("bssid"))} for entry in exclusions]


def independently_observed(rows):
    by_receiver = defaultdict(list)
    for row in rows:
        by_receiver[radio_key(row), row["method"], row["freq"]].append(row)
    result = []
    for group in by_receiver.values():
        native_ids = set()
        previous = None
        for row in sorted(group, key=lambda row: (row["observed_us"], row["capture_us"])):
            key = row["measurement_id"]
            if key is not None and key in native_ids:
                continue
            if key is not None:
                native_ids.add(key)
            if previous is not None:
                delta = row["observed_us"] - previous["observed_us"]
                if not delta or (key is None and not row["stable"] and delta <= S):
                    continue
            result.append(row)
            previous = row
    return sorted(result, key=lambda row: row["observed_us"])


def evidence(row):
    snr = row["signal"] - row["noise"] if row["noise"] is not None else None
    return {name: row[name] for name in (
        "ap", "bssid", "iface", "boot", "method", "capture_us", "received_us", "observed_us", "measurement_id",
        "signal", "noise", "freq", "load", "usable", "retries", "uncertainty_us",
    )} | {"snr": snr, "direction": "ap_rx", "trust": "mtls"}


def blocked(exclusions, start, end, *bssids):
    return {entry["reason"] for entry in exclusions
            if entry["start"] * S <= end and entry["end"] * S >= start
            and (not entry.get("bssid") or entry["bssid"] in bssids)}


def last_exclusion_end(exclusions, at, bssid):
    return max((entry["end"] * S for entry in exclusions
                if entry["start"] * S <= at and (not entry.get("bssid") or entry["bssid"] == bssid)),
               default=-1)


def receiver_boundaries(rows, rules):
    """Find observed breaks even when a BSS later returns to its former channel."""
    boundaries = defaultdict(list)
    previous = {}
    frequencies = {}
    for row in rows:
        bssid, at = row["bssid"], row["observed_us"]
        receiver = row["ap"], row["iface"], row["boot"]
        frequency = row["freq"]
        if bssid in previous:
            old_receiver, old_time = previous[bssid]
            old_frequency = frequencies.get(bssid)
            if (receiver != old_receiver or at - old_time > rules.gap * S
                    or frequency is not None and old_frequency is not None and frequency != old_frequency):
                boundaries[bssid].append(at)
                frequencies.pop(bssid, None)
        if frequency is not None:
            frequencies[bssid] = frequency
        previous[bssid] = receiver, at
    return boundaries


def last_boundary(boundaries, bssid, at):
    times = boundaries.get(bssid, ())
    index = bisect_right(times, at)
    return times[index - 1] if index else -1


def matched_pairs(serving, candidates, rules, exclusions, boundaries):
    pairs = defaultdict(list)
    used = set()
    times = [option["observed_us"] for option in candidates]
    for current in serving:
        time = current["observed_us"]
        eligible = defaultdict(list)
        first = bisect_left(times, time - rules.pair_gap * S)
        last = bisect_right(times, time + rules.pair_gap * S)
        for option in candidates[first:last]:
            offset = abs(time - option["observed_us"])
            errors = current["uncertainty_us"], option["uncertainty_us"]
            if (option["method"] != current["method"] or not band(current["freq"]) or None in errors
                    or option["usable"] != 1 or option["load"] is not None and option["load"] > rules.max_load
                    or offset + sum(errors) > rules.pair_gap * S
                    or option["capture_us"] - option["observed_us"] > rules.candidate_age * S
                    or abs(current["capture_us"] - option["observed_us"]) + sum(errors) > rules.candidate_age * S
                    or blocked(exclusions, min(time, option["observed_us"]), max(time, option["observed_us"]),
                               current["bssid"], option["bssid"])
                    or last_boundary(boundaries, option["bssid"], time)
                    != last_boundary(boundaries, option["bssid"], option["observed_us"])):
                continue
            # A client frame received at the candidate proves transmission in that band.
            foreign = band(option["freq"]) != band(current["freq"])
            if foreign and option["method"] not in {"data_frame", "probe_frame"}:
                continue
            identity = (option["id"], option["bssid"])
            if identity not in used:
                key = (option["bssid"], band(option["freq"]), foreign,
                       option["ap"], option["iface"], option["boot"], option["freq"])
                eligible[key].append((offset, identity, option))
        for key, choices in eligible.items():
            _, identity, option = min(choices)
            used.add(identity)
            pairs[key].append((current, option))
    return pairs


def alternatives(matches, serving, started, at, through, rules, exclusions, boundaries, rejected=None):
    """Report partial pair support only on the last evaluation of the series."""
    result = []
    since = serving[0]["observed_us"]
    for (bssid, frequency_band, foreign, *_), group in matches.items():
        cutoff = max(last_boundary(boundaries, bssid, through),
                     last_exclusion_end(exclusions, through, bssid) + 1)
        pairs = [(source, candidate) for source, candidate in group
                 if max(since, cutoff) <= source["observed_us"] <= at
                 and since <= candidate["observed_us"] and cutoff <= candidate["observed_us"]]
        if not pairs:
            continue
        first, last = pairs[0][0]["observed_us"], pairs[-1][0]["observed_us"]
        candidate_span = pairs[-1][1]["observed_us"] - pairs[0][1]["observed_us"]
        span = max(0, min(last - first, candidate_span))
        fresh = serving
        reason = None
        if len(pairs) < rules.pairs:
            reason = "insufficient_pairs"
        elif cutoff > started:
            fresh_start = next(source["observed_us"] for source, target in group
                               if min(source["observed_us"], target["observed_us"]) >= cutoff)
            fresh = [row for row in serving if row["observed_us"] >= fresh_start]
            if len(fresh) < rules.measurements or at - fresh_start < rules.dwell * S:
                reason = "reset"
        if reason is None and span < rules.pair_span * S:
            reason = "insufficient_span"
        if reason is None and through - min(last, pairs[-1][1]["observed_us"]) > rules.gap * S:
            reason = "stale"
        if reason:
            if rejected is not None:
                rejected.append((len(pairs), span, reason))
            continue
        advantage = median(target["signal"] - source["signal"] for source, target in pairs)
        signal = median(target["signal"] for _, target in pairs)
        item = {"bssid": bssid, "band": frequency_band, "cross_band": foreign,
                "median_advantage": advantage, "median_signal": signal, "last_us": last,
                "load_known": all(target["load"] is not None for _, target in pairs),
                "pairs": [{"serving": evidence(source), "candidate": evidence(target)} for source, target in pairs]}
        result.append((item, fresh))
    return sorted(result, key=lambda entry: (entry[0]["cross_band"], not entry[0]["load_known"],
                                             -entry[0]["median_advantage"]))


def candidate_key(item):
    target = item["pairs"][-1]["candidate"]
    return item["bssid"], item["band"], item["cross_band"], target["ap"], target["boot"], target["freq"]


def weak_count(measurements, rules):
    return sum(item["signal"] <= rules.weak_rssi or item["snr"] is not None and item["snr"] <= rules.weak_snr
               for item in measurements)


def active(rows):
    if any(row["activity"] == 1 for row in rows):
        return True
    previous = None
    inactive = all(row["activity"] == 0 for row in rows)
    for row in rows:
        counters = row["rx_bytes"], row["tx_bytes"]
        if previous is not None and row["boot"] and row["boot"] == previous["boot"] and None not in counters:
            old = previous["rx_bytes"], previous["tx_bytes"]
            if None not in old and all(new >= prior for new, prior in zip(counters, old)):
                if counters != old:
                    return True
                inactive = True
        previous = row
    return False if inactive else None


def empty_coverage():
    return dict(state="unavailable", method=None, freq=None, phases=None, comparable_phases=None,
                qualified_phases=None, current="unavailable", best_pairs=None, span_us=None)


def no_pair_reason(serving, candidates, through, rules, exclusions, boundaries):
    """Describe the first empty stage when no candidate has even one usable pair."""
    since = serving[0]["observed_us"]
    options = [r for r in candidates if since <= r["observed_us"] <= through]
    if not options:
        return "no_candidate"
    options = [r for r in options if r["method"] == serving[-1]["method"]]
    if not options:
        return "different_method"
    options = [r for r in options if r["observed_us"] >= last_boundary(boundaries, r["bssid"], through)
               and r["observed_us"] > last_exclusion_end(exclusions, through, r["bssid"])]
    if not options:
        return "reset"
    options = [r for r in options if r["uncertainty_us"] is not None]
    if not options or all(r["uncertainty_us"] is None for r in serving):
        return "missing_timing"
    options = [r for r in options if r["usable"] == 1]
    if not options:
        return "unusable"
    options = [r for r in options if r["load"] is None or r["load"] <= rules.max_load]
    if not options:
        return "high_load"
    if all(r["capture_us"] - r["observed_us"] > rules.candidate_age * S
           or through - r["observed_us"] > rules.gap * S for r in options):
        return "stale"
    return "insufficient_pairs"


@dataclass
class PhaseCoverage:
    """One continuous run of weak, active detector windows counts as one phase."""
    phases: int = 0
    comparable: int = 0
    qualified: int = 0
    running: bool = False
    compared: bool = False
    passed: bool = False
    evaluated: bool = False

    def record(self, weak, activity, options, rules, serving):
        self.evaluated |= not weak or activity is not None
        if not weak or activity is not True:
            self.running = False
            return None
        if not self.running:
            self.phases += 1
            self.running, self.compared, self.passed = True, False, False
        # The detector matches symmetrically around each serving observation.
        # Count support on one receiver, never the sum of several alternatives.
        best = None
        for option, window in options:
            if window is not serving and (active(window) is not True or
                    weak_count([evidence(r) for r in window], rules) * 100 < rules.weak_percent * len(window)):
                continue
            passed = (option["median_advantage"] >= rules.advantage
                      and option["median_signal"] >= rules.candidate_rssi)
            pairs = option["pairs"]
            span = min(pairs[-1][side]["observed_us"] - pairs[0][side]["observed_us"]
                       for side in ("serving", "candidate"))
            score = passed, len(pairs), span
            if best is None or score > best:
                best = score
        if best and not self.compared:
            self.comparable += 1
            self.compared = True
        if best and best[0] and not self.passed:
            self.qualified += 1
            self.passed = True
        return best

    def summary(self, row, current, pairs, span):
        if not self.evaluated:
            return empty_coverage() | {"method": row["method"], "freq": row["freq"]}
        return dict(state="available" if self.phases else "no_active_weak_phase",
                    method=row["method"], freq=row["freq"], phases=self.phases,
                    comparable_phases=self.comparable, qualified_phases=self.qualified,
                    current=current, best_pairs=pairs, span_us=span)


def sticky(rows, latest, now, rules, exclusions):
    result = {"state": "unknown", "rule": "insufficient_measurements", "thresholds": asdict(rules),
              "bssid": latest["bssid"] if latest else None, "measurements": [], "alternatives": [],
              "measurement_coverage": empty_coverage()}
    if (not latest or latest["authorized"] != 1 or not latest["eligible"] or latest["mlo"]
            or latest["stream_gap"] or latest["end_us"] is not None):
        return result | {"rule": "association_unknown"}
    bssid = latest["bssid"]
    exclusion_end = last_exclusion_end(exclusions, now, bssid)
    if exclusion_end >= now:
        return result | {"rule": "known_exclusion"}
    rows = [row for row in rows if row["observed_us"] <= now]
    serving_rows = [row for row in rows if row["bssid"] == bssid and row["ap"] == latest["ap"]
                    and row["iface"] == latest["iface"]
                    and row["observed_us"] >= latest["sent_us"] + (latest["uncertainty_us"] or 0)
                    and row["capture_us"] - row["observed_us"] <= rules.gap * S]
    receiver_cutoff = last_boundary(receiver_boundaries(serving_rows, rules), bssid, now)
    methods = defaultdict(list)
    for row in serving_rows:
        if (row["boot"] == latest["boot"] and row["observed_us"] > exclusion_end
                and row["observed_us"] >= receiver_cutoff):
            methods[row["method"], row["freq"]].append(row)
    if not methods:
        return result
    if any(row["method"] == "iw_station" and row["bssid"] != latest["bssid"]
           and row["observed_us"] >= max(latest["sent_us"], receiver_cutoff, now - rules.gap * S)
           and row["observed_us"] > max(exclusion_end, last_exclusion_end(exclusions, now, row["bssid"]))
           for row in rows):
        return result | {"rule": "overlapping_station_reports"}
    candidates = [row for row in rows if row["bssid"] != bssid]
    boundaries = receiver_boundaries(candidates, rules)
    results = [sticky_series(series, candidates, now, result, rules, exclusions, boundaries)
               for series in methods.values()]
    rank = {"unknown": 0, "clear": 1, "coverage": 2, "sleeping": 3, "suspected": 4, "sustained": 5}
    return max(results, key=lambda item: (rank[item["state"]], item.get("last_us", 0)))


def sticky_series(series, candidates, now, base, rules, exclusions, boundaries):
    start = None
    confirmed = {}
    result = base
    coverage = PhaseCoverage()
    matches = matched_pairs(series, candidates, rules, exclusions, boundaries)
    candidate_times = defaultdict(list)
    for candidate in candidates:
        candidate_times[candidate["bssid"]].append(candidate["observed_us"])
    for end, row in enumerate(series):
        at = row["observed_us"]
        previous = series[end - 1]["observed_us"] if end else at
        if start is None or at - previous > rules.gap * S:
            start = end
            confirmed.clear()
            coverage.running = False
        serving = [item for item in series[start:end + 1] if at - item["observed_us"] <= rules.sustained * S]
        elapsed = at - series[start]["observed_us"]
        measurements = [evidence(item) for item in serving]
        weak = weak_count(measurements, rules)
        result = base | {"last_us": at, "duration_us": elapsed, "weak": weak, "measurements": measurements}
        final = end == len(series) - 1
        if elapsed < rules.dwell * S or len(serving) < rules.measurements:
            coverage.running = False
            if final:
                result["measurement_coverage"] = coverage.summary(row, "unavailable", None, None)
            continue
        through = now if final else at
        rejected = [] if final else None
        options = alternatives(matches, serving, series[start]["observed_us"], at, through,
                               rules, exclusions, boundaries, rejected)
        plausible = [item for item, _ in options]
        qualifying = [item for item in plausible if item["median_advantage"] >= rules.advantage
                      and item["median_signal"] >= rules.candidate_rssi]
        activity = active(serving)
        result.update(alternatives=plausible, data_active=activity)
        weak_window = weak * 100 >= rules.weak_percent * len(serving)
        best = coverage.record(weak_window, activity, options, rules, serving)
        if final:
            n_pairs = span = None
            if not coverage.running:
                reason = "unavailable" if weak_window and activity is None else "not_active_weak"
            elif best:
                passed, n_pairs, span = best
                reason = "qualified" if passed else "thresholds"
            elif options:
                # The candidate restarted. The new window does not yet show
                # independent activity and weakness together.
                reason = "reset"
            elif rejected:
                n_pairs, span, reason = max(rejected)
            else:
                n_pairs, span = 0, None
                reason = no_pair_reason(serving, candidates, through, rules, exclusions, boundaries)
            result["measurement_coverage"] = coverage.summary(row, reason, n_pairs, span)
        current = measurements[-1]
        healthy = current["signal"] > rules.recovery_rssi and (current["snr"] is None or current["snr"] > rules.weak_snr)
        windows = {candidate_key(item): window for item, window in options}
        observed = {candidate_key(item): item for item in plausible}
        eligible = {candidate_key(item): item for item in qualifying}
        recovered = lost = False
        for key, (first, recovery) in list(confirmed.items()):
            bssid = key[0]
            last_seen = last_boundary(candidate_times, bssid, through)
            if (first < last_boundary(boundaries, bssid, through)
                    or first <= last_exclusion_end(exclusions, through, bssid)
                    or through - last_seen > rules.gap * S):
                del confirmed[key]
                continue
            item = observed.get(key)
            if activity is not True or item is None and not healthy:
                del confirmed[key]
                lost = True
                continue
            last_pair = item["pairs"][-1] if item else None
            diminished = (last_pair is not None
                          and last_pair["candidate"]["signal"] - last_pair["serving"]["signal"]
                          < rules.recovery_advantage)
            if healthy or diminished:
                recovery = at if recovery is None else recovery
                if at - recovery >= rules.recovery * S:
                    del confirmed[key]
                    eligible.pop(key, None)
                    recovered = True
                    continue
            else:
                recovery = None
            confirmed[key] = first, recovery
        window_activity = {}
        for key, item in eligible.items():
            window = windows[key]
            readings = measurements if window is serving else [evidence(row) for row in window]
            window_activity[key] = activity if window is serving else active(window)
            if (weak_count(readings, rules) * 100 >= rules.weak_percent * len(window)
                    and window_activity[key] is True):
                confirmed.setdefault(key, (item["pairs"][0]["serving"]["observed_us"], None))
        if recovered and not confirmed:
            start = end
            result.update(state="clear", rule="recovery_hysteresis")
        elif confirmed:
            preferred = {key: position for position, key in enumerate(eligible)}
            key = min(confirmed, key=lambda key: (at - confirmed[key][0] < rules.sustained * S,
                                                  preferred.get(key, len(preferred))))
            sustained = at - confirmed[key][0] >= rules.sustained * S
            candidate = eligible.get(key)
            result.update(state="sustained" if sustained else "suspected", rule="weak_active_with_alternative",
                          confidence="observed" if candidate and candidate["load_known"] else "reduced",
                          candidate=candidate["bssid"] if candidate else None)
            window = windows.get(key, serving)
            if window is not serving:
                measurements = [evidence(row) for row in window]
                result.update(measurements=measurements, weak=weak_count(measurements, rules),
                              data_active=active(window), duration_us=at - window[0]["observed_us"])
        elif lost:
            result.update(state="unknown", rule="alternative_or_activity_lost")
        elif not weak_window:
            result.update(state="clear", rule="weak_fraction_below_threshold")
        elif activity is False or window_activity and all(value is False for value in window_activity.values()):
            result.update(state="sleeping", rule="no_data_activity", data_active=False)
        elif any(value is None for value in window_activity.values()):
            result.update(state="unknown", rule="activity_unknown")
        else:
            result.update(state="coverage", rule="weak_without_qualified_alternative")
    if not series or now - series[-1]["observed_us"] > rules.gap * S:
        result = base | {"rule": "measurement_gap"}
    return result


def transition_sample(samples, association, target, before, seconds):
    """Require the entire interval to fit the association and side of authorization."""
    at = target["sent_us"]
    event_error = target["uncertainty_us"]
    key = radio_key(association)
    if (association["authorized"] != 1 or not association["eligible"] or association["mlo"]
            or association["stream_gap"] or not association["boot"] or not association["generation"]):
        return None, "association_unknown"
    end = association["end_us"]
    start_error = association["uncertainty_us"]
    if event_error is None or start_error is None or end is not None and association["end_uncertainty"] is None:
        return None, "unbounded_time"
    if end is not None and (association["end_kind"] != "disassociated" or association["end_coverage"] != "sequenced"):
        return None, "association_unknown"
    low = max(association["sent_us"] + start_error, at + event_error - (seconds * S if before else 0))
    high = at - event_error + (0 if before else seconds * S)
    if end is not None:
        high = min(high, end - association["end_uncertainty"])
    best = None
    reason = "no_sample"
    for row in samples:
        stamp = row["observed_us"]
        offset = at - stamp if before else stamp - at
        if not 0 <= offset <= seconds * S or radio_key(row) != key:
            continue
        error = row["uncertainty_us"]
        if error is None:
            reason = "unbounded_time"
            continue
        if stamp - error < low or stamp + error > high:
            if reason == "no_sample":
                reason = "outside_bounds"
            continue
        if best is None or offset < best[0]:
            best = (offset, row)
    return (evidence(best[1]), "matched") if best else (None, reason)


def continuity(first, second, samples, rules):
    if (first["ap"] == second["ap"] and
            (first["boot"] != second["boot"] or first["stream"] != second["stream"])):
        return "restart"
    if first["end_us"] is not None:
        if first["end_kind"] != "disassociated" or first["end_coverage"] != "sequenced":
            return "data_gap"
        departure = dict(first) | {"sent_us": first["end_us"], "monotonic_us": first["end_mono"],
                                   "uncertainty_us": first["end_uncertainty"]}
        certainty, _, _ = btm_dialogs.window(departure, second, -rules.continuity * S, rules.continuity * S)
        return None if certainty == "inside" else "data_gap"
    # A byte-counter delta over an unspecified interval cannot prove continuity.
    for row in samples:
        if (radio_key(row) != radio_key(first) or row["activity"] != 1
                or None in (row["uncertainty_us"], first["uncertainty_us"], second["uncertainty_us"])):
            continue
        if row["observed_us"] - row["uncertainty_us"] < first["sent_us"] + first["uncertainty_us"]:
            continue
        delta = second["sent_us"] - row["observed_us"]
        error = row["uncertainty_us"] + second["uncertainty_us"]
        if 0 < delta - error <= delta + error <= rules.continuity * S:
            return None
    return "data_gap"


def radio_key(row):
    return tuple(row[k] for k in ("site", "ess", "client", "ap", "boot", "iface", "bssid"))


def transition_dialogs(actions, sequence):
    """Rebuild from the bounded scope, including late responses and token conflicts."""
    requests, observations = defaultdict(lambda: defaultdict(list)), defaultdict(list)
    for row in actions:
        radio = radio_key(row)
        if row["kind"] in btm_dialogs.REQUEST_KINDS:
            requests[radio][row["token"], row["generation"]].append(row)
        else:
            observations[radio].append(row)
    by_radio = defaultdict(list)
    independent = defaultdict(list)
    for radio in requests.keys() | observations.keys():
        dialogs = [btm_dialogs.request_dialog(group) for group in requests[radio].values()]
        results = btm_dialogs.link_responses(dialogs, observations[radio])
        by_radio[radio] = dialogs
        independent[radio] = [d["sources"][0] for d in results if d["response"] == "orphan_response"]
    eligible = [r for r in sequence if r["authorized"] == 1 and r["eligible"] and not r["mlo"]
                and not r["stream_gap"]]
    return by_radio, independent, eligible


def during_link(event, source, target):
    # BTM generation identifies a request, never a station association.
    if event["monotonic_us"] < source["monotonic_us"]:
        return False
    if source["end_mono"] is not None and event["monotonic_us"] > source["end_mono"]:
        return False
    return btm_dialogs.window(event, target, 0, btm_dialogs.MOVEMENT)[0] in ("inside", "uncertain")


def transition(source, target, context):
    requests, orphaned, eligible = context
    radio = radio_key(source)
    matches = [(r, d) for r, d in requests[radio] if during_link(r, source, target)]
    result = {"state": "none", "requested_target": None, "reported_target": None,
              "authorized_target": target["bssid"] if target["authorized"] == 1 else None,
              "status": None, "source_connection": source["connection_id"], "dialog_id": None}
    if len(matches) > 1 or any(during_link(r, source, target) for r in orphaned[radio]):
        return result | {"state": "ambiguous"}, "btm_ambiguous"
    if not matches:
        return result, None
    # Resolve competitors on this source link before testing target authorizations.
    # A request from a different interface must not consume this movement.
    request, projected = matches[0]
    dialog = projected | {"sources": list(projected["sources"])}
    btm_dialogs.link_authorizations([(request, dialog)], eligible)
    result.update(dialog_id=dialog["id"], requested_target=request["target_bssid"],
                  reported_target=dialog["reported_target"], status=dialog["response_status"],
                  send=dialog["send"], response=dialog["response"], initiator=dialog["initiator"])
    if dialog["send"] == "failed":
        return result | {"state": "failed"}, "btm_failed"
    response = next((r for r in dialog["sources"] if r["kind"] == "response"), None)
    matched = any(r["digest"] == target["digest"] and r.get("authorized") for r in dialog["sources"])
    capture = btm_dialogs.capture_stream(request)
    source_epoch_mismatch = capture is not None and source["stream"] != "a-" + capture[2:]
    if (not matched or source_epoch_mismatch or not source["generation"] or not target["generation"] or source["stream_gap"]
            or source["authorized"] != 1 or source["mlo"] or not source["eligible"]
            or not dialog["attempt_observed"] or dialog["send"] != "accepted"
            or dialog["quality"] != "unique_observed" or request["gapped"]
            or not response or not during_link(response, source, target)
            or btm_dialogs.window(response, target, 0, btm_dialogs.MOVEMENT)[0] != "inside"
            or request["monotonic_us"] == source["monotonic_us"]
            or request["monotonic_us"] == source["end_mono"]):
        return result | {"state": "ambiguous"}, "btm_ambiguous"
    if dialog["response"] == "rejected" and dialog["movement"] == "independent":
        return result | {"state": "rejected"}, None
    if dialog["response"] == "accepted" and dialog["movement"] == "moved":
        return result | {"state": "linked"}, "manual_btm" if dialog["initiator"] == "manual" else "btm_observed"
    return result | {"state": "ambiguous"}, "btm_ambiguous"


def ping_pong(sequence, samples, actions, exclusions, now, rules):
    result = {"state": "unknown", "rule": "insufficient_authorization_sequence", "thresholds": asdict(rules),
              "cycles": [], "spontaneous": {"fast": 0, "slow": 0}, "uncertain_steering_cycles": 0}
    clean = []
    for event in sequence:
        if clean and event["connection_id"] == clean[-1]["connection_id"]:
            continue
        clean.append(event)
    if len(clean) >= 3:
        result.update(state="clear", rule="cycle_threshold_not_met")
    context = transition_dialogs(actions, clean)
    index = 0
    while index + 2 < len(clean):
        first, middle, last = clean[index:index + 3]
        index += 1
        if not (first["bssid"] == last["bssid"] != middle["bssid"]):
            continue
        start, end = min(first["sent_us"], middle["sent_us"], last["sent_us"]), max(
            first["sent_us"], middle["sent_us"], last["sent_us"])
        fast, delay, error = btm_dialogs.window(middle, last, 1, rules.fast * S)
        slow, _, _ = btm_dialogs.window(middle, last, rules.fast * S + 1, rules.slow * S)
        if fast == slow == "outside" and error is not None:
            continue
        reasons = blocked(exclusions, start, end, first["bssid"], middle["bssid"])
        if any(event["stream_gap"] or event["mlo"] or not event["eligible"] or event["authorized"] != 1
               for event in (first, middle, last)):
            reasons.add("data_gap")
        if radio_key(first) != radio_key(last) or first["stream"] != last["stream"]:
            reasons.add("restart")
        if btm_dialogs.window(first, middle, 1, 253402300799 * S)[0] != "inside" or (
                fast != "inside" and slow != "inside"):
            reasons.add("time_uncertainty")
        for a, b in ((first, middle), (middle, last)):
            if reason := continuity(a, b, samples, rules):
                reasons.add(reason)
        metrics, transitions, sample_states = [], [], []
        for source, target in ((first, middle), (middle, last)):
            detail, reason = transition(source, target, context)
            transitions.append(detail)
            if reason:
                reasons.add(reason)
            for association, before in ((source, True), (target, False)):
                point, state = transition_sample(samples, association, target, before, rules.continuity)
                metrics.append(point)
                sample_states.append(state)
        deltas = [after["signal"] - before["signal"]
                  if before and after and before["method"] == after["method"] else None
                  for before, after in (metrics[:2], metrics[2:])]
        cycle = {"at_us": last["sent_us"], "bssids": [event["bssid"] for event in (first, middle, last)],
                 "authorization": [btm_dialogs.evidence(event) for event in (first, middle, last)],
                 "kind": "fast" if fast == "inside" else "slow" if slow == "inside" else "unknown",
                 "btm": transitions, "dwell_us": delay, "uncertainty_us": error,
                 "clock": "wall_clock" if middle["ap"] != last["ap"] else
                 "monotonic" if middle["boot"] == last["boot"] else "other_boot",
                 "ft": [middle["ft"], last["ft"]], "same_ap": first["ap"] == middle["ap"],
                 "bands": [band(item["freq"]) if item else None for item in metrics],
                 "measurements": metrics, "measurement_states": sample_states, "signal_change_db": deltas,
                 "exclusions": sorted(reasons), "data_gap": "data_gap" in reasons}
        result["cycles"].append(cycle)
        recent = 0 <= now - cycle["at_us"] <= rules.warning_window * S
        if recent and reasons.intersection({"btm_ambiguous", "btm_failed"}):
            result["uncertain_steering_cycles"] += 1
        if not reasons and cycle["kind"] != "unknown":
            index += 1
            if recent:
                result["spontaneous"][cycle["kind"]] += 1
    if sum(result["spontaneous"].values()) >= rules.warning_cycles:
        result.update(state="warning", rule="completed_cycles_in_window")
    elif result["cycles"] and (all(cycle["exclusions"] for cycle in result["cycles"]) or any(
            "time_uncertainty" in cycle["exclusions"] and 0 <= now - cycle["at_us"] <= rules.warning_window * S
            for cycle in result["cycles"])):
        result.update(state="unknown", rule="cycles_excluded_or_uncertain")
    return result


SCOPE_LIMIT = 16


def alternative_reason(finding, rows):
    if finding["alternatives"]:
        return "thresholds"
    serving = finding["measurements"]
    candidates = [row for row in rows if row["bssid"] != finding["bssid"]
                  and row["observed_us"] >= serving[0]["observed_us"]]
    if not candidates:
        return "no_candidate"
    same = [row for row in candidates if row["method"] == serving[-1]["method"]]
    if not same:
        return "different_method"
    if any(all(r["uncertainty_us"] is None for r in group) for group in (serving, same)):
        return "missing_timing"
    return "insufficient_pairs"


def history_window(rows, rules, *, before):
    """Check a contiguous receiver series. Repeated polls have already been removed."""
    if len(rows) < (rules.measurements if before else 3):
        return "insufficient_samples"
    start, end = rows[0], rows[-1]
    if before and end["observed_us"] - start["observed_us"] - sum(
            r["uncertainty_us"] or 0 for r in (start, end)) < rules.dwell * S:
        return "insufficient_samples"
    if any(b["observed_us"] - a["observed_us"] + (a["uncertainty_us"] or 0)
           + (b["uncertainty_us"] or 0) > rules.gap * S for a, b in zip(rows, rows[1:])):
        return "gap"
    if len({r["freq"] for r in rows}) != 1 or not band(start["freq"]):
        return "incompatible_radio"
    for a, b in zip(rows, rows[1:]):
        if any(a[k] is not None and b[k] is not None and a[k] > b[k] for k in ("rx_bytes", "tx_bytes")):
            return "activity"
    if active(rows) is not True:
        return "activity"
    return None


def history_pair(source, target, following, series, stations, actions, exclusions, now, rules, returns):
    """One explicit A departure and adjacent B authorization. Never infer a live candidate."""
    if (any(r["stream_gap"] or r["mlo"] or not r["eligible"] or r["authorized"] != 1
            or not r["generation"] or not r["boot"] for r in (source, target))
            or source["end_kind"] != "disassociated" or source["end_coverage"] != "sequenced"
            or target["end_us"] is not None and (
                target["end_kind"] != "disassociated" or target["end_coverage"] != "sequenced")):
        return "association_unknown"
    if source["ap"] == target["ap"] or source["bssid"] == target["bssid"]:
        return "incompatible_radio"
    left, joined = source["end_us"], target["sent_us"]
    dwell = max(30, returns.fast) * S
    until = joined + dwell
    # Without a clock bound only the coarse station path is allowed below.
    error = (source["end_uncertainty"] or 0) + (target["uncertainty_us"] or 0)
    if not error <= joined - left <= returns.continuity * S - error:
        return "timing"
    if now < until + (target["uncertainty_us"] or 0):
        return "insufficient_samples"
    if ((following is not None and following["sent_us"] - (following["uncertainty_us"] or 0)
         <= until + (target["uncertainty_us"] or 0)) or
            target["end_us"] is not None and target["end_us"] - (target["end_uncertainty"] or 0)
            <= until + (target["uncertainty_us"] or 0)):
        return "fast_return"
    since = max(source["sent_us"], left - max(60, 2 * rules.dwell) * S)
    if (blocked(exclusions, since, until, source["bssid"], target["bssid"])
            or any(a["kind"] != "query" and source["monotonic_us"] <= a["monotonic_us"]
                   and 0 <= source["end_mono"] - a["monotonic_us"] <= btm_dialogs.MOVEMENT
                   for a in actions[radio_key(source)])):
        return "intervention"

    def readings(link, method, lo, hi):
        return [r for r in series[radio_key(link), method]
                if r["capture_us"] - r["observed_us"] <= rules.gap * S
                and lo <= r["observed_us"] - (r["uncertainty_us"] or 0)
                and r["capture_us"] + (r["uncertainty_us"] or 0) <= hi]

    reason = "insufficient_samples"
    for method in ("data_frame", "iw_station"):
        before = readings(source, method, max(since, source["sent_us"] + (source["uncertainty_us"] or 0)),
                          left - (source["end_uncertainty"] or 0))
        after = readings(target, method, joined + (target["uncertainty_us"] or 0),
                         joined + 30 * S - (target["uncertainty_us"] or 0))
        if not before or not after:
            continue
        if method == "data_frame":
            if (target["end_us"] is not None and target["end_uncertainty"] is None
                    or target["end_us"] is None and following is not None and following["uncertainty_us"] is None
                    or None in (source["uncertainty_us"], source["end_uncertainty"], target["uncertainty_us"])
                    or any(r["uncertainty_us"] is None for r in before + after)):
                reason = "timing"
                continue
        else:
            # Stock iw messages lack an error bound. Corroborate nominal AP order at the monitor.
            if (not 0 <= target["received_us"] - source["end_received"] <= returns.continuity * S
                    or not 0 <= after[0]["received_us"] - before[-1]["received_us"] <= rules.gap * S
                    or any(abs(stamp - received) > 5 * S for stamp, received in (
                        (source["sent_us"], source["received_us"]), (left, source["end_received"]),
                        (joined, target["received_us"])))
                    or any(not source["received_us"] <= r["received_us"] <= source["end_received"] for r in before)
                    or any(not target["received_us"] <= r["received_us"] <= target["received_us"] + 30 * S
                           for r in after)):
                reason = "timing"
                continue
        if (after[0]["observed_us"] - before[-1]["observed_us"] + (after[0]["uncertainty_us"] or 0)
                + (before[-1]["uncertainty_us"] or 0) > rules.gap * S):
            reason = "gap"
            continue
        reason = history_window(before, rules, before=True) or history_window(after, rules, before=False)
        if reason:
            continue
        if band(before[0]["freq"]) != band(after[0]["freq"]):
            reason = "incompatible_radio"
            continue
        # A concurrent station claim undermines either serving assignment.
        for link, lo, hi in ((source, before[0]["observed_us"], left), (target, joined, after[-1]["observed_us"])):
            i = bisect_left(stations, lo, key=lambda row: row["observed_us"])
            j = bisect_right(stations, hi, key=lambda row: row["observed_us"])
            if any(radio_key(row) != radio_key(link) for row in stations[i:j]):
                return "association_unknown"
        old, new = (median(r["signal"] for r in group) for group in (before, after))
        weak = weak_count([evidence(r) for r in before], rules)
        if (weak * 100 < len(before) * rules.weak_percent or not weak_count([evidence(before[-1])], rules)
                or new < rules.candidate_rssi or new - old < rules.advantage):
            return None
        return dict(at_us=joined, from_bssid=source["bssid"], to_bssid=target["bssid"],
                    weak_span_us=before[-1]["observed_us"] - before[0]["observed_us"],
                    before_dbm=old, after_dbm=new, gain_db=new - old, method=method,
                    band=band(before[0]["freq"]), timing="approximate" if method == "iw_station" else "bounded")
    return reason


def sticky_history(events, samples, actions, exclusions, now, rules, returns):
    result = dict(state="unknown", rule="insufficient_evidence", window_s=roam.RAW_AGE // S,
                  assessed=0, improved=0, repeated_count=0, excluded={}, examples=[])
    if any(len(group) > EVIDENCE_LIMIT for group in (events, samples, actions)):
        return result | {"rule": "analysis_limit"}
    series, steering, groups = defaultdict(list), defaultdict(list), defaultdict(list)
    stations = []
    for row in independently_observed(samples):
        series[radio_key(row), row["method"]].append(row)
        if row["method"] == "iw_station":
            stations.append(row)
    for action in actions:
        steering[radio_key(action)].append(action)
    # Newest first. Keep each transition in exactly one group, even if both methods work.
    for index, (target, source) in enumerate(zip(events, events[1:])):
        following = events[index - 1] if index else None
        pair = history_pair(source, target, following, series, stations, steering, exclusions, now, rules, returns)
        if isinstance(pair, str):
            result["excluded"][pair] = result["excluded"].get(pair, 0) + 1
            continue
        result["assessed"] += 1
        if pair:
            result["improved"] += 1
            groups[source["ap"], target["ap"], pair["from_bssid"], pair["to_bssid"],
                   pair["method"], pair["band"]].append(pair)
    if groups:
        best = max(groups.values(), key=len)
        result.update(repeated_count=len(best), examples=best[:3])
        if len(best) >= 2:
            return result | {"state": "repeated", "rule": "repeated_improvement"}
        return result | {"state": "single", "rule": "improved_once"}
    return result | {"state": "no_pattern", "rule": "thresholds"} if result["assessed"] else result


def scope_findings(conn, key, now, sticky_rules, return_rules, settings):
    def samples_since(start):
        return conn.execute("""
            SELECT * FROM roam_diagnostic_sample
            WHERE client = ? AND site = ? AND ess = ? AND capture_us BETWEEN ? AND ? AND observed_us >= ?
            ORDER BY capture_us DESC, id DESC LIMIT ?
        """, (*key, start, now, start, EVIDENCE_LIMIT + 1)).fetchall()

    def associations(start, end, limit):
        return conn.execute("""
            SELECT association.connection_id, association.end_us, event.*,
                ending.kind AS end_kind, ending.monotonic_us AS end_mono, ending.received_us AS end_received,
                ending.uncertainty_us AS end_uncertainty, ending.coverage AS end_coverage,
                (stream.ap IS NULL OR stream.gaps > 0 OR stream.conflicts > 0
                    OR event.coverage != 'sequenced') AS stream_gap
            FROM roam_association AS association
            JOIN roam_event AS event ON event.digest = association.start_event
            LEFT JOIN roam_event AS ending ON ending.digest = association.end_event
            LEFT JOIN roam_stream AS stream ON stream.ap = event.ap AND stream.boot = event.boot
                AND stream.stream = event.stream
            WHERE association.client = ? AND association.site = ? AND association.ess = ?
                AND association.start_us BETWEEN ? AND ?
                AND event.source = 'ap-event' AND event.trust = 'mtls'
            ORDER BY association.start_us DESC, event.id DESC LIMIT ?
        """, (*key, start, end, limit)).fetchall()

    cutoff = now - (return_rules.warning_window + return_rules.slow + return_rules.continuity) * S
    events = associations(cutoff, now, EVIDENCE_LIMIT + 1)
    # A may have been connected for hours before the first A -> B in this window.
    previous = associations(0, cutoff - 1, 1)
    latest = next(iter(events or previous), None)
    horizon = now - (2 * sticky_rules.sustained + sticky_rules.recovery + sticky_rules.gap) * S
    rows = samples_since(horizon)
    if len(rows) > EVIDENCE_LIMIT:
        signal = sticky([], None, now, sticky_rules, [])
        signal.update(rule="analysis_limit", quality="incomplete_history")
    else:
        observations = independently_observed(rows)
        signal = sticky(observations, latest, now, sticky_rules, settings)
        signal["quality"] = "partial_capture"
        if signal["state"] == "coverage":
            signal["alternative_reason"] = alternative_reason(signal, observations)

    def actions_since(start):
        return conn.execute("""
            SELECT * FROM btm_event WHERE client = ? AND site = ? AND ess = ? AND sent_us BETWEEN ? AND ?
            ORDER BY sent_us, id LIMIT ?
        """, (*key, start - btm_dialogs.MOVEMENT - btm_dialogs.TOKEN_HOLD, now, EVIDENCE_LIMIT + 1)).fetchall()

    samples = samples_since(cutoff)
    actions = actions_since(cutoff)
    if any(len(group) > EVIDENCE_LIMIT for group in (samples, events, actions)):
        returns = ping_pong([], [], [], [], now, return_rules)
        returns.update(rule="analysis_limit", quality="incomplete_history")
    else:
        returns = ping_pong(previous + events[::-1], independently_observed(samples),
                            actions, settings, now, return_rules)
        returns["quality"] = "partial_capture"
    start = now - roam.RAW_AGE
    history = associations(start, now, EVIDENCE_LIMIT + 1)
    if 0 < len(history) <= EVIDENCE_LIMIT:
        history += associations(0, start - 1, 1)
    compare = 2 <= len(history) <= EVIDENCE_LIMIT
    retrospective = sticky_history(history, samples_since(start) if compare else [],
                                   actions_since(start) if compare else [], settings, now, sticky_rules, return_rules)
    return {"site": key[1], "ess": key[2], "sticky": signal, "ping_pong": returns,
            "sticky_history": retrospective}


def read(conn, client, now, site=None, ess=None, configuration=None):
    client = roam.address(client)
    if not client or (site is None) != (ess is None) or site is not None and (
            not ID.fullmatch(site) or not ID.fullmatch(ess)):
        raise ValueError("Supply a client MAC and optionally both site and ESS IDs.")
    cutoff = now - roam.RAW_AGE
    scopes, exclusions = configuration if configuration is not None else policy()
    keys = conn.execute("""
        SELECT site, ess FROM (
            SELECT site, ess FROM roam_diagnostic_sample WHERE client = ? AND capture_us BETWEEN ? AND ?
            UNION
            SELECT a.site, a.ess FROM roam_association AS a JOIN roam_event AS e ON e.digest = a.start_event
            WHERE a.client = ? AND a.start_us <= ? AND (a.end_us IS NULL OR a.end_us >= ? OR a.start_us >= ?)
                AND e.source = 'ap-event' AND e.trust = 'mtls'
            UNION
            SELECT site, ess FROM btm_event WHERE client = ? AND sent_us BETWEEN ? AND ?
        ) WHERE site IS NOT NULL AND ess IS NOT NULL AND (? IS NULL OR (site = ? AND ess = ?))
        ORDER BY site, ess LIMIT ?
    """, (client, cutoff, now, client, now, cutoff, cutoff, client, cutoff, now,
          site, site, ess, SCOPE_LIMIT + 1)).fetchall()
    result = []
    incomplete = len(keys) > SCOPE_LIMIT
    for site_id, ess_id in keys[:SCOPE_LIMIT]:
        scope = site_id, ess_id
        rules = scopes.get(scope, (StickyRules(), ReturnRules()))
        settings = [entry for entry in exclusions if (entry["site"], entry["ess"]) == scope]
        item = scope_findings(conn, (client, *scope), now, *rules, settings)
        incomplete |= any(item[name]["quality"] == "incomplete_history" for name in ("sticky", "ping_pong"))
        result.append(item)
    return {"mac": client, "quality": "incomplete_history" if incomplete else "partial_capture",
            "scopes_truncated": len(keys) > SCOPE_LIMIT, "scopes": result}
