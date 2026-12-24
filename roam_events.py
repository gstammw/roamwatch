"""Bounded roaming evidence and per-link connection history."""
from dataclasses import dataclass
import hashlib
import json
import re

from clients import canonical_mac
from wifi import signed_signal

SECOND = 1_000_000
RAW_AGE = 3600 * SECOND
HISTORY_AGE = 7 * 86400 * SECOND
REPLAY_AGE = 120 * SECOND
REPLAY_EVENTS = 128
SAMPLE_LIMIT = 48_000
EVENT_LIMIT = 16_000
STREAM_LIMIT = 2_048
ROLLUP_LIMIT = 220_000
BUCKET = 300 * SECOND
BATCH_LIMIT = 256
TOKEN = re.compile(r"[A-Za-z0-9._-]{1,64}")
TYPES = {"associated", "disassociated", "stream_gap"}


def initialize(conn):
    # The monitor owns user_version and all pre-existing tables independently.
    conn.executescript("""
        BEGIN IMMEDIATE;
        CREATE TABLE IF NOT EXISTS roam_event (
            id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, content_hash TEXT NOT NULL,
            source TEXT NOT NULL, trust TEXT NOT NULL, ap TEXT NOT NULL,
            site TEXT, ess TEXT, boot TEXT, stream TEXT, seq INTEGER,
            client TEXT, bssid TEXT, iface TEXT, link INTEGER, mlo INTEGER NOT NULL,
            kind TEXT NOT NULL, sent_us INTEGER NOT NULL, received_us INTEGER NOT NULL,
            monotonic_us INTEGER, uncertainty_us INTEGER, coverage TEXT NOT NULL,
            late INTEGER NOT NULL, eligible INTEGER NOT NULL, scope TEXT, position INTEGER NOT NULL,
            generation TEXT, authorized INTEGER, akm TEXT, ft INTEGER, log_id INTEGER
        );
        CREATE UNIQUE INDEX IF NOT EXISTS roam_event_sequence
            ON roam_event(ap, boot, stream, seq) WHERE seq IS NOT NULL;
        CREATE INDEX IF NOT EXISTS roam_event_client ON roam_event(site, client, ess, sent_us);
        CREATE INDEX IF NOT EXISTS roam_event_bss ON roam_event(ap, bssid, sent_us);
        CREATE INDEX IF NOT EXISTS roam_event_scope ON roam_event(scope, position, seq, id) WHERE eligible = 1;
        CREATE INDEX IF NOT EXISTS roam_event_received ON roam_event(received_us);

        CREATE TABLE IF NOT EXISTS roam_stream (
            ap TEXT NOT NULL, boot TEXT NOT NULL, stream TEXT NOT NULL,
            last_seq INTEGER NOT NULL, last_mono INTEGER NOT NULL, last_seen_us INTEGER NOT NULL,
            gaps INTEGER NOT NULL, late_count INTEGER NOT NULL, conflicts INTEGER NOT NULL,
            seq_window BLOB NOT NULL,
            PRIMARY KEY(ap, boot, stream)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS roam_stream_seen ON roam_stream(last_seen_us);

        CREATE TABLE IF NOT EXISTS roam_association (
            id INTEGER PRIMARY KEY, connection_id TEXT NOT NULL UNIQUE, scope TEXT NOT NULL,
            source TEXT NOT NULL, ap TEXT NOT NULL, site TEXT, ess TEXT, client TEXT NOT NULL,
            bssid TEXT NOT NULL, iface TEXT NOT NULL, link INTEGER,
            boot TEXT, stream TEXT, generation TEXT NOT NULL, generation_quality TEXT NOT NULL,
            start_us INTEGER NOT NULL, end_us INTEGER, start_event TEXT NOT NULL, end_event TEXT,
            authorized INTEGER, akm TEXT, ft INTEGER
        );
        CREATE INDEX IF NOT EXISTS roam_association_client ON roam_association(site, client, ess, start_us);
        CREATE INDEX IF NOT EXISTS roam_association_start ON roam_association(start_us);

        CREATE TABLE IF NOT EXISTS roam_sample (
            id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, series TEXT NOT NULL,
            source TEXT NOT NULL, trust TEXT NOT NULL, ap TEXT NOT NULL,
            site TEXT, ess TEXT, client TEXT NOT NULL, bssid TEXT NOT NULL, iface TEXT,
            sent_us INTEGER NOT NULL, received_us INTEGER NOT NULL, signal INTEGER NOT NULL,
            direction TEXT NOT NULL DEFAULT 'ap_rx'
        );
        CREATE INDEX IF NOT EXISTS roam_sample_series ON roam_sample(series, sent_us);
        CREATE INDEX IF NOT EXISTS roam_sample_time ON roam_sample(sent_us);

        CREATE TABLE IF NOT EXISTS roam_rollup (
            id INTEGER PRIMARY KEY, series TEXT NOT NULL, bucket_us INTEGER NOT NULL,
            source TEXT NOT NULL, trust TEXT NOT NULL, ap TEXT NOT NULL,
            site TEXT, ess TEXT, client TEXT NOT NULL, bssid TEXT NOT NULL,
            count INTEGER NOT NULL, signal_sum INTEGER NOT NULL,
            signal_min INTEGER NOT NULL, signal_max INTEGER NOT NULL, seen_seconds BLOB NOT NULL,
            direction TEXT NOT NULL DEFAULT 'ap_rx',
            UNIQUE(series, bucket_us)
        );
        CREATE INDEX IF NOT EXISTS roam_rollup_time ON roam_rollup(bucket_us);
        COMMIT;
    """)


def fingerprint(*values):
    return hashlib.blake2b(json.dumps(values, separators=(",", ":"), ensure_ascii=True).encode(),
                           digest_size=16).hexdigest()


def address(value):
    mac = canonical_mac(value)
    return mac if mac and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1 else None


@dataclass(frozen=True)
class Endpoint:
    ap: str
    site: str | None = None
    ess: str | None = None
    bssid: str | None = None
    iface: str | None = None
    trust: str = "unverified"


@dataclass(frozen=True)
class Event:
    endpoint: Endpoint
    source: str
    kind: str
    client: str | None
    sent_us: int
    received_us: int
    boot: str | None = None
    stream: str | None = None
    seq: int | None = None
    monotonic_us: int | None = None
    uncertainty_us: int | None = None
    generation: str | None = None
    link: int | None = None
    mlo: bool = False
    authorized: bool | None = None
    akm: str | None = None
    ft: bool | None = None
    log_id: int | None = None

    @property
    def scope(self):
        ep = self.endpoint
        if not (ep.bssid and ep.iface and self.client and (not self.mlo or self.link is not None)):
            return None
        return fingerprint(self.source, ep.trust, ep.ap, ep.site, ep.ess, ep.bssid, ep.iface, self.client,
                           self.boot, self.stream, self.link)


@dataclass(frozen=True)
class Sample:
    endpoint: Endpoint
    client: str
    sent_us: int
    received_us: int
    signal: int


def structured(sample, endpoint, received):
    """Validate the version-one envelope before projecting AP evidence."""
    def token(key):
        value = sample.get(key)
        return value if isinstance(value, str) and TOKEN.fullmatch(value) else None

    def integer(key, limit):
        value = sample.get(key)
        return value if type(value) is int and 0 <= value <= limit else None

    if endpoint.trust != "mtls" or type(sample.get("version")) is not int or sample["version"] != 1:
        return None
    kind = sample.get("event_type")
    if not isinstance(kind, str) or kind not in TYPES:
        return None
    client = address(sample.get("mac"))
    boot, stream, generation = (token(key) for key in ("boot_id", "stream_id", "generation"))
    seq = integer("seq", 2**63 - 1)
    sent = integer("sent_us", 253402300799999999)
    mono = integer("monotonic_us", 2**63 - 1)
    uncertainty = integer("uncertainty_us", 86400 * SECOND)
    link = integer("link_id", 15)
    mlo = sample.get("mlo", False)
    auth, ft = sample.get("authorized"), sample.get("ft")
    if (not boot or not stream or not seq or sent is None or mono is None or type(mlo) is not bool
            or ("link_id" in sample and link is None)
            or ("uncertainty_us" in sample and uncertainty is None)
            or ("akm" in sample and not token("akm"))
            or any(value is not None and type(value) is not bool for value in (auth, ft))):
        return None
    if kind != "stream_gap" and not (client and generation and endpoint.bssid and endpoint.iface):
        return None
    return Event(endpoint, "ap-event", kind, client, sent, received, boot, stream, seq, mono,
                 uncertainty, generation, link, mlo, auth, token("akm"), ft)


def radio_sample(row, telemetry, endpoint):
    client = address(telemetry.get("mac"))
    signal = signed_signal(telemetry.get("signal"))
    bssid = address(telemetry.get("bssid"))
    if client and bssid and signal is not None:
        ep = endpoint or Endpoint(row[2], bssid=bssid)
        return Sample(ep, client, round(row[0] * SECOND), round(row[1] * SECOND), signal)
    return None


def legacy_event(row, endpoint, log_id=None, bssid=None):
    client = address(row[7])
    if not client or row[9] not in ("connected", "disconnected"):
        return None
    ep = endpoint or Endpoint(row[2], bssid=address(bssid), iface=row[8])
    return Event(ep, "syslog", "associated" if row[9] == "connected" else "disassociated",
                 client, round(row[0] * SECOND), round(row[1] * SECOND),
                 uncertainty_us=SECOND, ft=row[10] == "ft" if row[10] else None, log_id=log_id)


def record_event(conn, event):
    ep = event.endpoint
    structured_source = event.seq is not None
    if structured_source and ep.trust != "mtls":
        return None
    position = event.monotonic_us if structured_source else event.sent_us
    scope = event.scope
    content = fingerprint(event.kind, ep.site, ep.ess, event.client, ep.bssid, ep.iface, event.link, event.mlo,
                          event.sent_us, position, event.uncertainty_us, event.generation,
                          event.authorized, event.akm, event.ft)
    stream_key = (ep.ap, event.boot, event.stream)
    if structured_source:
        digest = fingerprint(*stream_key, event.seq)
        previous = conn.execute("SELECT content_hash FROM roam_event WHERE digest = ?", (digest,)).fetchone()
        if previous:
            if previous[0] != content:
                conn.execute("""UPDATE roam_stream SET conflicts = conflicts + 1
                                WHERE ap = ? AND boot = ? AND stream = ?""", stream_key)
            return
        highest = conn.execute("""SELECT last_seq, last_mono, gaps, conflicts, seq_window FROM roam_stream
                                 WHERE ap = ? AND boot = ? AND stream = ?""", stream_key).fetchone()
        last_seq, last_mono, gaps, conflicts, mask = highest or (0, 0, 0, 0, b"")
        delta = event.seq - last_seq
        window = int.from_bytes(mask, "little")
        if delta > 0:
            window = (window << min(delta, REPLAY_EVENTS)) & ((1 << REPLAY_EVENTS) - 1)
        elif -delta >= REPLAY_EVENTS or window & (1 << -delta):
            return  # The raw row can be gone while the sequence watermark survives.
        window |= 1 << max(0, -delta)
        late = delta < 0
        order_conflict = bool(highest and (late and position > last_mono or delta > 0 and position < last_mono))
        gap = max(0, delta - 1) + int(event.kind == "stream_gap")
        coverage = "conflict" if conflicts or order_conflict else "gapped" if gaps or gap else "sequenced"
        conn.execute("""
            INSERT INTO roam_stream VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ap, boot, stream) DO UPDATE SET
                last_seq = max(last_seq, excluded.last_seq), last_mono = max(last_mono, excluded.last_mono),
                last_seen_us = max(last_seen_us, excluded.last_seen_us), gaps = min(gaps + excluded.gaps, 1 << 62),
                late_count = late_count + excluded.late_count, conflicts = conflicts + excluded.conflicts,
                seq_window = excluded.seq_window
        """, (*stream_key, event.seq, position, event.received_us, min(gap, 2**62), int(late), int(order_conflict),
              window.to_bytes(REPLAY_EVENTS // 8, "little")))
    else:
        digest = fingerprint(event.source, ep.trust, ep.ap, ep.bssid, ep.iface, ep.site, ep.ess, content)
        latest = conn.execute("""
            SELECT position FROM roam_event WHERE scope = ? AND eligible = 1 ORDER BY position DESC LIMIT 1
        """, (scope,)).fetchone() if scope else None
        late = bool(latest and latest[0] > position)
        coverage = "unknown"
    eligible = (scope is not None and event.kind != "stream_gap"
                and -REPLAY_AGE <= event.received_us - event.sent_us <= REPLAY_AGE
                and (not structured_source or not order_conflict and position >= last_mono - REPLAY_AGE))
    inserted = conn.execute("""
        INSERT INTO roam_event (
            digest, content_hash, source, trust, ap, site, ess, boot, stream, seq,
            client, bssid, iface, link, mlo, kind, sent_us, received_us, monotonic_us, uncertainty_us,
            coverage, late, eligible, scope, position, generation, authorized, akm, ft, log_id
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(digest) DO NOTHING
    """, (digest, content, event.source, ep.trust, ep.ap, ep.site, ep.ess, event.boot, event.stream, event.seq,
          event.client, ep.bssid, ep.iface, event.link, event.mlo, event.kind, event.sent_us, event.received_us,
          event.monotonic_us, event.uncertainty_us, coverage, int(late), int(eligible), scope, position,
          event.generation, event.authorized, event.akm, event.ft, event.log_id)).rowcount
    if inserted and eligible:
        return scope


def replay(conn, scope):
    """Replay only the most recent ordered link events. Preserve the older completed history."""
    rows = conn.execute("""
        SELECT * FROM roam_event WHERE scope = ? AND eligible = 1
        ORDER BY position DESC, seq DESC, id DESC LIMIT ?
    """, (scope, REPLAY_EVENTS)).fetchall()
    active = None
    seen = set()
    for row in reversed(rows):
        if row["kind"] == "associated":
            generation = row["generation"] or row["digest"]
            if generation in seen:
                continue
            seen.add(generation)
            if active:
                save_association(conn, scope, *active, end=row)
            active = (row, generation)
        elif active and (row["generation"] is None or row["generation"] == active[1]):
            save_association(conn, scope, *active, end=row)
            active = None
    if active:
        save_association(conn, scope, *active, end=None)


def save_association(conn, scope, start, generation, end):
    connection = fingerprint(scope, generation)
    quality = "ap_confirmed" if start["generation"] else "server_inferred"
    conn.execute("""
        INSERT INTO roam_association (
            connection_id, scope, source, ap, site, ess, client, bssid, iface, link, boot, stream,
            generation, generation_quality, start_us, end_us, start_event, end_event, authorized, akm, ft
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(connection_id) DO UPDATE SET
            start_us = excluded.start_us, end_us = excluded.end_us,
            start_event = excluded.start_event, end_event = excluded.end_event,
            authorized = excluded.authorized, akm = excluded.akm, ft = excluded.ft
    """, (connection, scope, start["source"], start["ap"], start["site"], start["ess"], start["client"],
          start["bssid"], start["iface"], start["link"], start["boot"], start["stream"], generation, quality,
          start["sent_us"], end["sent_us"] if end else None, start["digest"], end["digest"] if end else None,
          start["authorized"], start["akm"], start["ft"]))


def record_sample(conn, sample):
    ep = sample.endpoint
    if not -REPLAY_AGE <= sample.received_us - sample.sent_us < RAW_AGE:
        return
    series = fingerprint(ep.trust, ep.ap, ep.site, ep.ess, sample.client, ep.bssid, "ap_rx")
    bucket = sample.sent_us // BUCKET * BUCKET
    bit = 1 << ((sample.sent_us - bucket) // SECOND)
    existing = conn.execute("""
        SELECT seen_seconds FROM roam_rollup WHERE series = ? AND bucket_us = ?
    """, (series, bucket)).fetchone()
    seen = int.from_bytes(existing[0], "little") if existing else 0
    if seen & bit:
        return
    digest = fingerprint(series, sample.sent_us // SECOND)
    inserted = conn.execute("""
        INSERT INTO roam_sample(digest, series, source, trust, ap, site, ess, client, bssid, iface,
                                sent_us, received_us, signal)
        VALUES (?, ?, 'station', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(digest) DO NOTHING
    """, (digest, series, ep.trust, ep.ap, ep.site, ep.ess, sample.client, ep.bssid, ep.iface,
          sample.sent_us, sample.received_us, sample.signal)).rowcount
    if inserted:
        conn.execute("""
            INSERT INTO roam_rollup(series, bucket_us, source, trust, ap, site, ess, client, bssid,
                                    count, signal_sum, signal_min, signal_max, seen_seconds)
            VALUES (?, ?, 'station', ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
            ON CONFLICT(series, bucket_us) DO UPDATE SET
                count = count + 1, signal_sum = signal_sum + excluded.signal_sum,
                signal_min = min(signal_min, excluded.signal_min), signal_max = max(signal_max, excluded.signal_max),
                trust = CASE WHEN trust = excluded.trust THEN trust ELSE 'mixed' END,
                seen_seconds = excluded.seen_seconds
        """, (series, bucket, ep.trust, ep.ap, ep.site, ep.ess, sample.client,
              ep.bssid, sample.signal, sample.signal, sample.signal, (seen | bit).to_bytes(38, "little")))


def store(conn, events, samples):
    scopes = {scope for event in events if (scope := record_event(conn, event))}
    for scope in scopes:
        replay(conn, scope)
    for sample in samples:
        record_sample(conn, sample)
    if events or samples:
        trim(conn, max(item.received_us for batch in (events, samples) for item in batch))


def trim(conn, now):
    """Age out stale evidence in small steps and enforce independent hard row caps."""
    for table, field, age, limit in (
        ("roam_sample", "sent_us", RAW_AGE, SAMPLE_LIMIT),
        ("roam_rollup", "bucket_us", HISTORY_AGE, ROLLUP_LIMIT),
        ("roam_event", "received_us", HISTORY_AGE, EVENT_LIMIT),
        ("roam_association", "start_us", HISTORY_AGE, EVENT_LIMIT),
    ):
        conn.execute(f"""DELETE FROM {table} WHERE id IN (
            SELECT id FROM {table} WHERE {field} < ? ORDER BY {field} LIMIT 512
        )""", (now - age,))
        conn.execute(f"DELETE FROM {table} WHERE id <= (SELECT max(id) FROM {table}) - ?", (limit,))
    conn.execute("""DELETE FROM roam_stream WHERE (ap, boot, stream) IN (
        SELECT ap, boot, stream FROM roam_stream WHERE last_seen_us < ? ORDER BY last_seen_us LIMIT 512
    )""", (now - HISTORY_AGE,))
    count = conn.execute("SELECT count(*) FROM roam_stream").fetchone()[0]
    if count > STREAM_LIMIT:
        evict_streams(conn, count - STREAM_LIMIT)


def evict_streams(conn, limit):
    return conn.execute("""DELETE FROM roam_stream WHERE (ap, boot, stream) IN (
        SELECT ap, boot, stream FROM roam_stream ORDER BY last_seen_us LIMIT ?
    )""", (limit,)).rowcount


def evict(conn):
    for table in ("roam_sample", "roam_rollup", "roam_event", "roam_association"):
        removed = conn.execute(f"""DELETE FROM {table} WHERE id IN (
            SELECT id FROM {table} ORDER BY id LIMIT 256
        )""").rowcount
        if removed:
            return removed
    return evict_streams(conn, 32)
