#!/usr/bin/env python3
"""Replay 100 artificial stations at eight-second intervals in a disposable database."""
import argparse
import json
from contextlib import nullcontext
from pathlib import Path
import sqlite3
import statistics
import tempfile
import time
from unittest.mock import patch

import monitor
import roam_events as history


def measure(path, hours, baseline):
    stamps = [time.strftime("%b %d %H:%M:%S", time.gmtime(1780000000 + step))
              for step in range(0, hours * 3600, 8)]
    payloads = [json.dumps({"kind": "station", "bssid": "02:00:00:00:00:01",
                            "mac": f"02:00:00:00:01:{index:02x}", "signal": -42 - index % 20})
                for index in range(100)]
    with patch.object(monitor, "DB", str(path)), patch.object(monitor, "METRICS", monitor.StationMetrics()):
        monitor.initialize()
        durations = []
        wal_peak = 0
        # Keep SQLite open so the file is measured while active. Avoid pinning a reader.
        filter_samples = patch.object(history, "radio_sample", lambda *_: None) if baseline else nullcontext()
        with sqlite3.connect(path) as keeper, filter_samples:
            keeper.execute("SELECT COUNT(*) FROM logs").fetchone()
            for batch, stamp in enumerate(stamps):
                started = time.perf_counter()
                received = 1780000000 + batch * 8
                rows = [monitor.parse_log(f"<30>{stamp} fixture-a wifi-monitor-telemetry: {payload}",
                                          "192.0.2.10", received, timezone=monitor.ZoneInfo("UTC"))
                        for payload in payloads]
                monitor.store_received(rows)
                durations.append((time.perf_counter() - started) * 1000)
                wal = Path(str(path) + "-wal")
                wal_peak = max(wal_peak, wal.stat().st_size if wal.exists() else 0)

            eligible = keeper.execute("SELECT count(*) FROM roam_sample").fetchone()[0]
            count, samples = keeper.execute("SELECT count(*), coalesce(sum(count), 0) FROM roam_rollup").fetchone()
            print(f"mode={'no history' if baseline else 'history'} samples={samples} raw_rows={eligible} "
                  f"rollup_rows={count} total_s={sum(durations)/1000:.3f} "
                  f"p50_ms={statistics.median(durations):.2f} p95_ms={statistics.quantiles(durations, n=20)[18]:.2f}")
            print(f"database_bytes={path.stat().st_size} max_observed_wal_bytes={wal_peak} "
                  f"passive_checkpoint={keeper.execute('PRAGMA wal_checkpoint(PASSIVE)').fetchone()}")
            if baseline:
                return
            try:
                sizes = keeper.execute("""
                    SELECT name, sum(pgsize) FROM dbstat
                    WHERE name IN ('roam_rollup', 'roam_sample', 'roam_rollup_time', 'roam_sample_series',
                                   'roam_sample_time', 'sqlite_autoindex_roam_rollup_1',
                                   'sqlite_autoindex_roam_sample_1')
                    GROUP BY name ORDER BY name
                """).fetchall()
                print(f"table_and_index_bytes={sizes}")
            except sqlite3.OperationalError as error:
                print(f"dbstat unavailable: {error}")
            for name, query in (
                ("site/client/ESS", """SELECT kind FROM roam_event WHERE site = 'site-a' AND client = 'fixture'
                                       AND ess = 'ess-a' AND sent_us > 0 ORDER BY sent_us"""),
                ("AP/BSSID", """SELECT kind FROM roam_event WHERE ap = 'ap-a' AND bssid = 'fixture'
                                 AND sent_us > 0 ORDER BY sent_us"""),
                ("bound replay", """SELECT * FROM roam_event WHERE scope = 'fixture' AND eligible = 1
                                     ORDER BY position DESC, seq DESC, id DESC LIMIT 128"""),
                ("raw sample time range", """SELECT signal FROM roam_sample WHERE series = 'fixture'
                                               AND sent_us > 0 ORDER BY sent_us"""),
            ):
                print(name, [row[3] for row in keeper.execute("EXPLAIN QUERY PLAN " + query)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hours", type=int, default=2)
    hours = parser.parse_args().hours
    if hours < 1:
        parser.error("--hours must be at least one")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        measure(root / "live-only.sqlite3", hours, True)
        measure(root / "with-history.sqlite3", hours, False)


if __name__ == "__main__":
    main()
