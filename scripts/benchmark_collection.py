#!/usr/bin/env python3
"""Reproducible, synthetic SQLite comparison. Each size runs in a fresh process.

Run this same file against each backend via PYTHONPATH. All inputs are authored
in memory and stored only under an automatically removed temporary directory.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import random
import resource
import sqlite3
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, local
import time
from types import SimpleNamespace
from unittest.mock import patch

from app.telemetry import network_store, store
from app.telemetry.console_cache import ConsoleCache, build_bootstrap
from app.telemetry.network_protocol import journal_entry
from simulate_network_workload import profiles, record

SEED = 64731
STAMP = 1798804800
SIZE_OPTIONS = (1000, 10000, 50000)
CLOCK = time.perf_counter_ns
_CONNECT = sqlite3.connect
_timer = local()


class _WriterClock(sqlite3.Connection):
    """Measure actual BEGIN IMMEDIATE and commit around the unmodified writer."""

    def execute(self, sql, *args, **kwargs):
        if sql.strip().upper() != "BEGIN IMMEDIATE":
            return super().execute(sql, *args, **kwargs)
        started = CLOCK()
        row = super().execute(sql, *args, **kwargs)
        self.entered = CLOCK()
        self.wait = self.entered - started
        return row

    def commit(self):
        started = CLOCK()
        super().commit()
        ended = CLOCK()
        if hasattr(self, "entered") and hasattr(_timer, "measurements"):
            for name, ns in [("write_lock", self.wait), ("execute", started - self.entered),
                             ("commit", ended - started)]:
                _timer.measurements[name].append(ns / 1e6)
            del self.entered


def _connect(*args, **kwargs):
    if kwargs.get("factory", sqlite3.Connection) is sqlite3.Connection:
        kwargs["factory"] = _WriterClock
    return _CONNECT(*args, **kwargs)


def distribution(values):
    return {"p50_ms": round(statistics.median(values), 4),
            "p95_ms": round(sorted(values)[math.ceil(.95 * len(values)) - 1], 4), "n": len(values)}


def timed(samples, key, operation):
    start = CLOCK()
    result = operation()
    samples[key].append((CLOCK() - start) / 1e6)
    return result


def inspect_query(db, fn):
    sql = []
    steps = 0

    def tick():
        nonlocal steps
        steps += 1
        return 0

    db.set_trace_callback(sql.append)
    db.set_progress_handler(tick, 1)
    try:
        fn()
    finally:
        db.set_progress_handler(None, 0)
        db.set_trace_callback(None)
    plans = [row[3] for statement in sql if statement.lstrip().upper().startswith("SELECT")
             for row in db.execute("EXPLAIN QUERY PLAN " + statement)]
    return {"steps": steps, "plans": plans}


def fixtures(size, telemetry, network):
    rng = random.Random(SEED)
    digest = hashlib.sha256()
    now_us = STAMP * 1_000_000
    profile = profiles(now_us)[0]
    cursor = None
    expected = [0, 0]
    for offset in range(0, size, 200):
        rows, messages = [], []
        for i in range(offset, min(offset + 200, size)):
            event = record(0, i, 60, now_us)
            event["__REALTIME_TIMESTAMP"] = str(now_us - size * 1_000_000 + i * 1_000_000)
            rows.append(event)
            choice = rng.randrange(10)
            message = "Server listening on port 22."
            peer = f"2001:db8::{i + 1:x}"
            if choice < 3:
                message = f"Failed password for fixture from {peer} port 2200 ssh2"
                expected[0] += 1
            elif choice == 3:
                message = f"Accepted publickey for fixture from {peer} port 2200 ssh2"
                expected[1] += 1
            messages.append(dict(event_id=f"fixture-{i}-" + "x" * 128, identifier="sshd", message=message,
                                 timestamp=datetime.fromtimestamp(STAMP - size + i, timezone.utc).isoformat()))
        digest.update(json.dumps([rows, messages], sort_keys=True).encode())
        receipt = telemetry.ingest("ssh", "fixture.invalid", f"b-{offset}", messages)
        assert receipt["accepted"] == len(messages)
        body = dict(version=1, source_id=profile.source_id, profile_revision=profile.revision,
                    batch_id=f"b-{offset}", collected_at_us=now_us, cursor_before=cursor,
                    cursor_after=rows[-1]["__CURSOR"], entries=[journal_entry(r, profile) for r in rows],
                    reports=[], caught_up=True)
        ack = network.ingest(body, profile, now_us=now_us)
        assert ack["accepted"] == len(rows)
        cursor = body["cursor_after"]
    return digest.hexdigest(), expected, profile, dict(body, entries=[], cursor_before=cursor)


def measure(size, rounds):
    synthetic_time = datetime.fromtimestamp(STAMP, timezone.utc)
    with TemporaryDirectory(prefix="collection-benchmark-") as directory, \
            patch.object(store, "_now", return_value=synthetic_time), \
            patch.object(network_store, "_now_us", return_value=STAMP * 1_000_000):
        root = Path(directory)
        telemetry = store.TelemetryStore(root / "telemetry.sqlite")
        network = network_store.NetworkStore(root / "network.sqlite", max_storage_bytes=2**31)
        started = CLOCK()
        digest, expected, profile, heartbeat = fixtures(size, telemetry, network)
        fill = (CLOCK() - started) / 1e9
        cfg = SimpleNamespace(sources=[SimpleNamespace(id="ssh", hostname="fixture.invalid")],
                              retention_days=14, heartbeat_timeout_seconds=300)
        samples = defaultdict(list)
        phases = defaultdict(list)
        builder = lambda: build_bootstrap(telemetry, cfg, None)  # noqa: E731
        cache = ConsoleCache(builder)

        def cold():
            fresh = ConsoleCache(builder)
            assert fresh.refresh_once()
            return fresh.read()["data"]["summary"]["sources"][0]

        def refresh():
            cache.invalidate()
            assert cache.refresh_once()
            assert cache.read()["state"] == "ready"

        def write(index, barrier):
            _timer.measurements = phases
            barrier.wait(timeout=10)
            return timed(samples, "concurrent_ingest", lambda: telemetry.ingest(
                "ssh", "fixture.invalid", f"write-{index}", []))

        with ThreadPoolExecutor(max_workers=2) as pool, patch.object(sqlite3, "connect", _connect):
            for i in range(rounds):
                row = timed(samples, "first_load", cold)
                assert [row["ssh_failure_count"], row["ssh_success_count"]] == expected
                assert row["event_count"] == size
                timed(samples, "source", lambda: telemetry.get_source("ssh"))
                timed(samples, "invalidation", refresh)
                assert not timed(samples, "cache_hit", cache.read)["stale"]
                timed(samples, "network_status", network.status)
                timed(samples, "network_heartbeat", lambda: network.ingest(
                    dict(heartbeat, batch_id=f"heartbeat-{i}"), profile, now_us=STAMP * 1_000_000))
                barrier = Barrier(2)
                future = pool.submit(write, i, barrier)
                barrier.wait(timeout=10)
                timed(samples, "background_refresh", refresh)
                assert future.result(timeout=30)["durable"]
        assert len(phases["commit"]) == rounds
        with telemetry._connection() as db:
            source = db.execute("SELECT * FROM sources WHERE source_id='ssh'").fetchone()
            query = inspect_query(db, lambda: telemetry._source(db, source))
        with network.connection() as db:
            net_query = inspect_query(db, lambda: network._counts(db))
            actual = {t: db.execute(f"SELECT count(*) FROM network_{t}").fetchone()[0]
                      for t in ("events", "receipts", "batches", "sources")}
            assert actual == network._counts(db)
        assert actual["receipts"] == actual["events"] == size
        files = {p.name: p.stat().st_size for p in root.iterdir() if p.is_file()}
        return dict(records_per_source=size, seed=SEED, input_sha256=digest, rounds=rounds,
                    fixture_seconds=round(fill, 4), metrics={k: distribution(v)
                    for k, v in sorted({**samples, **phases}.items())},
                    source_summary=query, network_counts=net_query, network_rows=actual,
                    file_bytes=files, disk_bytes=sum(files.values()),
                    peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                    sqlite=sqlite3.sqlite_version, count_difference=0, model_calls=0, network_requests=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=21)
    parser.add_argument("--size", type=int, choices=SIZE_OPTIONS)
    args = parser.parse_args()
    if not 3 <= args.rounds <= 200:
        parser.error("rounds must be within 3..200")
    if args.size:
        print(json.dumps(measure(args.size, args.rounds)))
        return
    for size in SIZE_OPTIONS:
        subprocess.run([sys.executable, __file__, "--size", str(size), "--rounds", str(args.rounds)], check=True)


if __name__ == "__main__":
    main()
