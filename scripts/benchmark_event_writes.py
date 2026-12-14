"""Paired experiment isolating the cost of summary triggers on real writes.

Both databases are new, disposable fixtures. Only the no-trigger baseline omits
the projection. Order is randomized in pairs to reduce time-dependent I/O bias.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from app.telemetry import source_totals, store
from benchmark_collection import CLOCK, STAMP, SEED, distribution, _connect, _timer


def simulate(rounds=41, batch_size=20):
    rng = random.Random(SEED)
    variants = ("without_triggers", "incremental")
    phases = {key: {p: [] for p in ("write_lock", "execute", "commit", "total", "read")} for key in variants}
    with TemporaryDirectory(prefix="event-writes-") as work, patch.object(
            store, "_now", return_value=datetime.fromtimestamp(STAMP, timezone.utc)):
        databases = {name: store.TelemetryStore(Path(work) / (name + ".sqlite")) for name in variants}
        baseline = databases["without_triggers"]
        source_totals.reset(baseline, disable=True)
        with baseline._connection(write=True) as db:
            for name in source_totals._TRIGGERS:
                db.execute(f"DROP TRIGGER {name}")

        def read(database, gate):
            gate.wait(timeout=10)
            start = CLOCK()
            source = database.get_source("synthetic")
            return (CLOCK() - start) / 1e6, source["event_count"] if source else 0

        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(sqlite3, "connect", _connect):
            for i in range(rounds):
                records = [dict(event_id=str(i * batch_size + j), identifier="sshd",
                                timestamp=datetime.fromtimestamp(STAMP - i, timezone.utc).isoformat(),
                                message="Synthetic service health") for j in range(batch_size)]
                for name in rng.sample(variants, 2):
                    gate = Barrier(2)
                    db = databases[name]
                    counters = phases[name]
                    _timer.measurements = counters
                    future = pool.submit(read, db, gate)
                    gate.wait(timeout=10)
                    started = CLOCK()
                    receipt = db.ingest("synthetic", "fixture.invalid", str(i), records)
                    counters["total"].append((CLOCK() - started) / 1e6)
                    latency, count = future.result(timeout=30)
                    assert receipt["accepted"] == batch_size and count in (i * batch_size, (i + 1) * batch_size)
                    counters["read"].append(latency)
        del _timer.measurements
        for db in databases.values():
            assert db.get_source("synthetic")["event_count"] == rounds * batch_size
        assert source_totals.verify(databases["incremental"])["differing_groups"] == 0
        assert all(len(v) == rounds for group in phases.values() for v in group.values())
        return dict(seed=SEED, rounds=rounds, batch_size=batch_size, count_difference=0,
                    metrics={k: {p: distribution(values) for p, values in group.items()}
                             for k, group in phases.items()})


if __name__ == "__main__":
    print(json.dumps(simulate(), sort_keys=True))
