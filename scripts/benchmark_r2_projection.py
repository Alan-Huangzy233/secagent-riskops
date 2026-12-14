"""Measure synthetic v2 projection correctness, staleness and refresh costs.

Run each size in its own process, inside a fresh local directory. No sockets,
production inputs or unbounded operator queries. Full scans are truth only.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import resource
import sqlite3
import statistics
import subprocess
import sys
import tempfile
from threading import Event, Lock, Thread
from time import perf_counter

from app.investigation import network
from app.telemetry import network_search as ns
from app.telemetry.network_protocol import journal_entry
from app.telemetry.network_store import NetworkStore
import benchmark_investigation as rc

V6 = "2001:db8::42"
OTHERS = "203.0.113.30"
START = datetime.fromtimestamp(rc.BASE / 1e6, timezone.utc)
END = datetime.fromtimestamp(rc.BASE / 1e6 + 1, timezone.utc)


class Space:
    """Observed high-water samples, including simultaneous old and staged files."""

    def __init__(self, root):
        self.root = root
        self.peak = {}
        self.phase = "seed"
        self.lock = Lock()
        self.stop = Event()
        self.worker = Thread(target=self._sample, daemon=True)

    def _sample(self):
        while not self.stop.wait(0.01):
            self.measure()

    def measure(self):
        phase = self.phase
        files = {}
        for path in self.root.iterdir():
            try:
                files[path.name] = path.stat().st_size
            except FileNotFoundError:
                pass  # A journal may disappear between list and stat.
        data = dict(
            total=sum(files.values()),
            projection=sum(
                v for k, v in files.items() if not k.startswith("source.db")
            ),
            wal=files.get("source.db-wal", 0),
        )
        with self.lock:
            peak = self.peak.setdefault(phase, {})
            for key, value in data.items():
                peak[key] = max(peak.get(key, 0), value)
        return data

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.worker.join()


def _send(store, profile, cursor, label, rows):
    entries = []
    for n, peer in rows:
        ipv6 = ":" in peer
        destination = "2001:db8::15" if ipv6 else "192.0.2.15"
        protocol = "UDP" if ipv6 else "TCP"
        stamp = rc.BASE + ((n * 73) % 101) // 4
        entries.append(
            journal_entry(
                {
                    "_TRANSPORT": "kernel",
                    "_BOOT_ID": "1" * 32,
                    "__CURSOR": f"r2-{label}-{n}",
                    "__REALTIME_TIMESTAMP": str(stamp),
                    "__MONOTONIC_TIMESTAMP": str(500 + n),
                    "MESSAGE": (
                        f"[UFW BLOCK] IN=eth0 OUT= SRC={peer} DST={destination} "
                        f"LEN=60 PROTO={protocol} SPT=40000 DPT=443"
                    ),
                },
                profile,
            )
        )
    ack = store.ingest(
        dict(
            version=1,
            source_id=profile.source_id,
            profile_revision=profile.revision,
            batch_id=f"r2-{label}-{rows[0][0]}",
            collected_at_us=rc.BASE + 200_000,
            cursor_before=cursor,
            cursor_after=entries[-1]["event"]["journal_cursor"],
            entries=entries,
            reports=[],
            caught_up=True,
        ),
        profile,
        now_us=rc.BASE + 300_000,
    )
    if ack["accepted"] != len(rows):
        raise RuntimeError("synthetic_seed_mismatch")
    return ack["cursor_after"]


def _seed(store, size):
    if size == rc.COUNT:
        rc.seed(store)
        return [(rc.PROFILE.source_id, rc.PEER, None)]
    profiles = [
        rc.PROFILE,
        replace(rc.PROFILE, source_id="bench-b"),
        replace(rc.PROFILE, source_id="bench-c"),
    ]
    cursors = {}
    for start in range(0, size, 100):
        profile = profiles[(start // 100) % len(profiles)]
        rows = [
            (i, rc.PEER if i % 89 == 13 else V6 if i % 101 == 22 else OTHERS)
            for i in range(start, min(size, start + 100))
        ]
        cursors[profile.source_id] = _send(
            store, profile, cursors.get(profile.source_id), "mix", rows
        )
    return [
        (p.source_id, peer, protocol)
        for p in profiles
        for peer, protocol in ((rc.PEER, "TCP"), (V6, "UDP"))
    ]


def _truth(store, scopes):
    # Independently decode every retained source record and sort in Python.
    # The authored protocol tokens are exactly TCP and UDP.
    expected = {scope: [] for scope in scopes}
    digest = hashlib.sha256()
    count = 0
    with closing(
        sqlite3.connect(Path(store.path).as_uri() + "?mode=ro", uri=True)
    ) as db:
        db.execute("PRAGMA query_only=ON")
        for seq, source, stamp, raw in db.execute(
            "SELECT seq,source_id,journal_realtime_us,event_json FROM network_events ORDER BY seq"
        ):
            count += 1
            event = json.loads(raw)
            digest.update(raw.encode())
            key = source, event["src_ip"], event["protocol"]
            if key not in expected:
                key = source, event["src_ip"], None
            if key in expected and rc.BASE <= stamp <= rc.BASE + 1_000_000:
                expected[key].append((stamp, seq, event["event_id"]))
    for values in expected.values():
        values.sort()
    return expected, dict(
        rows=count,
        event_json_sha256=digest.hexdigest(),
        matches=[
            dict(
                source=s,
                peer=p,
                protocol=t,
                count=len(rows),
                keys_sha256=hashlib.sha256(ns._json(rows)).hexdigest(),
                ordered_seq=[r[1] for r in rows],
            )
            for (s, p, t), rows in expected.items()
        ],
    )


def _query(scope):
    source, peer, protocol = scope
    return dict(source_id=source, ip=peer, protocol=protocol, start=START, end=END)


def _read(store, path, scope):
    rows, pages, position = [], 0, None
    begin = perf_counter()
    try:
        while True:
            result = network.search(
                store, path, **_query(scope), limit=20, position=position
            )
            pages += 1
            rows.extend(
                (r["journal_realtime_us"], r["seq"], r["event_id"])
                for r in result["items"]
            )
            position = result["position"]
            if position is None:
                break
            if pages > 5000:
                raise RuntimeError("page_loop")
        status = "ok"
    except network.Expired as exc:
        status = exc.projection["reason"]
    except ns.NetworkSearchUnavailable:
        status = "unavailable"
    return rows, dict(
        status=status, ms=1000 * (perf_counter() - begin), pages=pages, count=len(rows)
    )


def _measure(store, path, expected, repetitions):
    samples = []
    for _ in range(repetitions):
        for case, (scope, truth) in enumerate(expected.items()):
            values, sample = _read(store, path, scope)
            sample["case"] = case
            if sample["status"] == "ok" and values != truth:
                sample["status"] = "mismatch"
            samples.append(sample)
    durations = sorted(s["ms"] for s in samples)
    successes = sum(s["status"] == "ok" for s in samples)
    return dict(
        successes=successes,
        attempts=len(samples),
        success_rate=successes / len(samples),
        p50_ms=statistics.median(durations),
        p95_ms=durations[math.ceil(len(samples) * 0.95) - 1],
        samples=samples,
    )


def _tail(store, profile, label):
    cursor = next(
        (
            s["checkpoint"]
            for s in store.sources()
            if s["source_id"] == profile.source_id
        ),
        None,
    )
    first = 0
    for end in (255, 256, 257):
        for offset in range(first, end, 100):
            rows = [
                (n, rc.PEER if n in (17, 123, 256) else OTHERS)
                for n in range(offset, min(offset + 100, end))
            ]
            cursor = _send(store, profile, cursor, label, rows)
        first = end
        yield end


def _exercise(store, path, scope, expected, space):
    initial = network.search(store, path, **_query(scope), limit=1)
    old_position = initial["position"]
    tests = []
    passed = True
    for count in _tail(store, replace(rc.PROFILE, source_id="bench-other"), "other"):
        rows, sample = _read(store, path, scope)
        sample["truth_match"] = rows == expected
        tests.append(dict(phase="foreign", backlog=count, **sample))
        passed &= rows == expected and sample["status"] == "ok"
    for count in _tail(store, rc.PROFILE, "same"):
        acknowledged = perf_counter()
        rows, sample = _read(store, path, scope)
        if count < 257:
            current, _ = _truth(store, [scope])
            sample["truth_match"] = rows == current[scope]
            passed &= sample["status"] == "ok" and sample["truth_match"]
        tests.append(dict(phase="same", backlog=count, **sample))
    first_expired = perf_counter()
    passed &= sample["status"] == "tail_limit" and not rows
    space.phase = "refresh"
    begin = perf_counter()
    pause = network.refresh(store, path, max_batches=1)
    first_ms = (perf_counter() - begin) * 1000
    space.measure()
    _, sample = _read(store, path, scope)
    tests.append(dict(phase="paused", backlog=257, **sample))
    passed &= not pause["ready"] and sample["status"] == "tail_limit"
    begin = perf_counter()
    complete = network.refresh(store, path)
    second_ms = (perf_counter() - begin) * 1000
    recovered, sample = _read(store, path, scope)
    finished = perf_counter()
    tests.append(dict(phase="resumed", backlog=0, **sample))
    passed &= complete["caught_up"] and complete["resumed"] and sample["status"] == "ok"
    passed &= complete["count"] == pause["count"] + complete["added"]
    cursor_expired = False
    if old_position:
        try:
            network.search(store, path, **_query(scope), limit=1, position=old_position)
        except network.Expired as exc:
            cursor_expired = exc.projection["reason"] == "cursor_changed"
        passed &= cursor_expired
    return recovered, dict(
        passed=passed,
        old_cursor_expired=cursor_expired if old_position else None,
        resumed=complete,
        paused=pause,
        first_ms=first_ms,
        resumed_ms=second_ms,
        total_refresh_ms=first_ms + second_ms,
        foreign_expired_ms=0 if all(s["status"] == "ok" for s in tests[:3]) else None,
        first_expired_to_success_ms=1000 * (finished - first_expired),
        acknowledged_to_success_ms=1000 * (finished - acknowledged),
        probes=tests,
        available=sum(s["status"] == "ok" for s in tests),
        attempts=len(tests),
    )


def trial(root, size, repetitions):
    store = NetworkStore(root / "source.db", max_storage_bytes=536870912)
    path = root / "projection.db"
    with Space(root) as space:
        begin = perf_counter()
        scopes = _seed(store, size)
        seed_ms = (perf_counter() - begin) * 1000
        space.measure()
        expected, truth = _truth(store, scopes)
        passed = truth["rows"] == size
        if size == rc.COUNT:
            passed &= truth["matches"][0]["ordered_seq"] == sorted(
                n + 1 for n in rc.HITS
            )
        direct = _measure(store, None, {scopes[0]: expected[scopes[0]]}, 1)
        passed &= direct["samples"][0]["status"] in ("ok", "unavailable")
        space.phase = "build"
        begin = perf_counter()
        initial = network.build(store, path)
        build_ms = (perf_counter() - begin) * 1000
        built = space.measure()
        space.phase = "query"
        steady = _measure(store, path, expected, repetitions)
        passed &= steady["success_rate"] == 1 and initial["count"] == size
        space.phase = "append"
        recovered, update = _exercise(
            store, path, scopes[0], expected[scopes[0]], space
        )
        final, refreshed_truth = _truth(store, scopes)
        passed &= update["passed"] and recovered == final[scopes[0]]
        passed &= refreshed_truth["rows"] == size + 514
        after = _measure(store, path, final, 1)
        passed &= after["success_rate"] == 1
        end = space.measure()
    return dict(
        passed=passed,
        rows=size,
        seed_ms=seed_ms,
        truth=truth,
        direct_first_scope=direct,
        initial=initial,
        build_ms=build_ms,
        built_bytes=built,
        indexed=steady,
        update=update,
        refreshed_truth=refreshed_truth,
        refreshed=after,
        final_bytes=end,
        sampled_peak_bytes=space.peak,
        process_peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        * 1024,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[rc.COUNT, 50_000])
    parser.add_argument("--repetitions", type=int, default=21)
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1 <= args.repetitions <= 100 or any(
        not 600 <= n <= 50_000 for n in args.sizes
    ):
        parser.error("Use 600–50000 rows and 1–100 repetitions.")
    if args.child:
        with tempfile.TemporaryDirectory() as folder:
            print(json.dumps(trial(Path(folder), args.sizes[0], args.repetitions)))
        return 0
    trials = []
    for size in args.sizes:
        raw = subprocess.check_output(
            [
                sys.executable,
                __file__,
                "--child",
                "--sizes",
                str(size),
                "--repetitions",
                str(args.repetitions),
            ]
        )
        trials.append(json.loads(raw))
    passed = all(result["passed"] for result in trials)
    print(
        json.dumps(
            dict(
                passed=passed,
                python=sys.version.split()[0],
                sqlite=sqlite3.sqlite_version,
                sample_period_ms=10,
                repetitions=args.repetitions,
                local_synthetic=True,
                limits=dict(
                    seconds=ns.DEADLINE_SECONDS,
                    steps=ns.MAX_VM_STEPS,
                    json_bytes=ns.MAX_JSON_BYTES,
                    tail=network.MAX_TAIL,
                ),
                trials=trials,
            ),
            indent=2,
        )
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
