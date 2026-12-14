"""Measure exact peer lookup over authored records. No service or socket access."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
from pathlib import Path
import statistics
import tempfile
from time import perf_counter
from unittest.mock import patch

from app.telemetry import network_search
from app.telemetry.network_parse import SourceProfile
from app.telemetry.network_protocol import journal_entry
from app.telemetry.network_store import NetworkStore

BASE = 1_800_000_000_000_000
PEER = "198.51.100.27"
HITS = {13, 800, 10_778, 11_988, 12_012}
COUNT = 12_037
PROFILE = SourceProfile(
    source_id="bench-network",
    ruleset_sha256="b" * 64,
    log_labels=("[UFW BLOCK]",),
    rejection_labels=("[UFW BLOCK]",),
    local_input_labels=("[UFW BLOCK]",),
    local_input_interfaces=("eth0",),
)


def seed(store):
    cursor = None
    for start in range(0, COUNT, 100):
        events = []
        for index in range(start, min(start + 100, COUNT)):
            peer = PEER if index in HITS else "203.0.113.30"
            events.append(
                journal_entry(
                    {
                        "_TRANSPORT": "kernel",
                        "_BOOT_ID": "1" * 32,
                        "__CURSOR": f"bench-{index}",
                        "__REALTIME_TIMESTAMP": str(BASE + index // 4),
                        "__MONOTONIC_TIMESTAMP": str(100 + index),
                        "MESSAGE": (
                            f"[UFW BLOCK] IN=eth0 OUT= SRC={peer} DST=192.0.2.15 "
                            "LEN=60 PROTO=TCP SPT=40000 DPT=443 WINDOW=1024 RES=0x00 SYN URGP=0"
                        ),
                    },
                    PROFILE,
                )
            )
        ack = store.ingest(
            dict(
                version=1,
                source_id=PROFILE.source_id,
                profile_revision=PROFILE.revision,
                batch_id=f"bench-{start}",
                collected_at_us=BASE + COUNT,
                cursor_before=cursor,
                cursor_after=events[-1]["event"]["journal_cursor"],
                entries=events,
                reports=[],
                caught_up=True,
            ),
            PROFILE,
            now_us=BASE + COUNT,
        )
        assert ack["accepted"] == len(events)
        cursor = ack["cursor_after"]


def measure(operation, repetitions):
    elapsed, decoded, states = [], [], []
    original = network_search._event

    def count(*args, **kwargs):
        decoded[-1] += 1
        return original(*args, **kwargs)

    with patch.object(network_search, "_event", count):
        for _ in range(repetitions):
            decoded.append(0)
            start = perf_counter()
            try:
                result = operation()
            except network_search.NetworkSearchUnavailable:
                states.append("unavailable")
            else:
                assert [item["seq"] - 1 for item in result["items"]] == sorted(HITS)
                states.append("ok")
            elapsed.append((perf_counter() - start) * 1000)
    assert len(set(states)) == 1
    return dict(
        state=states[0],
        decoded_range=[min(decoded), max(decoded)],
        decoded=decoded,
        repetitions=repetitions,
        p50_ms=statistics.median(elapsed),
        p95_ms=sorted(elapsed)[math.ceil(0.95 * repetitions) - 1],
        samples_ms=elapsed,
    )


def trial(root, *, baseline_only=False, repetitions=21):
    store = NetworkStore(root / "network.db", max_storage_bytes=536870912)
    seed(store)
    params = dict(
        source_id=PROFILE.source_id,
        ip=PEER,
        limit=20,
        start=datetime.fromtimestamp(BASE / 1e6, timezone.utc),
        end=datetime.fromtimestamp(BASE / 1e6 + 1, timezone.utc),
    )
    result = dict(
        events=COUNT,
        hits=len(HITS),
        db_bytes=Path(store.path).stat().st_size,
        baseline=measure(
            lambda: network_search.search_events(store, **params), repetitions
        ),
    )
    if baseline_only:
        return result
    from app.investigation.network import build, search

    projection = root / "projection.db"
    start = perf_counter()
    result["build"] = build(store, projection)
    result["build_seconds"] = perf_counter() - start
    result["projection_bytes"] = projection.stat().st_size
    result["projected"] = measure(
        lambda: search(store, projection, **params), repetitions
    )
    assert result["projected"]["state"] == "ok"
    return result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(trial(Path(folder)), indent=2))
