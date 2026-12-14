"""Durable SSH writer contracts. No clock measurements or performance assertions."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from itertools import count
import json
import random
import shutil
import sqlite3
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import patch
import uuid

import pytest

from app.telemetry import source_totals, store

NOW = datetime(2026, 10, 15, 12, tzinfo=timezone.utc)


def message(key, *, at=0, user=None, address="192.0.2.93", success=False):
    stamp = NOW - timedelta(seconds=300 - at)
    event = dict(
        event_id=str(key),
        timestamp=stamp.isoformat(),
        identifier="systemd",
        message="例行维护 ✔",
    )
    if user:
        kind = "Accepted publickey" if success else "Failed password"
        event.update(
            identifier="sshd",
            message=f"{kind} for {user} from {address} port 2200 ssh2",
        )
    return event


@pytest.fixture(autouse=True)
def fixed_clock(monkeypatch):
    monkeypatch.setattr(store, "_now", lambda: NOW)


def writer(path, mode):
    if mode:
        return store.TelemetryStore(path, batch_writes=True)
    return store.TelemetryStore(path)


def state(db):
    with db._connection() as conn:
        assert conn.execute("PRAGMA integrity_check").fetchall()[0][0] == "ok"
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2
        tables = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        ]
        assert all(name.replace("_", "").isalnum() for name in tables)
        # The same primary keys, contents, receipt order, evidence snapshots
        # and deterministic incident identities must survive every new call.
        return {
            key: [tuple(row) for row in conn.execute(f'SELECT * FROM "{key}"')]
            for key in sorted(tables)
        }


def versions(tmp_path):
    origin = writer(tmp_path / "original.sqlite", False)
    new = tmp_path / "candidate.sqlite"
    shutil.copyfile(origin.path, new)
    return origin, writer(new, True)


def check_reference(db):
    a = message("one", user="sample")
    b = dict(
        a,
        timestamp=(NOW - timedelta(seconds=300))
        .astimezone(timezone(timedelta(hours=8)))
        .isoformat(),
    )
    first = db.ingest("east", "east.invalid", "alpha", [a, b, a])
    assert first["accepted"] == 1 and first["duplicates"] == 2
    again = db.ingest("east", "east.invalid", "alpha", [a, b, a])
    assert (
        again["replayed_batch"] and again["duplicates"] == 3 and again["accepted"] == 0
    )
    changed = dict(a, message="different")
    old = state(db)
    with pytest.raises(ValueError, match="batch_id was already"):
        db.ingest("east", "east.invalid", "alpha", [a, changed])
    for packet in (
        [message("new"), changed],
        [a, changed],
        [message("x"), dict(message("x"), message="different")],
    ):
        with pytest.raises(ValueError, match="event_id was already"):
            db.ingest("east", "east.invalid", "beta", packet)
        assert state(db) == old
    assert db.ingest("west", "west.invalid", "beta", [changed])["accepted"] == 1
    assert source_totals.verify(db)["differing_groups"] == 0


@pytest.mark.parametrize("mode", [False, True], ids=["reference", "opt_in"])
def test_normalization_replay_cross_source_and_error_precedence(tmp_path, mode):
    check_reference(writer(tmp_path / "a.sqlite", mode))


def test_explicit_opt_in_and_safe_default(tmp_path):
    baseline = writer(tmp_path / "db.sqlite", False)
    assert baseline.batch_writes is False
    active = writer(baseline.path, True)
    assert active.batch_writes is True
    assert store.TelemetryStore(baseline.path).batch_writes is False
    for invalid in (1, 0, None, "yes", object()):
        p = tmp_path / "invalid.sqlite"
        with pytest.raises(ValueError, match="batch_writes"):
            store.TelemetryStore(p, batch_writes=invalid)
        assert not p.exists()


def test_both_paths_agree_after_each_read_receipt_and_evidence_change(tmp_path):
    left, right = versions(tmp_path)
    calls = [
        ("east", [message(i, user="sample", at=i) for i in (2, 0, 1, 1, 3)]),
        ("west", [message(i, user="sample", at=i) for i in (0, 3, 4)]),
        ("east", [message("ok", user="sample", at=7, success=True)]),
        (
            "west",
            [
                message(i, user="sample", at=i, address="2001:db8:1::3")
                for i in (8, 7, 6, 5)
            ],
        ),
        ("east", [message(i, user="sample", at=i) for i in (3, 0, 1, 4)]),
        ("east", []),
    ]
    for idx, (sid, rows) in enumerate(calls):
        output = []
        for db in (left, right):
            ids = count(1000 + idx * 100)
            with patch.object(
                store, "uuid", SimpleNamespace(uuid4=lambda: uuid.UUID(int=next(ids)))
            ):
                claim = (sid, sid + ".invalid", "batch-" + str(idx), rows)
                extra = dict(
                    reports=[dict(code="coverage_start", message="synthetic")]
                    if idx == 0
                    else []
                )
                answer = db.ingest(*claim, **extra)
                replay = db.ingest(*claim)
                assert replay["replayed_batch"] and replay["duplicates"] == len(rows)
                output.append(
                    (answer, replay, db.list_incidents(), db.get_source(sid), state(db))
                )
        assert output[0] == output[1]
    assert left.list_incidents()
    assert left.list_sources() == right.list_sources()
    assert len(state(right)["incident_evidence"]) >= 4


@pytest.mark.parametrize("width", [0, 1, 19, 20, 21, 200, 500])
def test_legal_width_boundaries_and_receipt_proof(tmp_path, width):
    left, right = versions(tmp_path)
    rows = [message(f"新-{i:03}-?'quote") for i in range(width)]
    if width > 1:
        rows[-1] = dict(rows[0])
    results = []
    for db in (left, right):
        writes = []
        for name in ("same", "same", "other"):
            writes.append(db.ingest("α", "fixture.invalid", name, rows))
        assert writes[0]["accepted"] == width - int(width > 1)
        assert writes[1]["replayed_batch"] and writes[2]["duplicates"] == width
        with pytest.raises(ValueError, match="at most 500"):
            db.ingest(
                "α", "fixture.invalid", "oversized", [message(i) for i in range(501)]
            )
        results.append((writes, state(db)))
    assert results[0] == results[1]


def test_query_variable_limits_and_wide_unicode_input(tmp_path, monkeypatch):
    original = store.TelemetryStore._connection

    @contextmanager
    def reduced(*args, **kwargs):
        with original(*args, **kwargs) as db:
            db.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 24)
            yield db

    left, right = versions(tmp_path)
    monkeypatch.setattr(store.TelemetryStore, "_connection", reduced)
    rows = [message(i) for i in range(201)]
    rows[12] = dict(message("边" * 2048), message=chr(0x1F64C) * 65536)
    rows[-1] = rows[12]
    for active in (left, right):
        assert active.ingest("east", "node", "mixed", rows)["accepted"] == 200
        assert active.ingest("east", "node", "again", rows)["duplicates"] == 201
    assert state(left) == state(right)


@pytest.mark.parametrize(
    "target", ["event_receipts", "events", "batches", "source_collection"]
)
def test_failure_in_the_middle_of_a_transaction_preserves_old_state(tmp_path, target):
    db = writer(tmp_path / "a.sqlite", True)
    with db._connection(write=True) as sql:
        condition = (
            "WHEN NEW.event_id='13'" if target in ("event_receipts", "events") else ""
        )
        sql.execute(f"""CREATE TRIGGER fail_case BEFORE INSERT ON {target} {condition}
                     BEGIN SELECT RAISE(ABORT,'exercise_interruption'); END""")
    before = state(db)
    data = [message(i) for i in range(30)]
    with pytest.raises(sqlite3.IntegrityError, match="exercise_interruption"):
        db.ingest("east", "node", "attempt", data)
    assert state(db) == before
    again = writer(db.path, False)
    with again._connection(write=True) as sql:
        sql.execute("DROP TRIGGER fail_case")
    assert again.ingest("east", "node", "attempt", data)["accepted"] == 30
    assert db.ingest("east", "node", "attempt", data)["replayed_batch"]
    assert source_totals.verify(db)["differing_groups"] == 0


def test_old_writer_and_new_writer_share_busy_database_without_double_commit(tmp_path):
    old = writer(tmp_path / "a.sqlite", False)
    opt = writer(old.path, True)
    rendezvous = Barrier(2)
    data = [message(i) for i in range(50)]

    def submit(db):
        rendezvous.wait(timeout=20)
        return db.ingest("east", "node", "pair", data)

    with ThreadPoolExecutor(max_workers=2) as workers:
        replies = list(workers.map(submit, [old, opt]))
    assert sorted(x["accepted"] for x in replies) == [0, 50]
    assert sum(x["replayed_batch"] for x in replies) == 1
    assert old.get_source("east")["event_count"] == 50
    assert source_totals.verify(opt)["differing_groups"] == 0


def test_reader_sees_all_or_none_of_the_batch(tmp_path, monkeypatch):
    active = writer(tmp_path / "a.sqlite", True)
    read = writer(active.path, False)
    active.ingest("east", "node", "first", [message("first")])
    entered = Event()
    release = Event()
    original = store.collection.record_batch

    def pause(*args, **kwargs):
        original(*args, **kwargs)
        entered.set()
        assert release.wait(30)

    monkeypatch.setattr(store.collection, "record_batch", pause)
    with ThreadPoolExecutor(max_workers=1) as workers:
        pending = workers.submit(
            active.ingest, "east", "node", "more", [message(i) for i in range(23)]
        )
        try:
            assert entered.wait(30)
            assert read.get_source("east")["event_count"] == 1
            assert not pending.done()
        finally:
            release.set()
        assert pending.result(timeout=30)["durable"]
    assert read.get_source("east")["event_count"] == 24


def test_summary_backfill_edit_delete_expiry_and_older_sender(tmp_path, monkeypatch):
    db = writer(tmp_path / "a.sqlite", True)
    old = writer(db.path, False)
    db.ingest("east", "node", "one", [message(i) for i in (1, 5, 9)])
    source_totals.reset(old)
    assert not source_totals.backfill(db, limit=2)["ready"]
    db.ingest("east", "node", "two", [message(i) for i in (0, 6, 5)])
    old.ingest("east", "node", "three", [message(i) for i in (2, 3, 7)])
    with db._connection(write=True) as conn:
        conn.execute("DELETE FROM events WHERE event_id IN ('0','9')")
        conn.execute("UPDATE events SET event_type='other' WHERE event_id IN ('1','6')")
    for _ in range(10):
        if source_totals.backfill(old, limit=2)["ready"]:
            break
    assert source_totals.verify(db) == dict(ready=True, differing_groups=0)
    count_before = db.get_source("east")["event_count"]
    assert count_before == 6
    prior = state(db)
    monkeypatch.setattr(store, "_now", lambda: NOW + timedelta(days=16))
    assert db.cleanup() == dict(deleted_events=count_before, deleted_batches=0)
    assert db.get_source("east")["event_count"] == 0
    assert old.ingest("east", "node", "one", [message(i) for i in (1, 5, 9)])[
        "replayed_batch"
    ]
    current = state(db)
    assert current["event_receipts"] == prior["event_receipts"]
    assert current["batches"] == prior["batches"]
    assert source_totals.verify(db)["differing_groups"] == 0


def test_seeded_interleaved_replay_conflicts_and_randomized_order(tmp_path):
    left, right = versions(tmp_path)
    rng = random.Random(519890)
    for index in range(35):
        source = rng.choice(("east", "west", "north"))
        rows = [message(rng.randrange(35), at=2) for _ in range(rng.randrange(27))]
        if rows and index % 6 == 0:
            rows.append(dict(rows[0], message="changed"))
        results = []
        for instance in (left, right):
            try:
                output = instance.ingest(source, "sample.invalid", str(index), rows)
            except ValueError as exc:
                output = str(exc)
                assert "event_id was already used" in output
            results.append(output)
        assert results[0] == results[1]
    assert state(left) == state(right)
    assert left.list_sources() == right.list_sources()


def test_contains_no_raw_unrecognized_fields(tmp_path):
    fresh = writer(tmp_path / "a.sqlite", True)
    row = dict(message("item"), unrecognized="ignored-synthetic-marker")
    fresh.ingest("east", "node", "one", [row])
    document = json.loads(state(fresh)["events"][0][9])
    assert (
        "unrecognized" not in document
        and "ignored-synthetic-marker" not in json.dumps(document)
    )


@pytest.mark.parametrize("target", ["event_receipts", "events", "batches"])
def test_silently_ignored_insert_cannot_produce_a_durable_ack(tmp_path, target):
    """A successful SQL call can still insert fewer rows than requested."""
    db = writer(tmp_path / "ignored.sqlite", True)
    with db._connection(write=True) as sql:
        condition = "" if target == "batches" else "WHEN NEW.event_id='13'"
        sql.execute(f"""CREATE TRIGGER ignore_row BEFORE INSERT ON {target} {condition}
                     BEGIN SELECT RAISE(IGNORE); END""")
    before = state(db)
    data = [message(i) for i in range(20)]
    with pytest.raises(sqlite3.IntegrityError):
        db.ingest("east", "node", "attempt", data)
    assert state(db) == before
    with db._connection(write=True) as sql:
        sql.execute("DROP TRIGGER ignore_row")
    reply = db.ingest("east", "node", "attempt", data)
    assert reply["durable"] and reply["accepted"] == 20
    assert writer(db.path, False).ingest("east", "node", "attempt", data)[
        "replayed_batch"
    ]


def test_large_unicode_batches_bound_snapshot_memory_and_keep_order(tmp_path):
    # Above the preparation limit with wide text and escaping. Both boundary
    # paths must keep every row and the same durable response.
    left, right = versions(tmp_path)
    text = "\x01" * 1000 + chr(0x1F642) * 64000
    original = [dict(message(i), message=text) for i in range(17)]
    original.extend([original[3], original[16]])
    batch = ("east", "node", "large", original)
    claims = [db.ingest(*batch) for db in (left, right)]
    assert claims[0] == claims[1] and claims[0]["accepted"] == 17
    assert claims[1]["duplicates"] == 2 and state(left) == state(right)
    with patch.object(store, "_now", lambda: NOW):
        assert left.ingest(*batch) == right.ingest(*batch)


def test_opt_in_uses_one_indexed_lookup_inside_the_writer_lock(tmp_path, monkeypatch):
    replies = {}
    original = store.TelemetryStore._connection
    original_json = store._json
    selected = []
    encoded_at = []
    in_transaction = False

    @contextmanager
    def observed(*args, **kwargs):
        nonlocal in_transaction
        with original(*args, **kwargs) as db:
            writing = kwargs.get("operation") == "ingest"
            if writing:
                in_transaction = db.in_transaction
                db.set_trace_callback(
                    lambda sql: (
                        selected.append(sql)
                        if "FROM event_receipts WHERE" in sql
                        else None
                    )
                )
            try:
                yield db
            finally:
                if writing:
                    db.set_trace_callback(None)
                    in_transaction = False

    def encode(data):
        if isinstance(data, dict) and "record_hash" in data and "source_id" in data:
            encoded_at.append(in_transaction)
        return original_json(data)

    left, right = versions(tmp_path)
    monkeypatch.setattr(store.TelemetryStore, "_connection", observed)
    monkeypatch.setattr(store, "_json", encode)
    for db in (left, right):
        selected.clear()
        encoded_at.clear()
        replies[db.batch_writes] = db.ingest(
            "east", "node", "regular", [message(i) for i in range(20)]
        )
        assert encoded_at == [not db.batch_writes] * 20
        assert len(selected) == (1 if db.batch_writes else 20)
        if db.batch_writes:
            assert "event_id IN (" in selected[0]
    assert replies[False] == replies[True]
    assert state(left) == state(right)


def test_prepared_rows_never_write_without_a_transaction_or_exceed_text_cache(
    tmp_path, monkeypatch
):
    from app.telemetry import event_batch

    packets = [store._normalize(message(i), NOW) for i in range(4)]
    monkeypatch.setattr(event_batch, "_MAX_CACHED_BYTES", 1)
    plan = event_batch.EventBatch("east", "node", store._iso(NOW), packets, store._json)
    assert all(text is None for _, _, _, text in plan._rows)
    from contextlib import closing

    with closing(sqlite3.connect(":memory:")) as db:
        with pytest.raises(RuntimeError, match="transaction"):
            plan.write(db)
    old, active = versions(tmp_path)
    payload = ("east", "node", "ordinary", [message(i) for i in range(4)])
    assert old.ingest(*payload) == active.ingest(*payload)
    assert state(old) == state(active)


def test_read_only_team_store_cannot_become_a_collector(tmp_path):
    from app.team.evidence import Snapshot

    path = tmp_path / "unused.sqlite"
    copy = Snapshot(SimpleNamespace(database_path=path, retention_days=14))
    assert copy.batch_writes is False
    with pytest.raises(AttributeError):
        copy.batch_writes = True
    with pytest.raises(ValueError, match="no collectors"):
        copy.ingest("east", "node", "invalid", [message(1)])
    assert not path.exists()


@pytest.mark.parametrize(
    "bind_limit,events,expected_pages",
    [
        (900, 20, [20]),
        (900, 65, [32, 32, 1]),
        (320, 63, [32, 31]),
        (239, 49, [23, 23, 3]),
        (24, 5, [2, 2, 1]),
        (10, 3, [1, 1, 1]),
    ],
)
def test_parameterized_event_inserts_are_bounded_and_ordered(
    tmp_path, monkeypatch, bind_limit, events, expected_pages
):
    active = writer(tmp_path / "active.sqlite", True)
    original = active._connection
    sizes = []
    receipt_calls = []
    source = "east'?"

    class Capture:
        def __init__(self, db):
            self.db = db

        def __getattr__(self, name):
            return getattr(self.db, name)

        def execute(self, sql, *args):
            if sql.startswith("INSERT INTO events("):
                assert self.db.in_transaction
                assert source not in sql
                assert len(args[0]) == sql.count("?") <= bind_limit
                sizes.append(len(args[0]) // 10)
            return self.db.execute(sql, *args)

        def executemany(self, sql, *args):
            if sql.startswith("INSERT INTO event_receipts"):
                receipt_calls.append(sql)
            return self.db.executemany(sql, *args)

    @contextmanager
    def watched(**options):
        with original(**options) as db:
            db.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, bind_limit)
            yield Capture(db)

    monkeypatch.setattr(active, "_connection", watched)
    payload = [message("it's-" + str(i)) for i in range(events)]
    assert active.ingest(source, "node", "first", payload)["accepted"] == events
    assert sizes == expected_pages and len(receipt_calls) == 1
    assert active.ingest(source, "node", "again", payload)["duplicates"] == events
    assert sizes == expected_pages and len(receipt_calls) == 1
    with original() as db:
        assert [
            row[0] for row in db.execute("SELECT event_id FROM events ORDER BY rowid")
        ] == [row["event_id"] for row in payload]
    assert source_totals.verify(active)["differing_groups"] == 0


@pytest.mark.parametrize("failure", ["IGNORE", "ABORT,'batch_page'"])
def test_short_or_failed_second_page_rolls_back_receipts_events_and_summaries(
    tmp_path, failure
):
    old, active = versions(tmp_path)
    for instance in (old, active):
        instance.ingest("east", "node", "before", [message("stable")])
    with active._connection(write=True) as db:
        db.execute(f"""CREATE TRIGGER short_event BEFORE INSERT ON events
                     WHEN NEW.event_id='58' BEGIN SELECT RAISE({failure}); END""")
    prior = state(active)
    data = [message(i) for i in range(95)]
    with pytest.raises(sqlite3.IntegrityError):
        active.ingest("east", "node", "retry", data)
    assert prior == state(active)
    with active._connection(write=True) as db:
        db.execute("DROP TRIGGER short_event")
    for instance in (old, active):
        assert instance.ingest("east", "node", "retry", data)["accepted"] == 95
    assert state(active) == state(old)


def test_short_sql_limit_restricts_lookup_and_values(tmp_path, monkeypatch):
    from app.telemetry.event_batch import EventBatch

    packets = [store._normalize(message(i), NOW) for i in range(260)]
    plan = EventBatch("east", "node", store._iso(NOW), packets, store._json)
    active = writer(tmp_path / "short.sqlite", True)
    active.ingest("east", "node", "empty", [])
    with active._connection(write=True) as db:
        db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 400)
        assert len(plan.write(db)) == 260
        assert plan.write(db) == []
    assert source_totals.verify(active)["differing_groups"] == 0


@pytest.mark.parametrize("size", [33, 200, 500])
def test_multi_page_packets_only_serialize_new_receipts(tmp_path, monkeypatch, size):
    old, active = versions(tmp_path)
    initial = [message(i) for i in range(size)]
    for instance in (old, active):
        instance.ingest("east", "node", "existing", initial)
    original = store._json
    seen = []

    def observe(data):
        if isinstance(data, dict) and "record_hash" in data and "source_id" in data:
            seen.append(data["event_id"])
        return original(data)

    with monkeypatch.context() as patches:
        patches.setattr(store, "_json", observe)
        assert active.ingest("east", "node", "existing", initial)["replayed_batch"]
        assert active.ingest("east", "node", "overlap", initial)["duplicates"] == size
        assert not seen
        partly = initial[:-1] + [message("new")]
        assert active.ingest("east", "node", "partial", partly)["accepted"] == 1
        assert seen == ["new"]
        with pytest.raises(ValueError, match="event_id was already"):
            active.ingest(
                "east",
                "node",
                "conflict",
                [
                    message("uncommitted"),
                    *initial[1:-1],
                    dict(initial[0], message="changed"),
                ],
            )
        assert seen == ["new"]
    assert old.ingest("east", "node", "existing", initial)["replayed_batch"]
    old.ingest("east", "node", "overlap", initial)
    old.ingest("east", "node", "partial", partly)
    assert state(active) == state(old)


def test_deferred_pages_respect_byte_cap_and_keep_oversize_rows_in_order(
    tmp_path, monkeypatch
):
    import sys
    from app.telemetry import event_batch

    old, active = versions(tmp_path)
    original = active._connection
    sizes = []
    recorded = []
    cap = 2048  # two regular snapshots, less than the size of one wide message
    monkeypatch.setattr(event_batch, "_MAX_CACHED_BYTES", cap)

    class Observe:
        def __init__(self, db):
            self.db = db

        def __getattr__(self, name):
            return getattr(self.db, name)

        def execute(self, sql, *args):
            if sql.startswith("INSERT INTO events("):
                texts = args[0][9::10]
                sizes.append(len(texts))
                assert len(texts) == 1 or sum(map(sys.getsizeof, texts)) <= cap
                recorded.extend(json.loads(row)["event_id"] for row in texts)
            return self.db.execute(sql, *args)

        def executemany(self, sql, *args):
            assert not sql.startswith("INSERT INTO events(")
            return self.db.executemany(sql, *args)

    @contextmanager
    def watched(**options):
        with original(**options) as db:
            yield Observe(db)

    monkeypatch.setattr(active, "_connection", watched)
    events = [message(i) for i in range(51)]
    for position in (0, 19, 20, 50):
        events[position]["message"] = "扫码" * 2000
    expected = old.ingest("east", "node", "text", events)
    assert active.ingest("east", "node", "text", events) == expected
    assert recorded == [item["event_id"] for item in events]
    assert sizes.count(1) >= 4 and max(sizes) > 1
    assert state(active) == state(old)
