"""Parity and rollback for bounded batch preparation and source summaries."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import random
import sqlite3

import pytest

from app.telemetry import collection, source_totals, store


NOW = datetime(2026, 11, 2, 9, tzinfo=timezone.utc)
STAMP = store._iso(NOW)


@pytest.fixture(autouse=True)
def fixed(monkeypatch):
    monkeypatch.setattr(store, "_now", lambda: NOW)


def packet(size):
    return [
        dict(
            event_id=f"e{n:03}",
            timestamp=STAMP,
            identifier="sshd",
            message="maintenance ✔",
        )
        for n in range(size)
    ]


def fingerprint(record):
    raw = {"priority": None, "unit": "", **record}
    content = json.dumps(raw, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(content.encode()).hexdigest()


def test_repeat_parsing_is_bounded_local_and_fingerprints_are_never_reused(
    tmp_path, monkeypatch
):
    calls = []
    original = store._classify

    def observed(*args):
        calls.append(args)
        return original(*args)

    monkeypatch.setattr(store, "_classify", observed)
    with store.TelemetryStore(tmp_path / "test.sqlite", batch_writes=True) as writer:
        items = packet(10)
        for i, item in enumerate(items):
            item.update(
                priority=str(i % 8),
                message="Failed password for fixture from 192.0.2.2 port 17 ssh2",
            )
        items[1].update(identifier="other")
        items[2].update(unit="ssh.service")
        items[3].update(identifier="", unit="ssh.service")
        items[4].update(message=items[4]["message"] + " ")
        items[5].update(message="x" * 1025)
        items[6].update(message="x" * 1025)
        for n in range(2):
            calls.clear()
            result = writer.ingest("east", "example.invalid", f"batch-{n}", items)
            assert result["accepted"] == (10 if n == 0 else 0)
            assert len(calls) == 7
        with writer._connection() as db:
            hashes = [
                row[0]
                for row in db.execute(
                    "SELECT record_hash FROM event_receipts ORDER BY rowid"
                )
            ]
            docs = [
                json.loads(row[0])
                for row in db.execute("SELECT record_json FROM events ORDER BY rowid")
            ]
        assert hashes == [fingerprint(i) for i in items]
        for item, doc in zip(items, docs, strict=True):
            expected = store._normalize(item, NOW)
            assert all(doc[k] == v for k, v in expected.items())
        with pytest.raises(ValueError, match="priority"):
            writer.ingest(
                "east", "example.invalid", "bad", [items[0], dict(items[0], priority=8)]
            )
        with pytest.raises(ValueError, match="event_id was already"):
            writer.ingest(
                "east", "example.invalid", "conflict", [dict(items[0], priority="2")]
            )
        assert source_totals.verify(writer)["differing_groups"] == 0


def test_memo_is_small_for_distinct_messages():
    memo = {}
    for i, item in enumerate(packet(500)):
        item.update(message="例行 " + str(i))
        assert store._normalize(item, NOW, memo=memo) == store._normalize(item, NOW)
    assert len(memo) == 32


def test_partly_replayed_page_cannot_reuse_a_full_insert(tmp_path):
    with store.TelemetryStore(tmp_path / "db", batch_writes=True) as writer:
        p = packet(32)
        assert writer.ingest("east", "node", "some", p[::3])["accepted"] == 11
        reply = writer.ingest("east", "node", "overlap", p)
        assert reply["accepted"] == 21 and reply["duplicates"] == 11
        assert writer.ingest("west", "node", "some", p[::5])["accepted"] == 7
        with writer._connection() as db:
            actual = db.execute(
                "SELECT event_id FROM events WHERE source_id='east' ORDER BY rowid"
            )
            assert [row[0] for row in actual] == [
                r["event_id"]
                for r in (p[::3] + [row for row in p if row not in p[::3]])
            ]
        assert source_totals.verify(writer)["differing_groups"] == 0


@pytest.mark.parametrize("pos", [0, 30, 32, 64, 66])
@pytest.mark.parametrize("failure", ["IGNORE", "ABORT,'short'"])
def test_receipt_page_or_remainder_can_never_lose_only_one_row(tmp_path, pos, failure):
    with store.TelemetryStore(tmp_path / "db", batch_writes=True) as writer:
        rows = packet(67)
        with writer._connection(write=True) as db:
            db.execute(f"""CREATE TRIGGER receipt_fault BEFORE INSERT ON event_receipts
                WHEN NEW.event_id='e{pos:03}' BEGIN SELECT RAISE({failure}); END""")
        with pytest.raises(sqlite3.IntegrityError):
            writer.ingest("east", "node", "fault", rows)
        with writer._connection(write=True) as db:
            db.execute("DROP TRIGGER receipt_fault")
            for table in (
                "sources",
                "events",
                "event_receipts",
                "batches",
                "event_totals",
            ):
                assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert writer.ingest("east", "node", "fault", rows)["accepted"] == 67
        assert source_totals.verify(writer)["differing_groups"] == 0


@pytest.mark.parametrize("limit", [10, 24, 31, 32, 127, 128, 999])
def test_receipt_parameters_fit_limits_and_match_actual_insert_order(
    tmp_path, limit, monkeypatch
):
    with store.TelemetryStore(tmp_path / "db", batch_writes=True) as writer:
        original = writer._connection
        processed = []

        class Observed:
            def __init__(self, db):
                self.db = db

            def __getattr__(self, k):
                return getattr(self.db, k)

            def inspect(self, sql, args):
                if sql.startswith("INSERT INTO event_receipts"):
                    assert self.db.in_transaction and "east" not in sql
                    assert sql.count("?") == len(args) <= limit and len(args) % 4 == 0
                    processed.extend(args[1::4])

            def execute(self, sql, args=()):
                self.inspect(sql, args)
                return self.db.execute(sql, args)

            def executemany(self, sql, lines):
                rows = list(lines)
                for args in rows:
                    self.inspect(sql, args)
                return self.db.executemany(sql, rows)

        @contextmanager
        def watched(**opts):
            with original(**opts) as db:
                db.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, limit)
                yield Observed(db)

        monkeypatch.setattr(writer, "_connection", watched)
        records = packet(69)
        assert writer.ingest("east", "node", "one", records[:5])["accepted"] == 5
        assert writer.ingest("east", "node", "two", records[2:])["accepted"] == 64
        assert processed == [row["event_id"] for row in records]


def test_open_issue_counts_last_gap_and_coverage_with_interleaved_sources(tmp_path):
    rng = random.Random(71241)
    with store.TelemetryStore(tmp_path / "data", batch_writes=True) as service:
        reference = store.TelemetryStore(service.path)
        for source in ("a", "b", "c", "none"):
            assert service.ingest(source, "node", "open", [])["accepted"] == 0
        with service._connection(write=True) as db:
            db.execute("DELETE FROM source_collection WHERE source_id='none'")
            for i in range(300):
                source = rng.choice(["a", "b"])
                category, kind = rng.choice(
                    [
                        ("gap", "coverage_start"),
                        ("gap", "loss"),
                        ("delay", "backlog"),
                        ("notice", "truncation"),
                        ("unknown", "extra"),
                    ]
                )
                # Repeated timestamps and open kinds must preserve issue_id order.
                collection._insert(
                    db,
                    source,
                    kind,
                    category,
                    STAMP,
                    STAMP if i % 3 == 0 else None,
                    str(i),
                    "open",
                    STAMP,
                )
        assert service.list_sources() == reference.list_sources()
        for source in ("a", "b", "c", "none", "missing"):
            assert service.get_source(source) == reference.get_source(source)
        assert service.get_source("none")["collection"] is None
        assert service.get_source("c")["collection"]["gap_records"] == 0
        with service._connection() as db:
            for source in ("a", "b"):
                data = collection.summary(db, source, single_pass=True)
                rows = [
                    dict(row)
                    for row in db.execute(
                        "SELECT * FROM collection_issues WHERE source_id=? ORDER BY issue_id",
                        (source,),
                    )
                ]
                losses = [
                    r
                    for r in rows
                    if r["category"] == "gap" and r["kind"] != "coverage_start"
                ]
                assert data["last_gap"] == losses[-1]
                assert data["open"] == [
                    r["kind"] for r in rows if r["ended_at"] is None
                ]
                assert data["gaps_since_coverage"] == len(losses)


def _contents(service):
    with service._connection() as db:
        tables = [
            r[0]
            for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        assert all(t.replace("_", "").isalnum() for t in tables)
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        return {
            t: sorted(tuple(row) for row in db.execute(f'SELECT * FROM "{t}"'))
            for t in tables
        }


def test_reported_and_ordinary_batches_preserve_all_state_and_timing_boundaries(
    tmp_path, monkeypatch
):
    from datetime import timedelta

    # Empty reports, status changes, exact lag/silence boundaries, a transition
    # out of both open intervals, a heartbeat, and an old source with no row.
    cases = [
        (0, None, ["coverage_start"], False),
        (15, 10, ["page_full", "read_failed"], False),
        (20, None, [], False),
        (300, 120, [], False),
        (301, 121, [], False),
        (300, 0, [], False),
        (60, -10, [], False),
        (55, 10, ["batch_limited"], False),
        (45, 10, [], True),
        (60, None, ["other_failure"], False),
        (20, 15, [], False),
        (10, 2, [], False),
        (800, 1, ["retention_gap"], False),
        (10, None, [], True),
        (130, 30, ["coverage_start", "message_truncated"], False),
        (50, None, [], False),
    ]
    when = NOW
    monkeypatch.setattr(store, "_now", lambda: when)
    with (
        store.TelemetryStore(tmp_path / "reference") as ref,
        store.TelemetryStore(tmp_path / "optimized", batch_writes=True) as tested,
    ):
        for i, (delta, lag, codes, empty) in enumerate(cases):
            when += timedelta(seconds=delta)
            if i == 11:
                for db in (ref, tested):
                    with db._connection(write=True) as conn:
                        conn.execute(
                            "DELETE FROM source_collection WHERE source_id='a'"
                        )
            item = dict(packet(1)[0], event_id=str(i), timestamp=store._iso(when))
            body = dict(
                source_id="a",
                hostname=f"node-{i}",
                batch_id=str(i),
                records=[] if empty else [item, item],
                reports=[{"code": code, "message": "test note"} for code in codes],
                collected_at=store._iso(when - timedelta(seconds=lag))
                if lag is not None
                else None,
                error="source error" if i in (1, 9) else None,
            )
            assert ref.ingest(**body) == tested.ingest(**body)
            if i % 3 == 1:
                assert ref.ingest(**body) == tested.ingest(**body)
            assert ref.get_source("a") == tested.get_source("a")
            assert _contents(ref) == _contents(tested)
        issues = tested.paginate_collection_issues("a")["items"]
        assert sum(x["kind"] == "silence" for x in issues) == 2
        assert sum(x["kind"] == "delivery_delay" for x in issues) == 1
        assert tested.get_source("a")["collection"]["gaps_since_coverage"] > 0
        assert tested.get_source("a")["collection"]["open"] == []


@pytest.mark.parametrize("target", ["sources", "source_collection"])
@pytest.mark.parametrize("normal", [True, False])
def test_ignored_source_updates_cannot_acknowledge_partial_work(
    tmp_path, target, normal
):
    with store.TelemetryStore(tmp_path / "service", batch_writes=True) as writer:
        writer.ingest("a", "node", "first", [])
        with writer._connection(write=True) as db:
            db.execute(
                f"CREATE TRIGGER stop BEFORE UPDATE ON {target} BEGIN SELECT RAISE(IGNORE); END"
            )
        before = _contents(writer)
        data = [] if normal else [dict(code="page_full")]
        with pytest.raises(sqlite3.IntegrityError):
            writer.ingest("a", "next", "attempt", packet(40), reports=data)
        assert before == _contents(writer)
        with writer._connection(write=True) as db:
            db.execute("DROP TRIGGER stop")
        assert (
            writer.ingest("a", "next", "attempt", packet(40), reports=data)["accepted"]
            == 40
        )
        assert source_totals.verify(writer)["differing_groups"] == 0


def test_invalid_collection_time_still_rolls_back_all_bound_values(tmp_path):
    with store.TelemetryStore(tmp_path / "db", batch_writes=True) as service:
        service.ingest("a", "node", "start", [])
        before = _contents(service)
        with pytest.raises(ValueError):
            service.ingest("a", "changed", "second", packet(20), collected_at="invalid")
        assert _contents(service) == before
        assert (
            service.ingest("a", "changed", "second", packet(20), collected_at=STAMP)[
                "accepted"
            ]
            == 20
        )
