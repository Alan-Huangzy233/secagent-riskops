"""Exercise real SQLite limits with bounded disposable WAL databases."""

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import sqlite3

import pytest

from app.telemetry import source_totals
from app.telemetry.store import TelemetryStore


SOURCE = "mailbox"
HOST = "quarter.example.invalid"
BEFORE = 11
CASES = {
    "page_budget": sqlite3.SQLITE_FULL,
    "length_budget": sqlite3.SQLITE_TOOBIG,
    "interrupt_in_receipt": sqlite3.SQLITE_INTERRUPT,
    "interrupt_in_event": sqlite3.SQLITE_INTERRUPT,
    "interrupt_in_batch": sqlite3.SQLITE_INTERRUPT,
    "commit_denied": sqlite3.SQLITE_AUTH,
    "lock": sqlite3.SQLITE_BUSY,
    "lost_commit_reply": None,
}


def _records():
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    # The first part already has receipts. Force multiple pages and a partial
    # last page. Unbounded filesystem writes are never needed for a full DB.
    messages = [
        dict(event_id=f"m{i}", timestamp=now, message="local test")
        for i in range(BEFORE + 69)
    ]
    # One record alone exceeds the maximum SQLite page size in UTF-8.
    messages[-1]["message"] += "点" * 32768
    return messages + [messages[2], messages[BEFORE + 1]]


def _state(db):
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    return {
        table: db.execute(f'SELECT * FROM "{table}"').fetchall()
        for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }


@contextmanager
def _fault(monkeypatch, path, point):
    """Change only the next request's SQLite handle. Leave the owner and reader alone."""
    connect = sqlite3.connect
    triggered = []

    class Inject(sqlite3.Connection):
        def commit(self):
            super().commit()
            if point == "lost_commit_reply":
                triggered.append(point)
                raise OSError("local connection failed after commit")

    def request(filename, *args, **kwargs):
        assert str(filename) == str(path)
        kwargs["factory"] = Inject
        db = connect(filename, *args, **kwargs)
        if point == "page_budget":
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            cap = db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0]
            assert cap == pages
            triggered.append(point)
        elif point == "length_budget":
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32768)
            triggered.append(point)
        elif point.startswith("interrupt"):
            target = {
                "interrupt_in_receipt": "event_receipts",
                "interrupt_in_event": "events",
                "interrupt_in_batch": "batches",
            }[point]
            row = [False]

            def trace(sql):
                if sql.startswith("INSERT INTO " + target):
                    row[0] = True

            def stop():
                if row[0] and not triggered:
                    triggered.append(point)
                    return 1
                return 0

            db.set_trace_callback(trace)
            db.set_progress_handler(stop, 1)
        elif point == "commit_denied":

            def authorize(code, action, *_):
                if code == sqlite3.SQLITE_TRANSACTION and action == "COMMIT":
                    triggered.append(point)
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            db.set_authorizer(authorize)
        elif point == "lock":
            db.execute("PRAGMA busy_timeout=0")
            triggered.append(point)
        return db

    with closing(connect(path, isolation_level=None)) as holder:
        if point == "lock":
            holder.execute("BEGIN IMMEDIATE")
        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", request)
            yield
    assert triggered == [point]


@pytest.mark.parametrize("batch", (False, True))
@pytest.mark.parametrize("fault", CASES)
def test_ambiguous_and_failed_commits_never_acknowledge_half_a_request(
    tmp_path, monkeypatch, batch, fault
):
    path = tmp_path / "bounded.sqlite"
    packet = _records()
    args = SOURCE, HOST, "next", packet
    after_commit = fault == "lost_commit_reply"
    with TelemetryStore(path, batch_writes=batch) as writer:
        assert (
            writer.ingest(SOURCE, HOST, "first", packet[:BEFORE])["accepted"] == BEFORE
        )
        with closing(sqlite3.connect(path, isolation_level=None)) as reader:
            reader.execute("BEGIN")
            before = _state(reader)
            with _fault(monkeypatch, path, fault):
                if after_commit:
                    with pytest.raises(OSError, match="after commit"):
                        writer.ingest(*args)
                else:
                    with pytest.raises(sqlite3.DatabaseError) as failure:
                        writer.ingest(*args)
                    assert failure.value.sqlite_errorcode & 255 == CASES[fault]
            assert _state(reader) == before
            reader.execute("COMMIT")
            observed = _state(reader)
            if after_commit:
                assert len(observed["event_receipts"]) == BEFORE + 69
                assert len(observed["batches"]) == 2
            else:
                assert observed == before

            assert writer.healthcheck()
            replay = writer.ingest(*args)
            assert replay["durable"] and replay["replayed_batch"] == after_commit
            assert replay["accepted"] == (0 if after_commit else 69)
            assert replay["duplicates"] == len(packet) - replay["accepted"]
            recovered = _state(reader)
            assert len(recovered["batches"]) == 2
            assert (
                len(recovered["events"])
                == len(recovered["event_receipts"])
                == BEFORE + 69
            )
            different = packet[:-1] + [dict(packet[-1], message="incompatible")]
            with pytest.raises(ValueError, match="batch_id"):
                writer.ingest(*args[:-1], different)
            assert _state(reader) == recovered
        assert source_totals.verify(writer)["differing_groups"] == 0

    with TelemetryStore(path, batch_writes=not batch) as alternate:
        replay = alternate.ingest(*args)
        assert replay["replayed_batch"] and replay["accepted"] == 0
        assert alternate.get_source(SOURCE)["accepted_total"] == BEFORE + 69
        assert source_totals.verify(alternate)["differing_groups"] == 0
