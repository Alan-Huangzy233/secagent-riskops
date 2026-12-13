"""Session durability contracts. No timing thresholds in unit tests."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
import gc
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import weakref

import pytest

from app.telemetry import source_totals, write_window
from app.telemetry.store import TelemetryStore


def _send(store, i, count=20):
    start = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    return store.ingest(
        "east",
        "example.invalid",
        f"batch-{i}",
        [
            dict(event_id=f"e-{i}-{n}", timestamp=start, message="整理完毕 ✔")
            for n in range(count)
        ],
    )


def _wal(path):
    return Path(str(path) + "-wal")


def _size(path):
    return _wal(path).stat().st_size if _wal(path).exists() else 0


@pytest.mark.parametrize("batch", [True, False])
def test_close_and_context_are_deterministic_even_on_error(tmp_path, batch):
    path = tmp_path / "records #1?中文.db"
    with pytest.raises(LookupError):
        with TelemetryStore(path, batch_writes=batch) as service:
            assert _send(service, 0)["durable"]
            assert service.healthcheck()
            with service._connection() as db:
                assert db.in_transaction
                for name, expected in (
                    ("synchronous", 2),
                    ("foreign_keys", 1),
                    ("wal_autocheckpoint", 1000),
                    ("journal_mode", "wal"),
                    ("busy_timeout", 30000),
                ):
                    assert db.execute(f"PRAGMA {name}").fetchone()[0] == expected
            if batch:
                assert _size(path) > 0
            raise LookupError
    assert _size(path) == 0
    service.close()
    assert not service.healthcheck()
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        _send(service, 1)
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        with service:
            pytest.fail("a closed writer cannot be reopened")
    with TelemetryStore(path) as older:
        assert older.get_source("east")["accepted_total"] == 20
        assert source_totals.verify(older)["differing_groups"] == 0


def test_owner_never_pins_a_read_or_uses_the_callers_connection(tmp_path):
    path = tmp_path / "data.sqlite"
    with TelemetryStore(path, batch_writes=True) as store:
        assert _send(store, 1)["accepted"] == 20
        with closing(sqlite3.connect(path, isolation_level=None)) as observer:
            # The idle handle is not a reader. An independent checkpoint can
            # freely truncate the log without closing or resetting the store.
            assert observer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (
                0,
                0,
                0,
            )
            assert _size(path) == 0
            observer.execute("BEGIN")
            assert observer.execute("SELECT count(*) FROM events").fetchone()[0] == 20
            for i in range(2, 7):
                assert _send(store, i)["accepted"] == 20
            assert observer.execute("SELECT count(*) FROM events").fetchone()[0] == 20
            assert store.get_source("east")["event_count"] == 120
            observer.rollback()
            assert observer.execute("SELECT count(*) FROM events").fetchone()[0] == 120
            assert observer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (
                0,
                0,
                0,
            )
        assert _send(store, 7)["accepted"] == 20
    assert _size(path) == 0


def test_busy_close_fails_without_disrupting_readers_or_collectors(tmp_path):
    path = tmp_path / "threaded.sqlite"
    writer = TelemetryStore(path, batch_writes=True)
    with ThreadPoolExecutor(max_workers=3) as workers:
        with writer._connection() as pinned:
            assert pinned.execute("SELECT count(*) FROM events").fetchone()[0] == 0
            with pytest.raises(sqlite3.ProgrammingError, match="in use"):
                workers.submit(writer.close).result(timeout=10)
            receipts = list(workers.map(lambda i: _send(writer, i), range(6)))
            assert pinned.execute("SELECT count(*) FROM events").fetchone()[0] == 0
        assert all(r["accepted"] == 20 for r in receipts)
        assert writer.get_source("east")["event_count"] == 120
        assert source_totals.verify(writer)["differing_groups"] == 0
        # Even if the caller constructed a context earlier, it must not open a
        # fresh SQLite connection after shutdown.
        late = writer._connection()
        list(workers.map(lambda _: writer.close(), range(3)))
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            with late:
                pytest.fail("late caller was admitted")
    assert _size(path) == 0


def test_repeated_open_and_unreferenced_writer_releases_handle(tmp_path):
    path = tmp_path / "fallback.sqlite"
    for i in range(3):
        writer = TelemetryStore(path, batch_writes=True)
        assert _send(writer, i)["accepted"] == 20
        assert _size(path)
        ref = weakref.ref(writer)
        del writer
        gc.collect()
        assert ref() is None
        assert _size(path) == 0
    with TelemetryStore(path) as reader:
        assert reader.get_source("east")["accepted_total"] == 60


def test_other_process_and_replaced_paths_are_rejected_before_opening(
    tmp_path, monkeypatch
):
    path = tmp_path / "db.sqlite"
    other = tmp_path / "other.sqlite"
    with TelemetryStore(path, batch_writes=True) as writer:
        with monkeypatch.context() as patch:
            patch.setattr(writer._window, "_owner", os.getpid() + 1)
            with pytest.raises(sqlite3.ProgrammingError, match="another process"):
                _send(writer, 1)
            with pytest.raises(sqlite3.ProgrammingError, match="another process"):
                writer.close()
        with monkeypatch.context() as patch:
            patch.setattr(writer, "path", str(other))
            with pytest.raises(sqlite3.OperationalError, match="file changed"):
                _send(writer, 1)
        assert not other.exists()
        with monkeypatch.context() as patch:
            patch.setattr(writer._window, "_file", (-1, -1))
            with pytest.raises(sqlite3.OperationalError, match="file changed"):
                _send(writer, 1)
        assert _send(writer, 1)["accepted"] == 20


def test_multiple_names_cannot_split_the_journal(tmp_path):
    path = tmp_path / "new-db.sqlite"
    second = tmp_path / "alias"
    path.touch()
    os.link(path, second)
    with pytest.raises(sqlite3.OperationalError, match="single batch"):
        TelemetryStore(path, batch_writes=True)
    assert path.stat().st_size == 0
    assert not _wal(path).exists()


def test_setup_failure_closes_idle_handle(tmp_path, monkeypatch):
    path = tmp_path / "bad.sqlite"
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    opened = []
    connect = sqlite3.connect

    def record(*args, **kwargs):
        opened.append(connect(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr(write_window.sqlite3, "connect", record)
    with pytest.raises(sqlite3.OperationalError, match="requires WAL"):
        write_window.WriteWindow(str(path))
    assert len(opened) == 1
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        opened[0].execute("SELECT 1")


def test_only_idle_handle_can_be_shared_and_it_has_no_active_query(
    tmp_path, monkeypatch
):
    path = tmp_path / "journal.sqlite"
    connections = []
    connect = sqlite3.connect

    def collect(*args, **kwargs):
        db = connect(*args, **kwargs)
        if kwargs.get("check_same_thread") is False:
            connections.append(db)
        return db

    monkeypatch.setattr(write_window.sqlite3, "connect", collect)
    with TelemetryStore(path, batch_writes=True) as writer:
        assert _send(writer, 0)["durable"]
        assert len(connections) == 1
        (idle,) = connections
        assert not idle.in_transaction
        assert idle.execute("PRAGMA query_only").fetchone() == (1,)
        assert idle.execute("PRAGMA synchronous").fetchone() == (2,)
        with pytest.raises(sqlite3.OperationalError):
            idle.execute("DELETE FROM event_receipts")
        assert source_totals.verify(writer)["differing_groups"] == 0
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        idle.execute("SELECT 1")


@pytest.mark.parametrize("when,committed", [("before", False), ("after", True)])
def test_abrupt_process_exit_and_immediate_default_writer_replay(
    tmp_path, when, committed
):
    path = tmp_path / "crash.sqlite"
    stamp = datetime.now(timezone.utc).isoformat()
    # Stop on either side of COMMIT, bypassing finally, context exit and every
    # Python finalizer. The old code must be able to replay exactly once.
    code = """
import os, sys
from contextlib import contextmanager
sys.path.insert(0, sys.argv[1])
from app.telemetry.store import TelemetryStore
writer = TelemetryStore(sys.argv[2], batch_writes=True)
original = writer._connection

@contextmanager
def stop_before_commit(**options):
    with original(**options) as conn:
        yield conn
        if sys.argv[3] == 'before':
            assert conn.in_transaction
            os._exit(21)

writer._connection = stop_before_commit
items = [dict(event_id=str(n), timestamp=sys.argv[4], message='durability') for n in range(35)]
reply = writer.ingest('east', 'example.invalid', 'lost-response', items)
assert reply['durable'] and not reply['replayed_batch']
assert os.path.getsize(writer.path + '-wal') > 0
os._exit(22)
"""
    result = subprocess.run(
        [
            sys.executable,
            "-IBc",
            code,
            str(Path(__file__).resolve().parents[1]),
            str(path),
            when,
            stamp,
        ],
        timeout=60,
        check=False,
    )
    assert result.returncode == (22 if committed else 21)
    with TelemetryStore(path) as reader:
        with reader._connection() as db:
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert db.execute("SELECT count(*) FROM batches").fetchone()[0] == int(
                committed
            )
            for table in ("events", "event_receipts"):
                assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[
                    0
                ] == 35 * int(committed)
        items = [
            dict(event_id=str(n), timestamp=stamp, message="durability")
            for n in range(35)
        ]
        for expected in (committed, True):
            reply = reader.ingest("east", "example.invalid", "lost-response", items)
            assert reply["durable"] and reply["replayed_batch"] is expected
            assert reply["accepted"] == (0 if expected else 35)
        assert reader.get_source("east")["event_count"] == 35
        assert source_totals.verify(reader)["differing_groups"] == 0
    assert _size(path) == 0


@pytest.mark.parametrize("point", ["before_commit", "after_commit"])
def test_new_alias_during_write_never_returns_a_positive_ack(
    tmp_path, monkeypatch, point
):
    """Inject a new name without touching data or opening the second WAL path."""
    path = tmp_path / "records.sqlite"
    alias = tmp_path / "unexpected-name"
    stamp = datetime.now(timezone.utc).isoformat()
    request = dict(
        source_id="east",
        hostname="example.invalid",
        batch_id="last",
        records=[dict(event_id="one", timestamp=stamp, message="synthetic")],
    )
    connect = sqlite3.connect

    class AfterCommit(sqlite3.Connection):
        def commit(self):
            super().commit()
            os.link(path, alias)

    def alternate(*args, **kwargs):
        kwargs["factory"] = AfterCommit
        return connect(*args, **kwargs)

    with TelemetryStore(path, batch_writes=True) as store:
        cleanup = store._cleanup

        def before(*args, **kwargs):
            result = cleanup(*args, **kwargs)
            os.link(path, alias)
            return result

        with monkeypatch.context() as hooks:
            if point == "before_commit":
                hooks.setattr(store, "_cleanup", before)
            else:
                hooks.setattr(sqlite3, "connect", alternate)
            with pytest.raises(
                sqlite3.OperationalError, match="single batch database file"
            ):
                store.ingest(**request)
        assert alias.samefile(path)
        assert not store.healthcheck()
    # Remove only the alias created above. A retry after a completed commit
    # must find its original receipt, one before commit must write all rows.
    alias.unlink()
    with TelemetryStore(path) as old:
        prior = old.get_source("east")
        committed = point == "after_commit"
        assert (prior is not None) is committed
        receipt = old.ingest(**request)
        assert receipt["replayed_batch"] is committed and receipt["durable"]
        assert receipt["accepted"] == int(not committed)
        assert receipt["duplicates"] == int(committed)
        assert old.get_source("east")["accepted_total"] == 1
        with old._connection() as db:
            for table in ("events", "event_receipts", "batches"):
                assert db.execute("SELECT count(*) FROM " + table).fetchone()[0] == 1
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
@pytest.mark.parametrize("kind", ["orphan", "hardlink", "symlink", "directory"])
def test_preflight_rejects_unsafe_companions_before_creation(tmp_path, suffix, kind):
    path = tmp_path / "db.sqlite"
    side = tmp_path / (path.name + suffix)
    other = tmp_path / "unexpected"
    if kind == "orphan":
        side.write_bytes(b"fixture")
    elif kind == "directory":
        side.mkdir()
    else:
        other.write_bytes(b"fixture")
        if kind == "hardlink":
            os.link(other, side)
        else:
            side.symlink_to(other)
    with pytest.raises(sqlite3.OperationalError, match="orphaned|single batch"):
        TelemetryStore(path, batch_writes=True)
    assert not path.exists()
    assert side.is_dir() if kind == "directory" else side.read_bytes() == b"fixture"


@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
@pytest.mark.parametrize("point", ["open", "before", "after"])
def test_companion_identity_is_part_of_the_ack_boundary(
    tmp_path, monkeypatch, suffix, point
):
    path = tmp_path / "db.sqlite"
    alias = tmp_path / "held"
    side = tmp_path / (path.name + suffix)
    original = sqlite3.connect

    def alias_now():
        os.link(side, alias)

    class PostCommit(sqlite3.Connection):
        def commit(self):
            super().commit()
            alias_now()

    def connect(*args, **kwargs):
        kwargs["factory"] = PostCommit
        return original(*args, **kwargs)

    with TelemetryStore(path, batch_writes=True) as store:
        assert side.is_file()
        cleanup = store._cleanup

        def prepare(*args, **kwargs):
            result = cleanup(*args, **kwargs)
            alias_now()
            return result

        with monkeypatch.context() as hooks:
            if point == "before":
                hooks.setattr(store, "_cleanup", prepare)
            elif point == "after":
                hooks.setattr(sqlite3, "connect", connect)
            else:
                alias_now()
            with pytest.raises(sqlite3.OperationalError, match="single batch"):
                _send(store, "failure")

        assert alias.samefile(side)
        assert not store.healthcheck()
        alias.unlink()
        assert store.healthcheck()
        current = store.get_source("east")
        if point == "after":
            assert current["accepted_total"] == 20
        else:
            assert current is None
        assert source_totals.verify(store)["differing_groups"] == 0


@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
def test_companion_replacement_before_connect_is_refused(tmp_path, suffix):
    path = tmp_path / "new.sqlite"
    side = tmp_path / (path.name + suffix)
    hold = tmp_path / "held"
    with TelemetryStore(path, batch_writes=True) as writer:
        assert _send(writer, "first")["accepted"] == 20
        side.rename(hold)
        try:
            with pytest.raises(sqlite3.OperationalError, match="unavailable"):
                _send(writer, "missing")
            assert not side.exists()
            side.touch()
            with pytest.raises(sqlite3.OperationalError, match="companion changed"):
                _send(writer, "replaced")
            assert side.stat().st_size == 0
        finally:
            hold.replace(side)
        assert writer.get_source("east")["accepted_total"] == 20
        assert _send(writer, "last")["accepted"] == 20
        assert source_totals.verify(writer)["differing_groups"] == 0
