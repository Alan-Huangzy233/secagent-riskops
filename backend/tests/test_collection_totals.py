"""Cross the old/updated writer boundary with only synthetic receipts."""
from datetime import timedelta
import sqlite3
import threading
import time

from fastapi.testclient import TestClient
import pytest

from app.telemetry import network_totals, source_totals, store as module
from app.telemetry.store import TelemetryStore
from app.telemetry.network_store import NetworkStore, NetworkStoreError
from test_correlated_incidents import record, NOW, immutable_rows
from test_network_api import PASSWORD, app, config as config, password_hash as password_hash
from test_network_store import batch, entry, profile, NOW as NETWORK_NOW, DAY


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "_now", lambda: NOW)
    return TelemetryStore(tmp_path / "console.sqlite")


def drop_totals(store):
    with store._connection(write=True) as db:
        for trigger in source_totals._TRIGGERS:
            db.execute(f"DROP TRIGGER {trigger}")
        db.execute("DROP TABLE event_totals")
        db.execute("DROP TABLE event_totals_progress")
    return TelemetryStore(store.path)


def check(store):
    assert source_totals.verify(store) == {"ready": True, "differing_groups": 0}


def test_legacy_summary_resume_late_keys_transaction_abort_and_cleanup(store, monkeypatch):
    rows = [record(str(i), i, success=i == 6) for i in range(1, 7)]
    store.ingest("a", "h", "first", rows)
    store = drop_totals(store)
    assert not source_totals.verify(store)["ready"]
    assert store.get_source("a")["event_count"] == 6
    assert source_totals.backfill(store, limit=2) == {"ready": False, "processed": 2}
    store = TelemetryStore(store.path)
    assert store.get_source("a")["ssh_success_count"] == 1
    with store._connection() as db:
        assert db.execute("SELECT last_event FROM event_totals_progress").fetchone()[0] == "2"
    # The new keys fall on opposite sides of the durable cursor.
    store.ingest("a", "h", "late", [record("0", 0), record("7", 7)])
    store.ingest("b", "k", "new", [record("0", 1200, success=True)])
    store.ingest("a", "h", "first", rows)
    with pytest.raises(RuntimeError), store._connection(write=True) as db:
        db.execute("DELETE FROM events")
        raise RuntimeError("synthetic interruption")
    with store._connection(write=True) as db:
        db.execute("UPDATE events SET event_type='ssh_failure' WHERE source_id='a' AND event_id IN ('1','7')")
        db.execute("DELETE FROM events WHERE source_id='a' AND event_id IN ('2','5')")
    assert store.get_source("a")["event_count"] == 6
    for _ in range(6):
        result = source_totals.backfill(store, limit=2)
        assert result["processed"] <= 2
        if result["ready"]:
            break
    check(store)
    assert source_totals.backfill(store, limit=2) == {"ready": True, "processed": 0}
    assert store.get_source("a")["ssh_failure_count"] == 5
    assert store.get_source("b")["ssh_success_count"] == 1
    receipts = immutable_rows(store)
    monkeypatch.setattr(module, "_now", lambda: NOW + timedelta(days=15))
    assert store.cleanup()["deleted_events"] == 7
    assert immutable_rows(store) == receipts
    assert store.get_source("b")["event_count"] == 0
    check(TelemetryStore(store.path))


def test_reparse_merge_replay_and_explicit_disable(store, monkeypatch):
    rows = [record(str(i), i) for i in range(3)]
    with monkeypatch.context() as m:
        m.setattr(module, "_classify", lambda *_: ("other", None, None))
        store.ingest("a", "host-a", "batch", rows)
    assert store.get_source("a")["ssh_failure_count"] == 0
    store.reparse_sshd()
    store.rebuild_detections()
    store.ingest("b", "host-b", "batch", [record(str(i), 600 + i) for i in range(3)])
    store.ingest("a", "host-a", "batch", rows)
    assert len(store.list_incidents()) == 1
    check(store)
    assert store.get_source("b")["incident_count"] == 1
    assert store.get_source("a")["ssh_failure_count"] == 3
    before = store.list_sources()
    source_totals.reset(store, disable=True)
    restarted = TelemetryStore(store.path)
    assert restarted.list_sources() == before
    with pytest.raises(ValueError):
        source_totals.backfill(restarted)
    source_totals.reset(restarted)
    assert source_totals.backfill(restarted)["ready"]
    assert restarted.list_sources() == before
    check(restarted)


def test_missing_trigger_untrusted_old_totals_and_cli(store):
    from scripts.collection_totals import main
    store.ingest("a", "host-a", "batch", [record("1", 1)])
    args = ["--database", store.path]
    assert main(["ssh", "check", *args]) == 0
    with store._connection(write=True) as db:
        db.execute("UPDATE event_totals SET n=4")
        db.execute("DROP TRIGGER event_total_edit")
    assert main(["ssh", "check", *args]) == 2
    restarted = TelemetryStore(store.path)
    assert restarted.get_source("a")["event_count"] == 1
    assert not source_totals.verify(restarted)["ready"]
    for _ in range(2):
        assert main(["ssh", "backfill", *args, "--limit", "1"]) == 0
    check(restarted)
    assert main(["network", "check", *args]) == 1
    assert main(["ssh", "check", "--database", store.path + ".absent"]) == 1
    assert main(["ssh", "disable", *args]) == 0
    assert main(["ssh", "check", *args]) == 2


def older_database(store, count=0):
    """Lines of two servers, some without an address, and so many that a count takes long enough to be stopped."""
    store.ingest("a", "h", "first", [record("1", 1), record("2", 2, success=True), record("3", 3)])
    store.ingest("b", "k", "first", [record("1", 4)])
    with store._connection(write=True) as db:
        db.execute("""WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
            INSERT INTO events SELECT 'b','more-'||i,'k','t',1e10+i,'t',iif(i%3,'daemon','other'),iif(i%2,NULL,'192.0.2.'||i%200),NULL,(SELECT record_json FROM events),NULL
            FROM n WHERE i<=?""", (count, count))
    store = drop_totals(store)
    assert not source_totals.verify(store)["ready"]
    return store


def stored(store, *sources):
    with store._connection() as db:
        return [source_totals.total(db, source) for source in (None, *sources)]


def test_an_older_database_is_counted_once_at_one_stroke(store, monkeypatch):
    store = older_database(store, 50)
    with store._connection() as db:     # However many lines there are: only the small index is read, and nothing is sorted.
        plan = " ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN " + source_totals._LINES))
    assert plan == "SCAN events USING COVERING INDEX events_detection"
    before = store.list_sources()
    assert stored(store, "a") == [None, None] and store.paginate_events()["total"] == 54
    assert source_totals.backfill(store, limit=2) == {"ready": False, "processed": 2}   # Somebody has begun by hand.
    count, rounds = source_totals._count, []

    def count_and_let_others_write(db, seconds, stopped):
        rounds.append((seconds, db.in_transaction, count(db, seconds, stopped)))
        if len(rounds) == 1:    # Lines that come and go between both counts belong to the second one.
            other = TelemetryStore(store.path)
            other.ingest("a", "h", "between", [record("0", 0), record("9", 9)])
            with other._connection(write=True) as db:
                db.execute("DELETE FROM events WHERE event_id IN ('2','more-7')")
        else:   # The lock is held: nobody writes between this count and the end of the fill.
            with sqlite3.connect(store.path, timeout=0) as other, pytest.raises(sqlite3.OperationalError, match="locked"):
                other.execute("BEGIN IMMEDIATE")
        return rounds[-1][2]

    monkeypatch.setattr(source_totals, "_count", count_and_let_others_write)
    source_totals.fill(store)
    assert [seconds for seconds, _, _ in rounds] == [10, 20]    # Another writer waits 30 seconds for the lock.
    assert rounds[0][2].total() == rounds[1][2].total() == 54 and rounds[0][2] != rounds[1][2]
    check(store)
    assert stored(store, "a", "b", "c") == [54, 4, 50, 0] and store.paginate_events()["total"] == 54
    assert [store.paginate_events(source_id=source)["total"] for source in ("a", "b", "c")] == [4, 50, 0]
    assert [row["event_count"] for row in before] == [3, 51] and [row["event_count"] for row in store.list_sources()] == [4, 50]
    store.ingest("b", "k", "later", [record("5", 5)])
    source_totals.fill(TelemetryStore(store.path))
    assert len(rounds) == 2 and stored(store, "b") == [55, 51]
    check(store)
    source_totals.reset(store, disable=True)    # The owner's decision stays.
    source_totals.fill(store)
    assert len(rounds) == 2 and stored(store) == [None]


def test_a_count_that_takes_too_long_or_is_stopped_changes_nothing(store, monkeypatch):
    store = older_database(store, 5000)
    clock = [0]
    monkeypatch.setattr(source_totals, "time", type("Clock", (), {"monotonic": lambda: clock.append(clock[-1] + step[0]) or clock[-1]}))
    count, rounds = source_totals._count, []

    def counted(*args):
        rounds.append(args[1])
        step[0] = steps[len(rounds) - 1]
        return count(*args)

    monkeypatch.setattr(source_totals, "_count", counted)
    for steps, stopped, begun in ([11], False, 1), ([0, 21], False, 2), ([0, 0], True, 1):
        step = [0]
        rounds.clear()
        with pytest.raises(sqlite3.OperationalError, match="interrupted"):
            source_totals.fill(store, stopped=lambda: stopped)
        assert len(rounds) == begun and stored(store) == [None]
        store.ingest("a", "h", f"after-{begun}-{stopped}", [])     # The lock is free again.
        with store._connection() as db:
            assert db.execute("SELECT count(*) FROM event_totals").fetchone()[0] == 0
    steps, step = [0, 0], [0]
    rounds.clear()
    source_totals.fill(store)
    check(store)


def test_the_worker_waits_tries_again_and_ends(store, monkeypatch):
    tries, waits = [], []
    monkeypatch.setattr(source_totals, "fill", lambda store, stopped: tries.append(stopped) or len(tries) < 3 and store._connection(write="no").__enter__().execute("no SQL"))
    worker = source_totals.FillWorker(store)
    monkeypatch.setattr(worker.stop, "wait", lambda seconds: waits.append(seconds))
    worker.start()
    worker.thread.join(10)
    assert waits == [60, 600, 600] and tries == [worker.stop.is_set] * 3 and not worker.thread.is_alive()
    worker.close()
    closed = source_totals.FillWorker(store)
    closed.start()
    closed.close()      # Long before the first minute is over.
    assert not closed.thread.is_alive() and len(tries) == 3


def test_the_live_program_fills_the_totals(config, monkeypatch):
    monkeypatch.setattr(source_totals, "FIRST_SECONDS", 0)
    lines = older_database(TelemetryStore(config.database_path), 20).paginate_events()["total"]
    with TestClient(app(config)) as client:
        for _ in range(200):
            if stored(client.app.state.store) != [None]:
                break
            time.sleep(.05)
        check(client.app.state.store)
        page = client.get("/api/events", params={"page": 1}, auth=("operator", PASSWORD)).json()
        assert stored(client.app.state.store) == [lines] and page["total"] == len(page["items"]) == lines > 20
        monkeypatch.setattr(source_totals, "FIRST_SECONDS", 60)
        with TestClient(app(config)):
            assert [thread.name for thread in threading.enumerate()].count("source-totals") == 1
    assert "source-totals" not in [thread.name for thread in threading.enumerate()]


def test_startup_does_not_loop_through_legacy_cases(store):
    with store._connection(write=True) as db:
        db.execute("DELETE FROM maintenance WHERE name='detection_metadata_v1'")
        for i in range(45):
            db.execute("INSERT INTO incidents VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (f"case-{i:03}", "a", "host-a", "192.0.2.1", "old", "open",
                        "t", "t", 1, 1, 0, "t", "t", None))
    store = TelemetryStore(store.path)
    with store._connection() as db:
        assert db.execute("SELECT count(*) FROM incident_rules").fetchone()[0] == 16
    assert not store.backfill_legacy_metadata(20)
    assert store.backfill_legacy_metadata(20)
    assert store.backfill_legacy_metadata(20)
    with store._connection() as db:
        assert db.execute("SELECT count(*) FROM incident_rules").fetchone()[0] == 45


def test_heartbeat_count_retention_replay_and_legacy_backfill(tmp_path):
    from scripts.collection_totals import main
    net = NetworkStore(tmp_path / "net.sqlite", retention_days=1)
    initial = batch(1, [entry(1), entry(2, reject=True)])
    cursor = initial["cursor_after"]
    net.ingest(initial, profile(), now_us=NETWORK_NOW)
    for i in range(2, 6):
        body = batch(i, [], before=cursor, reports=["coverage_start"] if i == 2 else [])
        ack = net.ingest(body, profile(), now_us=NETWORK_NOW)
        assert net.ingest(body, profile(), now_us=NETWORK_NOW) == ack
    assert net.status()["empty_heartbeat_batches"] == 3
    network_totals.reset(net)
    assert net.status()["empty_heartbeat_batches"] is None
    assert not network_totals.backfill(net, limit=2)["ready"]
    net = NetworkStore(net.path, retention_days=1)
    net.ingest(batch(6, [], before=cursor), profile(), now_us=NETWORK_NOW + 2 * DAY)
    assert net.status()["empty_heartbeat_batches"] is None
    assert not network_totals.backfill(net, limit=2)["ready"]
    assert network_totals.backfill(net, limit=2)["ready"]
    assert net.status()["empty_heartbeat_batches"] == 4
    assert net.status()["counts"] == {"events": 0, "receipts": 2, "batches": 6, "sources": 1}
    assert network_totals.verify(net) == {
        "ready": True, "differing_groups": 0, "heartbeat_difference": 0, "source_receipt_difference": 0}
    assert main(["network", "check", "--database", str(net.path)]) == 0
    with net.write_connection() as db:
        db.execute("UPDATE network_meta SET value='broken' WHERE key='capacity.empty.v1'")
    assert net.status()["empty_heartbeat_batches"] is None
    assert network_totals.backfill(net)["ready"]
    assert net.status()["empty_heartbeat_batches"] == 4


def test_network_counter_disagreement_falls_back_and_capacity_rejects(tmp_path):
    net = NetworkStore(tmp_path / "net.sqlite", max_receipts=1)
    ack = net.ingest(batch(1), profile(), now_us=NETWORK_NOW)
    with net.write_connection() as db:
        db.execute("UPDATE network_sources SET accepted_total=0")
    assert net.status()["counts"]["receipts"] == 1
    assert network_totals.verify(net)["source_receipt_difference"] == -1
    with pytest.raises(NetworkStoreError, match="capacity"):
        net.ingest(batch(2, before=ack["cursor_after"]), profile(), now_us=NETWORK_NOW)
    assert net.status()["counts"]["batches"] == 1


@pytest.mark.parametrize("limit", [True, 0, -1, 2001])
def test_invalid_pages_refused(store, limit):
    for counters in (source_totals, network_totals):
        with pytest.raises(ValueError):
            counters.backfill(store, limit=limit)


def test_totals_progress_and_counts_roll_back_together(store):
    store.ingest("a", "host", "first", [record(str(i), i) for i in range(4)])
    source_totals.reset(store)
    with store._connection(write=True) as db:
        db.execute("""CREATE TRIGGER interrupt_page BEFORE UPDATE ON event_totals_progress
                      BEGIN SELECT RAISE(ABORT, 'interrupted'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        source_totals.backfill(store, limit=2)
    with store._connection(write=True) as db:
        assert db.execute("SELECT count(*) FROM event_totals").fetchone()[0] == 0
        db.execute("DROP TRIGGER interrupt_page")
    assert source_totals.backfill(store)["ready"]
    check(store)


def test_per_source_offsetting_disagreement_is_not_a_clean_verification(tmp_path):
    net = NetworkStore(tmp_path / "two.sqlite")
    for i, sensor in enumerate(("one", "two")):
        source = profile(sensor)
        net.ingest(batch(i, source_profile=source), source, now_us=NETWORK_NOW)
    with net.write_connection() as db:
        db.execute("UPDATE network_sources SET accepted_total=CASE WHEN source_id='one' THEN 2 ELSE 0 END")
    totals = network_totals.verify(net)
    assert totals["source_receipt_difference"] == 0
    assert totals["differing_groups"] == 2
