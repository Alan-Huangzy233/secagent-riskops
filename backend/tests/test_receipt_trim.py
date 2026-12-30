"""Receipts of login lines leave after their lines, without weakening replay, evidence or the log view."""
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
import random
import sqlite3
import threading
import time

from fastapi.testclient import TestClient
import pytest

from app.live_api import create_app
from app.telemetry import receipt_trim, store as module
from app.telemetry.store import TelemetryStore
from test_live_api import config as config, password_hash as password_hash
from test_telemetry_store import NOW, clock as clock, record

TABLES = ("events", "event_receipts", "batches")
DAY = timedelta(days=1)


@pytest.fixture(params=[False, True], ids=["single", "batch"])
def store(tmp_path, clock, request):
    with TelemetryStore(tmp_path / "live.sqlite3", batch_writes=request.param) as opened:
        yield opened


def line(name, moment, *, ip=None):
    """An ordinary line, or with an address a failed login."""
    row = record(name) if ip is None else record(name, ip=ip)
    return {**row, "timestamp": moment.isoformat(), **({"message": "Listening on port 22"} if ip is None else {})}


def send(store, clock, moment, name, *lines, source="source-a"):
    clock[0] = moment
    return store.ingest(source, f"host-{source}", name, list(lines))


def settle(store, moment, position=None):
    position = {} if position is None else position
    while receipt_trim.trim(store, position, now=moment):
        pass
    return position


def rows(store, *tables):
    with store._connection() as db:
        return [db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables or TABLES]


def names(store, table="event_receipts", key="event_id"):
    with store._connection() as db:
        return [row[0] for row in db.execute(f"SELECT {key} FROM {table} ORDER BY rowid")]


def test_a_receipt_leaves_one_day_after_its_line_and_evidence_keeps_it(store, clock):
    attack = [line(f"attack-{i}", NOW, ip="198.51.100.23") for i in range(3)]
    first = send(store, clock, NOW, "one", *attack)
    ordinary = [line(f"plain-{i}", NOW) for i in range(5)]
    send(store, clock, NOW + timedelta(seconds=1), "two", *ordinary)
    case = store.get_incident(first["incident_ids"][0])
    later = NOW + 15 * DAY
    send(store, clock, later - timedelta(hours=1), "three", line("late", later - timedelta(hours=1)))
    send(store, clock, later, "four")
    assert rows(store) == [1, 9, 4]             # The lines have left, the receipts have not.
    settle(store, later)
    assert rows(store) == [1, 9, 4]             # Not a moment too early.
    settle(store, later + timedelta(microseconds=1))
    assert names(store, "batches", "batch_id") == ["two", "three", "four"]
    settle(store, later + timedelta(seconds=2))
    assert names(store) == ["attack-0", "attack-1", "attack-2", "late"]
    assert names(store, "batches", "batch_id") == ["three", "four"]
    assert store.get_incident(first["incident_ids"][0]) == case
    # Even an old delivery that comes again after all does no harm: evidence is not counted twice, the others leave again.
    clock[0] = later + timedelta(minutes=1)
    again = store.ingest("source-a", "host-source-a", "one", attack)
    assert (again["accepted"], again["duplicates"], again["incident_ids"]) == (0, 3, [])
    assert store.ingest("source-a", "host-source-a", "two", ordinary)["accepted"] == 5
    clock[0] += DAY
    store.ingest("source-a", "host-source-a", "five", [])
    assert [row["event_id"] for row in store.list_events()] == ["late"]
    assert store.get_incident(first["incident_ids"][0])["evidence_count"] == 3


def test_a_silent_server_still_recognizes_what_it_repeats(store, clock):
    send(store, clock, NOW, "only", line("only", NOW), source="once")
    send(store, clock, NOW, "nobody", line("nobody", NOW), source="forgotten")
    with store._connection(write=True) as db:   # Nothing is known about when it delivered, so nothing is removed.
        db.execute("DELETE FROM sources WHERE source_id='forgotten'")
    for name, moment in (("old", NOW), ("before", NOW + 2 * DAY), ("same-day", NOW + 3.5 * DAY), ("last", NOW + 4 * DAY)):
        send(store, clock, moment, name, line(name, moment), source="silent")
    much_later = NOW + 100 * DAY
    for hour in range(3):
        moment = much_later + timedelta(hours=hour)
        send(store, clock, moment, f"busy-{hour}", line(f"busy-{hour}", moment))
    settle(store, clock[0])
    assert names(store) == ["only", "nobody", "same-day", "last", "busy-0", "busy-1", "busy-2"]
    assert names(store, "batches", "batch_id")[:5] == ["only", "nobody", "same-day", "last", "busy-0"]
    assert store.ingest("once", "host-once", "read-back", [line("only", NOW)])["duplicates"] == 1
    again = store.ingest("silent", "host-silent", "last", [line("last", NOW + 4 * DAY)])
    assert again["replayed_batch"] and again["accepted"] == 0
    # It has lost its journal position and reads back: a new delivery with lines that are already known.
    known = [line(name, moment) for name, moment in (("same-day", NOW + 3.5 * DAY), ("last", NOW + 4 * DAY))]
    again = store.ingest("silent", "host-silent", "read-back", known)
    assert not again["replayed_batch"] and (again["accepted"], again["duplicates"]) == (0, 2)
    settle(store, clock[0])                     # After a contact the old deliveries leave, but the receipts wait for a later line.
    assert names(store, "batches", "batch_id")[:2] == ["nobody", "busy-0"] and names(store)[:4] == ["only", "nobody", "same-day", "last"]
    send(store, clock, clock[0] + timedelta(minutes=1), "awake", line("awake", clock[0]), source="silent")
    settle(store, clock[0])
    assert names(store)[:3] == ["only", "nobody", "busy-0"]


def test_a_copy_that_is_put_back_after_months_knows_what_comes_again(store, clock):
    """The collector's state in a recovery package is older than the database: it sends the last hours once more, page by page."""
    sent = []
    for hour in range(60):
        moment = NOW + timedelta(hours=hour)
        sent.append((f"hour-{hour}", [line(f"{hour}-{i}", moment + timedelta(seconds=i)) for i in range(3)]))
        send(store, clock, moment, *(sent[-1][0], *sent[-1][1]))
    back = NOW + 90 * DAY
    assert send(store, clock, back, sent[50][0], *sent[50][1])["replayed_batch"]           # The delivery that was waiting then.
    for page in range(51, 60):
        settle(store, clock[0])                 # However slow the server is, and however often this runs meanwhile.
        again = send(store, clock, back + timedelta(minutes=page), f"page-{page}", *sent[page][1])
        assert (again["accepted"], again["duplicates"]) == (0, 3)
    fresh = [line(f"fresh-{i}", NOW + timedelta(days=30 * i + 29)) for i in range(3)]
    assert send(store, clock, back + timedelta(hours=2), "caught-up", *fresh)["accepted"] == 3
    settle(store, clock[0])
    assert names(store) == ["fresh-0", "fresh-1", "fresh-2"] and store.get_source("source-a")["accepted_total"] == 183


def test_a_line_that_is_still_stored_is_waited_for(store, clock, monkeypatch):
    monkeypatch.setattr(module, "_INGEST_CLEANUP_LIMIT", 2)
    send(store, clock, NOW, "one", *(line(f"old-{i}", NOW + timedelta(seconds=i)) for i in range(6)))
    late, position = NOW + 20 * DAY, {}
    send(store, clock, late, "new", line("new", late))
    with monkeypatch.context() as patch:        # The daily removal of lines has not come far yet.
        patch.setattr(store, "_cleanup", lambda *args, **options: None)
        send(store, clock, late, "new-0")
    for index, events in enumerate((5, 3, 1, 1)):
        settle(store, clock[0], position)
        assert names(store, "events") == names(store) and len(names(store)) == events
        send(store, clock, late + timedelta(minutes=index), f"new-{index + 1}")


def test_the_newest_receipt_stays_and_its_number_is_never_given_out_again(store, clock):
    send(store, clock, NOW + 40 * DAY, "late", source="source-b")
    send(store, clock, NOW, "one", line("a", NOW), line("b", NOW))
    later = NOW + 40 * DAY
    with store._connection(write=True) as db:   # The latest line of a server can be later than the receipt with the highest number.
        db.execute("UPDATE sources SET last_event_at=?", (receipt_trim._iso(later),))
    for index in range(3):
        send(store, clock, later + timedelta(seconds=index), f"empty-{index}")
    settle(store, clock[0])
    assert names(store) == ["b"] and names(store, "event_receipts", "rowid") == [2]
    page = store.paginate_events()
    assert page["snapshot"] == "r1:2" and page["total"] == 0
    send(store, clock, later + timedelta(minutes=1), "two", line("c", later))
    assert names(store, "event_receipts", "rowid") == [2, 3]
    assert store.paginate_events(snapshot="r1:2")["total"] == 0 and store.paginate_events()["total"] == 1


def test_a_clock_that_was_ahead_does_not_hold_up_the_others(store, clock):
    send(store, clock, NOW, "one", line("a", NOW))
    ahead = NOW + 300 * DAY
    send(store, clock, ahead, "ahead", line("b", NOW))
    for day in range(1, 40):
        send(store, clock, NOW + day * DAY, f"day-{day}", line(f"day-{day}", NOW + day * DAY))
    settle(store, clock[0])
    assert names(store) == ["b", *(f"day-{day}" for day in range(24, 40))]
    for day in (15, 16):                        # Once its date has passed it leaves like all others.
        settle(store, clock[0])
        assert names(store)[0] == "b"
        send(store, clock, ahead + day * DAY, f"end-{day}", line(f"end-{day}", ahead + day * DAY))
    settle(store, clock[0])
    assert names(store) == ["end-15", "end-16"]


def test_a_line_with_a_date_far_ahead_does_not_hold_up_the_others(store, clock):
    """Both clocks were ahead together, as on a host that collects from itself. The line stays stored until its date has passed."""
    ahead = NOW + 300 * DAY
    send(store, clock, NOW, "one", line("a", NOW))
    send(store, clock, ahead, "ahead", line("b", ahead))
    for day in range(1, 40):
        send(store, clock, NOW + day * DAY, f"day-{day}", line(f"day-{day}", NOW + day * DAY))
    settle(store, clock[0])
    assert names(store) == ["b", *(f"day-{day}" for day in range(24, 40))] and "b" in names(store, "events")


def test_pages_of_the_log_view_stay_the_same(store, clock):
    for day in range(20):
        moment = NOW + day * DAY
        send(store, clock, moment, f"day-{day}", *(line(f"{day}-{i}", moment + timedelta(seconds=i)) for i in range(4)))
    old, new = store.paginate_events(limit=7), store.paginate_events(limit=7, source_id="source-a", event_type="other")
    send(store, clock, NOW + 20 * DAY, "more", *(line(f"more-{i}", NOW + 20 * DAY) for i in range(3)))
    asked = [dict(page=page, snapshot=old["snapshot"], **more) for page in (1, 3, 8) for more in ({}, {"source_id": "source-a", "event_type": "other"})]
    before = [store.paginate_events(limit=7, **one) for one in asked]
    settle(store, clock[0])
    assert rows(store)[1] < 21 * 4 and [store.paginate_events(limit=7, **one) for one in asked] == before
    assert before[0]["items"] and new["total"] == old["total"]


def test_the_newest_delivery_stays_even_if_this_clock_was_behind(store, clock):
    for day in (0, 1):
        send(store, clock, NOW + day * DAY, f"old-{day}", line(f"old-{day}", NOW + day * DAY), source="silent")
    send(store, clock, NOW - 20 * DAY, "last", source="silent")
    for index in range(3):
        send(store, clock, NOW + 40 * DAY + timedelta(seconds=index), f"new-{index}")
    settle(store, clock[0])
    assert names(store, "batches", "batch_id")[:3] == ["old-0", "old-1", "last"]
    assert store.ingest("silent", "host-silent", "last", [])["replayed_batch"]


def test_others_can_read_while_the_log_is_written_back(store, clock, monkeypatch):
    """The last connection to a file writes the log back while it closes, and nobody can begin to read meanwhile."""
    send(store, clock, NOW, "one", *(line(str(i), NOW) for i in range(50)))
    for index in range(3):
        send(store, clock, NOW + 30 * DAY + timedelta(seconds=index), f"new-{index}", line(f"new-{index}", NOW + 30 * DAY))
    still, seen, written, connection, write_back = [], [], [], store._connection, receipt_trim._write_back

    @contextmanager
    def watched(**options):
        name = options.get("operation")
        with connection(**options) as db:
            still.append(name)
            yield db
        still.remove(name)
        if name == "receipt_trim":
            seen.append(list(still))

    monkeypatch.setattr(store, "_connection", watched)
    monkeypatch.setattr(receipt_trim, "_write_back", lambda db: written.append(list(still)) or write_back(db))
    settle(store, clock[0])
    assert seen == written == [["receipt_log"], ["receipt_log"]]


def test_a_failure_changes_nothing_and_is_tried_again(store, clock):
    send(store, clock, NOW, "one", *(line(str(i), NOW) for i in range(9)))
    for index in range(3):
        send(store, clock, NOW + 30 * DAY + timedelta(seconds=index), f"new-{index}", line(f"new-{index}", NOW + 30 * DAY))
    with store._connection(write=True) as db:
        db.execute("CREATE TRIGGER fault BEFORE DELETE ON event_receipts WHEN OLD.event_id='5' BEGIN SELECT RAISE(ABORT,'synthetic'); END")
    before, position = rows(store), {}
    with pytest.raises(sqlite3.IntegrityError):
        receipt_trim.trim(store, position, now=clock[0])
    assert rows(store) == before and position == {}
    with store._connection(write=True) as db:
        db.execute("DROP TRIGGER fault")
    settle(store, clock[0], position)
    assert rows(store) == [3, 3, 3]


def test_it_waits_while_a_long_reader_holds_the_log(store, clock, monkeypatch):
    monkeypatch.setattr(receipt_trim, "HELD_PAGES", 5)
    monkeypatch.setattr(receipt_trim, "datetime", Fixed(NOW + 30 * DAY))
    send(store, clock, NOW, "one", *(line(str(i), NOW) for i in range(9)))
    worker = receipt_trim.TrimWorker(store)
    reader = sqlite3.connect(store.path, isolation_level=None)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM events").fetchone()
        for index in range(12):
            send(store, clock, NOW + 30 * DAY + timedelta(seconds=index), f"new-{index}", line(f"new-{index}", NOW + 30 * DAY))
        before = rows(store)
        began = time.monotonic()
        assert receipt_trim.held(store) and worker.step() == receipt_trim.HELD_SECONDS and rows(store) == before
        assert time.monotonic() - began < 25    # It never waits for the reader itself: no delivery could be stored meanwhile.
    finally:
        reader.close()
    assert not receipt_trim.held(store) and worker.step() == receipt_trim.IDLE_SECONDS
    assert rows(store) == [12, 12, 12]


class Fixed:
    """The clock of the module."""
    def __init__(self, moment):
        self.moment = moment

    def now(self, zone):
        return self.moment.astimezone(zone)

    fromisoformat = staticmethod(module.datetime.fromisoformat)


def test_work_is_bounded_and_goes_on_where_it_stopped(store, clock, monkeypatch):
    monkeypatch.setattr(receipt_trim, "ROWS", {"event_receipts": 4, "batches": 2})
    evidence = [line(f"attack-{i}", NOW + timedelta(seconds=i), ip="198.51.100.23") for i in range(10)]     # More in a row than one step looks at.
    mixed = [line(f"p{i}", NOW) for i in range(5)] + evidence[:9] + [line(f"q{i}", NOW) for i in range(6)] + evidence[9:] + [line("r", NOW)]
    send(store, clock, NOW, "one", *mixed)
    for index in range(7):
        send(store, clock, NOW + 30 * DAY + timedelta(seconds=index), f"new-{index}", line(f"new-{index}", NOW + 30 * DAY))
    deleted, position = [], {}
    for _ in range(9):
        left = names(store)
        more = receipt_trim.trim(store, position, now=clock[0])
        deleted.append(len(left) - len(names(store)))
        if not more:
            break
    assert deleted == [4, 1, 0, 2, 4, 1, 0][:len(deleted)] and sum(deleted) == 12
    kept = [f"attack-{i}" for i in range(10)]
    assert names(store) == [*kept, *(f"new-{i}" for i in range(7))]
    # What becomes old later is found by the same run.
    for index in range(2):
        send(store, clock, NOW + 60 * DAY + timedelta(seconds=index), f"end-{index}", line(f"end-{index}", NOW + 60 * DAY))
    settle(store, clock[0], position)
    assert names(store) == [*kept, "end-0", "end-1"] and names(store, "batches", "batch_id") == ["end-0", "end-1"]


def known_lines(history):
    """What a server can send once more: nothing that is older than a day before its latest line."""
    lines = [one for _, some in history[-4:] for one in some]
    latest = max((one["timestamp"] for one in lines), default="")
    return [one for one in {one["event_id"]: one for one in lines}.values()
            if module.datetime.fromisoformat(one["timestamp"]) > module.datetime.fromisoformat(latest) - DAY + timedelta(minutes=10)]


def unnamed(value):
    """Without the random names of the incidents."""
    if isinstance(value, dict):
        return {key: (len(item) if key == "incident_ids" else bool(item)) if key.startswith("incident_id") else unnamed(item)
                for key, item in value.items()}
    return [unnamed(item) for item in value] if isinstance(value, list) else value


@pytest.mark.parametrize("seed", range(4))
def test_a_store_that_is_trimmed_answers_like_one_that_is_not(tmp_path, clock, seed):
    chance = random.Random(seed)
    trimmed, plain = (TelemetryStore(tmp_path / f"{name}.sqlite3", retention_days=3, batch_writes=bool(seed % 2)) for name in ("trimmed", "plain"))
    sent, position, highest = {}, {}, 0
    moment = NOW
    for number in range(120):
        moment += timedelta(minutes=chance.choice((1, 5, 60, 600, 600, 4000)))
        clock[0] = moment
        source = chance.choice(("a", "a", "a", "b", "b", "rare")) if number % 60 < 40 else "a"
        history = sent.setdefault(source, [])
        kind = chance.random()
        if history and kind < .15:                          # The newest delivery once more: its answer was lost.
            name, lines = history[-1]
        elif len(history) > 1 and kind < .25:                 # A lost journal position: known lines in a new delivery.
            name, lines = f"{source}-{number}", known_lines(history)
        else:
            ip = chance.choice((None, None, "198.51.100.23", "192.0.2.7"))
            lines = [line(f"{source}-{number}-{i}", moment - timedelta(seconds=chance.randrange(200)), ip=ip) for i in range(chance.randrange(5))]
            name = f"{source}-{number}"
        if not history or history[-1][0] != name:
            history.append((name, lines))
        answers = [one.ingest(source, f"host-{source}", name, lines) for one in (trimmed, plain)]
        assert unnamed(answers[0]) == unnamed(answers[1])
        if chance.random() < .4:
            settle(trimmed, moment, position if chance.random() < .8 else {})
        if number % 8:
            continue
        with trimmed._connection() as db:
            top = db.execute("SELECT coalesce(max(rowid),0) FROM event_receipts").fetchone()[0]
            assert top >= highest
            highest = top
            for table in ("events", "incident_evidence"):
                assert not db.execute(f"SELECT 1 FROM {table} LEFT JOIN event_receipts r USING(source_id,event_id) WHERE r.rowid IS NULL").fetchone()
        for look in ("paginate_events", "paginate_incidents", "list_sources"):
            assert unnamed(getattr(trimmed, look)(limit=20)) == unnamed(getattr(plain, look)(limit=20))
    settle(trimmed, moment)
    # What is left is exactly what the rules name.
    limit = receipt_trim._iso(moment - 4 * DAY)
    with trimmed._connection() as short, plain._connection() as long:
        for table, key, latest in (("event_receipts", "event_id", "last_event_at"), ("batches", "batch_id", "last_seen")):
            top = long.execute(f"SELECT source_id,{key} FROM {table} ORDER BY rowid DESC LIMIT 1").fetchone()
            evidence = {tuple(row) for row in long.execute("SELECT source_id,event_id FROM incident_evidence")} if key == "event_id" else set()
            stays = {source: min(limit, receipt_trim._iso(module.datetime.fromisoformat(at) - DAY)) if at else ""
                     for source, at in long.execute(f"SELECT source_id,{latest} FROM sources")}
            wanted = {(source, name) for source, name, at in long.execute(f"SELECT source_id,{key},received_at FROM {table}")
                      if at >= stays[source] or (source, name) in evidence}
            assert {tuple(row) for row in short.execute(f"SELECT source_id,{key} FROM {table}")} == wanted | {tuple(top)}
    assert rows(trimmed)[1] < .8 * rows(plain)[1] and rows(trimmed)[2] < .8 * rows(plain)[2]
    for one in (trimmed, plain):
        one.close()


def test_the_room_is_free_for_new_lines(store, clock):
    for index in range(8):
        send(store, clock, NOW + timedelta(seconds=index), str(index), *(line(f"s=0123456789abcdef;i={index * 400 + i:x};b=fedcba9876543210;x={'7' * 40}", NOW) for i in range(400)))
    for index in range(4):
        send(store, clock, NOW + 30 * DAY + timedelta(seconds=index), f"new-{index}", line(f"new-{index}", NOW + 30 * DAY))
    with store._connection() as db:
        pages, free = (db.execute(f"PRAGMA {name}").fetchone()[0] for name in ("page_count", "freelist_count"))
        taken = db.execute("SELECT count(*) FROM event_receipts").fetchone()[0]
    assert taken == 3204 and rows(store)[0] == 4
    settle(store, clock[0])
    with store._connection() as db:
        assert db.execute("PRAGMA page_count").fetchone()[0] == pages
        assert db.execute("PRAGMA freelist_count").fetchone()[0] > free + 3200 // 14
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        db.commit()
        db.execute("PRAGMA wal_checkpoint(PASSIVE)")
    content = Path(store.path).read_bytes()     # The backup copies leave out what is empty.
    assert sum(not any(content[at:at + 4096]) for at in range(0, len(content), 4096)) > free + 3200 // 14


def test_the_worker_starts_late_goes_on_and_survives_errors(store, clock, monkeypatch, caplog):
    waits, found = [], iter([True, sqlite3.OperationalError("locked"), TypeError("no date"), True, False])

    def step(given, position):
        assert given is store and position is worker.position
        result = next(found)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(receipt_trim, "trim", step)
    monkeypatch.setattr(receipt_trim.time, "monotonic", lambda: 0)      # On a busy disk the pauses would be longer.
    worker = receipt_trim.TrimWorker(store)
    monkeypatch.setattr(worker.stop, "wait", lambda seconds: waits.append(seconds) or len(waits) > 5)
    worker.start()
    worker.thread.join(10)
    assert waits == [600, 5, 600, 600, 5, 3600] and not worker.thread.is_alive()
    assert [record.getMessage() for record in caplog.records] == [    # The only sign of trouble that anybody gets.
        "telemetry_receipts error=OperationalError", "telemetry_receipts error=TypeError"]
    slow = iter((0, 2))
    found = iter([True])
    with monkeypatch.context() as patch:
        patch.setattr(receipt_trim.time, "monotonic", lambda: next(slow))
        patch.setattr(receipt_trim, "held", lambda given: False)
        assert worker.step() == 20
    closed = receipt_trim.TrimWorker(store)
    closed.start()
    closed.close()
    assert not closed.thread.is_alive()


def test_nothing_is_read_from_the_disk_under_the_lock(store, clock, monkeypatch):
    """What is deleted was read before, and the lock is taken only if something is deleted."""
    send(store, clock, NOW, "one", *(line(str(i), NOW) for i in range(3)))
    send(store, clock, NOW + timedelta(seconds=1), "two")
    seen, connection = [], store._connection

    @contextmanager
    def watched(**options):
        with connection(**options) as db:
            seen.append((options.get("operation"), options.get("write", False)))
            yield db

    monkeypatch.setattr(store, "_connection", watched)
    assert receipt_trim.trim(store, {}, now=NOW + DAY) is False and seen == [("receipt_look", False)]
    with connection() as db:
        for table, look in receipt_trim._LOOK.items():
            plan = " ".join(row[3] for row in db.execute(f"EXPLAIN QUERY PLAN {look} WHERE rowid>? AND rowid<(SELECT max(rowid) FROM {table}) ORDER BY rowid LIMIT ?", (0, 9)))
            assert "SCAN" not in plan.replace("SCAN CONSTANT", "") and "TEMP B-TREE" not in plan and f"sqlite_autoindex_{table}_1" in plan, plan


def test_the_live_program_removes_old_receipts(config, monkeypatch, clock):
    old = TelemetryStore(config.database_path)
    send(old, clock, NOW, "one", *(line(str(i), NOW) for i in range(5)))
    for index in range(3):
        send(old, clock, NOW + 30 * DAY + timedelta(seconds=index), f"new-{index}", line(f"new-{index}", NOW + 30 * DAY))
    monkeypatch.setattr(receipt_trim, "FIRST_SECONDS", 0)
    monkeypatch.setattr(receipt_trim, "datetime", Fixed(NOW + 30 * DAY + timedelta(minutes=1)))
    with TestClient(create_app(config)):
        for _ in range(200):
            if rows(old)[1] < 8:
                break
            time.sleep(.05)
        assert names(old) == ["new-0", "new-1", "new-2"]
        assert [thread.name for thread in threading.enumerate()].count("receipt-trim") == 1
    assert "receipt-trim" not in [thread.name for thread in threading.enumerate()]
