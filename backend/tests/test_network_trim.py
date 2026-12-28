"""Delivery records leave after their events without weakening replay, totals, cases or the nightly check."""
import json
from pathlib import Path
import random
import sqlite3

import pytest

from app.telemetry import network_incidents as analysis, network_store, network_totals, network_trim
from app.telemetry.network_protocol import event_to_dict
from app.telemetry.network_store import NetworkStore, NetworkStoreError
from app.telemetry.network_worker import NetworkWorker
from test_network_detection import event, profile as sensor
from test_network_incidents import NOW as START, deliver, drain, payload
from test_network_recovery import collector, deployment as deployment, helper, recovery
from test_network_store import DAY, NOW, batch, entry, profile

CLEAN = {"ready": True, "differing_groups": 0, "heartbeat_difference": 0, "source_receipt_difference": 0}
TABLES = ("events", "receipts", "batches", "windows")


@pytest.fixture
def store(tmp_path):
    return NetworkStore(tmp_path / "network.sqlite3", retention_days=1)


def poll(store, index, moment, entries=(), source=None, *, ahead=0, **options):
    """ahead: by how much the clock of the hub is wrong at this moment."""
    source = source or profile()
    cursor = next((row["checkpoint"] for row in store.sources() if row["source_id"] == source.source_id), None)
    body = batch(index, list(entries), before=cursor, collected=moment, source_profile=source, **options)
    return body, store.ingest(body, source, now_us=moment + ahead)


def analyze(store, moment):
    while not analysis.process(store, moment / 1e6, window_limit=20)["caught_up"]:
        pass


def settle(store, moment):
    rows = None
    while rows != (rows := stored(store, *TABLES)):
        network_trim.trim(store, moment / 1e6)
        analyze(store, moment)


def stored(store, *tables):
    with store.connection() as db:
        return [db.execute(f"SELECT count(*) FROM network_{table}").fetchone()[0] for table in tables]


def test_an_answer_and_its_receipts_leave_one_day_after_the_events(store):
    poll(store, 1, NOW, [entry(1), entry(2, reject=True)])
    poll(store, 2, NOW + 1, [entry(3)])
    for index, moment in ((3, NOW + DAY + 2), (4, NOW + 2 * DAY)):
        poll(store, index, moment)
        settle(store, moment)
        assert stored(store, "events", "receipts", "batches") == [0, 3, index]
    poll(store, 5, NOW + 2 * DAY + 5)
    poll(store, 6, NOW + 2 * DAY + 6)
    settle(store, NOW + 2 * DAY + 6)
    status = store.status()
    # Batch 2 stays: it holds the highest receipt.
    assert status["counts"] == {"events": 0, "receipts": 1, "batches": 5, "sources": 1}
    assert status["empty_heartbeat_batches"] == 4 and status["expired_events"] == 2
    source, = store.sources()
    assert (source["accepted_total"], source["rejected_total"]) == (2, 1)
    assert network_totals.verify(store) == CLEAN
    network_totals.reset(store)
    while not network_totals.backfill(store)["ready"]:
        pass
    assert store.status()["empty_heartbeat_batches"] == 4 and network_totals.verify(store) == CLEAN
    network_totals.reset(store)   # The cleanup also goes on while the heartbeats are being counted again.
    for index in range(7, 15):
        poll(store, index, NOW + 6 * DAY + index)
    settle(store, NOW + 6 * DAY + 20)
    while not network_totals.backfill(store)["ready"]:
        pass
    assert store.status()["empty_heartbeat_batches"] == 8 and network_totals.verify(store) == CLEAN


def test_the_number_of_empty_deliveries_is_known_once_the_uncounted_ones_are_gone(store):
    for index in range(1, 4):
        poll(store, index, NOW + index)
    network_totals.reset(store)     # As after the update from a release that did not count them.
    shown = []
    for day in range(1, 6):
        poll(store, 10 * day, NOW + day * DAY, [entry(day)] if day == 4 else ())
        poll(store, 10 * day + 1, NOW + day * DAY + 1)
        settle(store, NOW + day * DAY + 3)
        with store.connection() as db:
            uncounted = db.execute("SELECT count(*) FROM network_batches WHERE seq<=3").fetchone()[0]
        shown.append((uncounted, stored(store, "batches")[0], store.status()["empty_heartbeat_batches"]))
    assert shown[0] == (3, 5, None) and 1 in [row[0] for row in shown] and shown[-1][0] == 0
    assert all(number == (None if uncounted else batches - (day > 3)) for day, (uncounted, batches, number) in enumerate(shown, 1)), shown
    assert network_totals.verify(store) == CLEAN


def test_answers_stay_for_the_whole_retention_even_if_all_events_are_younger(tmp_path):
    store = NetworkStore(tmp_path / "network.sqlite3", retention_days=14)
    for index in range(1, 9):   # First four rejected records, which are no events, and five days later four events.
        poll(store, index, NOW + index + (5 * DAY if index > 4 else 0), [entry(index, reject=index < 5)])
    settle(store, NOW + 6 * DAY)
    assert stored(store, "events", "receipts", "batches") == [4, 8, 8]


def test_ten_minutes_read_back_after_forty_silent_days_are_not_counted_twice(store):
    minute = 60_000_000
    for index in range(1, 31):
        poll(store, index, NOW + index * minute, [entry(index)])
    again = [entry(index) for index in range(21, 31)] + [entry(31)]
    waiting = batch(31, again, before=store.sources()[0]["checkpoint"], collected=NOW + 31 * minute,
                    reports=["journal_cursor_unavailable"], caught_up=False)
    other = profile("synthetic-b")
    for day in range(1, 41, 3):
        poll(store, 100 + day, NOW + day * DAY, [entry(500 + day, source_profile=other)], source=other)
        settle(store, NOW + day * DAY)
    ack = store.ingest(waiting, profile(), now_us=NOW + 40 * DAY)
    assert (ack["accepted"], ack["duplicates"]) == (1, 10)
    assert {row["source_id"]: row["accepted_total"] for row in store.sources()} == {"synthetic-a": 31, "synthetic-b": 14}
    settle(store, NOW + 40 * DAY)
    assert network_totals.verify(store) == CLEAN


def test_repeats_get_the_stored_answer_or_a_refusal(store):
    sent = [poll(store, index, NOW + index * DAY, [entry(index)]) for index in range(1, 7)]
    settle(store, NOW + 7 * DAY)
    assert stored(store, "batches") == [3]
    before = store.sources(), store.status()["counts"]
    for body, ack in sent[3:]:
        assert store.ingest(body, profile(), now_us=NOW + 8 * DAY) == ack
        with pytest.raises(NetworkStoreError, match="network_batch_conflict"):
            store.ingest({**body, "caught_up": False}, profile(), now_us=NOW + 8 * DAY)
    for body, _ in sent[:3]:
        with pytest.raises(NetworkStoreError, match="network_cursor_conflict"):
            store.ingest(body, profile(), now_us=NOW + 8 * DAY)
    with pytest.raises(NetworkStoreError, match="network_event_conflict"):
        poll(store, 9, NOW + 8 * DAY, [entry(6, port=8443)])
    assert (store.sources(), store.status()["counts"]) == before


@pytest.fixture
def sensors(deployment, monkeypatch):
    """Two collectors. The first has delivered on three days, then five batches in as many minutes, and stops."""
    clock, network = [START], deployment["network"]
    monkeypatch.setattr(network_store, "_now_us", lambda: int(clock[0] * 1e6))

    def run(which, index, numbers=(), *, lose=False, server=0, hub=0, **options):
        """server and hub: by how many days their clocks are wrong."""
        config = deployment["collectors"][which]
        source, state = helper.profile_from_dict(config["profile"]), Path(config["state_dir"]) / "network.state.json"
        body = payload(index, [event(n, source_profile=source) for n in numbers], source_profile=source,
                       before=json.loads(state.read_text())["cursor"] if state.exists() else None, **options)
        body["collected_at_us"] = int((clock[0] + server * 86400) * 1e6)

        def send(_endpoint, _token, value, _seconds):
            ack = network.ingest(value, source, now_us=int((clock[0] + hub * 86400) * 1e6))
            if lose:
                raise collector.CollectorError("test_lost_answer")
            return ack
        collector.run_once(config, fetch=lambda *_: network_store.encode(body), send=send)

    def silence(days):
        for number, day in enumerate((0, 14, 15, days), 2):   # the other server goes on, so the events expire
            clock[0] = START + (4 + day) * 86400 + 3600
            run(1, number)
            settle(network, clock[0] * 1e6)
    for index in range(1, 9):
        clock[0] = START + min(index, 4) * 86400 + index * 60
        run(0, index, [index] if index < 4 else range(4 * index - 12, 4 * index - 8))
    run(1, 1, [100])
    clock[0] += 60
    return clock, run, silence


def nightly(deployment):
    return recovery.main(["build", "--config", str(deployment["config"]), "--output-dir", str(deployment["store"]),
                          "--allow-unencrypted"])


@pytest.mark.parametrize("silent_days", [16, 40])
@pytest.mark.parametrize("lose", [True, False], ids=["pending", "answered"])
def test_nightly_package_after_a_long_silence(deployment, sensors, silent_days, lose):
    _, run, silence = sensors
    run(0, 9, range(5, 25), lose=lose, reports=["journal_cursor_unavailable"], caught_up=False)   # 19 old records
    silence(silent_days)
    # Left are the day before the second newest batch, with all records that the newest one repeats, and three heartbeats.
    assert stored(deployment["network"], "events", "receipts", "batches") == [0, 21, 6 + 3]
    assert nightly(deployment) == 0 and network_totals.verify(deployment["network"]) == CLEAN


@pytest.mark.parametrize("server,hub", [(-3, 0), (0, 3)], ids=["server behind", "hub ahead"])
def test_nightly_package_when_a_wrong_clock_brings_back_older_records(deployment, sensors, server, hub):
    """After a lost position a server reads back ten minutes by its own clock. The nightly check looks up all of it."""
    clock, run, silence = sensors
    run(0, 9, [24], hub=hub)   # Dated three days too late, it would protect the wrong day.
    clock[0] += 60
    again = range(1 if server else 4, 25)
    run(0, 10, [*again, 25], lose=True, server=server, reports=["journal_cursor_unavailable"], caught_up=False)
    silence(20)
    assert stored(deployment["network"], "receipts") == [len(again) + 1]
    assert nightly(deployment) == 0 and network_totals.verify(deployment["network"]) == CLEAN
    for index in (10, 11, 12):   # The unanswered batch once more, then two others: nothing needs the old records now.
        run(0, index)
    settle(deployment["network"], clock[0] * 1e6)
    assert stored(deployment["network"], "receipts") == [1] and nightly(deployment) == 0


def test_nightly_package_after_a_new_registration(deployment, sensors):
    clock, run, silence = sensors
    silence(40)
    config, mapping = deployment["collectors"][0], json.loads(deployment["config"].read_text())["network_recovery"]
    config["profile"] = {**config["profile"], "ruleset_sha256": "b" * 64}
    Path(mapping["collectors"][0]["config"]).write_text(json.dumps(config))
    state = Path(config["state_dir"]) / "network.state.json"   # cursor and last batch stay, only the identity is new
    collector.atomic_write(state, {**json.loads(state.read_text()), "identity": collector.identity(config)})
    for index, lose in ((9, False), (10, True)):
        clock[0] += 60
        run(0, index, [20 + index], lose=lose)
        settle(deployment["network"], clock[0] * 1e6)
        assert nightly(deployment) == 0
    assert deployment["network"].sources()[0]["accepted_total"] == 3 + 20 + 2
    assert network_totals.verify(deployment["network"]) == CLEAN


@pytest.mark.parametrize("moment", ["capture_state_dir", "snapshot_database"])
def test_nightly_package_while_the_file_is_cleaned(deployment, sensors, tmp_path, monkeypatch, moment):
    clock, run, _ = sensors
    network, real, left = deployment["network"], getattr(recovery, moment), []
    for index, day in enumerate((18, 19), 2):
        clock[0] = START + (4 + day) * 86400
        run(1, index)
        while not analysis.process(network, clock[0])["caught_up"]:
            pass
    monkeypatch.setattr(network_trim, "BATCHES", 1)

    def meanwhile(*args, **options):
        network_trim.trim(network, clock[0])   # one batch
        left.append(stored(network, "batches")[0])
        return real(*args, **options)
    monkeypatch.setattr(recovery, moment, meanwhile)
    assert nightly(deployment) == 0
    package, = (path for path in deployment["store"].iterdir() if path.is_dir())
    assert recovery.main(["verify", str(package), "--into", str(tmp_path / "restored")]) == 0
    restored = NetworkStore(tmp_path / "restored" / "network.sqlite")
    # Three collector states are copied before the file is pinned, two databases afterwards.
    assert left == ([10, 9, 8] if moment == "capture_state_dir" else [10, 9])
    assert stored(restored, "batches") == [8 if moment == "capture_state_dir" else 11]
    assert network_totals.verify(restored) == network_totals.verify(network) == CLEAN


def test_row_numbers_are_never_given_out_twice(store):
    poll(store, 1, NOW, [entry(index) for index in range(1, 6)])
    settle(store, NOW)
    for index in range(2, 30):
        poll(store, index, NOW + index * DAY)
        settle(store, NOW + index * DAY)
    assert stored(store, "events", "receipts", "batches") == [0, 5, 4]
    poll(store, 50, NOW + 30 * DAY, [entry(50)])
    settle(store, NOW + 30 * DAY)
    assert store.analysis_status()["analyzed_input_records"] == 6
    assert network_totals.verify(store) == CLEAN
    with store.write_connection() as db:   # If total and row numbers differ, the rows themselves are counted.
        db.execute("UPDATE network_sources SET accepted_total=accepted_total+1")
    assert [store.status()["counts"]["receipts"]] == stored(store, "receipts")


def test_nothing_leaves_before_the_analysis_has_read_it(store):
    for index in range(1, 8):
        poll(store, index, NOW + index * DAY, [entry(100 * index + part) for part in range(8 if index == 1 else 1)])
    later = NOW / 1e6 + 40 * 86400
    network_trim.trim(store, later)
    assert stored(store, "receipts", "batches") == [14, 7]
    analysis.process(store, later, intake_limit=7)   # all seven answers, but not yet the last receipt of the first
    network_trim.trim(store, later)
    assert stored(store, "receipts", "batches") == [14, 7]
    settle(store, NOW + 40 * DAY)
    for index in range(41, 47):
        poll(store, index, NOW + index * DAY)
    network_trim.trim(store, NOW / 1e6 + 80 * 86400)
    assert stored(store, "receipts", "batches") == [1, 1 + 6]   # the highest row and six heartbeats not read yet


def test_receipts_wait_for_events_that_no_delivery_has_expired(tmp_path):
    store = NetworkStore(tmp_path / "network.sqlite3", retention_days=3)
    for index in range(1, 6):
        poll(store, index, NOW + index * DAY, [entry(index)])
    settle(store, NOW + 40 * DAY)   # uploads stopped on day 5, so the events since day 2 are still there
    held = stored(store, "windows")
    settle(store, NOW + 45 * DAY)
    assert stored(store, "events", "receipts", "batches") == [4, 5, 5] and stored(store, "windows") == held != [0]
    poll(store, 6, NOW + 45 * DAY)
    settle(store, NOW + 45 * DAY)
    assert stored(store, *TABLES) == [0, 2, 3, 0]


def test_batches_dated_by_a_wrong_clock_do_not_hold_up_the_others(store):
    poll(store, 1, NOW, [entry(1)])
    poll(store, 2, NOW + 3650 * DAY, [entry(2)])
    poll(store, 3, NOW + 3 * DAY, [entry(2), entry(3)])   # its receipt belongs to batch 2 and stays with it
    for index in range(4, 12):
        poll(store, index, NOW + index * DAY, [entry(index)])
        settle(store, NOW + index * DAY)
    with store.connection() as db:
        left = [row[0] for row in db.execute("SELECT seq FROM network_batches ORDER BY seq")]
    assert left == [2, 9, 10, 11] and stored(store, "receipts") == [4]
    assert network_totals.verify(store) == CLEAN


def test_the_cleanup_does_not_stop_when_a_wrong_date_is_reached(store):
    left = []
    for index in range(1, 41):   # Two uploads a day. The clock of the hub is ten days ahead for three of them.
        moment, ahead = NOW + index * DAY // 2, 10 * DAY if index in (9, 10, 11) else 0
        poll(store, index, moment, [entry(index)], ahead=ahead)
        settle(store, moment + ahead)
        left += stored(store, "batches")
    # From upload 29 on that date has come, but these three are not two days old by it until upload 34.
    assert left[20:33] == [left[20]] * 13 and left[-1] == left[20] - 3 == left[7]
    assert network_totals.verify(store) == CLEAN


def test_cleanup_goes_on_while_detection_fails(store, monkeypatch):
    for index in range(1, 6):
        poll(store, index, NOW + index, [entry(index)])
    settle(store, NOW + 10)
    for index in range(6, 9):   # deliveries expire the events, but no analysis runs that would expire its context
        poll(store, index, NOW + 5 * DAY + index)
    assert stored(store, "events", "context", "receipts") == [0, 5, 5]
    held = stored(store, "windows")
    network_trim.trim(store, NOW / 1e6 + 5 * 86400)
    # Receipts do not wait for the context; the windows do, because its loss still has to reach their cases.
    assert stored(store, "context", "receipts", "batches") == [5, 1, 4] and stored(store, "windows") == held != [0]

    def fail(*_):
        raise RuntimeError("one window cannot be analyzed")
    with monkeypatch.context() as patch:   # Now the context expires, but its loss still does not reach the cases.
        patch.setattr(analysis, "analyze_window", fail)
        with pytest.raises(RuntimeError):
            analysis.process(store, NOW / 1e6 + 5 * 86400 + 20)
    network_trim.trim(store, NOW / 1e6 + 20 * 86400)
    assert stored(store, "context") == [0] and stored(store, "windows") == held
    settle(store, NOW + 20 * DAY)
    settle(store, NOW + 23 * DAY)
    assert stored(store, "windows") == [0] and network_totals.verify(store) == CLEAN


def test_one_step_is_bounded(store, monkeypatch):
    sizes = [0] * 32 + [50] * 4 + [60] * 4 + [10] * 2   # receipts of the 42 answers that may go
    for index, size in enumerate(sizes, 1):
        poll(store, index, NOW + index, [entry(100 * index + part) for part in range(size)])
    for index in (43, 44, 45):
        poll(store, index, NOW + 5 * DAY + index)
    analyze(store, NOW + 5 * DAY)
    with store.write_connection() as db:
        db.executemany("INSERT INTO network_windows VALUES('sensor','1','profile','198.51.100.22','192.0.2.15',"
                       "?,0,'[]',?)", [(hour, NOW / 1e6) for hour in range(250)])
    seen, booked, forget = [], [], network_totals.forget

    def book(db, *rest):
        booked.append(db.execute("SELECT count(*) FROM network_windows").fetchone()[0])
        forget(db, *rest)
    monkeypatch.setattr(network_totals, "forget", book)
    for _ in range(5):
        network_trim.trim(store, NOW / 1e6 + 20 * 86400)
        seen.append(stored(store, "batches", "receipts", "windows"))
    # 30 answers; six with 200 receipts; four with 240, for no answer is split; all but the highest receipt.
    assert seen == [[15, 460, 50], [9, 260, 0], [5, 20, 0], [4, 10, 0], [4, 10, 0]]
    assert booked == [50, 0, 0, 0]   # After the windows: in a full file they may free the only page for the note.
    assert network_totals.verify(store) == CLEAN


def test_servers_that_share_their_pages_are_cleaned_together(tmp_path, monkeypatch):
    """In a full file the rows of the first server alone may free no page for the note about them."""
    monkeypatch.setattr(network_trim, "BATCHES", 10)
    path, servers = tmp_path / "network.sqlite3", [profile("synthetic-" + name) for name in "abc"]
    store = NetworkStore(path, retention_days=1)
    for index in range(1, 28):   # The last three uploads of each server come five days later.
        for number, source in enumerate(servers, 1):
            poll(store, 100 * number + index, NOW + index + (5 * DAY if index > 24 else 0),
                 [entry(100 * number + index, source_profile=source)] if index % 6 == 0 else (), source)
    analyze(store, NOW + 5 * DAY)
    before, save, calls = stored(store, *TABLES), network_totals._save, []

    def second(*args):
        calls.append(args)
        if len(calls) == 2:
            raise RuntimeError("stopped at the second server")
        save(*args)
    with monkeypatch.context() as patch:
        patch.setattr(network_totals, "_save", second)
        with pytest.raises(RuntimeError):
            network_trim.trim(store, NOW / 1e6 + 5 * 86400)
    assert len(calls) == 2 and stored(store, *TABLES) == before

    with sqlite3.connect(path, isolation_level=None) as db, pytest.raises(sqlite3.OperationalError, match="full"):
        db.execute("PRAGMA synchronous=OFF")
        db.execute("PRAGMA max_page_count=80")
        for number in range(10**6):   # Up to the last bytes of the last page of this table.
            db.execute("INSERT INTO network_meta VALUES(?,'')", (f"synthetic-{number}",))
    db.close()
    full = NetworkStore(path, retention_days=1, max_storage_bytes=3 * (80 * 4096 + 65536))
    assert full.status()["exhausted"] == ["storage"]
    network_trim.trim(full, NOW / 1e6 + 5 * 86400)
    assert stored(full, "batches") == [before[2] - 30] and full.status()["exhausted"] == []
    assert network_totals.verify(full) == CLEAN


def test_a_file_that_an_older_release_has_filled_gets_room_again(tmp_path, monkeypatch):
    clock = [NOW]
    monkeypatch.setattr(network_store, "_now_us", lambda: clock[0])
    store = NetworkStore(tmp_path / "network.sqlite3", retention_days=1, max_storage_bytes=4 * 1024**2)
    with pytest.raises(NetworkStoreError, match="storage_capacity_exceeded"):
        for index in range(1, 400):
            clock[0] += DAY // 2
            poll(store, index, clock[0], [entry(index * 100 + part, reject=part % 2) for part in range(40)])
            while not analysis.process(store, clock[0] / 1e6)["caught_up"]:
                pass
    worker = NetworkWorker(store, None, notify=False)
    for minute in range(20):
        try:
            worker.tick(now=clock[0] / 1e6 + 60 * minute)
        except NetworkStoreError:
            pass   # detection itself may need a page that the next step frees
    status = store.status()
    with store.connection() as db:
        pages = db.execute("PRAGMA page_count").fetchone()[0]
    assert status["exhausted"] == [] and status["page_count"] < status["page_limit"] / 2
    # The file keeps its size. Even one that has reached its limit is not full, as long as it has free pages.
    assert pages > status["page_limit"] * .98
    status = NetworkStore(store.path, retention_days=1, max_storage_bytes=3 * (pages * 4096 + 65536)).status()
    assert status["page_limit"] == pages and status["exhausted"] == []
    assert poll(store, 1000, clock[0], [entry(60_000 + part) for part in range(12)])[1]["accepted"] == 12
    assert network_totals.verify(store) == CLEAN


def test_fewer_loss_rows_give_every_window_the_same_answer(store):
    rng, hour, five = random.Random(7), analysis.HOUR_US, analysis.WINDOW_US
    edges = [0, 1, five - 1, five, five + 1, hour - five - 1, hour - five, hour - five + 1, hour - 1]
    top = analysis.MAX_TIME_US // hour * hour
    times = [base + edge for base in (*range(0, 6 * hour, hour), top - hour) for edge in edges]
    times += [rng.randrange(8 * hour) for _ in range(300)] + [min(analysis.MAX_TIME_US, top + edge) for edge in edges]
    rng.shuffle(times)
    row = event_to_dict(event(0))
    question = ("SELECT DISTINCT reason FROM {} WHERE source_id=? AND boot_id=? AND monotonic_us>=? "
                "AND monotonic_us<=? ORDER BY 1")
    with store.write_connection() as db:
        db.execute("CREATE TEMP TABLE every(source_id,boot_id,monotonic_us,reason)")
        for number, at in enumerate(times):
            loss = {**row, "event_id": f"{number:064x}", "journal_monotonic_us": at, "boot_id": rng.choice("12") * 32}
            reason = rng.choice(["expired_context", "raw_history_expired_before_analysis"])
            db.execute("INSERT INTO every VALUES(?,?,?,?)", (loss["source_id"], loss["boot_id"], at, reason))
            analysis._loss(db, loss, reason, NOW / 1e6)
            for start in analysis._buckets(at) if number % 25 else (*range(0, 10 * hour, hour), top - hour, top):
                span = (loss["source_id"], loss["boot_id"], *analysis._span(start))
                assert [tuple(r) for r in db.execute(question.format("every"), span)] == [
                    tuple(r) for r in db.execute(question.format("network_analysis_losses"), span)]
        assert db.execute("SELECT count(*) FROM network_analysis_losses").fetchone()[0] < len(times) / 3


def test_a_case_survives_its_window_and_a_late_record(tmp_path, monkeypatch):
    clock = [START]
    monkeypatch.setattr(network_store, "_now_us", lambda: int(clock[0] * 1e6))
    store = NetworkStore(tmp_path / "cases.sqlite3", retention_days=1)
    deliver(store, 1, [event(index) for index in range(12)])
    drain(store, START)
    case, = store.incidents()["items"]
    cursor = store.sources()[0]["checkpoint"]
    for index in range(2, 9):
        clock[0] = START + index * 86400
        store.ingest(payload(index, [], before=cursor), sensor(), now_us=int(clock[0] * 1e6))
        settle(store, clock[0] * 1e6)
    assert stored(store, "windows", "analysis_losses", "context") == [0, 1, 0]
    expired = store.incident(case["incident_id"])
    assert expired["active"] and expired["stale"] and expired["revision"] == 2
    assert store.evidence(case["incident_id"])["total"] == 12
    store.ingest(payload(20, [event(30)], before=cursor), sensor(), now_us=int(clock[0] * 1e6))
    settle(store, clock[0] * 1e6)
    assert store.incident(case["incident_id"]) == expired and stored(store, "windows") == [1]


def test_a_case_from_a_time_with_a_wrong_clock_still_becomes_outdated(tmp_path):
    """A scan dated three days too late is analyzed at the right time, so its window looks older than its context."""
    store = NetworkStore(tmp_path / "cases.sqlite3", retention_days=1)
    start = int(START * 1e6)
    store.ingest(payload(1, [event(index) for index in range(12)]), sensor(), now_us=start + 3 * DAY)
    drain(store, START)
    case, = store.incidents()["items"]
    seen = []
    for day in range(1, 9):
        store.ingest(payload(1 + day, [], before=store.sources()[0]["checkpoint"]), sensor(), now_us=start + day * DAY)
        settle(store, start + day * DAY + 1)
        case = store.incident(case["incident_id"])
        seen.append((case["revision"], case["stale"], *stored(store, "windows")))
    # The context expires on day 4, and the window leaves more than two days after this last change.
    assert seen == [(1, False, 1)] * 3 + [(2, True, 1)] * 3 + [(2, True, 0)] * 2


def test_worker_cleans_once_a_minute_and_a_failure_does_not_stop_detection(store, monkeypatch):
    calls = []
    monkeypatch.setattr(network_trim, "trim", lambda _store, now: calls.append(round(now - NOW / 1e6)))
    worker = NetworkWorker(store, None, notify=False)
    for second in (*range(0, 130, 5), 20):   # the last one is a clock that was set back
        worker.tick(now=NOW / 1e6 + second)
    assert calls == [0, 60, 120, 20]

    def busy(*_):
        raise NetworkStoreError("network_storage_busy")
    working = network_trim.trim
    monkeypatch.setattr(network_trim, "trim", busy)
    poll(store, 1, NOW, [entry(1)])
    for second in (200, 205):   # tried again in every round, so the message stays until it works
        worker.tick(now=NOW / 1e6 + second)
        assert "清理" in store.analysis_status()["last_error"]
    assert store.analysis_status()["analyzed_input_records"] == 1
    monkeypatch.setattr(network_trim, "trim", working)
    worker.tick(now=NOW / 1e6 + 210)
    assert calls[-1] == 210 and store.analysis_status()["last_error"] is None


def test_the_only_new_trace_is_one_key(store):
    def traces():
        with store.connection() as db:
            return [{tuple(row) for row in db.execute(question)} for question in (
                "SELECT type,name,sql FROM sqlite_master", "SELECT name FROM network_analysis_meta",
                "SELECT key FROM network_meta", "PRAGMA user_version")]
    for index in range(1, 9):
        poll(store, index, NOW + index * DAY, [entry(index)])
        while not analysis.process(store, NOW / 1e6 + index * 86400)["caught_up"]:
            pass
    before = traces()
    settle(store, NOW + 8 * DAY)
    assert stored(store, "receipts", "batches") == [3, 3]
    before[2].add(("trim.v1",))
    assert traces() == before and store.healthcheck()
    with store.connection() as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
