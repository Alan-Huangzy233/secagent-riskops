"""Synthetic ingested observations exercise bounded read-only raw search."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import sqlite3
from types import SimpleNamespace

import pytest

from app.telemetry import network_incidents, network_search, network_store
from app.telemetry.network_protocol import journal_entry
from app.investigation import network as investigation
from app.telemetry.network_search import NetworkSearchInvalid, NetworkSearchUnavailable, search_events
from app.telemetry.network_store import NetworkStore
from test_network_store import DAY, NOW, batch, profile


PEER = "198.51.100.22"
OTHER = "198.51.100.23"
START = NOW - DAY


def stamp(value):
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)).isoformat(timespec="microseconds")


def event(index, *, source_profile=None, ip=PEER, at=None):
    source_profile = source_profile or profile()
    destination = "2001:db8::15" if ":" in ip else "192.0.2.15"
    return journal_entry({
        "_TRANSPORT": "kernel", "_BOOT_ID": "1" * 32, "__CURSOR": f"search-cursor-{index}",
        "__REALTIME_TIMESTAMP": str(START + index if at is None else at),
        "__MONOTONIC_TIMESTAMP": str(1000 + index),
        "MESSAGE": (f"[UFW BLOCK] IN=eth0 OUT= SRC={ip} DST={destination} "
                    "LEN=60 PROTO=TCP SPT=40000 DPT=443 WINDOW=1024 RES=0x00 SYN URGP=0"),
    }, source_profile)


def ingest(store, entries, *, number=1, source_profile=None, before=None, received=NOW):
    selected = source_profile or profile()
    payload = batch(number, entries, before=before, source_profile=selected, collected=NOW - 100)
    ack = store.ingest(payload, selected, now_us=received)
    assert ack["accepted"] == len(entries)
    return payload["cursor_after"]


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setattr(network_store, "_now_us", lambda: NOW)
    return NetworkStore(tmp_path / "network.sqlite3")


def search(store, **kwargs):
    return search_events(store, **{"source_id": "synthetic-a", "ip": PEER,
                                   "start": stamp(START), "end": stamp(START + 10_000), **kwargs})


def test_exact_peer_source_and_microsecond_window_without_incidents(store):
    entries = [event(1, at=START-1), event(2, at=START), event(3, at=START+1),
               event(4, at=START+2), event(5, at=START+3), event(6, ip=OTHER, at=START+1)]
    ingest(store, entries)
    other = profile("synthetic-b")
    ingest(store, [event(20, source_profile=other, at=START+1)], source_profile=other)
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT count(*) FROM network_incidents").fetchone()[0] == 0
    result = search(store, end=stamp(START+2))
    assert [item["event_id"] for item in result["items"]] == [item["event"]["event_id"] for item in entries[1:4]]
    assert [item["journal_realtime_us"] for item in result["items"]] == [START, START+1, START+2]
    assert all(item["collected_at_us"] == NOW-100 and item["received_at_us"] == NOW for item in result["items"])
    assert result["next_cursor"] is None and result["page_cursor"]
    assert result["query"] == {"source_id": "synthetic-a", "ip": PEER,
                               "start": stamp(START).replace("+00:00", "Z"),
                               "end": stamp(START+2).replace("+00:00", "Z")}
    assert result["limitations"] == list(network_search.LIMITATIONS)


def test_ipv6_and_equivalent_time_forms_are_canonical_and_cursor_bound(store):
    expanded = "2001:0db8:0000:0000:0000:0000:0000:0022"
    ingest(store, [event(1, ip=expanded), event(2, ip="2001:db8::22"), event(3, ip="2001:db8::23")])
    start = datetime.fromisoformat(stamp(START)).astimezone(timezone(timedelta(hours=2)))
    result = search(store, ip=expanded, start=start, limit=1)
    assert result["query"]["ip"] == "2001:db8::22"
    assert result["query"]["start"].endswith(".000000Z")
    last = search_events(store, **result["query"], limit=1, cursor=result["next_cursor"])
    assert len(last["items"]) == 1 and last["next_cursor"] is None


def test_same_time_keyset_late_receipts_and_back_to_page_one(store):
    checkpoint = ingest(store, [event(index, at=START) for index in range(1, 6)])
    first = search(store, limit=2)
    assert [item["seq"] for item in first["items"]] == [1, 2]
    assert first["snapshot"] == 5
    ingest(store, [event(6, at=START)], number=2, before=checkpoint)
    second = search(store, limit=2, cursor=first["next_cursor"])
    final = search(store, limit=2, cursor=second["next_cursor"])
    assert [item["seq"] for item in second["items"]] == [3, 4]
    assert [item["seq"] for item in final["items"]] == [5]
    assert final["next_cursor"] is None
    assert first == search(store, limit=2, cursor=first["page_cursor"])
    assert second == search(store, limit=2, cursor=second["page_cursor"])
    assert search(store)["snapshot"] == 6


def test_retention_between_pages_keeps_highwater_and_explicit_incompleteness(store):
    checkpoint = ingest(store, [event(index) for index in range(1, 5)])
    first = search(store, limit=2)
    # Normal ingest retention removes every row; sqlite_sequence survives it.
    ingest(store, [], number=2, before=checkpoint, received=NOW + 14*DAY + 1)
    continued = search(store, limit=2, cursor=first["next_cursor"])
    assert continued["items"] == [] and continued["snapshot"] == 4
    assert "history_may_be_incomplete" in continued["limitations"]
    ingest(store, [event(9)], number=3, before=checkpoint, received=NOW + 14*DAY + 2)
    assert search(store, limit=2, cursor=first["page_cursor"])["items"] == []
    fresh = search(store)
    assert [item["seq"] for item in fresh["items"]] == [5] and fresh["snapshot"] == 5


@pytest.mark.parametrize("kwargs", [
    {"source_id": ""}, {"source_id": "bad source"}, {"source_id": "x"*129}, {"source_id": None},
    {"ip": "198.51.100.0/24"}, {"ip": "fe80::1%eth0"}, {"ip": "198.51.100.22 "},
    {"ip": 123}, {"ip": "host.example"}, {"ip": "010.0.0.1"},
    {"start": "2026-01-01T00:00:00"}, {"end": None}, {"start": datetime(2026, 1, 1)},
    {"start": "2026-01-01T00:00:00.1234567Z"}, {"start": "2026-02-30T00:00:00Z"},
    {"start": "2026-01-01T00:00:00+00:60"}, {"start": "2026-01-01T00:00:00+01:99"},
    {"end": "2026-01-01T00:00:00-00:60"}, {"start": "2026-01-01T00:00:00+24:00"},
    {"start": "1969-12-31T23:59:59Z"}, {"start": stamp(START+10_001)},
    {"end": stamp(START+7*DAY+1)}, {"limit": 0}, {"limit": 101}, {"limit": True}, {"limit": "2"},
    {"cursor": ""}, {"cursor": "x"*513}, {"cursor": "%%%%"}, {"cursor": []},
])
def test_invalid_input_fails_before_database_access(kwargs):
    with pytest.raises(NetworkSearchInvalid, match="^invalid_network_search$"):
        search(SimpleNamespace(path="not-a-database"), **kwargs)


def test_single_instant_and_exact_seven_days_are_allowed(store):
    ingest(store, [event(1, at=START)])
    assert len(search(store, end=stamp(START))["items"]) == 1
    assert len(search(store, end=stamp(START+7*DAY))["items"]) == 1
    assert search(store, start=stamp(START+1), end=stamp(START+1))["items"] == []


@pytest.mark.parametrize("changed", [
    {"source_id": "synthetic-b"}, {"ip": OTHER}, {"start": stamp(START-1)},
    {"end": stamp(START+1)}, {"limit": 3},
])
def test_cursor_rejects_changed_query(store, changed):
    ingest(store, [event(index) for index in range(1, 5)])
    first = search(store, limit=2)
    with pytest.raises(NetworkSearchInvalid):
        search(store, **{"limit": 2, "cursor": first["next_cursor"], **changed})


def cursor_data(token):
    return json.loads(base64.urlsafe_b64decode(token + "="*(-len(token) % 4))[16:])


def make_cursor(data):
    payload = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(hashlib.sha256(payload).digest()[:16]+payload).rstrip(b"=").decode()


@pytest.mark.parametrize("change", [
    lambda value: value.__setitem__(0, True), lambda value: value.__setitem__(0, 2),
    lambda value: value.__setitem__(2, True), lambda value: value.__setitem__(2, -1),
    lambda value: value.__setitem__(2, 2**63), lambda value: value.__setitem__(2, 99),
    lambda value: value.__setitem__(3, [START-1, 1]),
    lambda value: value.__setitem__(3, [START, 99]),
    lambda value: value.__setitem__(3, [START, True]), lambda value: value.append(0),
])
def test_cursor_rejects_invalid_version_snapshot_boundary_and_shape(store, change):
    ingest(store, [event(1), event(2)])
    token = search(store, limit=1)["next_cursor"]
    data = cursor_data(token)
    change(data)
    with pytest.raises(NetworkSearchInvalid):
        search(store, limit=1, cursor=make_cursor(data))


def test_mutated_or_noncanonical_cursor_fails(store):
    ingest(store, [event(1), event(2)])
    token = search(store, limit=1)["next_cursor"]
    for changed in (token+"=", ("A" if token[0] != "A" else "B")+token[1:]):
        with pytest.raises(NetworkSearchInvalid):
            search(store, limit=1, cursor=changed)


def test_search_missing_and_foreign_database_do_not_create_or_change_it(tmp_path):
    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(NetworkSearchUnavailable):
        search(SimpleNamespace(path=missing))
    assert not missing.exists()
    foreign = tmp_path / "foreign.sqlite3"
    with sqlite3.connect(foreign) as db:
        db.execute("CREATE TABLE unrelated(value TEXT)")
    before = foreign.read_bytes()
    with pytest.raises(NetworkSearchUnavailable, match="^network_search_unavailable$"):
        search(SimpleNamespace(path=foreign))
    assert before == foreign.read_bytes()


def test_search_preserves_database_and_next_ingest_after_read_failure(store, monkeypatch):
    checkpoint = ingest(store, [event(1), event(2)])
    before = Path(store.path).read_bytes()
    monkeypatch.setattr(store, "connection", lambda *args, **kwargs: pytest.fail("store connection used"))
    assert len(search(store)["items"]) == 2
    with monkeypatch.context() as limited:
        limited.setattr(network_search, "MAX_CANDIDATES", 1)
        with pytest.raises(NetworkSearchUnavailable):
            search(store)
    assert before == Path(store.path).read_bytes()
    monkeypatch.undo()
    ingest(store, [event(3)], number=2, before=checkpoint)
    assert len(search(store)["items"]) == 3


def test_protocol_search_uses_observed_numbers_and_filters_before_lookahead(store):
    def example(index, token):
        return journal_entry({
            "_TRANSPORT": "kernel", "_BOOT_ID": "1" * 32, "__CURSOR": f"search-cursor-{index}",
            "__REALTIME_TIMESTAMP": str(START), "__MONOTONIC_TIMESTAMP": str(1000 + index),
            "MESSAGE": (f"[UFW BLOCK] IN=eth0 OUT= SRC={PEER} DST=192.0.2.15 "
                        f"LEN=60 PROTO={token} SPT=40000 DPT=53"),
        }, profile())
    ingest(store, [example(1, "47"), example(2, "17"), example(3, "253"),
                   example(4, "UDP"), example(5, "6")])
    page = search(store, limit=1, protocol="UDP")
    assert page["items"][0]["observed_protocol"] == "17" and page["next_cursor"]
    next_page = search(store, limit=1, protocol="UDP", cursor=page["next_cursor"])
    assert next_page["items"][0]["observed_protocol"] == "UDP" and next_page["next_cursor"] is None
    assert search(store, protocol="unknown")["items"][0]["observed_protocol"] == "253"
    assert search(store, protocol="TCP")["items"][0]["observed_protocol"] == "6"


def fill(store, plan, *, analyzed):
    """Lines as (time, address, boot, port), in portions like a collector. The analysis has seen the first ``analyzed`` of them."""
    selected, before = profile(), None
    for start in range(0, len(plan), 200):
        part = []
        for index, (at, ip, boot, port) in enumerate(plan[start:start + 200], start):
            part.append(journal_entry({
                "_TRANSPORT": "kernel", "_BOOT_ID": boot * 32, "__CURSOR": f"search-cursor-{index}",
                "__REALTIME_TIMESTAMP": str(at), "__MONOTONIC_TIMESTAMP": str(1000 + index),
                "MESSAGE": (f"[UFW BLOCK] IN=eth0 OUT= SRC={ip} DST=192.0.2.15 LEN=60 PROTO={'TCP' if port % 3 else 'UDP'} SPT=40000 DPT={port}"
                            + (" WINDOW=1024 RES=0x00 SYN URGP=0" if port % 3 else " LEN=40")),
            }, selected))
        before = ingest(store, part, number=start + 1, before=before)
        if start + 200 == analyzed:
            with store.write_connection() as db:
                while not network_incidents.intake(db, NOW / 1e6, 1000):
                    pass


def everything(store, **kwargs):
    items, cursor = [], None
    while True:
        page = search(store, cursor=cursor, **kwargs)
        items += page["items"]
        cursor = page["next_cursor"]
        if cursor is None:
            return items


@pytest.mark.parametrize("seed", range(4))
def test_the_index_by_address_finds_what_a_look_at_every_line_finds(store, monkeypatch, seed):
    dice = random.Random(seed)
    plan = [(START + dice.randrange(5000) * 2, dice.choice([PEER, OTHER, OTHER, "198.51.100.2"]), dice.choice("123"), dice.randrange(1, 60)) for _ in range(800)]
    fill(store, plan, analyzed=dice.choice([0, 400, 600, 800]))
    for ip in (PEER, OTHER, "198.51.100.2", "198.51.100.222"):
        for protocol in (None, "UDP"):
            ways = []
            for pending in (network_search.MAX_PENDING, -1):    # the second one never uses the index
                with monkeypatch.context() as patch:
                    patch.setattr(network_search, "MAX_PENDING", pending)
                    ways.append(everything(store, ip=ip, protocol=protocol, limit=dice.choice([7, 100]), start=stamp(START + 700)))
            assert ways[0] == ways[1] and len(ways[0]) == len({item["seq"] for item in ways[0]})
            if protocol is None:
                assert len(ways[0]) == sum(at >= START + 700 and address == ip for at, address, _, _ in plan)


def test_a_busy_source_can_be_searched_for_a_whole_week(store, monkeypatch):
    plan = [(START + index, PEER if index % 400 == 0 else f"203.0.113.{index % 250}", "1", 80 + index % 9) for index in range(6000)]
    fill(store, plan, analyzed=6000)
    week = {"start": stamp(START - 3 * DAY), "end": stamp(START + 4 * DAY - 1)}
    monkeypatch.setattr(network_search, "MAX_CANDIDATES", 1000)
    assert len(everything(store, **week)) == 15
    monkeypatch.setattr(network_search, "MAX_PENDING", -1)
    with pytest.raises(NetworkSearchUnavailable):
        everything(store, **week)
    with store.connection() as db:
        plans = [" ".join(row["detail"] for row in db.execute("EXPLAIN QUERY PLAN " + sql, parameters)) for sql, parameters in (
            (network_search._NEXT_BOOT_SQL, ("synthetic-a", "")), (network_search._NEXT_REVISION_SQL, ("synthetic-a", "", "")),
            (network_search._PEER_SQL, (0, 1, 1, "synthetic-a", "", "", PEER)), (network_search._PENDING_SQL, (0,)),
            (network_search._EARLIER_SQL, (0, 1)))]
    assert all("SCAN" not in plan and "TEMP" not in plan for plan in plans), plans


@pytest.mark.parametrize("analyzed", [0, 400])
def test_removed_and_lost_lines_do_not_hide_the_others(store, analyzed):
    """The oldest lines go first and in small steps, so a step can end within one delivery."""
    fill(store, [(START + index, PEER, "1", 80) for index in range(400)], analyzed=analyzed)
    with store.write_connection() as db:
        for left in (330, 200, 150):
            db.execute("DELETE FROM network_events WHERE seq IN (SELECT seq FROM network_events ORDER BY received_at_us,seq LIMIT ?)", (left - 100,))
            assert db.execute("SELECT count(*) FROM network_events").fetchone()[0] == {330: 170, 200: 70, 150: 20}[left]
            db.commit()
            assert len(everything(store)) == {330: 170, 200: 70, 150: 20}[left]
    with sqlite3.connect(store.path) as db:
        db.execute("DELETE FROM network_events WHERE seq=(SELECT max(seq)-3 FROM network_events)")
    assert len(everything(store)) == 19
    with sqlite3.connect(store.path) as db:     # Without its receipt a line cannot be found by the index.
        db.execute("DELETE FROM network_receipts WHERE rowid=(SELECT max(rowid)-7 FROM network_receipts)")
    assert len(everything(store)) == 19
    with sqlite3.connect(store.path) as db:
        db.execute("DELETE FROM network_receipts")
    assert len(everything(store)) == 19
    with sqlite3.connect(store.path) as db:
        db.execute("DELETE FROM network_events")
    assert everything(store) == []


def test_the_work_for_one_address_does_not_grow_with_the_lines_of_all_others(store):
    plan = [(START + index, PEER if index in (10, 3990) else f"203.0.113.{index % 250}", "12"[index > 2000], 80 + index % 9) for index in range(4000)]
    fill(store, plan, analyzed=4000)
    budget = network_search._Budget()
    found = investigation.search(store, source_id="synthetic-a", ip=PEER, start=stamp(START), end=stamp(START + 5000), budget=budget)
    assert len(found["items"]) == 2 and budget.steps <= 3 * network_search.PROGRESS_STEPS


@pytest.mark.parametrize("left", [0, 700, 3999])
def test_lines_that_only_the_analysis_has_forgotten_are_still_found(store, monkeypatch, left):
    """It forgets its copy some moments before the line itself goes, and much earlier if no server delivers for days."""
    plan = [(START + index, PEER if index % 100 == 0 else OTHER, "1", 80) for index in range(4000)]
    fill(store, plan, analyzed=4000)
    with store.write_connection() as db:
        db.execute("DELETE FROM network_context WHERE receipt_seq IN (SELECT receipt_seq FROM network_context ORDER BY received_at_us,receipt_seq LIMIT ?)", (4000 - left,))
    assert len(everything(store)) == 40
    with store.write_connection() as db:
        db.execute("DELETE FROM network_events WHERE seq IN (SELECT seq FROM network_events ORDER BY received_at_us,seq LIMIT 3000)")
    assert len(everything(store)) == 10


def test_an_address_with_very_many_lines_is_read_in_the_order_of_time(store, monkeypatch):
    fill(store, [(START + index, PEER, "1", 80) for index in range(1200)], analyzed=1200)
    monkeypatch.setattr(network_search, "MAX_PLACES", 1000)
    monkeypatch.setattr(network_search, "MAX_CANDIDATES", 1150)
    assert len(search(store, limit=100)["items"]) == 100
    monkeypatch.setattr(network_search, "MAX_PLACES", 1200)
    with pytest.raises(NetworkSearchUnavailable):
        search(store, limit=100)
