"""Synthetic HTTP observations, immutable receipts and bounded revision reads."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import shutil
import sqlite3
from threading import Barrier
from types import SimpleNamespace

import pytest

from app.investigation import cases, http_timeline as http, search
from app.investigation.access import Navigation, Rejected, Viewer
from app.telemetry import http_incident_search, http_incidents, http_provenance
from app.telemetry.http_store import HttpBatch, HttpStore
from test_http_incidents import BASE, drain, record, scan
from test_soc_search import source


VIEW = Viewer("analyst", "first", frozenset({"http/east", "http/west"}), False, False)
PEER = "198.51.100.23"
WINDOW = {
    "start": http_incidents.stamp(BASE - 1),
    "end": http_incidents.stamp(BASE + 360),
}
FIELDS = {
    "kind",
    "source_id",
    "service_id",
    "node",
    "event_id",
    "src_ip",
    "peer_role",
    "method",
    "status",
    "event_type",
    "occurred",
    "received",
    "collected",
    "batch_id",
    "version",
}


@pytest.fixture
def state(tmp_path):
    channels = SimpleNamespace(
        sources=[
            source("east", "shop", "admin"),
            source("west", "shop"),
            source("outside", "shop"),
        ]
    )
    return SimpleNamespace(
        config=SimpleNamespace(sources=[], network_ingest=None, http_ingest=channels),
        http_store=HttpStore(tmp_path / "http.sqlite3"),
        soc_navigation=Navigation(b"synthetic-pages", clock=lambda: 1000),
        evidence_epoch=7,
    )


def batch(
    identity, rows, *, source="east", service="shop", collected=BASE + 120, **kwargs
):
    return HttpBatch(
        source_id=source,
        service_id=service,
        batch_id=identity,
        records=rows,
        collected_at=http_incidents.stamp(collected),
        caught_up=True,
        **kwargs,
    )


def page(state, viewer=VIEW, **changes):
    return http.timeline(state, viewer, http.Timeline(**{**WINDOW, **changes}))


def observation(item):
    return http.Observation(
        **{k: item[k] for k in ("source_id", "service_id", "event_id", "version")}
    )


def detail(state, **changes):
    identity = state.http_store.incidents()["items"][0]["incident_id"]
    return cases.detail(
        state, VIEW, cases.Case(channel="http", incident_id=identity, **changes)
    )


def contents(store):
    with store.connection() as db:
        return list(db.iterdump())


def test_first_ack_survives_duplicates_restart_and_raw_retention(state):
    store = state.http_store
    row = record("one", path="/.env?never-record=not-for-storage")
    initial = batch(
        "original", [row, row], rejected=[dict(event_id="bad", code="invalid_record")]
    )
    ack = store.ingest(initial)
    assert (ack["accepted"], ack["duplicates"], ack["rejected"]) == (1, 1, 1)
    drain(store)
    state.http_store = store = HttpStore(store.path)
    assert store.ingest(initial) == ack
    retry = batch("retry", [row], collected=BASE + 150)
    assert store.ingest(retry)["duplicates"] == 1
    (event,) = page(state)["items"]
    assert set(event) == FIELDS
    assert event["batch_id"] == "original"
    assert event["collected"] == ack["collected_at"] != event["occurred"]
    assert event["received"] == ack["received_at"] != event["collected"]
    assert event["peer_role"] == "connection_peer" and event["src_ip"] == PEER
    assert http.observation(state, VIEW, observation(event)) == event
    assert detail(state)["events"] == [event]
    with store.connection(write=True) as db:
        assert (
            db.execute(
                "SELECT count(*) FROM http_analysis_meta WHERE name GLOB 'event-origin-v1:*'"
            ).fetchone()[0]
            == 1
        )
        db.execute("UPDATE http_events SET event_ts=0")
    store.ingest(batch("heartbeat", []))
    assert page(state)["status"] == "no_match"
    assert store.ingest(batch("after-retention", [row]))["duplicates"] == 1
    assert detail(state)["events"] == [event]
    assert "not-for-storage" not in "".join(contents(store))
    assert ".env" not in json.dumps(detail(state))
    with pytest.raises(Rejected, match="not_found"):
        http.observation(state, VIEW, observation(event))


def test_failed_origin_insert_rolls_back_every_part_of_the_ack(state, monkeypatch):
    store = state.http_store
    original = contents(store)
    remember = http_provenance.remember
    command = batch("interrupted", [record("one")])

    def interrupted(*args):
        remember(*args)
        raise sqlite3.OperationalError("simulated commit failure")

    with monkeypatch.context() as m:
        m.setattr(http_provenance, "remember", interrupted)
        with pytest.raises(sqlite3.OperationalError):
            store.ingest(command)
    assert contents(store) == original
    assert store.ingest(command)["accepted"] == 1
    committed = contents(store)
    with pytest.raises(ValueError, match="Conflicting"):
        store.ingest(batch("conflict", [record("two"), record("one", status=201)]))
    assert contents(store) == committed


def test_interleaved_writers_retain_only_the_winning_batch(state):
    start = Barrier(2)

    def writer(number):
        command = batch(
            f"batch-{number}", [record("race")], collected=BASE + 10 + number
        )
        start.wait(timeout=10)
        return state.http_store.ingest(command)

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(writer, (1, 2)))
    (accepted,) = [r for r in replies if r["accepted"] == 1]
    assert sum(r["duplicates"] for r in replies) == 1
    (event,) = page(state)["items"]
    assert (event["batch_id"], event["received"], event["collected"]) == (
        accepted["batch_id"],
        accepted["received_at"],
        accepted["collected_at"],
    )


def test_pre_upgrade_and_rollback_writes_never_acquire_inferred_batch_times(
    state, monkeypatch
):
    store = state.http_store
    legacy = batch("legacy", [record("old", path="/.env")])
    with store.connection(write=True) as db:
        db.execute("DROP INDEX http_events_peer_time")
        db.execute("DROP INDEX http_events_stream_time")
    # Receipt-only writer shape. The actual candidate is also exercised offline.
    with monkeypatch.context() as m:
        m.setattr(http_provenance, "remember", lambda *args: None)
        first = store.ingest(legacy)
    drain(store)
    before = contents(store)
    (old,) = page(state)["items"]
    assert old["received"] is old["collected"] is old["batch_id"] is None
    assert detail(state)["events"] == [old]
    assert contents(store) == before
    state.http_store = store = HttpStore(store.path)
    assert store.ingest(legacy) == first
    assert store.ingest(batch("copy", legacy.records))["duplicates"] == 1
    current = batch("current", [record("new", path="/.env", offset=1)])
    store.ingest(current)
    with monkeypatch.context() as m:
        m.setattr(http_provenance, "remember", lambda *args: None)
        store.ingest(batch("rolled-back", [record("rollback", path="/.env", offset=2)]))
        assert store.ingest(current)["batch_id"] == "current"
    state.http_store = store = HttpStore(store.path)
    drain(store)
    old, new, rollback = detail(state)["events"]
    assert (
        old["received"]
        is old["batch_id"]
        is rollback["collected"]
        is rollback["batch_id"]
        is None
    )
    assert new["received"] and new["batch_id"] == "current"


def test_global_order_and_snapshot_are_scoped_before_limiting(state):
    store = state.http_store
    for name, service, ids in [
        ("west", "shop", ["b", "a"]),
        ("east", "shop", ["a", "b"]),
        ("east", "admin", ["a"]),
        ("west", "admin", ["cross-stream"]),
        ("outside", "shop", ["forbidden"]),
    ]:
        rows = [
            record(
                i,
                offset=1.25,
                peer="::ffff:198.51.100.23",
                path="/private/segment?key=not-for-storage",
            )
            for i in ids
        ]
        store.ingest(batch("same", rows, source=name, service=service))
    store.ingest(
        batch("different", [record("earlier", offset=0.1), record("later", offset=2)])
    )
    store.ingest(batch("v6", [record("v6", peer="2001:db8::5", offset=1.25)]))
    q = dict(limit=2, ip="::ffff:c633:6417")
    result = page(state, **q)
    seen = list(result["items"])
    store.ingest(batch("late-arrival", [record("late", offset=1.75)]))
    while result["next"]:
        result = page(state, **q, cursor=result["next"])
        seen.extend(result["items"])
    assert [(r["source_id"], r["service_id"], r["event_id"]) for r in seen] == [
        ("east", "shop", "later"),
        ("east", "admin", "a"),
        ("east", "shop", "a"),
        ("east", "shop", "b"),
        ("west", "shop", "a"),
        ("west", "shop", "b"),
        ("east", "shop", "earlier"),
    ]
    assert all(set(r) == FIELDS and r["src_ip"] == PEER for r in seen)
    assert "private/segment" not in json.dumps(seen)
    assert [r["event_id"] for r in page(state, ip=PEER, limit=2)["items"]] == [
        "later",
        "late",
    ]
    assert [r["event_id"] for r in page(state, node="node-west")["items"]] == ["a", "b"]
    assert [r["event_id"] for r in page(state, service="admin")["items"]] == ["a"]
    assert [r["event_id"] for r in page(state, ip="2001:0DB8::5")["items"]] == ["v6"]
    assert (
        page(state, source="http/east", service="shop")["coverage"] == "retained_only"
    )
    with pytest.raises(Rejected, match="not_found"):
        page(state, source="http/west", service="admin")
    with pytest.raises(Rejected, match="not_found"):
        page(state, source="http/outside")
    with pytest.raises(Rejected, match="not_found"):
        http.observation(
            state, VIEW, observation(seen[1]).model_copy(update={"source_id": "west"})
        )


@pytest.mark.parametrize(
    "change",
    [
        "anchor",
        "cleanup",
        "viewer",
        "service",
        "node",
        "epoch",
        "database",
        "query",
        "token",
        "clock",
    ],
)
def test_navigation_cannot_outlive_the_authorization_or_evidence(state, change):
    store = state.http_store
    store.ingest(batch("page", scan(5)))
    q = {"limit": 1, "cursor": page(state, limit=1)["next"]}
    viewer = VIEW
    if change in ("anchor", "cleanup"):
        with store.connection(write=True) as db:
            db.execute(
                "DELETE FROM http_events WHERE event_id=?",
                ("4" if change == "anchor" else "1",),
            )
    elif change == "viewer":
        viewer = replace(VIEW, session="another")
    elif change in ("service", "node"):
        state.config.http_ingest.sources[0] = source("east", "shop")
        if change == "node":
            state.config.http_ingest.sources[0].hostname = "changed"
    elif change == "epoch":
        state.evidence_epoch += 1
    elif change == "database":
        other = Path(store.path + "-copy")
        shutil.copyfile(store.path, other)
        other.replace(store.path)
    elif change == "query":
        q["ip"] = PEER
    elif change == "token":
        q["cursor"] += "a"
    elif change == "clock":
        state.soc_navigation.clock = lambda: 1300
    with pytest.raises(Rejected, match="expired"):
        page(state, viewer, **q)


def test_revision_and_generation_are_both_pinned_for_evidence_pages(state):
    store = state.http_store
    store.ingest(batch("scan", scan(45)))
    drain(store)
    first = detail(state)
    q = dict(
        page=2,
        version=first["case"]["version"],
        http_snapshot=first["case"]["export_version"],
    )
    second = detail(state, **q)
    assert len(first["events"]) == 40 and len(second["events"]) == 5
    assert [e["event_id"] for e in first["events"] + second["events"]] == [
        str(i) for i in range(45)
    ]
    state.evidence_epoch += 1
    with pytest.raises(Rejected, match="evidence_changed"):
        detail(state, **q)
    state.evidence_epoch -= 1
    store.ingest(batch("late", [record("extra", offset=2.5, path="/.env")]))
    drain(store)
    with pytest.raises(Rejected, match="evidence_changed"):
        detail(state, **q)
    assert detail(state)["case"]["evidence_count"] == 46


@pytest.mark.parametrize(
    "failure", ["binding", "batch", "receipt", "membership", "body", "index"]
)
def test_conflicting_evidence_never_turns_into_a_new_receipt_or_a_partial_page(
    state, failure
):
    store = state.http_store
    store.ingest(batch("first", scan(44)))
    store.ingest(batch("last", [record("44", offset=44)]))
    drain(store)
    with store.connection(write=True) as db:
        match failure:
            case "binding":
                db.execute("""UPDATE http_analysis_meta SET value=(
                    SELECT value FROM http_analysis_meta WHERE name='event-origin-v1:'||(
                      SELECT record_hash FROM http_receipts WHERE event_id='1'))
                    WHERE name='event-origin-v1:'||(SELECT record_hash FROM http_receipts WHERE event_id='44')""")
            case "batch":
                db.execute(
                    "UPDATE http_batches SET received_at='2020-01-01T00:00:00Z' WHERE batch_id='last'"
                )
            case "receipt":
                db.execute(
                    "UPDATE http_receipts SET record_hash='broken' WHERE event_id='44'"
                )
            case "membership":
                db.execute("DELETE FROM http_evidence_membership WHERE event_id='44'")
            case "body":
                db.execute(
                    "UPDATE http_evidence SET record_json=json_set(record_json,'$.body','private') WHERE event_id='44'"
                )
            case "index":
                db.execute("UPDATE http_evidence SET event_ts=0 WHERE event_id='44'")
    with pytest.raises((ValueError, Rejected)):
        detail(state)


@pytest.mark.parametrize("budget", ["MAX_ROWS", "MAX_DIGEST_BYTES", "MAX_STEPS"])
def test_over_budget_never_publishes_a_partial_timeline(state, monkeypatch, budget):
    store = state.http_store
    # SQLite's progress handler runs every 1,000 VM steps. Generate enough
    # work to interrupt a running query, not just fail the initial check.
    store.ingest(batch("page", scan(100)))
    before = contents(store)
    monkeypatch.setattr(search, budget, 1000 if budget == "MAX_STEPS" else 1)
    with pytest.raises(search.Limited):
        page(state, limit=1)
    assert contents(store) == before


@pytest.mark.parametrize("legacy", [False, True])
def test_peer_budget_counts_visible_streams_together_below_the_original_fence(
    state, monkeypatch, legacy
):
    store = state.http_store
    for name, service in [
        ("west", "shop"),
        ("east", "shop"),
        ("outside", "shop"),
        ("west", "admin"),
    ]:
        store.ingest(batch("same", scan(), source=name, service=service))
    drain(store)
    if legacy:
        with store.connection(write=True) as db:
            db.execute("DROP INDEX http_incidents_peer_stream")
    monkeypatch.setattr(http_incident_search, "MAX_PEER_CASES", 2)

    def group(**extra):
        query = search.Query(**WINDOW, ip=PEER, channel="http", limit=1, **extra)
        return search.search(state, VIEW, query)["groups"][0]

    first = group()
    assert first["status"] == "ok" and first["next"]
    assert first["items"][0]["service_id"] == "shop"
    store.ingest(batch("cross-limit", scan(), source="east", service="admin"))
    drain(store)
    second = group(cursor=first["next"])
    assert second["status"] == "ok" and not second["next"]
    assert {row["source_id"] for row in first["items"] + second["items"]} == {
        "east",
        "west",
    }
    assert group()["status"] == "timeout"
    assert group(service="shop")["status"] == "ok"
    with store.connection() as db:
        assert (
            bool(
                db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='http_incidents_peer_stream'"
                ).fetchone()
            )
            != legacy
        )


def test_query_plans_seek_authorized_pairs_and_never_decode_unrelated_records(state):
    store = state.http_store
    store.ingest(batch("observations", scan()))
    drain(store)
    selected = {"east": ["shop", "admin"], "west": ["shop"]}
    q = search.Query(**WINDOW, ip=PEER, channel="http", limit=1)
    sources = [s for s in search.catalog(state.config, VIEW) if s["channel"] == "http"]
    with store.connection() as db:
        statements = []
        db.set_trace_callback(statements.append)
        http._page(db, selected, BASE - 1, BASE + 360, PEER, 1, None)
        search._http(db, q, sources, BASE - 1, BASE + 360, None)
        db.set_trace_callback(None)
        plans = [
            step[3]
            for sql in statements
            for step in db.execute("EXPLAIN QUERY PLAN " + sql)
        ]
    assert any(
        "http_events_peer_time" in m
        and "source_id=? AND service_id=? AND event_ts>?" in m
        for m in plans
    )
    assert (
        len(
            [
                m
                for m in plans
                if "http_incidents_peer_stream" in m
                and "client_ip=? AND source_id=? AND service_id=?" in m
            ]
        )
        == 2
    )


@pytest.mark.parametrize("bound", ["MAX_RECORD_BYTES", "MAX_SELECTED_BYTES"])
def test_selected_payload_and_distinct_acks_share_a_byte_limit(
    state, monkeypatch, bound
):
    state.http_store.ingest(batch("a", [record("event")]))
    with state.http_store.connection() as db:
        size = db.execute("SELECT length(record_json) FROM http_events").fetchone()[0]
    monkeypatch.setattr(
        http_incident_search,
        bound,
        size - 1 if bound == "MAX_RECORD_BYTES" else size + 1,
    )
    with pytest.raises(search.Limited):
        page(state)


def test_observation_custom_methods_and_scope_changes(state):
    store = state.http_store
    row = dict(record("one", path="/.env"), method="PRIVATE_EXTENSION")
    store.ingest(batch("one", [row]))
    drain(store)
    (event,) = page(state)["items"]
    assert event["method"] == "OTHER" and event["event_type"] == "OTHER 404"
    assert "PRIVATE_EXTENSION" not in json.dumps(detail(state))
    state.evidence_epoch += 1
    with pytest.raises(Rejected, match="evidence_changed"):
        http.observation(state, VIEW, observation(event))
    state.config.http_ingest.sources[0] = source("east", "admin")
    with pytest.raises(Rejected, match="not_found"):
        http.observation(state, VIEW, observation(event))
    with pytest.raises(Rejected, match="not_found"):
        detail(state)


def test_position_is_opaque_bound_to_the_first_deadline_and_cannot_cross_routes(state):
    state.http_store.ingest(batch("sample", scan()))
    first = page(state, limit=1)
    token = first["next"]
    assert len(token) == 43 and token in state.soc_navigation._private
    with pytest.raises(Rejected, match="expired"):
        search.search(
            state, VIEW, search.Query(**WINDOW, channel="http", cursor=token, limit=1)
        )
    state.soc_navigation.clock = lambda: 1299
    second = page(state, limit=1, cursor=token)
    state.soc_navigation.clock = lambda: 1300
    with pytest.raises(Rejected, match="expired"):
        page(state, limit=1, cursor=second["next"])
