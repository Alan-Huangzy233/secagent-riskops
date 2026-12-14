from dataclasses import replace
from datetime import timedelta
import json
import sqlite3
from types import SimpleNamespace as Stub

import pytest
from pydantic import ValidationError

from app.investigation import search as module
from app.investigation.access import Navigation, Rejected, Viewer, catalog
from app.investigation.search import Query, search
from app.telemetry import store
from app.telemetry.http_store import HttpStore
from app.telemetry.network_store import NetworkStore
from test_http_incident_search import (
    HOUR,
    PEER,
    add_case,
    analysis,
    drain,
    ingest,
    scan,
)
from test_live_scoring import NOW, activity
from test_network_search import START, event, ingest as network_ingest, stamp

ALL = Viewer("single", "one", None, True, True)


def source(name, *services):
    return Stub(
        id=name,
        hostname="node-" + name,
        services=services,
        token_sha256="private-value",
    )


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "_now", lambda: NOW)
    db = store.TelemetryStore(tmp_path / "ssh")
    activity(db, peer=PEER)
    activity(db, peer=PEER, offset=3600)
    activity(db, peer="192.0.2.23", source="other")
    web = HttpStore(tmp_path / "http")
    ingest(web, scan())
    drain(web)
    add_case(web, "new")
    net = NetworkStore(tmp_path / "network")
    network_ingest(net, [event(i, ip=PEER) for i in range(4)])
    cfg = Stub(
        sources=[source("source-a"), source("other")],
        http_ingest=Stub(sources=[source("web", "public")]),
        network_ingest=Stub(sources=[source("synthetic-a")]),
    )
    return Stub(
        config=cfg,
        store=db,
        http_store=web,
        network_store=net,
        soc_index=None,
        soc_navigation=Navigation(b"authored", clock=lambda: 1000),
    )


def query(**options):
    return Query(
        **{
            "start": (NOW - timedelta(hours=3)).isoformat(),
            "end": NOW.isoformat(),
            "ip": PEER,
            **options,
        }
    )


def window(kind):
    if kind == "network":
        return dict(start=stamp(START), end=stamp(START + 500))
    if kind == "http":
        return dict(start=analysis.stamp(HOUR), end=analysis.stamp(HOUR + 1000))
    return dict()


def test_groups_scope_and_enrollment(state):
    data = search(state, ALL, query())
    assert [g["status"] for g in data["groups"]] == ["ok", "ok", "no_match", "no_match"]
    assert data["raw_http"] == "unsupported" and not data["coverage_complete"]
    assert "message" not in json.dumps(data)
    one = Viewer("one", "one", frozenset(["ssh/source-a"]), False, False)
    assert "private-value" not in json.dumps(catalog(state.config, ALL))
    groups = search(state, one, query(ip=None))["groups"]
    assert [g["status"] for g in groups] == [
        "ok",
        "ip_required",
        "forbidden",
        "forbidden",
    ]
    assert "other" not in json.dumps(groups) and "synthetic" not in json.dumps(groups)
    assert all(x["source_id"] == "source-a" for x in groups[0]["items"])
    assert all(
        g["status"] == "forbidden"
        for g in search(state, one, query(source="ssh/other"))["groups"]
    )


@pytest.mark.parametrize("kind", ["ssh", "events", "http", "network"])
def test_first_next_and_cursor_tamper_or_filter_change(state, kind):
    q = query(channel=kind, limit=1, **window(kind))
    (page,) = search(state, ALL, q)["groups"]
    assert page["status"] == "ok" and len(page["items"]) == 1 and page["next"]
    original = page["next"]
    for token in [original + "x", "x" * 9]:
        with pytest.raises(Rejected):
            search(state, ALL, q.model_copy(update=dict(cursor=token)))
    for changed in [
        replace(ALL, session="x"),
        replace(ALL, actor="x"),
        replace(ALL, sources=frozenset()),
    ]:
        with pytest.raises(Rejected):
            search(state, changed, q.model_copy(update=dict(cursor=original)))
    with pytest.raises(Rejected):
        search(state, ALL, q.model_copy(update=dict(cursor=original, limit=3)))
    ids = []
    while True:
        (record,) = page["items"]
        ids.append(str(record.get("event_id") or record["incident_id"]))
        if not page["next"]:
            break
        (page,) = search(state, ALL, q.model_copy(update=dict(cursor=page["next"])))[
            "groups"
        ]
    assert (
        len(ids)
        == len(set(ids))
        == {"ssh": 2, "events": 10, "http": 2, "network": 4}[kind]
    )
    state.soc_navigation.clock = lambda: 1300
    with pytest.raises(Rejected) as exc:
        search(state, ALL, q.model_copy(update=dict(cursor=original)))
    assert exc.value.status == 409


def test_group_failure_and_retry_do_not_hide_unrelated_results(state, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(module, "MAX_STEPS", 0)
        groups = search(state, ALL, query())["groups"]
        assert [g["status"] for g in groups] == [
            "timeout",
            "timeout",
            "timeout",
            "no_match",
        ]
        assert all(not g["items"] for g in groups)
    state.http_store = Stub(path=state.http_store.path + "not-found")
    assert [g["status"] for g in search(state, ALL, query())["groups"]] == [
        "ok",
        "ok",
        "unavailable",
        "no_match",
    ]
    state.config.http_ingest = None
    assert (
        search(state, ALL, query(channel="http"))["groups"][0]["status"]
        == "unavailable"
    )


def test_exact_filter_semantics_http_mapped_and_network_protocol(state):
    add_case(state.http_store, "hidden", service="other")
    q = query(service="public", ip="::ffff:198.51.100.23", **window("http"))
    (page,) = search(state, ALL, q)["groups"]
    assert len(page["items"]) == 2 and page["observed_ip"] == PEER
    assert (
        search(state, ALL, query(**window("network"), protocol="UDP"))["groups"][0][
            "status"
        ]
        == "no_match"
    )
    assert (
        search(state, ALL, query(**window("network"), protocol="TCP"))["groups"][0][
            "status"
        ]
        == "ok"
    )
    assert (
        search(state, ALL, query(channel="ssh", node="node-other"))["groups"][0][
            "status"
        ]
        == "no_match"
    )


@pytest.mark.parametrize("kind", ["ssh", "events", "http"])
def test_new_receipts_excluded_and_expiry_detected(state, kind):
    q = query(channel=kind, limit=1, **window(kind))
    (original,) = search(state, ALL, q)["groups"]
    token = original["next"]
    again = q.model_copy(update=dict(cursor=token))
    if kind == "http":
        add_case(state.http_store, "late")
        assert (
            search(state, ALL, again)["groups"][0]["items"][0]["incident_id"] != "late"
        )
        db = state.http_store
        sql = "DELETE FROM http_incidents WHERE incident_id='new'"
    else:
        activity(state.store, peer=PEER, offset=6500, count=3, user="another")
        assert search(state, ALL, again)["groups"][0]["status"] == "ok"
        db = state.store
        sql = (
            "DELETE FROM events"
            if kind == "events"
            else "UPDATE incidents SET status='merged'"
        )
    with sqlite3.connect(db.path) as conn:
        conn.execute(sql)
    assert search(state, ALL, again)["groups"][0]["status"] == "expired"


def test_new_receipt_that_merges_existing_incidents_invalidates_cursor(state):
    q = query(channel="ssh", limit=1)
    token = search(state, ALL, q)["groups"][0]["next"]
    activity(state.store, peer=PEER, offset=6500)
    assert len(search(state, ALL, q)["groups"][0]["items"]) == 1
    assert (
        search(state, ALL, q.model_copy(update=dict(cursor=token)))["groups"][0][
            "status"
        ]
        == "expired"
    )


def test_multi_source_case_wholly_hidden_when_one_authorization_is_missing(state):
    q = query(channel="ssh")
    partial = replace(ALL, sources=frozenset(["ssh/source-a"]))
    before = search(state, partial, q)["groups"][0]["items"]
    victim = before[0]["incident_id"]
    with sqlite3.connect(state.store.path) as db:
        db.execute(
            "INSERT INTO incident_sources VALUES(?,?,?)", (victim, "other", "other")
        )
    assert len(search(state, ALL, q)["groups"][0]["items"]) == 2
    assert search(state, partial, q)["groups"][0]["items"] == before[1:]
    with sqlite3.connect(state.store.path) as db:
        db.execute("DELETE FROM incident_sources WHERE source_id='other'")
        db.execute(
            "UPDATE incident_evidence SET source_id='other' WHERE incident_id=?",
            (victim,),
        )
    assert search(state, partial, q)["groups"][0]["items"] == before[1:]


@pytest.mark.parametrize(
    "bad",
    [
        dict(ip="203.0.113.1/24"),
        dict(ip="::1%a"),
        dict(channel="wrong"),
        dict(limit=True),
        dict(start="2020-01-01"),
        dict(end="2031-01-01T00:00:00Z"),
        dict(protocol="bad"),
        dict(channel="ssh", protocol="TCP"),
        dict(source="network/web", service="a"),
        dict(limit=200),
    ],
)
def test_malformed_requests_do_not_open_any_store(state, bad, monkeypatch):
    monkeypatch.setattr(
        sqlite3, "connect", lambda *a, **kw: pytest.fail("database opened")
    )
    with pytest.raises((Rejected, ValidationError)):
        search(state, ALL, query(**bad))


def test_known_gap_and_expired_events_do_not_imply_no_activity(state):
    with sqlite3.connect(state.store.path) as db:
        db.execute("""INSERT INTO collection_issues(source_id,kind,category,detail,opened_at,updated_at)
                      VALUES('source-a','retention_gap','gap','hidden','2026','2026')""")
    (page,) = search(state, ALL, query(channel="events"))["groups"]
    assert page["known_gap"] and page["oldest_last_receipt"]
    assert "hidden" not in json.dumps(page)
    (page,) = search(
        state,
        ALL,
        query(
            channel="events", start="2026-06-01T00:00:00Z", end="2026-06-01T01:00:00Z"
        ),
    )["groups"]
    assert page["status"] == "expired" and not page["items"]


def test_sparse_lookup_among_12037_unrelated_invalid_payloads(state):
    # No unrelated JSON record is decoded. The candidate set is much larger
    # than the maximum number of *matching* rows allowed in a snapshot.
    with sqlite3.connect(state.store.path) as db:
        db.executemany(
            """INSERT INTO events
            SELECT source_id,?,hostname,timestamp,event_ts,received_at,event_type,'192.0.2.201',ssh_user,'bad',NULL
            FROM events WHERE src_ip=? LIMIT 1""",
            ((f"ignored-{i}", PEER) for i in range(12037)),
        )
    with sqlite3.connect(state.http_store.path) as db:
        db.executemany(
            """INSERT INTO http_incidents(incident_id,source_id,service_id,client_ip,hour,revision,score,
            surfaced,active,coverage,updated_at,payload_json)
            VALUES(?,'web','public','192.0.2.201',?,1,30,1,1,'complete',?,'bad')""",
            ((f"ignored-{i}", HOUR, HOUR) for i in range(12037)),
        )
    for kind, expected in (("events", 10), ("http", 2)):
        (page,) = search(state, ALL, query(**window(kind), channel=kind))["groups"]
        assert page["status"] == "ok" and len(page["items"]) == expected
        (huge,) = search(
            state, ALL, query(**window(kind), channel=kind, ip="192.0.2.201")
        )["groups"]
        assert huge["status"] == "timeout" and not huge["items"]


def test_old_source_registration_cannot_expose_cases_to_another_scope(state):
    q = query(channel="ssh")
    partial = replace(ALL, sources=frozenset(["ssh/source-a"]))
    state.config.sources = [source("other")]
    assert search(state, partial, q)["groups"][0]["status"] == "forbidden"
