"""HTTP timelines and exports through the actual operator and team routes."""

from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.investigation import http_timeline
from app.investigation.access import digest
from app.live_api import create_app
from app.team import audit
from app.team.api import create_team_app
from app.team.base import transaction
from app.telemetry import http_incident_search
from app.telemetry.config import HttpSourceConfig
from app.telemetry.http_store import HttpBatch, HttpStore
from scripts.r2_fixture import PEER, START, http_sample, team_source
from scripts.team_fixture import pilot
from team_support import send, session
from test_http_ingest import (
    PASSWORD,
    config as config,
    password_hash as password_hash,
    read,
)
from test_http_incidents import drain, ingest, record, scan
from test_http_search_api import client_for
from test_r2_http_timeline import WINDOW, FIELDS

LIST = "/api/soc/http/timeline"
EVENT = "/api/soc/http/event"
CASE = "/api/soc/case"
EXPORT = "/api/team/http/export"
TEAM_QUERY = {
    "ip": PEER,
    "start": (START - timedelta(minutes=5)).isoformat(),
    "end": START.isoformat(),
    "node": "shop.example.invalid",
    "source": "http/web",
    "service": "shop",
    "limit": 5,
}


def selector(event):
    return {k: event[k] for k in http_timeline.Observation.model_fields}


def test_pilot_explicit_opt_in_auth_and_bounded_read_only_api(config):
    store = HttpStore(config.http_ingest.database_path)
    ack = ingest(store, scan())
    drain(store)
    identity = store.incidents()["items"][0]["incident_id"]
    with TestClient(
        create_app(config), base_url="https://pilot.example.invalid"
    ) as client:
        client.auth = ("operator", PASSWORD)
        options = client.get("/api/soc").json()
        client.headers["X-RiskOps-CSRF"] = options["csrf"]
        assert options["http_timeline"] is options["http_export"] is False
        for path in (LIST, EVENT, EXPORT):
            assert client.post(path, json={}).status_code == 404
        # Existing case details are compatible without enabling a new query route.
        case = send(client, CASE, dict(channel="http", incident_id=identity))
        assert all(item["received"] == ack["received_at"] for item in case["events"])
    with TestClient(
        create_app(config, http_timeline=True), base_url="https://pilot.example.invalid"
    ) as client:
        client.app.state.http_worker.close()
        client.auth = ("operator", PASSWORD)
        options = client.get("/api/soc").json()
        assert options["http_timeline"] and not options["http_export"]
        assert client.post(LIST, auth=None, json=WINDOW).status_code == 401
        assert client.post(LIST, json=WINDOW).status_code == 403
        client.headers["X-RiskOps-CSRF"] = options["csrf"]
        before = Path(store.path).read_bytes()
        q = dict(**WINDOW, node="web.invalid", service="public", limit=7)
        first = send(client, LIST, q)
        assert first["status"] == "ok" and len(first["items"]) == 7
        event = first["items"][0]
        assert set(event) == FIELDS and event["event_id"] == "19"
        assert "path" not in json.dumps(first) and "代理" in first["note"]
        assert send(client, EVENT, selector(event)) == event
        next_page = send(client, LIST, {**q, "cursor": first["next"]})
        assert next_page["items"][0]["event_id"] == "12"
        assert (
            send(client, LIST, {**q, "cursor": first["next"], "limit": 2}, status=409)[
                "code"
            ]
            == "expired"
        )
        send(client, EVENT, dict(selector(event), version="0" * 64), status=409)
        send(
            client, EVENT, dict(selector(event), service_id="unregistered"), status=404
        )
        send(client, LIST, {**q, "node": "wrong.invalid"}, status=404)
        for field in (
            {"limit": 51},
            {"path": "/secret"},
            {"ip": "10.0.0.0/8"},
            {"start": "2026-01-01"},
        ):
            send(client, LIST, {**q, **field}, status=422)
        send(client, EXPORT, {}, status=404)
        assert Path(store.path).read_bytes() == before


def test_legacy_routes_apply_registered_pairs_before_count_and_to_old_revisions(
    config, monkeypatch
):
    store = HttpStore(config.http_ingest.database_path)
    acks = {}
    for source in ("web", "edge"):
        for service in ("public", "private"):
            acks[source, service] = ingest(
                store, scan(), source=source, service=service
            )
    drain(store)
    cases = {
        (c["source_id"], c["service_id"]): c["incident_id"]
        for c in store.incidents()["items"]
    }
    first = config.http_ingest.sources[0].model_copy(update={"services": ("public",)})
    second = HttpSourceConfig(
        id="edge",
        hostname="edge.example.invalid",
        services=("private",),
        token_sha256=secrets.token_hex(32),
    )
    narrowed = config.model_copy(
        update={
            "http_ingest": config.http_ingest.model_copy(
                update={"sources": (first, second)}
            )
        }
    )
    client = client_for(narrowed, store)
    monkeypatch.setattr(http_incident_search, "MAX_PEER_CASES", 2)
    try:
        allowed = {("web", "public"), ("edge", "private")}
        for query in ({}, {"ip": "198.51.100.23"}):
            rows = [
                read(client, "incidents", **query, page=n, limit=1).json()
                for n in (1, 2)
            ]
            assert all(page["total_pages"] == page["total"] == 2 for page in rows)
            assert {
                (page["items"][0]["source_id"], page["items"][0]["service_id"])
                for page in rows
            } == allowed
        for pair, identity in cases.items():
            route = "incidents/" + identity
            if pair in allowed:
                row = read(client, route + "/evidence", revision=1).json()["items"][0]
                assert row["received_at"] == acks[pair]["received_at"]
                assert row["collected_at"] == acks[pair]["collected_at"]
                assert row["batch_id"] == acks[pair]["batch_id"]
            else:
                for suffix in ("", "/evidence"):
                    for query in ({}, {"revision": 1}):
                        response = read(client, route + suffix, **query)
                        assert (
                            response.status_code == 404
                            and identity not in response.text
                        )
                for name in ("events", "batches"):
                    assert (
                        read(
                            client, name, source_id=pair[0], service_id=pair[1]
                        ).status_code
                        == 404
                    )
    finally:
        client.close()


def test_legacy_and_current_revisions_keep_distinct_membership_and_durable_times(
    config,
):
    store = HttpStore(config.http_ingest.database_path)
    first = ingest(store, scan())
    drain(store)
    identity = store.incidents()["items"][0]["incident_id"]
    ingest(
        store,
        [
            record(f"late-{i}", offset=i + 0.5, path="/ok", status=200)
            for i in range(10)
        ],
        batch="withdraw",
    )
    drain(store)
    client = client_for(config, store)
    try:
        route = "incidents/" + identity
        current = read(client, route).json()
        assert (
            current["revision"] == 2 and not current["active"] and not current["rules"]
        )
        assert not read(client, route + "/evidence").json()["items"]
        original = read(client, route + "/evidence", revision=1).json()
        assert len(original["items"]) == 20
        assert all(e["received_at"] == first["received_at"] for e in original["items"])
    finally:
        client.close()


def test_damaged_storage_cannot_extend_legacy_read_projections(config):
    store = HttpStore(config.http_ingest.database_path)
    ingest(store, scan())
    drain(store)
    identity = store.incidents()["items"][0]["incident_id"]
    with store.connection(write=True) as db:
        db.execute(
            "UPDATE http_events SET record_json=json_set(record_json,'$.cookie','private-marker')"
        )
        db.execute(
            "UPDATE http_batches SET response_json=json_set(response_json,'$.body','private-marker')"
        )
        db.execute(
            "UPDATE http_streams SET last_batch_json=json_set(last_batch_json,'$.authorization','private-marker')"
        )
        for table in ("http_incidents", "http_incident_revisions"):
            db.execute(f"""UPDATE {table} SET payload_json=json_set(payload_json,
                '$.title','private-marker','$.rules[0].label','private-marker',
                '$.assessment.note','private-marker','$.query','private-marker')""")
    client = client_for(config, store)
    try:
        for resource in ("events", "batches", "streams"):
            response = read(client, resource, source_id="web", service_id="public")
            assert response.status_code == 503 and "private-marker" not in response.text
        for resource in ("incidents", "incidents/" + identity):
            response = read(client, resource)
            assert response.status_code == 200 and "private-marker" not in response.text
    finally:
        client.close()


@pytest.fixture
def team(tmp_path):
    old = pilot(tmp_path)
    sample = http_sample(
        tmp_path,
        sample=SimpleNamespace(source=old, east=old.ids["east"], west=old.ids["west"]),
    )

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return START.astimezone(tz) + timedelta(seconds=30)

    # A second batch takes this revision past the case page size of 40.
    with patch("app.telemetry.http_store.datetime", Clock):
        sample.http.ingest(
            HttpBatch(
                source_id="web",
                service_id="shop",
                batch_id="web-second",
                records=[
                    dict(
                        event_id=f"continued-{i}",
                        timestamp=(START - timedelta(seconds=110 - i)).isoformat(),
                        client_ip=PEER,
                        method="GET",
                        path=f"/catalog/{100 + i}",
                        status=404,
                    )
                    for i in range(24)
                ],
                collected_at=START.isoformat(),
                caught_up=True,
            )
        )
    drain(sample.http, now=START.timestamp() + 45)
    result = team_source(tmp_path, sample=sample, extended=True)
    result.app = create_team_app(result.site, enabled=True, http_timeline=True)
    return result


def _exports(team):
    with transaction(team.site) as db:
        return [
            event
            for event in audit.export(db, team.site)
            if event["event_type"] == "case.exported"
            and event["payload"].get("kind") == "http"
        ]


def _case(team):
    return dict(channel="http", incident_id=team.sample.http_id)


def test_team_default_disabled_and_enabled_permission_checks(team):
    disabled = create_team_app(team.site, enabled=True)
    default = session(team, "alice", app=disabled)
    for path in (LIST, EVENT, EXPORT):
        send(default, path, {}, status=404)
    observer, checker = session(team, "observer"), session(team, "checker")
    send(observer, LIST, TEAM_QUERY, status=404)
    send(observer, CASE, _case(team), status=404)
    assert not checker.get("/api/soc").json()["http_export"]
    case = send(checker, CASE, _case(team))["case"]
    command = dict(incident_id=case["incident_id"], version=case["export_version"])
    send(checker, EXPORT, command, confirm=True, status=403)
    alice = session(team, "alice")
    assert alice.get("/api/soc").json()["http_export"]
    send(alice, EXPORT, command, status=422)
    send(alice, EXPORT, dict(command, passphrase=secrets.token_urlsafe(22)), status=401)
    send(alice, EXPORT, dict(command, version="0" * 64), confirm=True, status=409)
    send(alice, EXPORT, dict(command, source_id="web"), confirm=True, status=422)
    assert _exports(team) == []


def test_team_export_is_redacted_complete_and_audited_in_one_transaction(
    team, monkeypatch
):
    web = Path(team.sample.http.path)
    before = hashlib.sha256(web.read_bytes()).hexdigest()
    actor = session(team, "alice")
    detail = send(actor, CASE, _case(team))
    case = detail["case"]
    command = dict(incident_id=case["incident_id"], version=case["export_version"])
    record = audit.record

    def interrupted(db, site, person, event, **payload):
        seq = record(db, site, person, event, **payload)
        if event == "case.exported":
            raise sqlite3.OperationalError("simulated audit failure")
        return seq

    with monkeypatch.context() as m:
        m.setattr(audit, "record", interrupted)
        assert send(actor, EXPORT, command, confirm=True, status=503) == {
            "code": "unavailable"
        }
    assert not _exports(team)
    result = send(actor, EXPORT, command, confirm=True)
    assert result["evidence_count"] == len(result["events"]) == 48
    assert result["export_version"] == command["version"]
    assert result["evidence_sha256"] == case["evidence_sha256"]
    assert len({e["event_id"] for e in result["events"]}) == 48
    assert len({e["batch_id"] for e in result["events"]}) == 2
    second = send(
        actor,
        CASE,
        dict(
            _case(team),
            page=2,
            version=case["version"],
            http_snapshot=case["export_version"],
        ),
    )
    assert len(second["events"]) == 8
    for redacted, original in zip(
        result["events"], detail["events"] + second["events"], strict=True
    ):
        assert set(redacted) == {
            "occurred",
            "collected",
            "received",
            "method",
            "status",
            "event_id",
            "source_id",
            "service_id",
            "batch_id",
        }
        assert all(
            original[k] == redacted[k]
            for k in ("occurred", "collected", "received", "method", "status")
        )
    (event,) = _exports(team)
    assert event["actor"] == "alice" and event["payload"]["case"] == result["case"]
    assert event["payload"]["result"] == digest(result)
    serialized = json.dumps([result, event])
    for value in (
        team.sample.http_id,
        "shop",
        "web",
        PEER,
        "/catalog/",
        "path",
        "passphrase",
        actor.passphrase,
    ):
        assert value not in serialized
    assert hashlib.sha256(web.read_bytes()).hexdigest() == before


def test_session_revocation_and_new_narrower_role_bar_old_queries_and_exports(team):
    actor, manager = session(team, "alice"), session(team, "manager")
    page = send(actor, LIST, TEAM_QUERY)
    command = selector(page["items"][0])
    assert send(actor, EVENT, command) == page["items"][0]
    case = send(actor, CASE, _case(team))["case"]
    export = dict(incident_id=case["incident_id"], version=case["export_version"])
    send(
        manager,
        "accounts",
        dict(name="alice", epoch=1, enabled=True, role="analyst", sources=["ssh/east"]),
        confirm=True,
    )
    reduced = session(team, "alice")
    for client, status in [(actor, 401), (reduced, 404)]:
        send(client, EVENT, command, status=status)
        send(client, LIST, dict(TEAM_QUERY, cursor=page["next"]), status=status)
        send(
            client,
            CASE,
            dict(_case(team), http_snapshot=case["export_version"]),
            status=status,
        )
        send(client, EXPORT, export, confirm=True, status=status)
    (group,) = send(reduced, "/api/soc/search", dict(TEAM_QUERY, channel="http"))[
        "groups"
    ]
    assert group["status"] == "forbidden" and not group["items"] and not group["next"]
    assert not _exports(team)


def test_revocation_between_timeline_read_and_response_is_rechecked(team, monkeypatch):
    actor, manager = session(team, "alice"), session(team, "manager")
    timeline = http_timeline.timeline

    def change_after_read(*args):
        result = timeline(*args)
        assert result["items"]
        send(
            manager,
            "accounts",
            dict(
                name="alice",
                epoch=1,
                enabled=False,
                role="analyst",
                sources=sorted(team.enrolled),
            ),
            confirm=True,
        )
        return result

    monkeypatch.setattr(http_timeline, "timeline", change_after_read)
    assert send(actor, LIST, TEAM_QUERY, status=401) == {"code": "login"}
