"""Read the real local stores; all records, locations and credentials here are synthetic."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import sqlite3
import time
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError

from app.telemetry import notifications, traffic_map as tm, traffic_review
from app.telemetry.ai_summary import Aliases, canonical
from app.telemetry.config import LiveConfig, TrafficDestination
from app.telemetry.geoip import GeoIPLookup
from app.telemetry.joint_config import compile_joint_config
from app.telemetry.network_protocol import journal_entry
from app.telemetry.network_store import NetworkStore
from app.telemetry.store import TelemetryStore
from test_joint_config import config_for
from test_network_api import app, config, password_hash, PASSWORD, NET_TOKEN  # noqa: F401
from test_network_detection import journal, profile, REALTIME_US
from test_network_store import batch


class LocalGeo:
    def __init__(self):
        self.calls = []

    def lookup(self, ip):
        self.calls.append(ip)
        return dict(status="ok", database_release="2026-10", country_code="DE", country="德国", city="测试城市",
                    latitude=0.0, longitude=10.25)


@pytest.fixture
def state(tmp_path):
    cfg = config_for(tmp_path)
    cfg.heartbeat_timeout_seconds, cfg.notifications_enabled = 300, True
    return SimpleNamespace(config=cfg, store=TelemetryStore(cfg.database_path),
                           network_store=NetworkStore(cfg.network_ingest.database_path), geoip=LocalGeo())


def ssh(state, now, peers, *, source="auth-a", at=None, reports=()):
    stamp = datetime.fromtimestamp((now if at is None else at) / 1e6, timezone.utc).isoformat()
    records = [dict(event_id=f"fixture-{i}", timestamp=stamp, identifier="sshd",
                    message=f"Accepted publickey for alice from {peer} port 40000 ssh2"
                            if peer else "Server listening on 0.0.0.0 port 22.")
               for i, peer in enumerate(peers)]
    state.store.ingest(source, "fixture.invalid", "batch-ssh", records, reports=reports)


def network(state, now, *entries):
    prof = profile()
    values = [journal_entry(journal(i, realtime_offset_us=now - REALTIME_US - i, **fields), prof)
              for i, fields in enumerate(entries)]
    raw = batch(1, entries=values, source_profile=prof, collected=now)
    state.network_store.ingest(raw, prof, now_us=now)
    state.network_store.ingest(raw, prof, now_us=now)  # replay does not inflate counts
    return raw


def test_map_authentication_and_safe_filters(config):  # noqa: F811
    with TestClient(app(config)) as client:
        url = "/api/traffic-map"
        assert client.get(url).status_code == 401
        assert client.get(url, headers={"Authorization": "Bearer " + NET_TOKEN}).status_code == 401
        auth = ("operator", PASSWORD)
        for params in ({"minutes": 0}, {"minutes": 100000}, {"source_id": "not-enrolled"},
                       {"source": "not-enrolled"}, [("minutes", 60), ("minutes", 360)],
                       {"protocol": "SSH OR 1=1"}, {"minutes": 16}):
            assert client.get(url, params=params, auth=auth).status_code == 422
        response = client.get(url, auth=auth)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        data = response.json()
        assert data["flows"] == [] and data["total"] == 0 and data["partial"]
        assert data["sources"][0]["ssh"]["status"] == "never_seen"
        assert data["sources"][1]["network"]["status"] == "never_seen"
        assert "traffic-map" in client.get("/", auth=auth).text
        client.app.state.geoip = LocalGeo()
        ssh(client.app.state, time.time_ns() // 1000, ["8.8.8.8"], source="ssh-a")
        data = client.get(url, auth=auth, params={"source_id": "ssh-a", "protocol": "SSH"}).json()
        assert data["located"] == 1 and not data["partial"]
        assert data["flows"][0]["city"] == "测试城市"


def test_time_source_protocol_projection_and_privacy(state):
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8", "8.8.8.8", "10.1.2.3", None, "::ffff:127.0.0.1"])
    ssh(state, now, ["8.8.8.8"], source="removed-source")
    network(state, now, dict(src_ip="8.8.8.8", dst_port=22),
            dict(src_ip="1.1.1.1", protocol="17"),
            dict(src_ip="8.8.8.8", ingress="other"),
            dict(src_ip="2001:4860:4860::8888", dst_ip="2001:db8::1", protocol="58"))
    data = tm.build_map(state, now_us=now)
    assert data["scanned"] == 9 and data["excluded"] == 2
    assert data["direction_unknown"] == 1
    assert data["total"] == 7 and data["located"] == 5 and data["unknown"] == 2
    assert data["unknown_reasons"] == {"not_public": 2, "not_found": 0, "unavailable": 0, "limited": 0}
    assert not data["partial"] and not data["truncated"]
    assert data["from_us"] == now - 3_600_000_000 and data["to_us"] == now
    assert data["geoip_release"] == "2026-10"
    assert len(state.geoip.calls) == 3 and state.geoip.calls.count("8.8.8.8") == 1
    assert {r["source_id"] for r in data["flows"]} == {"auth-a"}
    assert {r["count"] for r in data["flows"] if r["protocol"] == "SSH"} == {2}
    assert {r["protocol"] for r in data["flows"]} == {"SSH", "TCP", "UDP", "ICMPv6"}
    assert {r["lat"] for r in data["flows"]} == {None, 0.0}
    assert len(data["sources"]) == 1
    assert data["sources"][0]["network"]["id"] == "sensor-a"
    raw = json.dumps(data)
    for secret in ("8.8.8.8", "alice", "10.1.2.3", "test-cursor", "fixture.invalid", "fixture-0",
                   "2001:4860:", "removed-source", "publickey", "event_json", "192.0.2.10"):
        assert secret not in raw
    chosen = tm.build_map(state, source_id="auth-a", protocol="UDP", now_us=now)
    assert chosen["total"] == 1 and chosen["flows"][0]["channel"] == "network"
    assert sum(p["count"] for p in chosen["protocols"]) == data["total"]
    assert tm.build_map(state, protocol="SSH", now_us=now)["total"] == 4
    assert tm.build_map(state, protocol="SCTP", now_us=now)["flows"] == []
    assert tm.build_map(state, minutes=15, now_us=now + 900_000_001)["total"] == 0


def test_unpaired_sources_and_missing_geoip(state):
    state.config.joint_cases = None
    state.geoip = GeoIPLookup(None)
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8"])
    network(state, now, dict(src_ip="1.1.1.1"))
    data = tm.build_map(state, source_id="sensor-a", now_us=now)
    assert data["total"] == 1 and data["unknown"] == 1
    assert data["unknown_reasons"]["unavailable"] == 1
    assert data["warnings"] == ["geoip_unavailable"]
    assert {item["id"] for item in data["sources"]} == {"auth-a", "sensor-a"}
    assert data["flows"][0]["source_id"] == "sensor-a"
    assert data["flows"][0]["lat"] is None
    assert data["flows"][0]["lon"] is None


def test_collectors_stale_drift_and_recovery(state):
    now = time.time_ns() // 1000
    ssh(state, now, [], reports=[dict(code="page_full", message="not public")])
    prof = profile()
    report = batch(1, entries=[], source_profile=prof, collected=now, reports=["profile_drift"], caught_up=False)
    state.network_store.ingest(report, prof, now_us=now)
    data = tm.build_map(state, now_us=now)
    assert data["total"] == 0 and data["warnings"] == ["collection_degraded"]
    assert data["sources"][0]["network"]["reason"] == "profile_drift"
    assert data["sources"][0]["ssh"]["reason"] == "catching_up"
    assert "not public" not in json.dumps(data)
    state.network_store.ingest(batch(2, entries=[], source_profile=prof, collected=now), prof, now_us=now)
    assert tm.build_map(state, now_us=now)["sources"][0]["network"]["status"] == "current"
    stale = tm.build_map(state, now_us=now + 600_000_000)
    assert {stale["sources"][0][name]["status"] for name in ("ssh", "network")} == {"stale"}


def test_gap_not_erased_by_current_heartbeat_and_errors_distinguished_from_backlog(state):
    now = time.time_ns() // 1000
    ssh(state, now, [], reports=[dict(code="ssh_transport_error", message="untrusted diagnostic")])
    prof = profile()
    for i, codes in enumerate((["journal_cursor_unavailable"], [])):
        state.network_store.ingest(batch(i, entries=[], source_profile=prof, collected=now, reports=codes, caught_up=not codes),
                                   prof, now_us=now)
    data = tm.build_map(state, now_us=now)
    node = data["sources"][0]
    assert node["network"]["status"] == "current" and node["network"]["recent_gap"]
    assert node["ssh"]["reason"] == "collector_error"
    assert "coverage_gap" in data["warnings"] and "untrusted diagnostic" not in json.dumps(data)
    assert "coverage_gap" not in tm.build_map(state, minutes=15, now_us=now + 901_000_000)["warnings"]


def test_a_silent_server_is_marked_although_its_heartbeat_is_current(state):
    state.config.joint_cases = None     # Two nodes: auth-a with its logins, sensor-a with its firewall log.
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8"])
    network(state, now, dict(src_ip="1.1.1.1"))

    def look(**kw):
        data = tm.build_map(state, now_us=now, **kw)
        (auth, sensor), codes = data["sources"], data["warnings"]
        assert auth["ssh"]["status"] == sensor["network"]["status"] == "current" and auth["ssh"]["quiet_since_us"] is None
        assert data["total"] and not data["truncated"] and data["partial"] == bool(codes)
        case = traffic_review.build_summary(tm.build_map(state, now_us=now, geography=False, **kw), Aliases(b"synthetic key for this test only!!"))
        assert case["warnings"] == ["incomplete_map"] * bool(codes) and case["evidence_status"] == ("partial" if codes else "complete")
        assert "quiet" not in canonical(case)
        return sensor["network"]["quiet_since_us"], codes

    assert look() == (None, [])
    for conditions, since in (["no_recent_records"], 1750000000.25), (["no_recent_records", "offline"], 1750000000.25), (["offline"], None), ([], None):
        with state.store._connection(write=True) as db:
            notifications.enqueue(db, "network-source:sensor-a", "network_collection",
                                  {"active": bool(conditions), "conditions": conditions, "since": 1750000000.25}, now / 1e6)
        since, codes = since and 1750000000250000, ["source_quiet"] * bool(since)
        assert look() == look(protocol="TCP") == look(source_id="sensor-a") == (since, codes)
        assert look(protocol="SSH") == look(source_id="auth-a") == (since, [])      # Said in the table, but no gap in this selection.
        state.config.notifications_enabled = False      # Then nobody looks, and an old notice says nothing about today.
        assert look() == (None, [])
        state.config.notifications_enabled = True
    with closing(sqlite3.connect(state.store.path)) as db:
        db.execute("DROP TABLE notification_outbox")
    assert tm.build_map(state, now_us=now, protocol="TCP")["warnings"] == ["database_unavailable"]


@pytest.mark.parametrize("paired", ["joint_cases", "traffic_destinations"])
def test_a_silent_log_of_a_paired_server_is_found_by_its_own_name(state, paired):
    if paired == "traffic_destinations":
        state.config.joint_cases = None
        state.config.traffic_destinations = (TrafficDestination(id="single-host", ssh="auth-a", network="sensor-a", **CITY),)
    for since, (topic, kind) in enumerate({"source:auth-a": "collection", "network-source:sensor-a": "network_collection"}.items(), 5):
        with state.store._connection(write=True) as db:
            notifications.enqueue(db, topic, kind, {"active": True, "conditions": ["no_recent_records"], "since": since}, 9.0)
    server, = tm.build_map(state)["sources"]
    assert (server["ssh"]["quiet_since_us"], server["network"]["quiet_since_us"]) == (5_000_000, 6_000_000)


def test_stale_dataset_and_dataset_swaps_preserve_unlocated_counts(state, monkeypatch):
    now = time.time_ns() // 1000
    state.config.network_ingest = state.config.joint_cases = None
    ssh(state, now, ["8.8.8.8", "1.1.1.1", "8.8.4.4"])
    responses = iter([
        dict(status="ok", database_release="2026-01", database_stale=True, latitude=1.25, longitude=0.0),
        dict(status="not_found", database_release="2026-01"),
        dict(status="ok", database_release="2026-02", latitude=1.25, longitude=0.0),
    ])
    monkeypatch.setattr(state.geoip, "lookup", lambda _: next(responses))
    data = tm.build_map(state, now_us=now)
    assert data["located"] == 1 and data["geoip_release"] == "2026-01"
    assert data["unknown_reasons"]["not_found"] == data["unknown_reasons"]["unavailable"] == 1
    assert data["warnings"] == ["geoip_stale", "geoip_unavailable"]


def test_geoip_sampling_and_render_caps_keep_accounting(state, monkeypatch):
    state.config.network_ingest = state.config.joint_cases = None
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8", "8.8.8.8", "1.1.1.1", "8.8.4.4"])
    monkeypatch.setitem(tm.CHANNEL_LIMITS, "ssh", 3)
    monkeypatch.setattr(tm, "MAX_LOCATIONS", 1)
    monkeypatch.setattr(tm, "MAX_FLOWS", 1)
    data = tm.build_map(state, now_us=now)
    assert data["partial"] and data["truncated"]
    assert data["total"] == 3 and data["located"] == 2
    assert data["unknown"] == data["unknown_reasons"]["limited"] == 1
    assert data["omitted"] + sum(g["count"] for g in data["flows"]) == data["total"]
    assert data["warnings"] == ["geoip_limit", "group_limit", "sample_limit"]
    assert state.geoip.calls == ["8.8.8.8"]


def test_missing_or_corrupt_storage_and_budget_never_fabricate_coverage(state, monkeypatch, tmp_path):
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8"])
    network(state, now, dict(src_ip="1.1.1.1"))
    with closing(sqlite3.connect(state.network_store.path)) as db:
        db.execute("UPDATE network_events SET event_json='private malformed evidence'")
        db.commit()
    data = tm.build_map(state, now_us=now)
    assert data["total"] == 1 and data["warnings"] == ["malformed_event"]
    assert data["direction_unknown"] == 0
    assert "private malformed" not in json.dumps(data)
    missing = tmp_path / "missing.sqlite"
    state.network_store.path = str(missing)
    data = tm.build_map(state, now_us=now)
    assert not missing.exists() and data["total"] == 1
    assert "database_unavailable" in data["warnings"] and str(tmp_path) not in json.dumps(data)
    monkeypatch.setattr(tm, "READ_SECONDS", 0)
    data = tm.build_map(state, now_us=now)
    assert data["truncated"] and data["total"] == 0 and "query_timeout" in data["warnings"]


def test_indexed_read_only_queries_allow_concurrent_writers(state):
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8"])
    network(state, now, dict(src_ip="1.1.1.1"))
    for path, statement, params, index in (
        (state.store.path, tm._SSH, ("auth-a", 0, now / 1e6, 100), "events_source_paging"),
        (state.network_store.path, tm._NETWORK, (tm.MAX_EVENT_BYTES, "sensor-a", 0, now, 100),
         "network_events_source_time"),
    ):
        with closing(sqlite3.connect(path)) as writer:
            plan = writer.execute("EXPLAIN QUERY PLAN " + statement, params).fetchall()
            assert any("SEARCH" in row[-1] and index in row[-1] for row in plan)
            assert not any("TEMP B-TREE" in row[-1] or "SCAN " in row[-1] for row in plan)
            writer.execute("BEGIN IMMEDIATE")
            assert tm.build_map(state, now_us=now)["total"] == 2
            writer.rollback()


CITY = dict(country="US", city="Los Angeles", lat=34.0522, lon=-118.2437)


def test_configured_server_pairs_local_input_and_ssh_without_exposing_location_to_ai(state):
    state.config.joint_cases = None
    state.config.traffic_destinations = (TrafficDestination(id="single-host", ssh="auth-a", network="sensor-a", **CITY),)
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8", "10.0.0.1"])
    network(state, now, dict(src_ip="1.1.1.1", dst_ip="9.9.9.9"),
            dict(src_ip="8.8.4.4", dst_ip="9.9.9.9", ingress="other"))
    result = tm.build_map(state, now_us=now, source_id="single-host")
    assert result["total"] == 3 and result["located"] == 2 and result["unknown"] == 1
    assert result["direction_unknown"] == result["excluded"] == 1
    server, = result["sources"]
    assert server["destination"] == CITY and server["id"] == "single-host"
    assert server["ssh"]["id"] == "auth-a" and server["network"]["id"] == "sensor-a"
    assert all(r["source_id"] == "single-host" for r in result["flows"])
    assert {r["channel"] for r in result["flows"]} == {"network", "ssh"}
    assert all(r["city"] == "测试城市" for r in result["flows"] if r["lat"] is not None)
    assert sorted(state.geoip.calls) == ["1.1.1.1", "8.8.8.8"]
    assert "9.9.9.9" not in json.dumps(result)
    with pytest.raises(ValueError):
        tm.build_map(state, source_id="sensor-a", now_us=now)
    summary_input = tm.build_map(state, now_us=now, source_id="single-host", geography=False)
    assert summary_input["total"] == result["total"]
    assert "destination" not in summary_input["sources"][0] and "Los Angeles" not in json.dumps(summary_input)
    assert len(state.geoip.calls) == 2


def test_destination_config_roundtrip_and_unmapped_sources(config):  # noqa: F811
    raw = config.model_dump(mode="json")
    raw["traffic_destinations"] = [dict(id="ssh-a", ssh="ssh-a", **CITY)]
    mapped = LiveConfig.model_validate_json(json.dumps(raw))
    first, second = tm._nodes(mapped)
    assert first["destination"] == CITY and "destination" not in second
    assert second["id"] == "net-a" and second["network"]["id"] == "net-a"
    raw["traffic_destinations"].append(dict(id="other", network="net-a", **CITY))
    first, second = tm._nodes(LiveConfig.model_validate(raw))
    assert first["destination"] == second["destination"] == CITY
    assert first["id"] != second["id"]
    with TestClient(app(mapped)) as client:
        response = client.get("/api/traffic-map", auth=("operator", PASSWORD))
        assert response.status_code == 200 and response.json()["sources"][0]["destination"] == CITY


@pytest.mark.parametrize("changes", [
    {"id": "all"}, {"id": "not a node"}, {"ssh": None, "network": None}, {"ssh": "unknown"},
    {"network": "unknown"}, {"country": "usa"}, {"city": "  "}, {"city": "a\nb"}, {"lat": True},
    {"lat": 90.01}, {"lat": -91}, {"lon": 181}, {"lon": -181}, {"lon": "0.0"}, {"lon": float("nan")},
    {"lat": float("inf")}, {"host": "foreign"}, {"network": None, "id": "net-a"},
])
def test_invalid_map_destination_rejected(config, changes):  # noqa: F811
    target = dict(id="destination", ssh="ssh-a", network="net-a", **CITY)
    with pytest.raises(ValidationError):
        LiveConfig.model_validate({**config.model_dump(), "traffic_destinations": [{**target, **changes}]})


@pytest.mark.parametrize("other", [
    dict(id="server", network="net-a"), dict(id="another", ssh="ssh-a"),
    dict(id="another", network="net-a", ssh="ssh-a"),
])
def test_no_duplicate_map_ids_or_sources(config, other):  # noqa: F811
    destinations = [dict(id="server", ssh="ssh-a", **CITY), {**other, **CITY}]
    with pytest.raises(ValidationError):
        LiveConfig.model_validate({**config.model_dump(), "traffic_destinations": destinations})


def test_destination_cannot_split_existing_joint_pair_or_change_joint_case_identity(state, password_hash):  # noqa: F811
    raw = {**vars(state.config), "operator_username": "test", "operator_password_pbkdf2": password_hash,
           "sources": [dict(id="auth-a", hostname="test.invalid", token_sha256="b" * 64)],
           "network_ingest": vars(state.config.network_ingest)}
    original = LiveConfig.model_validate(raw)
    raw["traffic_destinations"] = [dict(id="server", ssh="auth-a", network="sensor-a", **CITY)]
    mapped = LiveConfig.model_validate(raw)
    assert compile_joint_config(original) == compile_joint_config(mapped)
    node, = tm._nodes(mapped)
    assert node["destination"] == CITY and node["ssh"]["id"] == "auth-a" and node["network"]["id"] == "sensor-a"
    raw["traffic_destinations"] = [dict(id="first", ssh="auth-a", **CITY),
                                   dict(id="second", network="sensor-a", **CITY)]
    with pytest.raises(ValidationError, match="paired source"):
        LiveConfig.model_validate(raw)
