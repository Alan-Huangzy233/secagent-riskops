"""Actual login boundary, synthetic SSH source, stored AI history and joint cases."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import sqlite3
from types import SimpleNamespace as Stub

import pytest
from fastapi.testclient import TestClient

from app.investigation import cases, model
from app.investigation.access import Viewer, Rejected
from app.live_api import create_app
from app.telemetry import ai_monitor
from app.telemetry.ai_triage import Service
from app.telemetry.config import LiveConfig, SourceConfig
from test_joint_api import setup as setup, sources as sources, store_digest
from test_live_api import password_hash as password_hash, PASSWORD
from test_manual_ai_triage import (
    world as world,
    enqueue,
    api_service,
    NOW,
    PEER,
    SOURCE,
)
from test_soc_search import state as state, ALL

AUTH = ("operator", PASSWORD)
QUERY = dict(
    ip=PEER,
    channel="ssh",
    start=(NOW - timedelta(hours=1)).isoformat(),
    end=NOW.isoformat(),
)


@pytest.fixture
def config(world, password_hash):
    return LiveConfig(
        database_path=str(world.store.path),
        notifications_enabled=False,
        operator_username="operator",
        operator_password_pbkdf2=password_hash,
        sources=[
            SourceConfig(
                id=SOURCE, hostname="server.example.invalid", token_sha256="d" * 64
            )
        ],
    )


@pytest.fixture
def api(config, world):
    with TestClient(
        create_app(config, store=world.store, ai=world.service),
        base_url="https://console.example.invalid",
    ) as client:
        client.auth = AUTH
        client.headers["X-RiskOps-CSRF"] = client.get("/api/soc").json()["csrf"]
        yield client


def test_auth_csrf_status_data_boundaries(api, world):
    for path in ("/api/soc", "/investigate"):
        assert api.get(path, auth=None).status_code == 401
    for path in ("/api/soc/search", "/api/soc/case", "/api/soc/review"):
        assert api.post(path, json={}, auth=None).status_code == 401
        assert (
            api.post(path, json={}, headers={"X-RiskOps-CSRF": "bad"}).status_code
            == 403
        )
        assert (
            api.post(
                path, json={}, headers={"Origin": "https://elsewhere.example.invalid"}
            ).status_code
            == 403
        )
        assert (
            api.post(
                path, json={}, headers={"Sec-Fetch-Site": "cross-site"}
            ).status_code
            == 403
        )
        assert api.post(path, content="{}").status_code == 415
        response = api.post(path, json={"private": "not-disclosed"})
        assert response.status_code == 422 and "not-disclosed" not in response.text
    options = api.get("/api/soc")
    assert options.status_code == 200 and options.headers["cache-control"] == "no-store"
    assert not any(
        t in options.text
        for t in ("d" * 64, ".sqlite", "token_sha256", "operator_password")
    )
    assert options.json()["ai"]["mode"] == "offline"
    assert (
        api.post(
            "/api/soc/search",
            content=b'{"ip":"a","ip":"b"}',
            headers={"Content-Type": "application/json"},
        ).status_code
        == 422
    )


def test_list_open_ack_reopen_preserves_evidence_and_records_actor(api, world):
    first = api.post("/api/soc/search", json=QUERY).json()["groups"][0]["items"][0]
    assert first["incident_id"] == world.iid
    req = dict(incident_id=world.iid)
    response = api.post("/api/soc/case", json=req)
    assert response.status_code == 200
    assert "Failed password" not in response.text
    opened = response.json()
    facts = opened["case"]
    assert facts["assessment"]["reasons"] and facts["rules"] and opened["ai"]["free"]
    assert (
        len(opened["events"]) == 3
        and opened["events"][0]["received"] != opened["events"][0]["occurred"]
    )
    assert opened["joint"] == {"items": [], "status": "unavailable"}
    decision = dict(
        **req, version=facts["version"], state="resolved", note="观察后结案"
    )
    assert (
        api.post("/api/soc/review", json=dict(decision, note="   ")).status_code == 422
    )
    assert api.post("/api/soc/review", json=decision).status_code == 200
    assert api.post("/api/soc/review", json=decision).status_code == 409
    closed = api.post("/api/soc/case", json=req).json()["case"]
    assert closed["version"] != facts["version"]
    assert (
        api.post(
            "/api/soc/review",
            json=dict(
                decision, state="pending", note="再次核实", version=closed["version"]
            ),
        ).status_code
        == 200
    )
    opened_again = api.post("/api/soc/case", json=req).json()["case"]
    assert opened_again["evidence_sha256"] == facts["evidence_sha256"]
    assert [(r["to_state"], r["actor"], r["note"]) for r in opened_again["log"]] == [
        ("pending", "operator", "再次核实"),
        ("resolved", "operator", "观察后结案"),
    ]
    assert api.post("/api/soc/case", json={"incident_id": "no-case"}).status_code == 404


def test_concurrent_reviews_single_winner_late_evidence_and_page_pin(api, world):
    world.add("many", count=50, offset=10)
    case = dict(incident_id=world.iid)
    before = api.post("/api/soc/case", json=case).json()
    assert len(before["events"]) == 40
    pinned = dict(case, version=before["case"]["version"])
    assert (
        len(api.post("/api/soc/case", json=dict(pinned, page=2)).json()["events"]) == 13
    )
    assert api.post("/api/soc/case", json=dict(case, page=2)).status_code == 409

    def submit(state):
        return api.post(
            "/api/soc/review", json=dict(pinned, state=state, note="核实")
        ).status_code

    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(submit, ["acknowledged", "resolved"])) == [200, 409]
    pinned["version"] = api.post("/api/soc/case", json=case).json()["case"]["version"]
    world.add("late", offset=1, count=1)
    assert submit("pending") == 409
    assert api.post("/api/soc/case", json=dict(pinned, page=2)).status_code == 409


def test_model_paid_simulation_read_only_divides_proposal_validation_feedback_and_stale(
    config, world
):
    service, calls = api_service(world)
    job = enqueue(world, service)
    world.tick.value += 11
    assert service.run_once() and len(calls) == 1
    service.feedback(job["id"], "needs_more", "需人工核查", "reviewer")
    budget = service.jobs.budget()
    with TestClient(create_app(config, store=world.store, ai=service)) as client:
        options = client.get("/api/soc", auth=AUTH).json()
        (recent,) = options["recent"]
        assert recent["incident_id"] == world.iid and recent["id"] == job["id"]
        assert options["ai"]["estimated_usd"] == service.profile.reservation() / 1e6

        def read():
            res = client.post(
                "/api/soc/case",
                auth=AUTH,
                json={"incident_id": world.iid},
                headers={"X-RiskOps-CSRF": options["csrf"]},
            )
            assert res.status_code == 200
            assert "lease_token" not in res.text and "private-account" not in res.text
            return res.json()["ai"]

        (result,) = read()["jobs"]
        assert result["proposal"] and result["validated"] and not result["stale"]
        assert (
            result["wait_seconds"] == 11
            and result["reviews"][0]["note"] == "需人工核查"
        )
        world.add("late", offset=4)
        assert read()["jobs"][0]["stale"]
        service.payments_paused = True
        assert "paused" in read()["status"]["blockers"]
        assert read()["free"] and read()["summary"]
    assert budget == service.jobs.budget() and len(calls) == 1


def test_disabled_credential_budget_and_queue_damage_never_dispatch(config, world):
    service, calls = api_service(world, total="0.000001", daily="0.000001")
    state = Stub(
        config=config,
        store=world.store,
        ai=Service(world.store),
        soc_navigation=Stub(key=hashlib.sha256(b"synthetic").digest()),
    )
    req = cases.Case(incident_id=world.iid)
    no = cases.detail(state, ALL, req)["ai"]
    assert no["free"] and no["summary"] and "disabled" in no["status"]["blockers"]
    service.provider = None
    state.ai = service
    offline = cases.detail(state, ALL, req)["ai"]
    assert set(offline["status"]["blockers"]) >= {
        "credentials_unavailable",
        "insufficient_budget",
    }
    assert offline["summary"] and calls == [] and not offline["jobs"]
    assert model.status(service, replace(ALL, budget=False))["budget"] is None
    job = enqueue(world, service)
    with service.jobs.connection(write=True) as db:
        db.execute("UPDATE ai_jobs SET result_json=? WHERE id=?", ("broken", job["id"]))
    (result,) = cases.detail(state, ALL, req)["ai"]["jobs"]
    assert result["error"] == "invalid_analysis_record" and result["validated"] is None
    with service.jobs.connection() as db:
        assert db.execute("SELECT count(*) FROM ai_calls").fetchone()[0] == 0


def test_scheduler_reports_skip_even_when_no_viable_candidate(world, monkeypatch):
    service, calls = api_service(world)
    service.settings = service.settings.model_copy(update={"background_analysis": True})
    monkeypatch.setattr(service.telemetry, "ai_candidates", lambda *a, **kw: [])
    ai_monitor.scheduled(service)
    status = model.status(service, ALL)
    assert (
        status["schedule"]["state"] == "skipped"
        and status["schedule"]["error_code"] == "no_eligible_incident"
    )
    assert calls == [] and service.jobs.history([world.iid]) == []


def test_derived_joint_requires_matching_asset_version_and_case_refs(setup):
    config, derived, (_, ssh, _, _, _), case_id = setup
    before = store_digest(derived.path)
    config = config.model_copy(
        update={
            "sources": config.sources
            + (
                SourceConfig(
                    id="auth-b",
                    hostname="second.example.invalid",
                    token_sha256="d" * 64,
                ),
            )
        }
    )
    state = Stub(
        store=ssh,
        network_store=Stub(path=config.network_ingest.database_path),
        ai=None,
        config=config,
        soc_navigation=Stub(key=b"0" * 32),
    )
    req = cases.Case(incident_id=ssh.list_incidents()[0]["incident_id"])
    result = cases.detail(state, ALL, req)
    (joint,) = result["joint"]["items"]
    assert (
        joint["case_id"] == case_id
        and joint["revision"] == 1
        and len(joint["network"]) == 10
    )
    assert all(r["received_us"] > 0 for r in joint["network"])
    assert joint["evidence"]["support"] and joint["evidence"]["missing"]
    assert store_digest(derived.path) == before
    both = Viewer("test", "one", frozenset(["ssh/auth-a", "ssh/auth-b"]), False, False)
    assert cases.detail(state, both, req)["joint"]["items"] == []
    with pytest.raises(Rejected):
        cases.detail(state, replace(both, sources=frozenset(["ssh/auth-a"])), req)


def test_http_review_evidence_no_raw_queries_and_scoped_sources(state):
    iid = next(
        r["incident_id"]
        for r in state.http_store.incidents()["items"]
        if r["incident_id"].startswith("HTTP-")
    )
    req = cases.Case(incident_id=iid, channel="http")
    result = cases.detail(state, ALL, req)
    batch = state.http_store.page("web", "public", batches=True)["items"][0]
    assert result["events"] and all(
        (e["received"], e["collected"], e["batch_id"])
        == (batch["received_at"], batch["collected_at"], batch["batch_id"])
        for e in result["events"]
    )
    assert (
        not result["review_allowed"]
        and not result["ai"]
        and '"path":' not in json.dumps(result)
    )
    with pytest.raises(Rejected):
        cases.detail(state, replace(ALL, sources=frozenset()), req)
    with sqlite3.connect(state.http_store.path) as db:
        db.execute(
            "UPDATE http_incidents SET service_id='denied' WHERE incident_id=?", (iid,)
        )
    with pytest.raises(Rejected):
        cases.detail(state, ALL, req)
