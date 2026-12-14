"""Opt-in operator API, live SQLite + synthetic traffic, no outbound requests."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from threading import BoundedSemaphore
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app.live_api import create_app
from weekly_fixture import mock_transport, simulated_week
from app.telemetry import ai_monitor, ai_policy, traffic_map
from app.telemetry.ai_triage import Service, Settings
from app.telemetry.config import LiveConfig
from test_manual_ai_triage import PASSWORD, ROOT, SOURCE, PEER, USER, world as world, password_hash as password_hash
from test_traffic_dashboard import ALL


def model(w, *, handler=None, background=True):
    folder = w.path / "private"
    settings = Settings(
        database_path=folder / "analysis.sqlite", keys_file=folder / "openai-key.json",
        profile_path=ROOT / "examples/model-triage/openai-luna-low.json",
        mode="api", weekly=simulated_week(), allow_external=True, approved_summary_version=1,
        daily_budget_usd=5, total_budget_usd=100, budget_period="monthly",
        approved_traffic_version="traffic-v1", manage_openai_key=True, auto_resolve=True,
        background_analysis=background)
    return Service(w.store, settings, provider=handler, transport=mock_transport(), clock=lambda: w.tick.value)


def config(w, hashed):
    return LiveConfig(database_path=w.store.path, notifications_enabled=False,
                      sources=[dict(id=SOURCE, hostname="private-host.test",
                                    token_sha256=hashlib.sha256(b"synthetic").hexdigest())],
                      operator_username="operator", operator_password_pbkdf2=hashed)


AUTH = ("operator", PASSWORD)
KEY = "sk-" + "synthetic-unit-test-" * 2


def test_credential_never_reaches_status_and_policy_is_opt_in(world, password_hash):
    s = model(world)
    assert not s.status()["external_calls"] and not s.status()["key_ready"]
    assert s.status()["budget"]["daily_usd"] == 5 and s.status()["budget"]["total_usd"] == 100
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=s)) as client:
        url = "/api/ai/key"
        headers = {"X-RiskOps-CSRF": client.get("/api/ai/status", auth=AUTH).json()["csrf_token"]}
        assert client.post(url, json={"key": KEY}).status_code == 401
        assert client.post(url, json={"key": KEY}, auth=AUTH).status_code == 403
        assert client.post(url, json={"key": KEY}, auth=AUTH,
                           headers={**headers, "Origin": "https://other.invalid"}).status_code == 403
        for invalid in ({"key": KEY, "endpoint": "x"}, {"key": KEY + "!"}, {"key": [KEY]}, [KEY]):
            resp = client.post(url, auth=AUTH, json=invalid, headers=headers)
            assert resp.status_code == 400 and KEY not in resp.text
        assert not s.settings.keys_file.exists()
        saved = client.post(url, auth=AUTH, json={"key": KEY}, headers=headers)
        assert saved.json() == {"saved": True} and saved.headers["cache-control"] == "no-store"
        assert s.settings.keys_file.stat().st_mode & 0o777 == 0o600
        assert s.status()["key_ready"] and s.status()["external_calls"]
        for path in ("/api/ai/status", "/api/ai/recent", "/api/ai/traffic/preview"):
            assert KEY not in client.get(path, auth=AUTH).text
        assert KEY.encode() not in s.jobs.path.read_bytes()
        assert client.post("/api/ai/payments", auth=AUTH, json={"paused": True}, headers=headers).status_code == 200
        assert not model(world).status()["external_calls"]
        assert client.post("/api/ai/payments", auth=AUTH, json={"paused": False}, headers=headers).status_code == 200
        assert model(world).status()["external_calls"]
        aurl = "/api/incidents/" + world.iid + "/ai/authorization"
        body = {"preview_key": s.preview(world.iid)["preview_key"], "approve": True}
        assert client.post(aurl, auth=AUTH, json=body).status_code == 403
        p = client.post(aurl, auth=AUTH, json=body, headers=headers)
        assert p.status_code == 200 and p.json()["meta"]["authorization_expires"]
        assert client.post(aurl, auth=AUTH, json=body, headers=headers).status_code == 409
        assert world.store.get_incident(world.iid)["triage_status"] == "pending"


def test_real_preview_csrf_single_charge_no_address_and_new_evidence(world, password_hash, monkeypatch):
    s = model(world)
    sent = []
    def synthetic(client, req):
        case = json.loads(req["input"][1]["content"].split("\n", 1)[1])
        sent.append(case)
        assert req["store"] is False and req["text"]["format"]["strict"] is True
        proposal = dict(verdict="abstain", confidence="medium", revision=case["revision"],
                        focus="insufficient_evidence", rationale="核对数据完整性", evidence_ids=[])
        return {"model": s.profile.model, "status": "completed",
                "output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(proposal)}]}],
                "usage": {"input_tokens": 1000, "output_tokens": 100}}
    monkeypatch.setattr("app.agents.triage_api.APITriage._send", synthetic)
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=s)) as client:
        url = "/api/ai/traffic"
        route = url + "/preview"
        assert client.get(route).status_code == 401
        headers = {"X-RiskOps-CSRF": client.get("/api/ai/status", auth=AUTH).json()["csrf_token"]}
        first = client.get(route, auth=AUTH).json()
        assert first["case"]["total"] == 3
        params = {**first["meta"]["scope"], "preview_key": first["preview_key"]}
        assert client.post(url, auth=AUTH, json=params, headers=headers).status_code == 409
        ai_policy.replace_key(s, KEY, "operator")
        assert client.post(url, auth=AUTH, json=params).status_code == 403
        assert client.post(url, auth=AUTH, json={**params, "case": first["case"]}, headers=headers).status_code == 422
        assert client.post(url, auth=AUTH, json={**params, "minutes": 15}, headers=headers).status_code == 409
        job = client.post(url, auth=AUTH, json=params, headers=headers)
        assert job.status_code == 202 and not sent
        assert s.run_once()
        assert len(sent) == 1
        assert all(secret not in json.dumps(sent) for secret in (PEER, SOURCE, USER, "private-cursor", KEY))
        detail = client.get("/api/ai/jobs/" + job.json()["id"], auth=AUTH).json()
        assert detail["state"] == "review" and detail["result"]["metadata"]["validation"] == "valid"
        assert s.jobs.budget()["charged_usd"] > 0
        assert client.post(url, auth=AUTH, json=params, headers=headers).json()["id"] == job.json()["id"]
        assert not s.run_once()
        assert client.get("/api/ai/recent", auth=AUTH).json()["items"][0]["kind"] == "traffic_review"
        world.add("new", offset=5)
        assert client.post(url, auth=AUTH, json=params, headers=headers).status_code == 409
        assert len(sent) == 1 and not world.store.ai_resolution_status(world.iid)


def current_map(minutes=60):
    data = deepcopy(ALL)
    data.update(minutes=minutes, from_us=data["to_us"] - minutes * 60_000_000, partial=False, warnings=[])
    for node in data["sources"]:
        node["network"].update(status="current", reason=None)
    return data


def test_scheduler_deduplicates_across_restarts_and_denied_key_pauses_all_jobs(world, monkeypatch):
    s = model(world)
    state = SimpleNamespace(traffic_gate=BoundedSemaphore(1))
    s.map_state = state
    monkeypatch.setattr(traffic_map, "build_map", lambda *a, **kw: current_map())
    world.tick.value += 40
    ai_monitor.scheduled(s)
    assert not ai_monitor.recent(s)
    ai_policy.replace_key(s, KEY, "operator")
    ai_monitor.scheduled(s)
    jobs = ai_monitor.recent(s)
    assert len(jobs) == 2 and all(j["automatic"] for j in jobs)
    assert {j["kind"] for j in jobs} == {"ssh", "traffic_review"}
    restarted = model(world)
    restarted.map_state = state
    ai_monitor.scheduled(restarted)
    assert ai_monitor.recent(s) == jobs
    sent = []

    def deny(client, request, *args, **kwargs):
        sent.append(1)
        return httpx.Response(401, json={"error": KEY}, request=request)
    monkeypatch.setattr(httpx.Client, "send", deny)
    assert restarted.run_once()
    assert sent == [1] and restarted.key_rejected
    assert not restarted.run_once() and not model(world).status()["key_ready"]
    assert s.jobs.budget()["reserved_usd"] > 0
    world.tick.value += 901
    assert not restarted.run_once() and sent == [1]
    assert {j["state"] for j in ai_monitor.recent(s)} == {"stale", "uncertain"}
    ai_policy.replace_key(restarted, KEY+"new", "operator")
    assert restarted.status()["key_ready"] and model(world).status()["key_ready"]


def test_key_target_symlink_and_unapproved_cloud_blocked(world):
    s = model(world)
    elsewhere = Path(world.path) / "separate"
    elsewhere.write_text("unchanged")
    s.settings.keys_file.symlink_to(elsewhere)
    with pytest.raises(ValueError):
        ai_policy.replace_key(s, KEY, "operator")
    assert not ai_policy.key_ready(s)
    assert elsewhere.read_text() == "unchanged"
    with pytest.raises(ValueError):
        ai_policy.replace_key(world.service, KEY, "operator")
    with pytest.raises(ValueError):
        Settings(database_path=world.path / "other", background_analysis=True)


def test_shared_preflight_exact_boundary():
    assert ai_policy.fits_budget(dict(halted=False, daily_usd=.3, today_committed_usd=.1, total_usd=.3,
                                      charged_usd=.1, reserved_usd=0, weekly=dict(known=True, left=200000)), 200000)


def test_late_rejection_does_not_pause_rotated_key(world, monkeypatch):
    s = model(world)
    ai_policy.replace_key(s, KEY, "operator")
    s.enqueue(world.iid, s.preview(world.iid)["preview_key"], "operator")

    def delayed_response(client, request, *args, **kwargs):
        ai_policy.replace_key(s, KEY + "replacement", "operator")
        return httpx.Response(401, json={}, request=request)

    monkeypatch.setattr(httpx.Client, "send", delayed_response)
    assert s.run_once()
    assert s.status()["key_ready"] and model(world).status()["key_ready"]
    assert s.jobs.budget()["unresolved_calls"] == 1


def test_schedule_shortens_sample_and_skips_degraded_collection(world, monkeypatch):
    s = model(world)
    ai_policy.replace_key(s, KEY, "operator")
    s.map_state = SimpleNamespace(traffic_gate=BoundedSemaphore(1))
    lengths = []

    def sample(*args, minutes, geography, **kwargs):
        assert not geography
        lengths.append(minutes)
        if minutes == 60:
            return dict(current_map(), warnings=["sample_limit"], partial=True, truncated=True)
        return current_map(minutes)

    monkeypatch.setattr(traffic_map, "build_map", sample)
    ai_monitor.scheduled(s)
    assert lengths == [60, 15]
    first, = [r for r in ai_monitor.recent(s) if r["kind"] == "traffic_review"]
    assert s.jobs.get(first["id"])["case"]["minutes"] == 15
    world.tick.value += 1800
    monkeypatch.setattr(traffic_map, "build_map", lambda *a, **kw: ALL)
    ai_monitor.scheduled(s)
    assert [r for r in ai_monitor.recent(s) if r["kind"] == "traffic_review"] == [first]
