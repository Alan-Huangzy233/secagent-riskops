"""Profile rotation on the operator API with temporary stores and synthetic responses."""
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.triage_api import APIConfig, read_key
from app.live_api import create_app
from weekly_fixture import mock_transport, simulated_week
from app.telemetry import ai_policy
from app.telemetry.ai_triage import Service, Settings
from app.telemetry.joint_ai_service import Service as JointService, Settings as JointSettings
from test_ai_monitor import AUTH, KEY, config, password_hash as password_hash, world as world
from test_joint_ai_service import (
    AT, configured as configured, scheduled as scheduled, saved as saved, sources as sources,
    store_clock as store_clock, fake_result,
)
from test_joint_triage_transport_flow import payload
from test_manual_ai_triage import ROOT

OTHER = "test-model-two"
URL = "/api/ai/settings"


def catalog():
    primary = APIConfig.load(ROOT / "examples/model-triage/openai-luna-low.json")
    return primary.model_copy(update={"model": OTHER, "prices": primary.prices.model_copy(
        update={"input": primary.prices.input * 2, "output": primary.prices.output * 4})})


def managed(w):
    folder = w.path / "private"
    cfg = Settings(mode="api", weekly=simulated_week(), database_path=folder/"jobs.sqlite", keys_file=folder/"openai-key.json",
                   profile_path=ROOT / "examples/model-triage/openai-luna-low.json",
                   allow_external=True, approved_summary_version=1, daily_budget_usd=5, total_budget_usd=100,
                   budget_period="monthly", manage_openai_key=True, model_profiles=(catalog(),))
    return Service(w.store, cfg, transport=mock_transport(), clock=lambda: w.tick.value)


def test_credentials_and_selection_persist_with_no_key_in_responses_or_jobs(world, password_hash):
    s = managed(world)
    old = s.profile.model
    previous = s.preview(world.iid)["preview_key"]
    budget = s.jobs.budget()
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=s)) as c:
        a = c.get("/api/ai/status", auth=AUTH).json()
        assert [m["model"] for m in a["models"]] == [old, OTHER]
        assert set(a["models"][0]) == {"model", "input_usd", "output_usd"}
        headers = {"X-RiskOps-CSRF": a["csrf_token"]}

        def save(**kw):
            resp = c.post(URL, auth=AUTH, headers=headers, json=kw)
            assert resp.json() == {"saved": True} and resp.headers["cache-control"] == "no-store"

        save(model=OTHER)
        after = managed(world)
        assert s.profile.model == after.profile.model == OTHER
        assert not after.status()["key_ready"] and not after.status()["external_calls"]
        assert s.preview(world.iid)["preview_key"] != previous
        save(model=OTHER, key=KEY)
        assert managed(world).status()["key_ready"]
        job = s.enqueue(world.iid, s.preview(world.iid)["preview_key"], "operator")
        save(model=old)
        assert read_key(s.settings.keys_file, s.profile.key_name) == KEY
        assert s.settings.keys_file.stat().st_mode & 0o777 == 0o600
        assert s.run_once() and s.job(job["id"])["state"] == "stale"
        assert s.jobs.budget() == budget
        assert c.post("/api/ai/payments", auth=AUTH, headers=headers, json={"paused": True}).is_success
        save(model=OTHER, key=KEY+"rotated")
        restarted = managed(world)
        assert restarted.status()["payments_paused"] and not restarted.status()["external_calls"]
        assert restarted.profile == s.profile == catalog() and restarted.config_sha == s.config_sha
        assert read_key(s.settings.keys_file, s.profile.key_name) == KEY+"rotated"
        for path in ("/api/ai/status", "/api/ai/recent", "/api/ai/jobs/" + job["id"]):
            assert KEY not in c.get(path, auth=AUTH).text
        with s.jobs.connection() as db:
            assert KEY not in "".join(db.iterdump())


def test_model_saving_rejects_unapproved_profiles_and_payloads_without_echo(world, password_hash):
    s = managed(world)
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=s)) as c:
        headers = {"X-RiskOps-CSRF": c.get("/api/ai/status", auth=AUTH).json()["csrf_token"]}
        body = dict(model=OTHER, key=KEY)
        assert c.post(URL, json=body).status_code == 401
        assert c.post(URL, json=body, auth=AUTH).status_code == 403
        assert c.post(URL, json=body, auth=AUTH, headers={**headers, "Origin": "https://external.invalid"}).status_code == 403
        for data in [dict(body, endpoint="unused"), dict(body, model=KEY), dict(body, prices={}),
                     dict(body, model=[OTHER]), dict(body, key=None), dict(body, key=KEY + "."),
                     dict(body, key=KEY * 40), dict(key=KEY), [KEY]]:
            resp = c.post(URL, json=data, auth=AUTH, headers=headers)
            assert resp.status_code == 400 and KEY not in resp.text
        duplicate = '{"model":"bad",' + json.dumps(body)[1:]
        assert c.post(URL, auth=AUTH, headers={**headers, "Content-Type": "application/json"},
                      content=duplicate).status_code == 400
        with s.profile_gate.using():
            assert c.post(URL, json=body, auth=AUTH, headers=headers).status_code == 409
        assert not s.settings.keys_file.exists() and s.profile.model != OTHER


def test_invalid_server_profile_and_atomic_failure_cannot_change_connection(world, monkeypatch):
    s = managed(world)
    for invalid in [s.profile, catalog().model_copy(update={"endpoint": "https://external.invalid/api"}),
                    catalog().model_copy(update={"key_name": "DIFFERENT"}), catalog().model_copy(update={"api_format": "openai-chat"})]:
        with pytest.raises(ValueError):
            Service(world.store, s.settings.model_copy(update={"model_profiles": (invalid,)}))
    ai_policy.replace_key(s, KEY, "operator")
    original = s.settings.keys_file.read_bytes()

    def fail(*args):
        raise OSError

    monkeypatch.setattr(ai_policy.os, "replace", fail)
    with pytest.raises(OSError):
        ai_policy.save_connection(s, OTHER, KEY+"new", "operator")
    assert s.profile.model != OTHER and s.settings.keys_file.read_bytes() == original
    assert not list(s.settings.keys_file.parent.glob(".rotation-*"))


def test_old_key_file_works_and_model_change_cannot_reenable_a_denied_key(world):
    s = managed(world)
    key_file = s.settings.keys_file
    key_file.write_text(json.dumps({s.profile.key_name: KEY}))
    key_file.chmod(0o600)
    s = managed(world)
    assert s.status()["key_ready"]
    ai_policy.reject_key(s, KEY)
    ai_policy.save_connection(s, OTHER, None, "operator")
    assert not managed(world).status()["key_ready"]
    ai_policy.replace_key(s, KEY+"new", "operator")
    assert managed(world).profile.model == OTHER and managed(world).status()["key_ready"]


def test_joint_and_ssh_bind_same_selected_profile_and_prices_after_restart(saved, tmp_path):
    spec, case_id, _ = saved
    root = tmp_path / "managed"
    cfg = Settings(mode="api", weekly=simulated_week(), database_path=root/"jobs.sqlite", keys_file=root/"openai-key.json",
                   profile_path=ROOT / "examples/model-triage/openai-luna-low.json",
                   allow_external=True, approved_summary_version=1, daily_budget_usd=5, total_budget_usd=100,
                   budget_period="monthly", manage_openai_key=True, model_profiles=(catalog(),))
    jc = JointSettings(mode="api", database_path=tmp_path/"joint-paid-queue.sqlite", allow_external=True,
                       approved_summary_version="joint-summary-v1")
    sent = []

    def send(request):
        body = json.loads(request.content)
        case = json.loads(body["input"][1]["content"].split("\n", 1)[1])
        sent.append(body["model"])
        assert request.headers["Authorization"] == "Bearer " + KEY
        return httpx.Response(200, json=payload(catalog(), fake_result(case)))

    def start():
        owner = Service(SimpleNamespace(path=spec.ssh_database_path), cfg, clock=AT.timestamp)
        joint = JointService(spec, jc, ssh_service=owner, transport=httpx.MockTransport(send), clock=AT.timestamp)
        return owner, joint

    owner, joint = start()
    old = joint.preview(case_id, 1)
    ai_policy.save_connection(owner, OTHER, KEY, "operator", joint)
    assert joint.status()["model"] == owner.status()["model"] == OTHER
    assert joint.status()["external_calls"]
    with pytest.raises(ValueError):
        joint.enqueue(case_id, 1, old["preview_key"], "operator")
    preview = joint.preview(case_id, 1)
    job = joint.enqueue(case_id, 1, preview["preview_key"], "operator")
    assert joint.run_once() and sent == [OTHER] and joint.job(job["id"])["state"] == "complete"
    new_owner, new_joint = start()
    assert new_joint.config_sha == joint.config_sha and new_owner.config_sha == owner.config_sha
    assert new_joint.status()["budget"] == new_owner.status()["budget"] == joint.status()["budget"]
    assert new_joint.status()["budget"]["charged_usd"] > 0
