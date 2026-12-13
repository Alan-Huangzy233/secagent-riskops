"""Integration across the managed panel, persistent selection and model workers."""
from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.triage_api import read_key
from app.live_api import create_app
from weekly_fixture import simulated_week
from app.telemetry import ai_policy, provider_catalog
from app.telemetry.ai_triage import Settings, Service
from app.telemetry.joint_ai_service import Service as Joint, Settings as JointSettings
from test_ai_model_settings import managed
from test_ai_monitor import AUTH, KEY, config, password_hash as password_hash, world as world
from test_joint_ai_service import (
    AT, configured as configured, scheduled as scheduled, saved as saved, sources as sources,
    store_clock as store_clock, fake_result,
)
from test_manual_ai_triage import ROOT

URL = "/api/ai/settings"
SECRETS = dict(openai=KEY, claude="fixture.claude.example.invalid", glm="synthetic.glm-test-key-123",
               deepseek="fixture.deepseek.example.invalid")
ORIGINS = dict(openai="api.openai.com", claude="api.anthropic.com",
               deepseek="api.deepseek.com", glm="open.bigmodel.cn")


def choice(provider, **extra):
    item = provider_catalog.PROVIDERS[provider]
    return dict(dict(provider=provider, model=item["default_model"], base_url=item["base_url"],
                     confirm_provider=True), **extra)


def activate(worker, provider, joint=None, **kwargs):
    values = choice(provider, **kwargs)
    ai_policy.save_connection(worker, values.pop("model"), values.pop("key", None), "tester", joint, **values)


def providers(worker):
    return {p["id"]: p for p in worker.status()["providers"]}


def test_existing_key_is_preserved_and_switching_never_borrows_a_key(world, password_hash):
    first = managed(world)
    file = first.settings.keys_file
    file.write_text(json.dumps({"model": first.profile.model, "OPENAI_API_KEY": KEY}))
    file.chmod(0o600)
    worker = managed(world)
    assert worker.status()["key_ready"]
    initial = worker.jobs.budget()
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=worker)) as c:
        a = c.get("/api/ai/status", auth=AUTH).json()
        assert a["provider"] == "openai"
        assert {p["id"] for p in a["providers"] if p["status"] == "available"} == set(SECRETS)
        headers = {"X-RiskOps-CSRF": a["csrf_token"]}

        def post(values, expected=200, path=URL):
            resp = c.post(path, json=values, auth=AUTH, headers=headers)
            assert resp.status_code == expected
            assert all(secret not in resp.text for secret in SECRETS.values())
            assert resp.headers["cache-control"] == "no-store"

        for p in ("glm", "claude", "deepseek"):
            post(choice(p, confirm_provider=False), 400)
            post(choice(p))
            assert not worker.status()["external_calls"]
            assert providers(worker)["openai"]["key_ready"] and not providers(worker)[p]["key_ready"]
            post({"key": KEY}, 400, "/api/ai/key")
            post({"model": first.profile.model, "key": KEY}, 400)
            post(choice(p, key=KEY), 400)
            post(choice(p, key=SECRETS[p]))
            assert worker.profile.provider == p and managed(world).status()["key_ready"]
        post(choice("openai"))
        assert read_key(file, "OPENAI_API_KEY") == KEY
        for p in SECRETS:
            post(choice(p))
            fresh = managed(world)
            assert fresh.profile == worker.profile
            assert fresh.status()["key_ready"]
            assert read_key(file, worker.profile.key_name) == SECRETS[p]
        assert worker.jobs.budget() == initial and file.stat().st_mode & 0o777 == 0o600
        with worker.jobs.connection() as db:
            public = "".join(db.iterdump()) + c.get("/api/ai/status", auth=AUTH).text
        assert all(key not in public for key in SECRETS.values())


def test_custom_models_and_failed_changes_persist_independently(world, password_hash):
    worker = managed(world)
    activate(worker, "claude", model="test-custom-v2.1", key=SECRETS["claude"])
    activate(worker, "deepseek", key=SECRETS["deepseek"])
    assert providers(managed(world))["claude"]["model"] == "test-custom-v2.1"
    old = worker.settings.keys_file.read_bytes()
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=worker)) as c:
        headers = {"X-RiskOps-CSRF": c.get("/api/ai/status", auth=AUTH).json()["csrf_token"]}
        for values in [dict(provider=None), dict(provider=["claude"]), dict(provider="custom"), dict(provider="uliya"),
                       dict(model=""), dict(model=KEY), dict(model=SECRETS["glm"], key=SECRETS["glm"]),
                       dict(model="x\n"), dict(confirm_provider=1), dict(base_url=None), dict(base_url="https://other.invalid"),
                       dict(base_url="https://api.anthropic.com@other.invalid/v1"), dict(key="bad value"),
                       dict(key=SECRETS["deepseek"]), dict(endpoint="unsafe"), dict(key_name="OPENAI_API_KEY")]:
            resp = c.post(URL, json=choice("claude") | values, auth=AUTH, headers=headers)
            assert resp.status_code == 400
            assert all(secret not in resp.text for secret in SECRETS.values())
            assert worker.settings.keys_file.read_bytes() == old
        with worker.profile_gate.using():
            resp = c.post(URL, json=choice("claude"), auth=AUTH, headers=headers)
            assert resp.status_code == 409
        assert worker.settings.keys_file.read_bytes() == old
    assert worker.profile.provider == "deepseek"
    activate(worker, "claude", model="test-custom-v2.1")
    assert managed(world).profile.model == "test-custom-v2.1"


def test_credential_denial_and_pause_are_scoped_correctly(world):
    s = managed(world)
    activate(s, "openai", key=KEY)
    ai_policy.reject_key(s, KEY)
    assert not s.status()["external_calls"]
    activate(s, "glm", key=SECRETS["glm"])
    assert managed(world).status()["external_calls"] and providers(s)["openai"]["key_rejected"]
    ai_policy.reject_key(s, KEY)
    assert s.status()["external_calls"]
    with s.jobs.connection() as db:
        assert not db.execute("SELECT 1 FROM ai_meta WHERE name='credential_rejected'").fetchone()
    activate(s, "openai")
    assert managed(world).status()["key_rejected"] and not s.status()["key_ready"]
    activate(s, "openai", key=KEY+"rotated")
    assert managed(world).status()["key_ready"]
    with s.jobs.connection(write=True) as db:
        db.execute("INSERT INTO ai_meta VALUES('payments_paused','1')")
    restarted = managed(world)
    activate(restarted, "deepseek", key=SECRETS["deepseek"])
    assert not restarted.status()["external_calls"] and managed(world).status()["payments_paused"]


def test_previews_and_enqueued_cases_stay_bound_to_the_chosen_destination(world, monkeypatch):
    worker = managed(world)
    activate(worker, "openai", key=KEY)
    preview = worker.preview(world.iid)
    old = worker.enqueue(world.iid, preview["preview_key"], "operator")
    activate(worker, "claude", key=SECRETS["claude"])
    with pytest.raises(ValueError):
        worker.enqueue(world.iid, preview["preview_key"], "operator")
    monkeypatch.setattr(httpx.Client, "send", lambda *a, **k: pytest.fail("wrong provider"))
    assert worker.run_once()
    assert worker.job(old["id"])["state"] == "stale" and not worker.jobs.budget()["reserved_usd"]


def test_joint_sends_to_the_chosen_provider_using_only_its_key(saved, tmp_path):
    spec, case_id, _ = saved
    folder = tmp_path / "managed"
    cfg = Settings(mode="api", weekly=simulated_week(), database_path=folder/"jobs.sqlite", keys_file=folder/"openai-key.json",
                   profile_path=ROOT / "examples/model-triage/openai-luna-low.json",
                   allow_external=True, approved_summary_version=1, daily_budget_usd=5, total_budget_usd=100,
                   budget_period="monthly", manage_openai_key=True)
    jc = JointSettings(mode="api", database_path=tmp_path/"paid-review.sqlite", allow_external=True,
                       approved_summary_version="joint-summary-v1")
    owner = Service(SimpleNamespace(path=spec.ssh_database_path), cfg, clock=AT.timestamp)
    calls = []

    def send(request):
        provider = owner.profile.provider
        assert request.url.host == ORIGINS[provider] == urlsplit(owner.profile.endpoint).hostname
        assert all(k == provider or v not in str(request.headers.raw) for k, v in SECRETS.items())
        assert request.headers.get("x-api-key") == (SECRETS[provider] if provider == "claude" else None)
        if provider != "claude":
            assert request.headers["authorization"] == "Bearer " + SECRETS[provider]
        body = json.loads(request.content)
        assert body["model"] == owner.profile.model
        calls.append(provider)
        user = (body["input"] if "input" in body else body["messages"])[-1]["content"]
        text = fake_result(json.loads(user.split("\n", 1)[1]))
        if provider == "claude":
            return httpx.Response(200, json=dict(model=body["model"], type="message", role="assistant",
                content=[dict(type="text", text=text)], stop_reason="end_turn", usage=dict(input_tokens=400, output_tokens=150)))
        from test_joint_triage_transport_flow import payload
        return httpx.Response(200, json=payload(owner.profile, text, inputs=400, outputs=150))

    joint = Joint(spec, jc, ssh_service=owner, transport=httpx.MockTransport(send), clock=AT.timestamp)
    for provider in SECRETS:
        activate(owner, provider, joint, key=SECRETS[provider])
        assert joint.status()["provider"] == owner.status()["provider"] == provider
        assert joint.status()["budget"] == owner.status()["budget"]
        pv = joint.preview(case_id, 1)
        job = joint.enqueue(case_id, 1, pv["preview_key"], "operator")
        assert joint.run_once()
        assert joint.job(job["id"])["state"] == "complete"
    assert calls == list(SECRETS)


def test_rotation_cannot_expose_a_previous_key_or_leave_an_unreadable_file(world):
    worker = managed(world)
    activate(worker, "glm", key=SECRETS["glm"], base_url="https://open.bigmodel.cn/api/paas/v4/chat/completions/")
    with pytest.raises(ValueError):
        activate(worker, "glm", key="replacement", model=SECRETS["glm"])
    activate(worker, "claude", key='"' * 4096)
    old = worker.settings.keys_file.read_bytes()
    with pytest.raises(ValueError):
        activate(worker, "deepseek", key=chr(92) * 4096)
    assert worker.settings.keys_file.read_bytes() == old
    assert managed(world).profile.provider == "claude"


def test_model_retirement_blocks_spending_without_blocking_replacement(world, monkeypatch):
    monkeypatch.setattr(provider_catalog, "_today", lambda: "2026-12-11")
    worker = managed(world)
    activate(worker, "openai", model="gpt-4o", key=KEY)
    assert worker.status()["external_calls"]
    monkeypatch.setattr(provider_catalog, "_today", lambda: "2027-01-15")
    assert not worker.status()["external_calls"]
    restored = managed(world)
    assert providers(restored)["openai"]["model_retired"] and not restored.status()["external_calls"]
    with pytest.raises(ValueError):
        activate(restored, "openai", model="gpt-4o")
    activate(restored, "openai")
    assert managed(world).status()["external_calls"]
