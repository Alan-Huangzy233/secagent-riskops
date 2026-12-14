"""Catalog metadata requests only. All network traffic is simulated."""
from concurrent.futures import ThreadPoolExecutor
import json
import threading

import httpx
import pytest
from fastapi.testclient import TestClient

from app.live_api import create_app
from app.telemetry import ai_policy, model_discovery as discovery, model_updates as updates
from test_ai_model_settings import managed
from test_ai_monitor import AUTH, KEY, config, password_hash as password_hash, world as world
from test_ai_provider_settings import activate, providers, SECRETS

REFRESH = "/api/ai/models/refresh"
AUTO = "/api/ai/models/auto"
IDS = dict(openai="gpt-6.1-terra", deepseek="deepseek-v4-pro", glm="glm-5.3", claude="claude-sonnet-5-5")
NEW = "gpt-8.1-sol"


@pytest.mark.parametrize("pid,url", [
    ("openai", "https://api.openai.com/v1/models"),
    ("deepseek", "https://api.deepseek.com/models"),
    ("claude", "https://api.anthropic.com/v1/models"),
])
def test_only_fixed_provider_paths_receive_matching_credentials(pid, url):
    calls = []

    def handle(request):
        assert request.method == "GET" and not request.content
        assert str(request.url).split("?")[0] == url
        calls.append(1)
        if pid == "claude":
            assert request.headers["x-api-key"] == SECRETS[pid]
            assert "authorization" not in request.headers and request.headers["anthropic-version"]
            after = request.url.params.get("after_id")
            if not after:
                return httpx.Response(200, json=dict(data=[dict(id=IDS[pid])], has_more=True, last_id=IDS[pid]))
            assert after == IDS[pid]
            return httpx.Response(200, json=dict(data=[dict(id="claude-opus-5-5")], has_more=False))
        assert request.headers["authorization"] == "Bearer " + SECRETS[pid]
        assert "x-api-key" not in request.headers
        ids = [IDS[pid], IDS[pid], SECRETS[pid], "<script>", "ft:gpt-4.1:account:private", "gpt-audio", "embedding"]
        return httpx.Response(200, json={"data": [{"id": name} for name in ids]})

    result = discovery.fetch(pid, SECRETS[pid], transport=httpx.MockTransport(handle))
    assert result == ([IDS[pid], "claude-opus-5-5"] if pid == "claude" else [IDS[pid]])
    assert len(calls) == len(result)


@pytest.mark.parametrize("pid", list(IDS))
def test_no_key_means_public_docs_only(pid, monkeypatch):
    def handle(request):
        assert request.method == "GET" and not request.content
        assert "x-api-key" not in request.headers and "authorization" not in request.headers
        assert str(request.url) == discovery.model_public.public_source(pid) and request.url.scheme == "https"
        return httpx.Response(200, content=b"sample public list")

    monkeypatch.setattr(discovery.model_public, "parse_public", lambda p, raw: [IDS[p]])
    assert discovery.fetch(pid, transport=httpx.MockTransport(handle)) == [IDS[pid]]


@pytest.mark.parametrize("response,error", [
    (httpx.Response(302, headers={"Location": "https://another.invalid/"}), "unavailable"),
    (httpx.Response(401, text=KEY), "permission"),
    (httpx.Response(429), "rate_limit"),
    (httpx.Response(200, content=b"x" * (discovery.MAX_BYTES + 1)), "invalid"),
    (httpx.Response(200, json={"data": []}), "invalid"),
    (httpx.Response(200, json={"data": [{"id": "gpt-4o-mini-tts"}]}), "invalid"),
    (httpx.Response(200, json={"data": [{"id": NEW}], "has_more": True}), "invalid"),
    (httpx.Response(200, json={"data": [{"id": NEW}, {"id": []}]}), "invalid"),
])
def test_rejects_redirects_non_text_models_and_partial_lists(response, error):
    def handle(request):
        assert request.url.host == "api.openai.com"
        return response
    with pytest.raises(discovery.DiscoveryError) as exc:
        discovery.fetch("openai", KEY, transport=httpx.MockTransport(handle))
    assert str(exc.value) == error


def test_dashboard_update_security_cached_failure_and_recovery(world, password_hash, monkeypatch):
    worker = managed(world)
    activate(worker, "openai", key=KEY)
    prior = worker.status()
    creds = worker.settings.keys_file.read_bytes()
    queried = []

    def respond(pid, key):
        assert key == KEY and pid == "openai"
        queried.append(pid)
        if len(queried) == 2:
            raise discovery.DiscoveryError("unavailable")
        return [NEW, IDS[pid]] if len(queried) == 1 else [IDS[pid]]

    monkeypatch.setattr(discovery, "fetch", respond)
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=worker)) as c:
        valid = {"provider": "openai"}
        status = c.get("/api/ai/status", auth=AUTH).json()
        assert status["model_auto_update"] is True and not queried
        assert all(p["id"] != "uliya" for p in status["providers"])
        h = {"X-RiskOps-CSRF": status["csrf_token"]}

        def send(path, data, code=200):
            r = c.post(path, json=data, auth=AUTH, headers=h)
            assert r.status_code == code and KEY not in r.text
            assert r.headers["cache-control"] == "no-store"
            return r.json()

        for path, data in [(AUTO, {"enabled": False}), (REFRESH, valid)]:
            assert c.post(path, json=data).status_code == 401
            assert c.post(path, json=data, auth=AUTH).status_code == 403
            assert c.post(path, json=data, auth=AUTH, headers={**h, "Origin": "https://another.invalid"}).status_code == 403
        for data in [valid | {"base_url": "https://another.invalid"}, valid | {"key": KEY},
                     {"provider": "custom"}, {"provider": "uliya"}, {"provider": None}, {"provider": []}]:
            send(REFRESH, data, 400)
        for data in [{"enabled": 1}, {"enabled": True, "key": KEY}, {"enabled": "false"}]:
            send(AUTO, data, 400)
        assert not queried
        assert not send(AUTO, {"enabled": False})["model_auto_update"]
        assert not managed(world).status()["model_auto_update"]
        updated = send(REFRESH, valid)
        assert set(updated) == {"providers", "model_auto_update"}
        send(REFRESH, valid, 429)
        info = providers(managed(world))["openai"]
        assert info["models"][0]["model"] == NEW and info["models"][0]["estimated"]
        assert info["catalog"]["source"] == "account" and not info["catalog"]["stale"]
        assert info["catalog"]["listed_count"] == 2
        assert len({m["model"] for m in info["models"]}) == len(info["models"])
        world.tick.value += 60
        send(REFRESH, valid)
        stale = providers(managed(world))["openai"]
        assert stale["models"] == info["models"]
        assert stale["catalog"] == info["catalog"] | {"stale": True, "error": "unavailable"}
        world.tick.value += 60
        send(REFRESH, valid)
        latest = providers(managed(world))["openai"]
        assert not latest["catalog"]["error"] and not any(m["model"] == NEW for m in latest["models"])
        assert send(AUTO, {"enabled": True})["model_auto_update"]
    assert queried == ["openai"] * 3
    assert all(worker.status()[k] == prior[k] for k in ("provider", "model", "budget", "external_calls", "key_ready"))
    assert worker.settings.keys_file.read_bytes() == creds
    with worker.jobs.connection() as db:
        assert KEY not in "".join(db.iterdump())
        assert not db.execute("SELECT 1 FROM ai_calls").fetchone()


def test_auto_updates_all_providers_once_daily_across_restart_without_paying(world, monkeypatch):
    worker = managed(world)
    for pid in IDS:
        activate(worker, pid, key=SECRETS[pid])
    prior = worker.jobs.budget()
    seen = []

    def listing(pid, key):
        assert key == (None if pid == "glm" else SECRETS[pid])
        seen.append(pid)
        return [IDS[pid]]

    monkeypatch.setattr(discovery, "fetch", listing)
    worker.model_updates.run_due()
    assert sorted(seen) == sorted(IDS)
    worker = managed(world)
    world.tick.value += updates.DAY - 1
    worker.model_updates.run_due()
    assert len(seen) == 4
    worker.model_updates.set_auto(False, "tester")
    world.tick.value += 2
    worker = managed(world)
    worker.model_updates.run_due()
    assert len(seen) == 4
    worker.model_updates.set_auto(True, "tester")
    worker.model_updates.run_due()
    assert sorted(seen) == sorted(list(IDS) * 2)
    assert worker.jobs.budget() == prior and worker.profile.provider == "claude"
    worker.close()
    world.tick.value += updates.DAY + 1
    worker.model_updates.run_due()
    assert len(seen) == 8


def test_permission_failure_never_flags_a_working_key_or_forwards_it_to_documentation(world, monkeypatch):
    worker = managed(world)
    activate(worker, "openai", key=KEY)
    keys = []

    def listing(pid, key=None):
        keys.append(key)
        if key:
            raise discovery.DiscoveryError("permission")
        return [NEW]

    monkeypatch.setattr(discovery, "fetch", listing)
    worker.model_updates.refresh("openai")
    item = providers(worker)["openai"]
    assert keys == [KEY, None]
    assert item["catalog"]["source"] == "official" and item["catalog"]["error"] == "permission"
    assert worker.status()["key_ready"] and not worker.status()["key_rejected"]
    assert item["models"][0]["model"] == NEW


def test_rotation_discards_older_account_results_without_blocking_the_dashboard(world, monkeypatch):
    worker = managed(world)
    activate(worker, "openai", key=KEY)
    ready, done = threading.Event(), threading.Event()

    def blocked(provider, key):
        assert key == KEY
        ready.set()
        assert done.wait(10)
        return [NEW]

    monkeypatch.setattr(discovery, "fetch", blocked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(worker.model_updates.refresh, "openai")
        try:
            assert ready.wait(5) and worker.status()["key_ready"]
            with pytest.raises(updates.RefreshBusy):
                worker.model_updates.refresh("openai")
            ai_policy.replace_key(worker, KEY + "replacement", "tester")
        finally:
            done.set()
        with pytest.raises(updates.RefreshBusy):
            future.result()
    assert NEW not in json.dumps(managed(world).status())


def test_background_thread_works_with_the_browser_closed(world, monkeypatch):
    worker = managed(world)
    finished = threading.Event()
    seen = set()

    def listing(pid, key):
        assert key is None
        seen.add(pid)
        if len(seen) == 4:
            finished.set()
        return [IDS[pid]]

    monkeypatch.setattr(discovery, "fetch", listing)
    try:
        worker.start()
        assert finished.wait(5)
    finally:
        worker.close()
    assert not worker.model_updates.thread.is_alive() and seen == set(IDS)


def test_picker_orders_across_sources_before_and_after_refresh_and_restart(world, monkeypatch):
    monkeypatch.setattr(updates.provider_catalog, "_today", lambda: "2026-12-11")
    worker = managed(world)
    activate(worker, "openai", model="gpt-6.1-terra", key=KEY)
    original = worker.profile

    def names(service):
        return [row["model"] for row in providers(service)["openai"]["models"]]

    builtins = names(worker)
    assert builtins[:3] == ["gpt-6.3-astra", "gpt-6.2-astra", "gpt-6.2-sol"]
    incoming = ["gpt-5.4", "chat-latest", "gpt-6.2-sol", "gpt-6.10-sol", "gpt-6.1-terra"]
    monkeypatch.setattr(discovery, "fetch", lambda provider, key: list(incoming))
    worker.model_updates.refresh("openai")
    expected = ["gpt-6.10-sol", *builtins]
    assert names(worker) == expected
    assert providers(worker)["openai"]["models"][1]["group"] == "其他预设"
    incoming.reverse()
    world.tick.value += updates.DAY + 1
    worker.model_updates.refresh("openai", automatic=True)
    restored = managed(world)
    assert names(worker) == names(restored) == expected
    assert restored.profile == worker.profile == original
