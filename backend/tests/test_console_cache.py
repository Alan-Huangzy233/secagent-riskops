"""Warm reads share bounded work; stale display data never enters write APIs."""
from concurrent.futures import ThreadPoolExecutor
import json
import threading

from fastapi.testclient import TestClient
import pytest

from app.live_api import create_app
from app.telemetry.console_cache import ConsoleCache, MAX_AGE_SECONDS, MAX_BYTES
from test_live_api import PASSWORD, TOKEN_A, batch, config as config, password_hash as password_hash, send


def test_cold_stale_expired_failed_and_disabled_states():
    now = [0.0]
    value = {"display": [1]}
    cache = ConsoleCache(lambda: value, clock=lambda: now[0])
    assert cache.read()["state"] == "warming"
    assert cache.refresh_once()
    first = cache.read()
    assert first["state"] == "ready" and not first["stale"]
    first["data"]["display"].append(2)
    value["display"].append(3)
    assert cache.read()["data"] == {"display": [1]}, "Readers/builders cannot mutate a published snapshot"
    now[0] = 16
    assert cache.read()["stale"]

    def failing():
        raise RuntimeError("private-evidence-must-not-escape")

    cache.build = failing
    assert not cache.refresh_once()
    assert cache.read()["data"] == {"display": [1]}
    assert cache.read()["error"] == "refresh_failed"
    assert "private-evidence" not in json.dumps(cache.read())
    now[0] = MAX_AGE_SECONDS + 1
    assert cache.read()["data"] is None and cache.read()["state"] == "unavailable"
    disabled = ConsoleCache(failing, enabled=False)
    disabled.start()
    assert disabled.thread is None and not disabled.refresh_once()
    assert disabled.read() == {"state": "disabled", "data": None}


def test_size_limit_retains_last_good_generation():
    cache = ConsoleCache(lambda: {"value": "small"})
    assert cache.refresh_once()
    cache.build = lambda: {"value": "x" * MAX_BYTES}
    assert not cache.refresh_once()
    assert cache.read()["generation"] == 1
    assert cache.read()["data"] == {"value": "small"}
    assert cache.read()["stale"]


def test_concurrent_rebuilds_coalesce_and_mutation_during_build_stays_dirty():
    started, finish = threading.Event(), threading.Event()
    builds = []

    def build():
        builds.append(1)
        started.set()
        assert finish.wait(5)
        return {"display": "old"}

    cache = ConsoleCache(build)
    with ThreadPoolExecutor(max_workers=5) as pool:
        first = pool.submit(cache.refresh_once)
        assert started.wait(5)
        try:
            assert cache.read()["state"] == "warming"
            assert not any(pool.map(lambda _: cache.refresh_once(), range(10)))
            cache.invalidate()
        finally:
            finish.set()
        assert first.result()
    assert len(builds) == 1 and cache.read()["stale"]
    assert cache.refresh_once() and not cache.read()["stale"]


def test_worker_prepares_without_a_reader_and_stops():
    prepared = threading.Event()
    cache = ConsoleCache(lambda: prepared.set() or {"value": 1})
    cache.start()
    worker = cache.thread
    cache.start()
    assert cache.thread is worker
    try:
        assert prepared.wait(5)
    finally:
        cache.close()
    assert not worker.is_alive() and not cache.refresh_once()


def rebuilds(seconds, *plans, takes=0, fails=False):
    """When the worker rebuilds, with a clock of its own. Each plan is what happens, from when, until when and every how many seconds."""
    now, built = [0.0], []
    todo = sorted((at, action) for action, start, end, step in plans for at in range(start, end + 1, step))

    def happen(end, over=lambda: False):
        while todo and todo[0][0] <= end and not over():
            at, action = todo.pop(0)
            now[0] = max(now[0], at)
            getattr(cache, action)()
        if not over():
            now[0] = end

    def build():
        built.append(now[0])
        happen(now[0] + takes)
        if fails:
            raise RuntimeError
        return {}

    def wait(event, duration):
        happen(now[0] + duration, event.is_set)
        if now[0] >= seconds:
            cache.stop.set()
        return event.is_set()
    cache = ConsoleCache(build, clock=lambda: now[0])
    for event in (cache.stop, cache.wake):
        event.wait = lambda duration, event=event: wait(event, duration)
    cache._run()
    return [at for at in built if at < seconds]


@pytest.mark.parametrize("options", [{}, {"takes": 10}, {"fails": True}])
def test_without_a_reader_only_the_clock_starts_a_rebuild(options):
    assert rebuilds(600, ("invalidate", 1, 600, 5), **options) == list(range(0, 600, 45))


def test_a_reader_gets_every_change_and_after_a_pause_a_fresh_snapshot_at_once():
    """Somebody looks from 100 to 400 and once more at 520, and a server delivers every five seconds."""
    assert rebuilds(600, ("invalidate", 1, 600, 5), ("read", 100, 400, 15), ("read", 520, 520, 1)) == [
        0, 45, 90,                          # Nobody looks.
        100, 102, *range(106, 457, 5),      # The first look, then every delivery, but at least two seconds after the last rebuild.
        471, 516,                           # Nobody has looked for a minute.
        520, 522, *range(526, 577, 5), 591]


@pytest.mark.parametrize("options", [{}, {"fails": True}])
def test_a_reader_without_changes_gets_a_snapshot_every_fifteen_seconds(options):
    assert rebuilds(200, ("read", 0, 200, 10), **options) == [0, *range(2, 200, 15)]


def test_a_look_or_a_change_during_a_rebuild_starts_another_one():
    assert rebuilds(150, ("read", 50, 50, 1), takes=10)[:4] == [0, 45, 55, 70], "the first look came too late for the one that was running"
    assert rebuilds(60, ("read", 0, 50, 10), ("invalidate", 5, 5, 1), takes=10)[:3] == [0, 10, 25]


def test_until_a_slow_rebuild_ends_the_last_snapshot_is_better_than_none():
    now, seen = [0.0], []

    def slow():
        for now[0] in (120, 121, 300, 301):
            seen.append((cache.read()["state"], cache.read()["stale"]))
        return {"display": 2}

    def failing():
        now[0] = 1121
        seen.append(cache.read()["state"])
        raise RuntimeError
    cache = ConsoleCache(lambda: {"display": 1}, clock=lambda: now[0])
    assert cache.refresh_once()
    cache.build = slow
    assert cache.refresh_once()
    assert seen == [("ready", True)] * 3 + [("warming", True)]
    assert cache.read()["age_seconds"] == 301, "its age counts from the start of the rebuild"
    seen.clear()
    now[0] = 1000
    cache.build = lambda: {"display": 3}
    assert cache.refresh_once() and cache.read()["state"] == "ready"
    now[0] = 1121
    assert cache.read()["state"] == "warming", "nobody is making a new one"
    cache.build = failing
    assert not cache.refresh_once() and not cache.refresh_once()
    assert seen == ["ready", "unavailable"], "nor does one that only fails keep it"
    cache.build = lambda: {"display": 4}
    assert cache.refresh_once() and cache.read()["error"] is None and not cache.read()["stale"]


def test_a_first_look_wakes_the_worker_also_while_rebuilds_fail():
    assert rebuilds(130, ("read", 100, 130, 15), fails=True) == [0, 45, 90, 100, 115]


def test_bootstrap_requires_operator_and_reads_do_not_query_database(config, monkeypatch):
    monkeypatch.setattr(ConsoleCache, "start", lambda self: None)
    with TestClient(create_app(config.model_copy(update={"console_cache_enabled": True}))) as client:
        cache = client.app.state.console_cache
        path = "/api/console/bootstrap"
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer " + TOKEN_A}).status_code == 401
        assert cache.last_read is None, "a refused request is no reader"
        assert client.get(path, auth=("operator", PASSWORD)).status_code == 202
        assert cache.last_read is not None and cache.wake.is_set()
        assert send(client).status_code == 200
        assert cache.refresh_once()
        expected = cache.read()["data"]
        assert expected["summary"]["totals"]["events"] == 1
        assert len(expected["events"]["items"]) == 1
        assert expected["incidents"]["items"] == []
        assert not any(key in json.dumps(expected) for key in ("csrf_token", "token_sha256", "password_pbkdf2"))

        def unexpected(*args, **kwargs):
            raise AssertionError("HTTP read attempted database work")

        for method in ("paginate_events", "paginate_incidents", "list_sources", "triage_counts"):
            monkeypatch.setattr(client.app.state.store, method, unexpected)
        for _ in range(3):
            result = client.get(path, auth=("operator", PASSWORD))
            assert result.status_code == 200 and result.json()["data"] == expected
            assert result.headers["Cache-Control"] == "no-store"
        cache.build = unexpected
        cache.data = None
        cache.refresh_once()
        failure = client.get(path, auth=("operator", PASSWORD))
        assert failure.status_code == 503 and failure.json()["data"] is None
        assert "database work" not in failure.text


def test_ingest_and_disposition_invalidate_without_rebuilding_in_request(config, monkeypatch):
    monkeypatch.setattr(ConsoleCache, "start", lambda self: None)
    with TestClient(create_app(config.model_copy(update={"console_cache_enabled": True}))) as client:
        cache = client.app.state.console_cache
        assert cache.refresh_once()
        row = batch()["records"][0]
        payload = batch(records=[{**row, "event_id": str(i)} for i in range(10)])
        assert send(client, payload).status_code == 200
        assert cache.read()["stale"] and cache.read()["generation"] == 1
        assert cache.refresh_once()
        incident = cache.read()["data"]["incidents"]["items"][0]["incident_id"]
        auth = ("operator", PASSWORD)
        token = client.get("/api/controls", auth=auth).json()["csrf_token"]
        result = client.post("/api/incidents/triage", auth=auth,
                             headers={"X-RiskOps-CSRF": token},
                             json={"incident_ids": [incident], "state": "acknowledged"})
        assert result.status_code == 200
        assert cache.read()["stale"] and cache.read()["generation"] == 2
        assert cache.refresh_once()
        assert cache.read()["data"]["incidents"]["items"] == []
        assert cache.read()["data"]["summary"]["triage_counts"]["acknowledged"] == 1


def test_default_disabled_preserves_on_demand_api(config):
    with TestClient(create_app(config)) as client:
        auth = ("operator", PASSWORD)
        assert client.get("/api/console/bootstrap", auth=auth).json()["state"] == "disabled"
        assert client.get("/api/summary", auth=auth).status_code == 200
        assert client.get("/api/events?page=1", auth=auth).status_code == 200


def test_summary_reuses_cache_under_concurrency_and_never_falls_back_to_history_scans(config, monkeypatch):
    monkeypatch.setattr(ConsoleCache, "start", lambda self: None)
    with TestClient(create_app(config.model_copy(update={"console_cache_enabled": True}))) as client:
        auth = ("operator", PASSWORD)
        cache = client.app.state.console_cache
        now = [0.0]
        cache.clock = lambda: now[0]
        assert send(client).status_code == 200
        assert cache.refresh_once()
        summary = cache.read()["data"]["summary"]

        def unexpected(*args, **kwargs):
            raise AssertionError("summary reader scanned history")

        monkeypatch.setattr(client.app.state.store, "list_sources", unexpected)
        monkeypatch.setattr(client.app.state.store, "triage_counts", unexpected)
        assert client.get("/api/summary").status_code == 401
        assert client.get("/api/summary", headers={"Authorization": "Bearer " + TOKEN_A}).status_code == 401
        with ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(lambda _: client.get("/api/summary", auth=auth), range(12)))
        for response in replies:
            assert response.status_code == 200
            body = response.json()
            assert body.pop("cache")["stale"] is False
            assert body == summary
        # The compatibility dashboard also uses the prepared summary, while
        # its explicit event/incident pages still read their own snapshots.
        assert client.get("/api/dashboard", auth=auth).json()["summary"]["totals"] == summary["totals"]
        now[0] = 16
        stale = client.get("/api/summary", auth=auth).json()
        assert stale["cache"]["stale"] and stale["generated_at"] == summary["generated_at"]
        assert not cache.refresh_once()
        assert client.get("/api/summary", auth=auth).json()["cache"]["error"] == "refresh_failed"
        now[0] = MAX_AGE_SECONDS + 1
        expired = client.get("/api/summary", auth=auth)
        assert expired.status_code == 503 and int(expired.headers["Retry-After"]) > 0
        assert "summary reader" not in expired.text
        cache.failed = False
        cache.data = cache.built_at = None
        assert client.get("/api/summary", auth=auth).status_code == 503
        assert client.get("/api/dashboard", auth=auth).status_code == 503
        assert client.get("/api/console/bootstrap", auth=auth).status_code == 202
