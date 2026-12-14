"""Check billing separately from reading advice using in-memory responses."""

from decimal import Decimal, localcontext
import json

import httpx
import pytest
from pydantic import ValidationError

from app.agents.triage_api import APIConfig, _billing
from app.telemetry.ai_triage import Settings, _ceiling
from test_ai_shared_budget import rows
from test_manual_ai_triage import enqueue, world as world
from test_r2_weekly_services import PROFILE, worker
from weekly_fixture import simulated_week


def test_precision_never_increases_the_cap_or_shrinks_the_maximum_request():
    base = APIConfig.load(PROFILE).model_dump()
    base["prices"].update(input="1.000000000000000000000000000001", output="1", cache_read=0, cache_write=0)
    config = APIConfig.model_validate(base)
    with localcontext() as context:
        context.prec = 8
        assert _ceiling(Decimal("0.00004299999999999999999999999999999")) == 42
        with pytest.raises(ValueError):
            _ceiling(Decimal("0.00000099999999999999999999999999999"))
        assert config.reservation() == config.max_input_tokens + config.max_output_tokens + 1
        data = dict(model=config.model, usage=dict(input_tokens=100, output_tokens=50))
        assert _billing(config, data)[2] == 151


@pytest.mark.parametrize("version", [True, False, "1", 1.0])
def test_api_approval_requires_an_explicit_integer_version(tmp_path, version):
    with pytest.raises(ValidationError, match="invalid_summary_version"):
        Settings(mode="api", database_path=tmp_path / "owner", profile_path=PROFILE,
                 keys_file=tmp_path / "fixture", approved_summary_version=version, allow_external=True,
                 total_budget_usd=1, daily_budget_usd=1, weekly=simulated_week())


def test_readable_usage_is_settled_even_when_the_proposal_envelope_is_broken(world):
    requests = []

    def send(request):
        requests.append(1)
        return httpx.Response(200, json=dict(
            model=json.loads(request.content)["model"], status="completed", output=[None],
            usage=dict(input_tokens=100, output_tokens=20)))

    service = worker(world, simulated_week(), transport=httpx.MockTransport(send))
    job = enqueue(world, service)
    assert service.run_once() and not service.run_once()
    saved = service.job(job["id"])
    assert saved["state"] == "review" and saved["result"]["verdict"] == "abstain"
    assert saved["result"]["stop_reason"] == "invalid_response"
    week = service.jobs.budget()["weekly"]
    assert week["charged"] == 20 and week["reserved"] == week["all_unsettled"] == 0
    assert requests == [1]


@pytest.mark.parametrize("failure", ["duplicate", "nonfinite", "tier", "usage", "conflicting_total", "timeout"])
def test_untrusted_or_unreceived_usage_is_held_across_restart_and_repeated_enqueue(world, failure):
    requests = []

    def send(request):
        requests.append(1)
        if failure == "timeout":
            raise httpx.ReadTimeout("synthetic", request=request)
        data = dict(model=json.loads(request.content)["model"], status="completed", output=[],
                    usage=dict(input_tokens=100, output_tokens=20))
        if failure == "tier":
            data["service_tier"] = "unpriced"
        elif failure == "usage":
            data["usage"]["input_tokens"] = True
        elif failure == "conflicting_total":
            data["usage"]["total_tokens"] = 119
        text = json.dumps(data, separators=(",", ":"))
        if failure == "duplicate":
            text = text.replace('"input_tokens":100', '"input_tokens":100,"input_tokens":0')
        elif failure == "nonfinite":
            text = text[:-1] + ',"untrusted":1e999}'
        return httpx.Response(200, text=text)

    transport = httpx.MockTransport(send)
    service = worker(world, simulated_week(), transport=transport)
    task = enqueue(world, service)
    assert service.run_once() and service.job(task["id"])["state"] == "uncertain"
    restored = worker(world, simulated_week(), transport=transport)
    assert enqueue(world, restored)["id"] == task["id"]
    assert not restored.run_once()
    expected = restored.profile.reservation()
    week = restored.jobs.budget()["weekly"]
    assert week["uncertain"] == week["all_unsettled"] == 1
    assert week["charged"] == 0 and week["reserved"] == week["all_reserved"] == expected
    assert week["left"] == week["limit"] - expected
    assert len(rows(restored.jobs, "ai_attempts")) == len(rows(restored.jobs, "ai_calls")) == 1
    assert requests == [1]


@pytest.mark.parametrize("data", [
    dict(prompt_cache_hit_tokens=15, prompt_tokens_details=dict(cached_tokens=10)),
    dict(prompt_cache_hit_tokens=15, prompt_cache_miss_tokens=86),
    dict(service_tier="priority"), dict(total_tokens=119),
])
def test_chat_ambiguous_usage_retains_the_entire_reservation(tmp_path, data):
    from app.agents.triage_api import APIError
    from test_triage_api import CASE, client, profile, response

    cfg = profile("deepseek-flash")
    payload = response(cfg, usage=dict(prompt_tokens=100, completion_tokens=20, **data))
    adapter, requests = client(tmp_path, cfg, lambda _: httpx.Response(200, json=payload))
    with pytest.raises(APIError):
        adapter.triage(CASE)
    assert len(requests) == 1
    balance = adapter.ledger.summary()
    assert balance["unresolved_calls"] == 1 and balance["reserved_usd"] == cfg.reservation() / 1e6
