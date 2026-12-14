"""Synthetic provider envelopes and real request builders. No external calls."""
import json
import socket

import httpx
import pytest

from app.agents.triage_api import APIConfig, APIError, normalize
from app.telemetry import traffic_review
from test_joint_triage_transport_flow import calls, client as joint_client, make_world, payload
from test_traffic_review import aliases, proposal, sample
from test_triage_api import CASE, VERDICT, client

PROVIDERS = {
    "openai": ("openai-responses", "https://api.openai.com/v1/responses"),
    "claude": ("anthropic-messages", "https://api.anthropic.com/v1/messages"),
    "deepseek": ("openai-chat", "https://api.deepseek.com/chat/completions"),
    "glm": ("openai-chat", "https://open.bigmodel.cn/api/paas/v4/chat/completions"),
}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("synthetic transport required")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)


def profile(provider):
    api_format, endpoint = PROVIDERS[provider]
    return APIConfig(provider=provider, api_format=api_format, endpoint=endpoint,
                     key_name=provider.upper() + "_API_KEY", model=provider + "-test@1",
                     prices=dict(as_of="2026-10-01", input="1", output="3", cache_read="0.5", cache_write="2"))


def response(config, text):
    if config.provider == "claude":
        return {"id": "synthetic", "model": config.model, "role": "assistant", "type": "message",
                "stop_reason": "end_turn",
                "content": [{"type": "thinking", "thinking": "not advice"}, {"type": "text", "text": text}],
                "usage": {"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 500,
                          "cache_creation_input_tokens": 50, "service_tier": "standard"}}
    return payload(config, text)


def check_request(request, config, key):
    assert request.method == "POST" and str(request.url) == config.endpoint
    parsed = json.loads(request.content)
    assert key not in request.content.decode() and "tools" not in parsed
    assert parsed["model"] == config.model
    if config.provider == "claude":
        assert "authorization" not in request.headers
        assert request.headers["x-api-key"] == key
        assert request.headers["anthropic-version"] == "2026-10-21"
        assert set(parsed) == {"model", "messages", "system", "max_tokens", "service_tier"}
        assert parsed["service_tier"] == "standard_only"
        assert [m["role"] for m in parsed["messages"]] == ["user"]
        system = parsed["system"]
    else:
        assert request.headers["authorization"] == "Bearer " + key
        assert "x-api-key" not in request.headers and "anthropic-version" not in request.headers
        if config.provider == "openai":
            assert parsed["text"]["format"]["strict"] and parsed["store"] is False
            system = parsed["input"][0]["content"]
        else:
            assert parsed["response_format"] == {"type": "json_object"}
            assert [m["role"] for m in parsed["messages"]] == ["system", "user"]
            system = parsed["messages"][0]["content"]
    assert '"required"' in system and '"verdict"' in system


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("traffic", [False, True])
def test_provider_bound_direct_requests_and_cache_charges(tmp_path, provider, traffic):
    cfg = profile(provider)
    case = traffic_review.build_summary(sample(("sensor", "TCP", 50)), aliases) if traffic else CASE
    result = proposal(case) if traffic else json.dumps(VERDICT)
    api, sent = client(tmp_path, cfg, lambda req: httpx.Response(200, json=response(cfg, result)))
    call = api.triage(case)
    assert call.verdict == "escalate" and call.metadata["validation"] == "valid"
    assert call.stop_reason == {"openai": "completed", "claude": "end_turn"}.get(provider, "stop")
    assert call.usd == (0.000510 if provider == "claude" else 0.000160)
    assert call.input_tokens == 100 and call.output_tokens == 20
    assert api.triage(case).verdict == "escalate" and len(sent) == 1
    check_request(sent[0], cfg, "test-key-do-not-persist")


@pytest.mark.parametrize("provider", PROVIDERS)
def test_provider_bound_joint_requests_and_checked_receipts(tmp_path, provider):
    cfg = profile(provider)
    world = make_world(tmp_path, config=cfg)
    result = response(cfg, world.scenario["fake_response"])
    api, sent = joint_client(world, lambda req: httpx.Response(200, json=result))
    first = api.triage(world.case)
    assert first["verdict"] == world.scenario["expected_accepted"]
    assert first["metadata"]["evidence_validation"]["status"] == "valid"
    assert api.triage(world.case)["metadata"]["recovered"]
    assert len(sent) == 1
    check_request(sent[0], cfg, "synthetic-key")
    receipt, = calls(world.owner)
    assert receipt["charged"] == (510 if provider == "claude" else 160)
    assert "synthetic-key" not in receipt["record"]


@pytest.mark.parametrize("stop", ["refusal", "max_tokens", "stop_sequence", "pause_turn", "tool_use"])
def test_nonfinal_anthropic_output_is_billed_but_never_used(tmp_path, stop):
    cfg = profile("claude")
    value = dict(response(cfg, json.dumps(VERDICT)), stop_reason=stop)
    api, _ = client(tmp_path, cfg, lambda req: httpx.Response(200, json=value))
    call = api.triage(CASE)
    assert call.stop_reason == stop and call.verdict == "abstain" and call.usd == 0.000510


@pytest.mark.parametrize("updates", [{"role": "user"}, {"type": "error"}, {"stop_reason": "refusal"},
                                      {"stop_reason": "max_tokens"}])
def test_invalid_joint_message_retains_charge_and_requires_review(tmp_path, updates):
    cfg = profile("claude")
    world = make_world(tmp_path, config=cfg)
    value = response(cfg, world.scenario["fake_response"]) | updates
    api, sent = joint_client(world, lambda req: httpx.Response(200, json=value))
    assert api.triage(world.case)["verdict"] == "abstain"
    assert api.triage(world.case)["verdict"] == "abstain" and len(sent) == 1
    receipt, = calls(world.owner)
    assert receipt["charged"] == 510


@pytest.mark.parametrize("extra", [{"type": "tool_use"}, {"type": "text", "text": "{}"},
                                    {"type": "refusal"}, None])
def test_ambiguous_anthropic_message_falls_back_to_review(extra):
    cfg = profile("claude")
    value = response(cfg, json.dumps(VERDICT))
    value["content"].append(extra)
    assert normalize(cfg, value)[2] == ""


@pytest.mark.parametrize("updates", [{"input_tokens": True}, {"cache_creation_input_tokens": -99},
                                      {"cache_read_input_tokens": 0.25}, {"service_tier": "priority"}])
def test_ambiguous_anthropic_usage_does_not_settle(updates):
    cfg = profile("claude")
    value = response(cfg, json.dumps(VERDICT))
    value["usage"].update(updates)
    with pytest.raises(APIError):
        normalize(cfg, value)


@pytest.mark.parametrize("extra", [{"function_call": {"name": "unused"}}, {"tool_calls": [{}]},
                                    {"refusal": "unavailable"}, {"role": "tool"}])
def test_unexpected_chat_actions_cannot_contribute_verdict(extra):
    cfg = profile("glm")
    value = response(cfg, json.dumps(VERDICT))
    value["choices"][0]["message"].update(extra)
    assert normalize(cfg, value)[2] == ""
