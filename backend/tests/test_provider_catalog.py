"""Offline contract tests for all provider cards, presets and custom IDs."""
from decimal import Decimal

import pytest

from app.telemetry import provider_catalog as catalog


@pytest.fixture(autouse=True)
def reference_day(monkeypatch):
    monkeypatch.setattr(catalog, "_today", lambda: "2026-12-11")


@pytest.mark.parametrize("provider, size, field, endpoint, protocol", [
    ("glm", 31, "GLM_API_KEY", "https://open.bigmodel.cn/api/paas/v4/chat/completions", "openai-chat"),
    ("openai", 43, "OPENAI_API_KEY", "https://api.openai.com/v1/responses", "openai-responses"),
    ("claude", 20, "CLAUDE_API_KEY", "https://api.anthropic.com/v1/messages", "anthropic-messages"),
    ("deepseek", 2, "DEEPSEEK_API_KEY", "https://api.deepseek.com/chat/completions", "openai-chat"),
])
def test_picker_matches_transport_and_rate_cards(provider, size, field, endpoint, protocol):
    item = catalog.PROVIDERS[provider]
    assert item["status"] == "available" and endpoint.startswith(item["base_url"] + "/")
    rows = catalog.models(provider)
    assert len(rows) == len({row["model"] for row in rows}) == size
    assert item["default_model"] in {row["model"] for row in rows}
    for row in rows:
        p = catalog.profile(provider, row["model"])
        assert row["group"] and row["label"]
        assert catalog.discoverable(provider, row["model"])
        assert catalog.discovered_model(provider, row["model"]) == dict(
            row, label=row["model"], group="新发现的模型")
        assert p.api_format == protocol and p.key_name == field and p.endpoint == endpoint
        assert p.provider == provider and p.model == row["model"]
        assert p.prices.input == Decimal(str(row["input_usd"]))
        assert p.prices.output == Decimal(str(row["output_usd"]))
        assert 0 < p.reservation() <= 5_000_000
        assert type(row["estimated"]) is bool
    # Model ID punctuation must not change the destination or credential.
    custom = catalog.profile(provider, "team/alias:stable@3")
    assert custom.endpoint == endpoint and custom.key_name == field
    assert custom.prices.input == 30 and custom.prices.output == 180
    assert custom.reservation() == 3_440_640


@pytest.mark.parametrize("provider,model", [
    ("custom", "glm-5"), ("other", "model"), ([], "a"),
    ("openai", "claude-opus-5"), ("glm", "glm-z1-air"), ("glm", "glm-ocr"),
    ("deepseek", "deepseek-v4-flash"), ("deepseek", "DEEPSEEK-REASONER"),
    ("openai", "gpt-5"), ("openai", "gpt-5-nano-2025-08-07"),
    ("claude", "claude-sonnet-4-5"), ("claude", "claude-sonnet-4-5-20250929"),
    ("openai", "name\n"), ("claude", "sk-ant-demo"), ("glm", "https://example.invalid/model"),
    ("openai", "x" * 161), ("glm", []), ("deepseek", ""),
])
def test_malformed_or_unavailable_models_cannot_be_selected_by_custom_id(provider, model):
    with pytest.raises(ValueError):
        catalog.profile(provider, model)


def test_public_choices_cannot_modify_profiles_and_removed_ids_cannot_return(monkeypatch):
    rows = catalog.models("openai")
    rows[0]["model"] = "mutated"
    assert catalog.models("openai")[0]["model"] == "gpt-6-luna"
    assert set(catalog.PROVIDERS) == {"openai", "claude", "deepseek", "glm", "custom"}
    assert catalog.models("custom") == []
    assert any(r["model"] == "gpt-4o" for r in rows)
    monkeypatch.setattr(catalog, "_today", lambda: "2027-01-14")
    assert not any(r["model"].startswith("gpt-4o") for r in catalog.models("openai"))
    with pytest.raises(ValueError):
        catalog.profile("openai", "gpt-4o")


def test_estimate_flags_and_known_billing_modes():
    assert all(r["estimated"] for r in catalog.models("glm"))
    assert catalog.profile("glm", "glm-4.6v").prices.input == Decimal(".4")
    assert catalog.profile("deepseek", "deepseek-v4-pro").prices.input == Decimal("1.32")
    assert catalog.profile("claude", "claude-sonnet-5-5").prices.output == 10
    assert catalog.profile("openai", "gpt-5.4-mini-2026-03-17").prices.input == Decimal(".75")
    assert catalog.profile("openai", "gpt-5.4-mini-2030-01-01").prices.input == 30


@pytest.mark.parametrize("provider,model,prices", [
    ("openai", "gpt-6.3-astra", ("8", "40", ".4", "10")),
    ("openai", "gpt-6.2-astra", ("8", "40", ".4", "10")),
    ("openai", "gpt-6.2-sol", ("2", "10", ".1", "2.5")),
    ("glm", "glm-5.4", ("1.6", "5.6", "1.6", "1.6")),
])
def test_current_rate_cards_and_offline_choices(provider, model, prices):
    row = next(r for r in catalog.models(provider) if r["model"] == model)
    assert row["estimated"] == (provider == "glm")
    rates = catalog.profile(provider, model).prices
    assert (rates.input, rates.output, rates.cache_read, rates.cache_write) == tuple(map(Decimal, prices))


@pytest.mark.parametrize("provider,model", [
    ("openai", "gpt-7"), ("openai", "gpt-6.4-astra"), ("openai", "gpt-6.3-astra-2026-12-11"),
    ("glm", "glm-5.5-flashx"), ("glm", "glm-6v-turbo"), ("deepseek", "deepseek-v5-pro"),
    ("claude", "claude-sonnet-6"), ("claude", "claude-opus-5-6-20261211"),
])
def test_discovery_does_not_invent_prices_for_unrecognized_versions(provider, model):
    assert catalog.discoverable(provider, model)
    choice = catalog.discovered_model(provider, model)
    assert choice == dict(model=model, label=model, group="新发现的模型", input_usd=30, output_usd=180, estimated=True)
    card = catalog.profile(provider, model)
    assert card.prices.input == 30 and card.prices.output == 180
    assert card.endpoint.startswith(catalog.PROVIDERS[provider]["base_url"] + "/")


@pytest.mark.parametrize("provider,model", [
    ("openai", "gpt-7-2026-02-29"), ("claude", "claude-sonnet-6-20261301"), ("glm", "glm-6-000000"),
    ("openai", "gpt-5"), ("openai", "gpt-4.1-nano"), ("openai", "gpt-6.3-astra-voice"),
    ("openai", "ft:gpt-6.2-sol:private"), ("openai", "omni-moderation-latest"),
    ("openai", "gpt-image-2.6-flare"), ("openai", "gpt-6.3-astra-embeddings"),
    ("openai", "gpt-6-search-preview"), ("openai", "gpt-6-tts"), ("openai", "gpt-7-audio"),
    ("openai", "gpt-6.3-astra\n"), ("openai", "gpt-７"), ("openai", "gpt-6/../../"),
    ("openai", "gpt-7-" + "x" * 180), ("openai", "openai/gpt-7"), ("openai", "chat-latest:team"),
    ("openai", "gpt-6.3-astra?key=123"), ("openai", "GPT-6.3-ASTRA"),
    ("claude", "claude-sonnet-4-5"), ("claude", "claude-haiku-6-voice"),
    ("claude", "claude-sonnet-5-5-private"), ("claude", "gpt-6.3-astra"),
    ("deepseek", "deepseek-v4-flash"), ("deepseek", "deepseek-reasoner"), ("deepseek", "deepseek-v5-ocr"),
    ("glm", "glm-4v-flash"), ("glm", "glm-5-voice"), ("glm", "glm-5.4-image"),
    ("glm", "glm-4-assistant"), ("glm", "glm-5v-flash-search"), ("glm", "glm-ocr"),
    ("glm", "claude-sonnet-5-5"), ("custom", "gpt-6.2-sol"), ("any", "glm-5.4"),
    ("openai", {}), ([], "gpt-7"), ("glm", None),
])
def test_listing_rejects_mismatched_retired_or_unusable_models(provider, model):
    assert catalog.discoverable(provider, model) is False
    with pytest.raises(ValueError):
        catalog.discovered_model(provider, model)


def test_refreshed_list_cannot_resurrect_retired_snapshots_or_aliases(monkeypatch):
    for model in ["claude-opus-4-5", "claude-opus-4-5-20251101"]:
        monkeypatch.setattr(catalog, "_today", lambda: "2027-01-21")
        assert catalog.discoverable("claude", model)
        monkeypatch.setattr(catalog, "_today", lambda: "2027-01-22")
        assert not catalog.discoverable("claude", model)
        assert model not in {m["model"] for m in catalog.models("claude")}
        assert catalog.profile("claude", model, saved=True).model == model
        with pytest.raises(ValueError):
            catalog.profile("claude", model)


@pytest.mark.parametrize("ordered", [
    ["gpt-10", "gpt-6.10-sol", "gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna",
     "gpt-5.6", "gpt-5.4-mini", "gpt-4.1", "gpt-4o", "gpt-4o-2024-11-20", "gpt-4o-2024-08-06",
     "gpt-4o-mini", "chat-latest"],
    ["claude-opus-5-10", "claude-sonnet-5-5", "claude-fable-5-2", "claude-mythos-5-1", "claude-opus-5",
     "claude-opus-4-8", "claude-haiku-4-5", "claude-haiku-4-5-20251001", "claude-mythos-preview"],
    ["glm-5.4", "glm-5.3-flash", "glm-5v-turbo", "glm-4.7", "glm-4.6v", "glm-4.5-air",
     "glm-4.1v-thinking-flash", "glm-4-flash-250414", "glm-4v-plus-0111"],
    ["deepseek-v10-pro", "deepseek-v5.1", "deepseek-v4-pro", "deepseek-flash"],
])
def test_model_order_compares_version_components_and_keeps_snapshots_with_aliases(ordered):
    rows = [dict(model=name) for name in reversed(ordered)]
    assert [r["model"] for r in sorted(rows, key=catalog.model_order)] == ordered
