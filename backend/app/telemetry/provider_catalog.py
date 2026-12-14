"""Server-owned provider endpoints, model picker data and budget rates.

Built-in choices are also used offline. Refreshed catalogs can provide model
IDs only, never endpoints, key names, trusted prices or retirement overrides.
"""
from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import re

from ..agents.triage_api import APIConfig


def _provider(name, label, base_url="", default_model=""):
    return dict(id=name, label=label, status="available" if base_url else "planned",
                base_url=base_url, default_model=default_model)


PROVIDERS = {item["id"]: item for item in (
    _provider("glm", "GLM", "https://open.bigmodel.cn/api/paas/v4", "glm-4.6v"),
    _provider("deepseek", "DeepSeek", "https://api.deepseek.com", "deepseek-flash"),
    _provider("openai", "OpenAI（ChatGPT API）", "https://api.openai.com/v1", "gpt-6-luna"),
    _provider("claude", "Claude", "https://api.anthropic.com/v1", "claude-sonnet-5-5"),
    _provider("custom", "其他兼容 API"),
)}

_TRANSPORT = {
    "openai": ("openai-responses", "/responses", "OPENAI_API_KEY"),
    "glm": ("openai-chat", "/chat/completions", "GLM_API_KEY"),
    "deepseek": ("openai-chat", "/chat/completions", "DEEPSEEK_API_KEY"),
    "claude": ("anthropic-messages", "/messages", "CLAUDE_API_KEY"),
}

# Public ID, menu label, group and optional retirement day (UTC).
# https://developers.openai.com/api/docs/deprecations
# https://platform.claude.com/docs/en/about-claude/model-deprecations
_PRESETS = {
    "openai": (
        ("gpt-6-luna", "GPT-6 Luna", "图片与文本", ""),
        ("gpt-6.3-astra", "GPT-6.3 Astra", "图片与文本", ""),
        ("gpt-6.2-sol", "GPT-6.2 Sol", "图片与文本", ""),
        ("gpt-6.2-astra", "GPT-6.2 Astra", "图片与文本", ""),
        ("gpt-6-sol", "GPT-6 Sol", "图片与文本", ""),
        ("gpt-6-astra", "GPT-6 Astra", "图片与文本", ""),
        ("gpt-6.1-sol", "GPT-6.1 Sol", "图片与文本", ""),
        ("gpt-6.1-terra", "GPT-6.1 Terra", "图片与文本", ""),
        ("gpt-5.6", "GPT-5.6", "图片与文本", ""),
        ("gpt-5.6-sol", "GPT-5.6 Sol", "图片与文本", ""),
        ("gpt-5.6-terra", "GPT-5.6 Terra", "图片与文本", ""),
        ("gpt-5.6-luna", "GPT-5.6 Luna", "图片与文本", ""),
        ("gpt-5.5", "GPT-5.5", "旧版 · 图片与文本", ""),
        ("gpt-5.5-2026-04-23", "GPT-5.5 · 2026-04-23", "旧版 · 图片与文本", ""),
        ("gpt-5.5-pro", "GPT-5.5 Pro", "旧版 · 图片与文本", ""),
        ("gpt-5.5-pro-2026-04-23", "GPT-5.5 Pro · 2026-04-23", "旧版 · 图片与文本", ""),
        ("gpt-5.4", "GPT-5.4", "旧版 · 图片与文本", ""),
        ("gpt-5.4-2026-03-05", "GPT-5.4 · 2026-03-05", "旧版 · 图片与文本", ""),
        ("gpt-5.4-pro", "GPT-5.4 Pro", "旧版 · 图片与文本", ""),
        ("gpt-5.4-pro-2026-03-05", "GPT-5.4 Pro · 2026-03-05", "旧版 · 图片与文本", ""),
        ("gpt-5.4-mini", "GPT-5.4 mini", "旧版 · 图片与文本", ""),
        ("gpt-5.4-mini-2026-03-17", "GPT-5.4 mini · 2026-03-17", "旧版 · 图片与文本", ""),
        ("gpt-5.4-nano", "GPT-5.4 nano", "旧版 · 图片与文本", "2027-04-01"),
        ("gpt-5.4-nano-2026-03-17", "GPT-5.4 nano · 2026-03-17", "旧版 · 图片与文本", "2027-04-01"),
        ("gpt-5.2", "GPT-5.2", "旧版 · 图片与文本", ""),
        ("gpt-5.2-2025-12-11", "GPT-5.2 · 2025-12-11", "旧版 · 图片与文本", ""),
        ("gpt-5.2-pro", "GPT-5.2 Pro", "旧版 · 图片与文本", ""),
        ("gpt-5.2-pro-2025-12-11", "GPT-5.2 Pro · 2025-12-11", "旧版 · 图片与文本", ""),
        ("gpt-5.1", "GPT-5.1", "旧版 · 图片与文本", "2027-04-01"),
        ("gpt-5.1-2025-11-13", "GPT-5.1 · 2025-11-13", "旧版 · 图片与文本", "2027-04-01"),
        ("gpt-5", "GPT-5", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-5-2025-08-07", "GPT-5 · 2025-08-07", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-5-mini", "GPT-5 mini", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-5-mini-2025-08-07", "GPT-5 mini · 2025-08-07", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-5-nano", "GPT-5 nano", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-5-nano-2025-08-07", "GPT-5 nano · 2025-08-07", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-5-pro", "GPT-5 pro", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-5-pro-2025-10-06", "GPT-5 pro · 2025-10-06", "旧版 · 图片与文本", "2026-12-11"),
        ("o3", "o3", "旧版 · 图片与文本", "2026-12-11"),
        ("o3-2025-04-16", "o3 · 2025-04-16", "旧版 · 图片与文本", "2026-12-11"),
        ("o3-pro", "o3-pro", "旧版 · 图片与文本", "2026-12-11"),
        ("o3-pro-2025-06-10", "o3-pro · 2025-06-10", "旧版 · 图片与文本", "2026-12-11"),
        ("gpt-4.1", "GPT-4.1", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4.1-2025-04-14", "GPT-4.1 · 2025-04-14", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4.1-mini", "GPT-4.1 mini", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4.1-mini-2025-04-14", "GPT-4.1 mini · 2025-04-14", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4o", "GPT-4o", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4o-2024-11-20", "GPT-4o · 2024-11-20", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4o-2024-08-06", "GPT-4o · 2024-08-06", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4o-mini", "GPT-4o mini", "旧版 · 图片与文本", "2027-01-14"),
        ("gpt-4o-mini-2024-07-18", "GPT-4o mini · 2024-07-18", "旧版 · 图片与文本", "2027-01-14"),
        ("chat-latest", "Chat Latest", "旧版 · 图片与文本", ""),
        ("gpt-5.3-codex", "GPT-5.3-Codex", "旧版 · 图片与文本", "2027-04-01"),
        ("gpt-6-cyber", "GPT-6 Cyber（需专门权限）", "需额外权限", ""),
        ("gpt-5.6-cyber", "GPT-5.6 Cyber（需专门权限）", "需额外权限", ""),
    ),
    "glm": (
        ("glm-5.4", "GLM-5.4", "图片与文本", ""),
        ("glm-5.3", "GLM-5.3", "仅文本", ""),
        ("glm-5.2", "GLM-5.2", "仅文本", ""),
        ("glm-5.1", "GLM-5.1", "仅文本", ""),
        ("glm-5", "GLM-5", "仅文本", ""),
        ("glm-5-turbo", "GLM-5-Turbo", "仅文本", ""),
        ("glm-4.7", "GLM-4.7", "旧版 · 仅文本", ""),
        ("glm-4.7-flash", "GLM-4.7-Flash", "旧版 · 仅文本", ""),
        ("glm-4.7-flashx", "GLM-4.7-FlashX", "旧版 · 仅文本", ""),
        ("glm-4.6", "GLM-4.6", "旧版 · 仅文本", ""),
        ("glm-4.5-air", "GLM-4.5-Air", "旧版 · 仅文本", ""),
        ("glm-4.5-airx", "GLM-4.5-AirX", "旧版 · 仅文本", ""),
        ("glm-4-flash-250414", "GLM-4-Flash-250414", "旧版 · 仅文本", ""),
        ("glm-4-flashx-250414", "GLM-4-FlashX-250414", "旧版 · 仅文本", ""),
        ("glm-4-plus", "GLM-4-Plus", "旧版 · 仅文本", ""),
        ("glm-4-air-250414", "GLM-4-Air-250414", "旧版 · 仅文本", ""),
        ("glm-4-airx", "GLM-4-AirX", "旧版 · 仅文本", ""),
        ("glm-4-long", "GLM-4-Long", "旧版 · 仅文本", ""),
        ("glm-4.5", "GLM-4.5", "旧版 · 仅文本", ""),
        ("glm-4.5-x", "GLM-4.5-X", "旧版 · 仅文本", ""),
        ("glm-5.3-flash", "GLM-5.3-Flash", "图片与文本", ""),
        ("glm-5.3-flashx", "GLM-5.3-FlashX", "图片与文本", ""),
        ("glm-5.3-flashx-legal", "GLM-5.3-FlashX-Legal", "图片与文本", ""),
        ("glm-5v-turbo", "GLM-5V-Turbo", "图片与文本", ""),
        ("glm-4.6v", "GLM-4.6V", "旧版 · 图片与文本", ""),
        ("glm-4.6v-flashx", "GLM-4.6V-FlashX", "旧版 · 图片与文本", ""),
        ("glm-4.6v-flash", "GLM-4.6V-Flash", "旧版 · 图片与文本", ""),
        ("glm-4.5v", "GLM-4.5V", "旧版 · 图片与文本", ""),
        ("glm-4.1v-thinking-flashx", "GLM-4.1V-Thinking-FlashX", "旧版 · 图片与文本", ""),
        ("glm-4.1v-thinking-flash", "GLM-4.1V-Thinking-Flash", "旧版 · 图片与文本", ""),
        ("glm-4v-plus-0111", "GLM-4V-Plus-0111", "旧版 · 图片与文本", ""),
    ),
    "deepseek": (
        ("deepseek-flash", "DeepSeek Flash", "图片与文本", ""),
        ("deepseek-v4-pro", "DeepSeek V4 Pro", "仅文本", ""),
    ),
    "claude": (
        ("claude-fable-5-2", "Claude Fable 5.2", "图片与文本", ""),
        ("claude-opus-5-5", "Claude Opus 5.5", "图片与文本", ""),
        ("claude-sonnet-5-5", "Claude Sonnet 5.5", "图片与文本", ""),
        ("claude-haiku-5-5", "Claude Haiku 5.5", "图片与文本", ""),
        ("claude-fable-5-1", "Claude Fable 5.1", "旧版 · 图片与文本", ""),
        ("claude-fable-5", "Claude Fable 5", "旧版 · 图片与文本", ""),
        ("claude-opus-5", "Claude Opus 5", "旧版 · 图片与文本", ""),
        ("claude-opus-4-8", "Claude Opus 4.8", "旧版 · 图片与文本", ""),
        ("claude-opus-4-7", "Claude Opus 4.7", "旧版 · 图片与文本", ""),
        ("claude-opus-4-6", "Claude Opus 4.6", "旧版 · 图片与文本", ""),
        ("claude-sonnet-5", "Claude Sonnet 5", "旧版 · 图片与文本", ""),
        ("claude-sonnet-4-6", "Claude Sonnet 4.6", "旧版 · 图片与文本", ""),
        ("claude-mythos-5-2", "Claude Mythos 5.2", "需额外权限", ""),
        ("claude-mythos-5-1", "Claude Mythos 5.1", "需额外权限", ""),
        ("claude-mythos-5", "Claude Mythos 5", "需额外权限", ""),
        ("claude-opus-4-5-20251101", "Claude Opus 4.5（固定快照）", "旧版 · 图片与文本", "2027-01-22"),
        ("claude-opus-4-5", "Claude Opus 4.5（别名）", "旧版 · 图片与文本", "2027-01-22"),
        ("claude-sonnet-4-5-20250929", "Claude Sonnet 4.5（固定快照）", "旧版 · 图片与文本", "2026-11-30"),
        ("claude-sonnet-4-5", "Claude Sonnet 4.5（别名）", "旧版 · 图片与文本", "2026-11-30"),
        ("claude-haiku-4-5-20251001", "Claude Haiku 4.5（固定快照）", "旧版 · 图片与文本", ""),
        ("claude-haiku-4-5", "Claude Haiku 4.5（别名）", "旧版 · 图片与文本", ""),
        ("claude-mythos-preview", "Claude Mythos Preview", "需额外权限", ""),
    ),
}

# Block retired, redirected and unsupported IDs even when typed manually.
_BLOCKED = {
    "openai": frozenset("""
        gpt-3.5-turbo-0125 gpt-3.5-turbo gpt-3.5-turbo-completions gpt-4-0613 gpt-4
        gpt-4-0613-completions gpt-4-completions gpt-4-1106-preview gpt-4-turbo gpt-4-turbo-2024-04-09
        gpt-4-turbo-completions gpt-4.1-nano gpt-4.1-nano-2025-04-14 gpt-4o-2024-05-13 o1-2024-12-17
        o1 o1-pro-2025-03-19 o1-pro o3-mini-2025-01-31 o3-mini o4-mini-2025-04-16 o4-mini
        gpt-5.4-cyber gpt-3.5-turbo-instruct gpt-3.5-turbo-1106 gpt-5.2-chat-latest
        gpt-5.3-chat-latest gpt-4o-mini-search-preview-2025-03-11 gpt-4o-search-preview-2025-03-11
        gpt-5-chat-latest gpt-5-codex gpt-5.1-chat-latest gpt-5.1-codex gpt-5.1-codex-max
        gpt-5.1-codex-mini o3-deep-research-2025-06-26 o3-deep-research
        o4-mini-deep-research-2025-06-26 o4-mini-deep-research gpt-5.2-codex gpt-4-0314
        gpt-4-0125-preview gpt-4-turbo-preview gpt-4-turbo-preview-completions chatgpt-4o-latest
        codex-mini-latest o1-mini o1-preview gpt-4.5-preview gpt-4-32k gpt-4-32k-0613 gpt-4-32k-0314
        gpt-4-vision-preview gpt-4-1106-vision-preview gpt-3.5-turbo-0613 gpt-3.5-turbo-16k-0613
        gpt-3.5-turbo-0301
    """.split()),
    "glm": frozenset("""
        glm-z1-air glm-z1-airx glm-z1-flashx glm-z1-flash autoglm-phone glm-ocr codegeex-4 glm-image
        cogview-4 glm-tts glm-4-voice glm-4v-flash glm-4.5-flash
    """.split()),
    "deepseek": frozenset("""
        deepseek-chat deepseek-reasoner deepseek-v4-flash deepseek-v4-flash-vision-exp
    """.split()),
    "claude": frozenset("""
        claude-opus-4-1-20250805 claude-opus-4-20250514 claude-sonnet-4-20250514
        claude-3-7-sonnet-20250219 claude-3-5-haiku-20241022 claude-3-haiku-20240307
        claude-3-5-sonnet-20240620 claude-3-5-sonnet-20241022 claude-3-opus-20240229
    """.split()),
}

# USD per million text tokens, checked 2026-12-11. For models without separate
# cache rates, reserve standard input prices. Dated snapshots share base rates.
# https://developers.openai.com/api/docs/pricing and the individual model pages.
# https://platform.claude.com/docs/en/about-claude/pricing (5 minute writes).
# https://api-docs.deepseek.com/quick_start/pricing (peak rates).
# Entries: input, output, optional cache read and cache write.
_USD = {
    "gpt-6.3-astra": (8, 40, .40, 10), "gpt-6.2-astra": (8, 40, .40, 10),
    "gpt-6.2-sol": (2, 10, .10, 2.5),
    "gpt-6-luna": (.10, .50, .01, .125), "gpt-6-sol": (2, 10, .20, 2.5),
    "gpt-6-astra": (10, 50, 1, 12.5), "gpt-6.1-sol": (2, 10, .10, 2.5),
    "gpt-6.1-terra": (1, 5, .05, 1.25), "gpt-5.6": (5, 30, .50, 6.25),
    "gpt-5.6-sol": (5, 30, .50, 6.25), "gpt-5.6-terra": (2, 12, .20),
    "gpt-5.6-luna": (.20, 1.20, .02), "gpt-5.5": (5, 30, .50),
    "gpt-5.5-pro": (30, 180), "gpt-5.4": (2.50, 15, .25),
    "gpt-5.4-pro": (30, 180), "gpt-5.4-mini": (.75, 4.50, .075),
    "gpt-5.4-nano": (.20, 1.25, .02), "gpt-5.2": (1.75, 14, .175),
    "gpt-5.2-pro": (21, 168), "gpt-5.1": (1.25, 10, .125),
    "gpt-4.1": (2, 8, .50), "gpt-4.1-mini": (.40, 1.60, .10),
    "gpt-4o": (2.50, 10, 1.25), "gpt-4o-mini": (.15, .60, .075),
    "chat-latest": (5, 30, .50), "gpt-5.3-codex": (1.75, 14, .175),
    "gpt-6-cyber": (20, 100, 2, 25), "gpt-5.6-cyber": (12.50, 75, 1.25),
    "deepseek-flash": (.30, 1.20, .006), "deepseek-v4-pro": (1.32, 3.96, .044),
    "claude-fable-5-2": (8, 40, .20, 10), "claude-opus-5-5": (4, 20, .20, 5),
    "claude-sonnet-5-5": (2, 10, .10, 2.5), "claude-haiku-5-5": (.10, .50, .01, .125),
    "claude-fable-5-1": (10, 50, .25, 12.5), "claude-fable-5": (10, 50, 1, 12.5),
    "claude-opus-5": (5, 25, .50, 6.25), "claude-opus-4-8": (5, 25, .50, 6.25),
    "claude-opus-4-7": (5, 25, .50, 6.25), "claude-opus-4-6": (5, 25, .50, 6.25),
    "claude-opus-4-5": (5, 25, .50, 6.25), "claude-sonnet-5": (2, 10, .20, 2.5),
    "claude-sonnet-4-6": (3, 15, .30, 3.75), "claude-mythos-5-2": (8, 40, .20, 10),
    "claude-mythos-5-1": (10, 50, .25, 12.5), "claude-mythos-5": (10, 50, 1, 12.5),
    "claude-haiku-4-5": (1, 5, .10, 1.25),
}

# https://docs.bigmodel.cn/cn/guide/start/pricing.md
# Conservative USD estimates use the higher CNY tier divided by five, with
# cache hits charged as input. Promotional free tiers use a small nonzero
# accounting reserve. For unlisted legacy GLM rates use the fallback below.
_CNY = {
    "glm-5.4": (8, 28), "glm-5.3": (8, 28), "glm-5.2": (8, 28), "glm-5.1": (8, 28), "glm-5": (6, 22),
    "glm-5-turbo": (7, 26), "glm-5.3-flash": (.8, 2.8), "glm-5.3-flashx": (2, 7),
    "glm-5.3-flashx-legal": (2, 7), "glm-5v-turbo": (7, 26), "glm-4.7": (4, 16),
    "glm-4.5-air": (1.2, 8), "glm-4.7-flashx": (.5, 3), "glm-4-plus": (5, 5),
    "glm-4-air-250414": (.5, .5), "glm-4-airx": (10, 10), "glm-4-long": (1, 1),
    "glm-4-flashx-250414": (.1, .1), "glm-4.6v": (2, 6), "glm-4.6v-flashx": (.3, 3),
    "glm-4.5v": (4, 12), "glm-4v-plus-0111": (4, 4), "glm-4.1v-thinking-flashx": (2, 2),
    "glm-4.7-flash": (.1, .1), "glm-4-flash-250414": (.1, .1),
    "glm-4.6v-flash": (.1, .1), "glm-4.1v-thinking-flash": (.1, .1),
}
_OUTPUT_LIMIT = {"glm-4-plus": 4095, "glm-4-airx": 4095, "glm-4-long": 4096}
_OWNER = {name: provider for provider, rows in _PRESETS.items() for name, *_ in rows}
_SHUTDOWN = {name: day for rows in _PRESETS.values() for name, _, _, day in rows if day}


def _today():
    return datetime.now(timezone.utc).date().isoformat()


def _rates(provider, model):
    # Custom IDs must never inherit lower published prices via a suffix.
    if _OWNER.get(model) == provider:
        base = re.sub(r"-(?:\d{8}|\d{4}-\d{2}-\d{2})$", "", model)
        if base in _USD:
            return _USD[base], False
        if model in _CNY:
            return tuple(Decimal(str(x)) / 5 for x in _CNY[model]), True
    return (30, 180), True


def _choice(provider, model, label, group):
    rates, estimated = _rates(provider, model)
    return dict(model=model, label=label, group=group, input_usd=float(rates[0]),
                output_usd=float(rates[1]), estimated=estimated)


def model_order(choice):
    """Newest version first, keeping snapshots next to the corresponding alias."""
    model = choice["model"].lower()
    # OpenAI uses ISO dates, Claude YYYYMMDD and GLM YYMMDD or MMDD.
    snapshot = re.search(r"-(20\d\d-\d\d-\d\d|20\d{6}|\d{6}|\d{4})$", model)
    stem = model[:snapshot.start()] if snapshot else model
    day = int(snapshot[1].replace("-", "")) if snapshot else 0
    # Claude encodes e.g. 5.5 as 5-5. Compare components as integers so
    # 6.10 precedes 6.3, and keep unnumbered aliases after all versions.
    version = re.search(r"(\d+)(?:[.-](\d+))?(?:[.-](\d+))?", stem)
    major, minor, patch = map(int, version.groups("0")) if version else (-1, 0, 0)
    return -major, -minor, -patch, stem, bool(snapshot), -day, choice["model"]


def models(provider):
    if not isinstance(provider, str) or provider not in PROVIDERS:
        raise ValueError("unknown_provider")
    result = []
    today = _today()
    for model, label, group, shutdown in _PRESETS.get(provider, ()):
        if shutdown and shutdown <= today:
            continue
        result.append(_choice(provider, model, label, group))
    return result


def retired(model):
    return _SHUTDOWN.get(model.lower(), "9999-12-31") <= _today()


# Only recognize public text model families. An account can list private
# fine-tunes and models for unrelated modalities. Unknown names remain usable
# through the separate, explicit custom ID field, never through discovery.
_FAMILIES = {
    "openai": re.compile(
        r"gpt-(?:5\.[6-9]|(?:[6-9]|[1-9][0-9])(?:\.[0-9]{1,2})?)"
        r"(?:-(?:astra|sol|terra|luna|mini|nano|pro|cyber|codex))?(?:-(?P<day>20[0-9]{2}-[0-9]{2}-[0-9]{2}))?"
    ),
    "claude": re.compile(
        r"claude-(?:haiku|sonnet|opus|fable|mythos)-(?:[5-9]|[1-9][0-9])(?:-[0-9]{1,2})?(?:-(?P<day>20[0-9]{6}))?"
    ),
    "glm": re.compile(
        r"glm-(?:[5-9]|[1-9][0-9])(?:\.[0-9]{1,2})?v?(?:-(?:flashx?|airx?|turbo|plus|long))?(?:-(?P<day>[0-9]{6}))?"
    ),
    "deepseek": re.compile(r"deepseek-(?:v(?:[4-9]|[1-9][0-9])(?:\.[0-9]{1,2})?(?:-(?:flash|pro))?|flash|pro)"),
}


def discoverable(provider: str, model: str) -> bool:
    if (not isinstance(provider, str) or provider not in _FAMILIES or not isinstance(model, str)
            or len(model) > 160 or model in _BLOCKED[provider] or retired(model)):
        return False
    if model in _OWNER:
        return _OWNER[model] == provider
    match = _FAMILIES[provider].fullmatch(model)
    if not match:
        return False
    day = match.groupdict().get("day")
    if day:
        try:
            datetime.strptime(day.replace("-", ""), "%y%m%d" if len(day) == 6 else "%Y%m%d")
        except ValueError:
            return False
    return True


def discovered_model(provider, model):
    if not discoverable(provider, model):
        raise ValueError("unavailable_model")
    return _choice(provider, model, model, "新发现的模型")


def profile(provider, model, *, saved=False):
    """Bind the selected ID to a fixed provider and a server-owned rate card."""
    if not isinstance(provider, str) or provider not in _TRANSPORT:
        raise ValueError("unavailable_provider")
    if (not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./:@-]{0,159}", model)
            or model.lower().startswith(("sk-", "bearer", "http:", "https:")) or model.lower() in _BLOCKED[provider]
            or _OWNER.get(model.lower(), provider) != provider
            or (not saved and retired(model))):
        raise ValueError("unavailable_model")
    protocol, route, field = _TRANSPORT[provider]
    rates, _ = _rates(provider, model)
    return APIConfig(
        provider=provider, model=model, endpoint=PROVIDERS[provider]["base_url"] + route,
        key_name=field, api_format=protocol, max_input_tokens=65536,
        max_output_tokens=_OUTPUT_LIMIT.get(model, 8192),
        prices=dict(as_of="2026-12-11", input=rates[0], output=rates[1],
                    cache_read=rates[2] if len(rates) > 2 else rates[0],
                    cache_write=rates[3] if len(rates) > 3 else rates[0]))
