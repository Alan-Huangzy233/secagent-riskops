"""Connection choices, independent credentials and server-selected destinations.

Only public catalog fields and booleans are returned to the browser. Credentials
are read for loading, rotation and execution, never to render a status response.
"""
from __future__ import annotations

import json
import re

from . import provider_catalog as catalog


KEY_FIELDS = {"openai": "OPENAI_API_KEY", "glm": "GLM_API_KEY", "claude": "CLAUDE_API_KEY",
              "deepseek": "DEEPSEEK_API_KEY"}
MAX_BYTES = 16384


def provider_info(provider):
    if not isinstance(provider, str) or provider not in KEY_FIELDS:
        raise ValueError("invalid_provider")
    item = catalog.PROVIDERS[provider]
    if item["status"] != "available":
        raise ValueError("unavailable_provider")
    return item


def validate_key(provider, value):
    if type(value) is not str or not re.fullmatch(r"[!-~]{1,4096}", value):
        raise ValueError("invalid_provider_key")
    if provider == "openai" and not re.fullmatch(r"sk-[A-Za-z0-9_-]{20,500}", value):
        raise ValueError("invalid_openai_key")
    # Do not accept recognisable credentials from another service.
    if ((provider != "claude" and value.startswith("sk-ant-"))
            or (provider != "openai" and value.startswith(("sk-proj-", "sk-svcacct-")))):
        raise ValueError("wrong_provider_key")


def _model_id(model):
    if (type(model) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,159}", model)
            or model.lower().startswith(("sk-", "bearer", "https:", "http:"))):
        raise ValueError("invalid_model")


def resolve(service, provider, model, *, saved=False):
    """Provider is selected explicitly. Model text never controls the request URL."""
    provider_info(provider)
    _model_id(model)
    # A saved model may retire while offline. It remains visible so the
    # operator can choose a replacement, but cannot be selected or called.
    result = catalog.profile(provider, model, saved=saved)
    # Preserve private prices, limits, and request fingerprints for existing jobs.
    if provider == "openai" and model in service.profiles:
        return service.profiles[model]
    if (result.model != model or result.provider != provider or result.key_name != KEY_FIELDS[provider]):
        raise ValueError("invalid_catalog_binding")
    return result


def read(path, default_model):
    """Read either the private multi-provider file or a legacy OpenAI file."""
    raw = {}
    if path.exists():
        if not 0 < path.stat().st_size <= MAX_BYTES:
            raise ValueError("invalid_private_settings")
        raw = json.loads(path.read_bytes())
    if type(raw) is not dict:
        raise ValueError("invalid_private_settings")
    if set(raw) <= {"OPENAI_API_KEY", "model"}:
        raw = {**raw, "provider": "openai", "selections": {"openai": raw.get("model", default_model)}}
        raw.pop("model", None)
    if (not set(raw) <= {"provider", "selections", *KEY_FIELDS.values()}
            or type(raw.get("selections")) is not dict):
        raise ValueError("invalid_private_settings")
    active = raw.get("provider")
    provider_info(active)
    if active not in raw["selections"]:
        raise ValueError("missing_selection")
    for provider, model in raw["selections"].items():
        provider_info(provider)
        _model_id(model)
    for provider, field in KEY_FIELDS.items():
        if field in raw:
            validate_key(provider, raw[field])
            if raw[field] in raw["selections"].values():
                raise ValueError("invalid_private_settings")
    return raw


def update(values, provider, model, key):
    field = KEY_FIELDS[provider]
    if any(model == values.get(name) for name in KEY_FIELDS.values()):
        raise ValueError("invalid_model")
    if key is not None:
        validate_key(provider, key)
        if any(values.get(other) == key for other in KEY_FIELDS.values() if other != field):
            raise ValueError("credential_already_bound")
        values[field] = key
    values["provider"] = provider
    values["selections"][provider] = model
    if any(values.get(name) in values["selections"].values() for name in KEY_FIELDS.values()):
        raise ValueError("invalid_model")


def remember(service, values):
    # Keep only non-secret state in the worker between requests.
    service.selections = dict(values["selections"])
    service.configured_keys = frozenset(p for p, field in KEY_FIELDS.items() if field in values)
    service.has_managed_key = values["provider"] in service.configured_keys
    service.key_rejected = values["provider"] in service.rejected_providers


def choices(service, active_ready):
    if not service.profiles:
        return []
    result = []
    for provider, item in catalog.PROVIDERS.items():
        active = provider == service.profile.provider
        default = item["default_model"]
        if provider == "openai":
            # Offer local models as well, and show the actual configured rates.
            models = {m["model"]: dict(m) for m in catalog.models(provider)}
            for key, saved in service.profiles.items():
                if catalog.retired(key):
                    continue
                entry = models.setdefault(key, dict(model=key, label=key, group="已配置"))
                entry.update(input_usd=float(saved.prices.input), output_usd=float(saved.prices.output), estimated=False)
            available = list(models.values())
        else:
            available = catalog.models(provider) if provider in KEY_FIELDS else []
        info = None
        if provider in KEY_FIELDS:
            available, info = service.model_updates.choices(provider, available)
        rejected = provider in service.rejected_providers
        ready = provider in service.configured_keys and not rejected
        model = service.selections.get(provider, default)
        result.append(dict(id=provider, label=item["label"], base_url=item["base_url"], status=item["status"],
                           default_model=default, model=model, model_retired=catalog.retired(model),
                           key_ready=ready if not active else active_ready,
                           key_rejected=rejected, models=available, catalog=info))
    return result


def read_rejections(db, current):
    # The global marker is still enforced in each financial transaction.
    rejected = {p for p in KEY_FIELDS if db.execute(
        "SELECT 1 FROM ai_meta WHERE name=?", ("rejected:" + p,)).fetchone()}
    marker = db.execute("SELECT value FROM ai_meta WHERE name='credential_rejected'").fetchone()
    if marker:
        rejected.add(marker[0] if marker[0] in KEY_FIELDS else "openai")
    if marker or current in rejected:
        write_rejections(db, current, rejected)
    return rejected


def write_rejections(db, provider, rejected):
    db.execute("DELETE FROM ai_meta WHERE name='credential_rejected'")
    for pid in KEY_FIELDS:
        if pid in rejected:
            db.execute("INSERT OR REPLACE INTO ai_meta VALUES(?, '1')", ("rejected:" + pid,))
        else:
            db.execute("DELETE FROM ai_meta WHERE name=?", ("rejected:" + pid,))
    if provider in rejected:
        db.execute("INSERT OR REPLACE INTO ai_meta VALUES('credential_rejected',?)", (provider,))
