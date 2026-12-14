"""Read-only model discovery. Never send a prompt, an operator URL or a draft key."""
from __future__ import annotations

import json
import re
import time

from . import model_public, provider_catalog as catalog

ACCOUNT_LISTS = frozenset({"openai", "deepseek", "claude"})
MAX_MODELS = 512
MAX_BYTES = 1024 * 1024


class DiscoveryError(Exception):
    """Only fixed local error codes may cross the API boundary."""


def _get(client, url, deadline, *, headers=None, params=None):
    if time.monotonic() >= deadline:
        raise DiscoveryError("unavailable")
    with client.stream("GET", url, headers=headers, params=params) as response:
        if response.status_code in (401, 403):
            raise DiscoveryError("permission")
        if response.status_code == 429:
            raise DiscoveryError("rate_limit")
        if response.status_code != 200:
            raise DiscoveryError("unavailable")
        if int(response.headers.get("content-length", 0)) > MAX_BYTES:
            raise DiscoveryError("invalid")
        body = bytearray()
        for chunk in response.iter_bytes(chunk_size=65536):
            if time.monotonic() >= deadline or len(body) + len(chunk) > MAX_BYTES:
                raise DiscoveryError("invalid")
            body.extend(chunk)
        return bytes(body)


def _account(client, provider, key, deadline):
    # Only the matching provider's fixed model-list endpoint receives its key.
    if provider not in ACCOUNT_LISTS:
        raise DiscoveryError("invalid")
    item = catalog.PROVIDERS[provider]
    url = item["base_url"] + "/models"
    headers = catalog.profile(provider, item["default_model"], saved=True).headers(key)
    params = {"limit": 100} if provider == "claude" else {}
    result, pages = [], set()
    for _ in range(8):
        raw = _get(client, url, deadline, headers=headers, params=params)
        obj = json.loads(raw)
        if type(obj) is not dict or not isinstance(obj.get("data"), list) or obj.get("error"):
            raise DiscoveryError("invalid")
        rows = obj["data"]
        if not rows or len(rows) > 4096:
            raise DiscoveryError("invalid")
        for row in rows:
            if type(row) is not dict or not isinstance(row.get("id"), str):
                raise DiscoveryError("invalid")
            if row.get("object", "model") == "model":
                result.append(row["id"])
        more = obj.get("has_more", False)
        if more is False:
            return result
        cursor = obj.get("last_id")
        if (provider != "claude" or more is not True or not isinstance(cursor, str) or cursor in pages
                or cursor != rows[-1]["id"] or not re.fullmatch(r"claude-[A-Za-z0-9._-]{1,150}", cursor)):
            raise DiscoveryError("invalid")
        pages.add(cursor)
        params["after_id"] = cursor
    raise DiscoveryError("invalid")


def fetch(provider, key=None, *, transport=None):
    import httpx

    deadline = time.monotonic() + 25
    try:
        with httpx.Client(timeout=httpx.Timeout(17, connect=6), trust_env=False, follow_redirects=False, transport=transport,
                          headers={"Accept-Encoding": "identity"}) as client:
            if key is not None:
                names = _account(client, provider, key, deadline)
            else:
                raw = _get(client, model_public.public_source(provider), deadline)
                names = model_public.parse_public(provider, raw)
        models = list(dict.fromkeys(name for name in names if catalog.discoverable(provider, name)
                                    and (not key or key not in name)))
        if not 0 < len(models) <= MAX_MODELS:
            raise DiscoveryError("invalid")
        return models
    except (httpx.HTTPError, OSError) as exc:
        raise DiscoveryError("unavailable") from exc
    except (ValueError, TypeError, KeyError, RecursionError, IndexError) as exc:
        raise DiscoveryError("invalid") from exc
