"""Security context and short-lived signed page positions for the investigation UI."""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
from threading import Lock
import time


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def encode(value):
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


class Rejected(Exception):
    def __init__(self, code="not_found", status=404):
        self.code, self.status = code, status
        super().__init__(code)


@dataclass(frozen=True)
class Viewer:
    actor: str
    session: str
    sources: frozenset[str] | None
    review: bool
    budget: bool
    can_export: bool = False

    def allows(self, channel, source):
        return self.sources is None or channel + "/" + source in self.sources

    @property
    def binding(self):
        return digest(
            [
                self.actor,
                self.session,
                self.review,
                self.budget,
                self.can_export,
                None if self.sources is None else sorted(self.sources),
            ]
        )


def catalog(config, viewer):
    """Only return current authorized enrollment, never source secrets or profile contents."""
    result = []
    for channel, settings in (
        ("ssh", config),
        ("http", config.http_ingest),
        ("network", config.network_ingest),
    ):
        if settings is None:
            continue
        for source in settings.sources:
            if viewer.allows(channel, source.id):
                result.append(
                    dict(
                        channel=channel,
                        id=source.id,
                        key=channel + "/" + source.id,
                        node=source.hostname,
                        services=list(getattr(source, "services", ())),
                    )
                )
    return result


class Navigation:
    """Single-process, short-lived, query-, enrollment- and principal-bound tokens."""

    def __init__(self, key, *, clock=time.time):
        self.key, self.clock = key, clock
        self._lock = Lock()
        self._private = OrderedDict()

    def save_private(self, binding, position, expires=None):
        """An opaque position for snapshots which contain unscoped catalog metadata."""
        token = secrets.token_urlsafe(32)
        expires = expires if expires is not None else self.clock() + 300
        with self._lock:
            self._private[token] = (binding, position, expires)
            while len(self._private) > 512:
                self._private.popitem(last=False)
        return token

    def read_private(self, token, binding):
        with self._lock:
            cached = self._private.get(token)
            if cached:
                scope, position, expires = cached
                if self.clock() >= expires:
                    del self._private[token]
                elif hmac.compare_digest(scope, binding):
                    return position, expires
        raise Rejected("expired", 409)

    def issue(self, binding, group, position, expires=None):
        body = encode([1, binding, group, position, expires or int(self.clock()) + 300])
        raw = hmac.digest(self.key, body, "sha256") + body
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def open(self, token, binding):
        try:
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,2048}", token):
                raise ValueError
            raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
            body = raw[32:]
            if not hmac.compare_digest(raw[:32], hmac.digest(self.key, body, "sha256")):
                raise ValueError
            version, scope, group, position, expires = json.loads(body)
            if (
                version != 1
                or scope != binding
                or self.clock() >= expires
                or self.issue(scope, group, position, expires) != token
            ):
                raise ValueError
            return group, position, expires
        except (TypeError, ValueError, RecursionError):
            raise Rejected("expired", 409) from None
