"""Server-side, revocable human identities. Never accepts collector or Basic credentials."""

from __future__ import annotations

from dataclasses import dataclass, field
import hmac
import os
import re
import secrets
import threading
import unicodedata

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from ..investigation.access import Rejected, Viewer
from . import audit
from .base import (
    IDENTIFIER,
    RESERVED,
    ROLES,
    USER,
    Principal,
    checked,
    intact,
    make_row,
    require,
    transaction,
)

IDLE = 15 * 60
LIFETIME = 8 * 60 * 60
COOKIE = "__Host-riskops-team"
LIMIT = 6
HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=19456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)
_HASH_SLOTS = threading.BoundedSemaphore(2)
_DUMMY = HASHER.hash(os.urandom(32))


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Login(Command):
    name: str = Field(pattern=USER)
    passphrase: SecretStr = Field(min_length=1, max_length=256)


class Confirm(Command):
    passphrase: SecretStr = Field(min_length=1, max_length=256)


class ChangePassword(Confirm):
    new_passphrase: SecretStr = Field(min_length=15, max_length=256)


class Revoke(Confirm):
    sid: str = Field(pattern=IDENTIFIER)


class Account(Confirm):
    name: str = Field(pattern=USER)
    epoch: int = Field(ge=1, le=2**31)
    role: str = Field(min_length=1, max_length=20)
    sources: list[str] = Field(min_length=1, max_length=600)
    enabled: bool


@dataclass(frozen=True)
class Member:
    name: str
    role: str
    sources: frozenset[str]
    passphrase: str = field(repr=False)


def _normalized(value):
    return unicodedata.normalize("NFC", value)


def _derive(fn, *args):
    if not _HASH_SLOTS.acquire(timeout=1):
        raise Rejected("busy", 503)
    try:
        return fn(*args)
    finally:
        _HASH_SLOTS.release()


def strong_hash(name, value):
    text = _normalized(value)
    require(
        15 <= len(text) <= 256
        and text.strip()
        and len(set(text)) >= 6
        and not any(ord(c) < 32 for c in text)
        and text.casefold() not in {name.casefold(), (name * 8).casefold()},
        "password_rejected",
        422,
    )
    return _derive(HASHER.hash, text)


def verify(encoded, supplied):
    try:
        intact(not HASHER.check_needs_rehash(encoded))
        return _derive(HASHER.verify, encoded, _normalized(supplied))
    except VerificationError:
        return False


def validate_user(name, role, sources, enrolled):
    require(
        re.fullmatch(USER, name)
        and name not in RESERVED
        and role in ROLES
        and 0 < len(sources) == len(set(sources))
        and set(sources) <= enrolled
        and (role != "admin" or set(sources) == enrolled),
        "invalid_account",
        422,
    )


def _store(db, site, data):
    body, mac = make_row(site, "person", data)
    cur = db.execute(
        """INSERT INTO team_people VALUES(?,?,?)
        ON CONFLICT(name) DO UPDATE SET body=excluded.body,mac=excluded.mac""",
        (data["name"], body, mac),
    )
    intact(cur.rowcount == 1)


def provision(db, site, person, encoded, enrolled):
    validate_user(person.name, person.role, person.sources, enrolled)
    intact(
        not db.execute(
            "SELECT 1 FROM team_people WHERE name=?", (person.name,)
        ).fetchone()
    )
    data = dict(
        name=person.name,
        role=person.role,
        sources=sorted(person.sources),
        enabled=True,
        epoch=1,
        verifier=encoded,
    )
    _store(db, site, data)
    audit.add(
        db,
        site,
        "migration",
        "system",
        "account.created",
        subject=person.name,
        after=person.role,
        epoch=1,
        sources=site.mac("sources", data["sources"]),
    )


def user(db, site, name):
    row = db.execute("SELECT * FROM team_people WHERE name=?", (name,)).fetchone()
    if not row:
        return None
    data = checked(site, "person", row)
    intact(data["name"] == name and data["role"] in ROLES)
    return data


def principal(data, enrolled, token_hash=""):
    sources = frozenset(data["sources"])
    intact(sources and sources <= enrolled)
    return Principal(
        data["name"],
        data["role"],
        data["epoch"],
        sources,
        sources == enrolled,
        token_hash,
    )


def _save_session(db, site, data):
    body, mac = make_row(site, "session", data)
    cursor = db.execute(
        """INSERT INTO team_sessions VALUES(?,?,?,?,?)
        ON CONFLICT(token_hash) DO UPDATE SET body=excluded.body,mac=excluded.mac""",
        (data["token_hash"], data["person"], data["sid"], body, mac),
    )
    intact(cursor.rowcount == 1)


def _session(db, site, token_hash):
    row = db.execute(
        "SELECT * FROM team_sessions WHERE token_hash=?", (token_hash,)
    ).fetchone()
    require(row, "login", 401)
    data = checked(site, "session", row)
    intact(all(row[k] == data[k] for k in ("token_hash", "person", "sid")))
    return data


def public(person):
    return {key: person[key] for key in ("name", "role", "sources", "epoch", "enabled")}


def _session_ids(db, name):
    return [
        r[0]
        for r in db.execute(
            "SELECT token_hash FROM team_sessions WHERE person=?", (name,)
        )
    ]


class Directory:
    def __init__(self, site, enrolled):
        self.site = site
        self.enrolled = frozenset(enrolled)

    def check(self, db, token_hash, *, touch=False, csrf=None):
        s = _session(db, self.site, token_hash)
        now = self.site.now()
        p = user(db, self.site, s["person"])
        require(
            p
            and p["enabled"]
            and p["epoch"] == s["epoch"]
            and s["start"]
            <= s["last"]
            <= now
            < min(s["start"] + LIFETIME, s["last"] + IDLE),
            "login",
            401,
        )
        if csrf is not None:
            require(
                hmac.compare_digest(self.csrf(token_hash).encode(), csrf.encode()),
                "csrf",
                403,
            )
        if touch and now != s["last"]:
            _save_session(db, self.site, {**s, "last": now})
        return principal(p, self.enrolled, token_hash)

    def lookup(self, raw, *, csrf=None):
        require(raw and re.fullmatch(r"[A-Za-z0-9_-]{43}", raw), "login", 401)
        key = self.site.mac("token", raw)
        with transaction(self.site, write=True) as db:
            return self.check(db, key, touch=True, csrf=csrf)

    def viewer(self, p):
        p.need("read")
        return Viewer(
            p.name, p.session, p.sources, p.can("review"), False, p.can("cases.export")
        )

    def csrf(self, key):
        return self.site.mac("csrf", key)

    def _attempt(self, name, operation):
        """Reserve before Argon2. Parallel failures cannot all pass the last slot."""
        site, now = self.site, self.site.now()
        bucket = site.mac("throttle", [operation, name])
        with transaction(site, write=True) as db:
            db.execute("DELETE FROM team_attempts WHERE expires<=?", (now,))
            for key, limit in ((bucket, LIMIT), ("total", 240)):
                cur = db.execute(
                    """INSERT INTO team_attempts VALUES(?,?,1)
                    ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1 WHERE attempts<?""",
                    (key, now + 60, limit),
                )
                require(cur.rowcount == 1, "throttled", 429)
            candidate = user(db, site, name)
        return bucket, candidate

    def _prove(self, name, supplied, operation):
        bucket, candidate = self._attempt(name, operation)
        site = self.site
        if not verify(candidate["verifier"] if candidate else _DUMMY, supplied) or not (
            candidate and candidate["enabled"]
        ):
            with transaction(site, write=True) as db:
                audit.add(
                    db,
                    site,
                    "anonymous",
                    "guest",
                    "identity.denied",
                    account=site.mac("attempt", name),
                    operation=operation,
                    reason="invalid",
                )
            raise Rejected("credentials", 401)
        return bucket, candidate

    def login(self, command, old=None):
        name = command.name
        bucket, candidate = self._prove(
            name, command.passphrase.get_secret_value(), "login"
        )
        site, raw = self.site, secrets.token_urlsafe(32)
        key = site.mac("token", raw)
        with transaction(site, write=True) as db:
            now = site.now()
            require(user(db, site, name) == candidate, "credentials", 401)
            db.execute("DELETE FROM team_attempts WHERE bucket=?", (bucket,))
            if old:
                db.execute(
                    "DELETE FROM team_sessions WHERE token_hash=?",
                    (site.mac("token", old),),
                )
            existing = sorted(
                (_session(db, site, h) for h in _session_ids(db, name)),
                key=lambda row: row["last"],
                reverse=True,
            )
            for i, s in enumerate(existing):
                if i >= 7 or now >= min(s["start"] + LIFETIME, s["last"] + IDLE):
                    db.execute(
                        "DELETE FROM team_sessions WHERE token_hash=?",
                        (s["token_hash"],),
                    )
            _save_session(
                db,
                site,
                dict(
                    person=name,
                    token_hash=key,
                    sid=secrets.token_hex(16),
                    epoch=candidate["epoch"],
                    start=now,
                    last=now,
                ),
            )
            actor = principal(candidate, self.enrolled, key)
            audit.record(db, site, actor, "session.started", reason="authenticated")
        return raw, self.csrf(key)

    def sensitive(self, actor, command, permission, change):
        """Verify afresh outside the write lock, then re-read epoch and session in it."""
        if permission:
            actor.need(permission)
        site = self.site
        bucket, candidate = self._prove(
            actor.name, command.passphrase.get_secret_value(), "confirm"
        )
        replacement = None
        if isinstance(command, ChangePassword):
            raw = command.new_passphrase.get_secret_value()
            require(
                _normalized(raw) != _normalized(command.passphrase.get_secret_value()),
                "password_rejected",
                422,
            )
            replacement = strong_hash(actor.name, raw)
        with transaction(site, write=True) as db:
            current = self.check(db, actor.session)
            require(
                current == actor and user(db, site, actor.name) == candidate,
                "login",
                401,
            )
            if permission:
                current.need(permission)
            db.execute("DELETE FROM team_attempts WHERE bucket=?", (bucket,))
            result = (
                change(db, current, command, replacement)
                if replacement
                else change(db, current, command)
            )
        # A stale plan is durably invalidated before reporting its rejection.
        if isinstance(result, Rejected):
            raise result
        return result

    def me(self, actor):
        with transaction(self.site) as db:
            p = self.check(db, actor.session)
            now = self.site.now()
            sessions = []
            for token_hash in _session_ids(db, p.name):
                s = _session(db, self.site, token_hash)
                expires = min(s["start"] + LIFETIME, s["last"] + IDLE)
                if now < expires:
                    sessions.append(
                        dict(
                            sid=s["sid"],
                            current=token_hash == p.session,
                            start=s["start"],
                            last=s["last"],
                            expires=expires,
                        )
                    )
            return dict(
                name=p.name,
                role=p.role,
                sources=sorted(p.sources),
                sessions=sessions,
                csrf=self.csrf(p.session),
                permissions=sorted(k for k in ROLES[p.role] if p.can(k)),
            )

    def logout(self, actor):
        with transaction(self.site, write=True) as db:
            p = self.check(db, actor.session)
            db.execute("DELETE FROM team_sessions WHERE token_hash=?", (p.session,))
            audit.record(db, self.site, p, "session.ended", reason="logout")
            return dict(changed=True)

    def revoke(self, db, p, command):
        cur = db.execute(
            "DELETE FROM team_sessions WHERE person=? AND sid=?", (p.name, command.sid)
        )
        require(cur.rowcount == 1, "not_found", 404)
        audit.record(db, self.site, p, "session.revoked", reason="owner")
        return dict(changed=True)

    def accounts(self, actor):
        with transaction(self.site) as db:
            self.check(db, actor.session).need("accounts")
            return [
                public(user(db, self.site, row[0]))
                for row in db.execute("SELECT name FROM team_people ORDER BY name")
            ]

    def change(self, db, actor, command, encoded=None):
        from .plans import invalidate_user

        site = self.site
        if encoded:
            target = user(db, site, actor.name)
            update = dict(verifier=encoded)
            reason = "password_changed"
        else:
            actor.need("accounts")
            require(command.name != actor.name)
            target = user(db, site, command.name)
            require(target, "not_found", 404)
            require(command.epoch == target["epoch"], "stale", 409)
            validate_user(command.name, command.role, command.sources, self.enrolled)
            update = dict(
                role=command.role,
                sources=sorted(command.sources),
                enabled=command.enabled,
            )
            require(any(target[k] != v for k, v in update.items()), "unchanged", 409)
            reason = "permissions_changed" if command.enabled else "disabled"
        new = {**target, **update, "epoch": target["epoch"] + 1}
        _store(db, site, new)
        db.execute("DELETE FROM team_sessions WHERE person=?", (new["name"],))
        audit.record(
            db,
            site,
            actor,
            "account.changed",
            subject=new["name"],
            reason=reason,
            before=target["role"],
            after=new["role"],
            epoch=new["epoch"],
            sources=site.mac("sources", new["sources"]),
        )
        invalidate_user(db, site, actor, new["name"])
        return public(new)
