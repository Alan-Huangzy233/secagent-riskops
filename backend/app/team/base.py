"""Shared constraints for the isolated collaboration database."""

from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from typing import Callable
from urllib.parse import urlsplit

from ..core.clock import FixedClock, isoformat
from ..investigation.access import Rejected, digest, encode
from ..telemetry.store import COLLABORATION_APP_ID

VERSION = 1
SHIFT_SCHEMA = 2
NAME = "collaboration.sqlite3"
USER = r"^[a-z][a-z0-9_.-]{1,47}$"
IDENTIFIER = r"^[a-f0-9]{32}$"
SHA = r"^[a-f0-9]{64}$"
RESERVED = frozenset(
    {"system", "guest", "scheduler", "collector", "anonymous", "migration"}
)
ROLES = {
    "viewer": frozenset({"read"}),
    "analyst": frozenset(
        {
            "read",
            "review",
            "request",
            "withdraw",
            "simulate",
            "cases.export",
            "decisions",
        }
    ),
    "approver": frozenset({"read", "vote", "revoke", "decisions"}),
    "admin": frozenset({"accounts", "settings", "budget"}),
    "auditor": frozenset(
        {"read", "cases.export", "decisions", "audit", "audit.export"}
    ),
}
GLOBAL = frozenset({"settings", "accounts", "budget", "audit.export"})
ACTIVE = ("pending", "approved")


def require(condition, code="forbidden", status=403):
    if not condition:
        raise Rejected(code, status)


class IntegrityError(ValueError):
    """The caller must abort without exposing private diagnostics."""


def intact(condition):
    if not condition:
        raise IntegrityError("integrity_check_failed")


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc)


def stamp(ts):
    return isoformat(utc(ts))


def frozen(ts):
    return FixedClock(utc(ts))


def identity(path: Path):
    info = path.lstat()
    intact(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == os.geteuid()
        and not (info.st_mode & 0o077)
    )
    return [info.st_dev, info.st_ino]


def private_dir(path: Path):
    info = path.lstat()
    intact(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not (info.st_mode & 0o077)
    )


@dataclass(frozen=True)
class Site:
    """The key is supplied independently. No environment lookup or default passphrase."""

    directory: Path
    origin: str
    key: bytes = field(repr=False)
    clock: Callable[[], float] = field(default=time.time, repr=False)
    policy_version: int = 1

    def __post_init__(self):
        url = urlsplit(self.origin)
        intact(
            url.hostname
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", url.hostname)
            and self.origin
            == "https://"
            + url.hostname
            + (f":{url.port}" if url.port and url.port != 443 else "")
            and type(self.key) is bytes
            and len(self.key) == 32
            and len(set(self.key)) > 1
            and type(self.policy_version) is int
            and 1 <= self.policy_version <= 2**31 - 1
            and self.directory.is_absolute()
        )

    @property
    def path(self):
        return self.directory / NAME

    def now(self):
        ts = int(self.clock())
        intact(0 < ts < 253402257600)
        return ts

    def mac(self, domain, value):
        raw = encode(["riskops-team", VERSION, self.origin, domain, value])
        return hmac.digest(self.key, raw, "sha256").hex()

    def check(self, domain, value, mac):
        intact(
            isinstance(mac, str) and hmac.compare_digest(self.mac(domain, value), mac)
        )


def make_row(site, domain, data):
    return encode(data).decode(), site.mac(domain, data)


def checked(site, domain, row):
    data = json.loads(row["body"])
    site.check(domain, data, row["mac"])
    return data


def fingerprint(path: Path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def update_meta(db, site, data):
    body, mac = make_row(site, "manifest", data)
    db.execute("INSERT OR REPLACE INTO team_meta VALUES(1,?,?)", (body, mac))


def metadata(db, site):
    intact(
        db.execute("PRAGMA application_id").fetchone()[0] == COLLABORATION_APP_ID
    )
    row = db.execute("SELECT * FROM team_meta WHERE id=1").fetchone()
    intact(row)
    data = checked(site, "manifest", row)
    intact(
        data["format"] == VERSION
        and data["mode"] == "offline"
        and data["file"] == identity(site.path)
        and db.execute("PRAGMA user_version").fetchone()[0]
        == (SHIFT_SCHEMA if data.get("shifts") else VERSION)
    )
    return data


def secure_open(path):
    db = sqlite3.connect(
        path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=0.5
    )
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    return db


@contextmanager
def transaction(site, *, write=False, frozen_ok=False, activate=False):
    """Take authority and state from one snapshot. Never open/create another DB."""
    private_dir(site.directory)
    before = identity(site.path)
    for ext in ("-journal", "-shm", "-wal"):
        sidecar = Path(str(site.path) + ext)
        if os.path.lexists(sidecar):
            try:
                identity(sidecar)
            except FileNotFoundError:
                pass
    with closing(secure_open(site.path)) as db:
        if not write:
            db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        meta = metadata(db, site)
        intact(before == meta["file"])
        if not frozen_ok:
            require(meta["status"] == "ready", "frozen", 503)
        require(
            meta["policy_version"] == site.policy_version
            or (activate and write and meta["policy_version"] < site.policy_version),
            "policy_changed",
            503,
        )
        yield db
        intact(identity(site.path) == before)
        db.commit()


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    epoch: int
    sources: frozenset[str]
    full: bool
    session: str = field(repr=False)

    def can(self, operation):
        return operation in ROLES[self.role] and (operation not in GLOBAL or self.full)

    def need(self, operation):
        require(self.can(operation))

    @property
    def binding(self):
        return digest([self.name, self.role, self.epoch, sorted(self.sources)])
