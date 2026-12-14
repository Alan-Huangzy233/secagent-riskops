"""Local identity and generation checks shared by the reader and offline publisher."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile

from ..telemetry import network_search as ns
from ..telemetry.network_classify import CLASSIFIER_VERSION

FORMAT = 2
APPLICATION_ID = 0x534F4332
BATCH = 256
SEALED_FIELDS = (
    "format",
    "classifier",
    "source",
    "first",
    "last",
    "high",
    "count",
    "checksum",
    "generation",
)
COLUMNS = """SELECT source_id,seq,journal_realtime_us,collected_at_us,received_at_us,
    event_id,CASE WHEN typeof(event_json)='text'
    AND length(CAST(event_json AS BLOB)) BETWEEN 2 AND ?
    THEN event_json END AS event_json FROM network_events """
SEEK = """SELECT stamp,seq,transport,event FROM observations
    WHERE source=? AND peer=? {extra} AND (stamp,seq)>(?,?) AND stamp<=? AND seq<=?
    ORDER BY stamp,seq LIMIT ?"""


def status(reason, generation=None, backlog=None):
    """Only bounded, source-local information belongs in an authorized group."""
    if reason in ("current", "pending_tail"):
        state = "ready" if reason == "current" else "tail"
        action = "none"
    elif reason == "cursor_changed":
        state, action = "expired", "restart"
    else:
        state, action = "refresh_required", "offline_refresh"
    return dict(
        state=state,
        reason=reason,
        action=action,
        generation=generation[:16] if generation else None,
        backlog=backlog,
        backlog_at_least=reason == "tail_limit",
    )


class Expired(ns.NetworkSearchUnavailable):
    """Never let a stale projection or a changed cursor look like an empty page."""

    def __init__(self, reason="cursor_changed", generation=None, backlog=None):
        super().__init__()
        self.projection = status(reason, generation, backlog)


def identity(path, *, private=False):
    info = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or (
        private
        and (info.st_nlink != 1 or info.st_mode & 0o077 or info.st_uid != os.geteuid())
    ):
        raise ns.NetworkSearchUnavailable()
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def retention(db):
    # The store deletes a prefix in *receive* order, irrespective of event time.
    row = db.execute(
        "SELECT seq,event_id,received_at_us FROM network_events "
        "INDEXED BY network_events_expiry ORDER BY received_at_us,seq LIMIT 1"
    ).fetchone()
    return list(row) if row else None


def anchor(db, end):
    row = db.execute(
        "SELECT seq,event_id FROM network_events WHERE seq<=? ORDER BY seq DESC LIMIT 1",
        (end,),
    ).fetchone()
    return list(row) if row else None


def current_boundary(db, meta):
    """A new earlier receipt need not invalidate the previous retained set."""
    if (
        meta["first"] is not None
        and not db.execute(
            "SELECT 1 FROM network_events WHERE seq=? AND event_id=? AND received_at_us=?",
            meta["first"],
        ).fetchone()
    ):
        return False
    return meta["last"] == anchor(db, meta["high"])


def marker(path):
    return path.with_name(path.name + ".seal")


def stage(path):
    return path.with_name(path.name + ".building")


def _read(path):
    identity(path, private=True)
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as file:
        data = file.read(4097)
    if len(data) > 4096:
        raise ns.NetworkSearchUnavailable()
    obj = json.loads(data)
    if not isinstance(obj, dict):
        raise ns.NetworkSearchUnavailable()
    return obj


def _select(obj, file):
    # A prepared seal accepts either side of a single atomic rename. Rename
    # changes ctime, so only the pending entry allows this one clock change.
    # After publication the publisher pins the full new identity again.
    if "pending" in obj:
        pending = obj["pending"]
        if pending["file"][:4] == file[:4]:
            return {**pending, "file": file}
        obj = obj["previous"]
    if not obj or obj["file"] != file:
        raise Expired("index_changed")
    return obj


def manifest(path):
    obj = _read(marker(path))
    return _select(obj, identity(path, private=True))


def load(path, db, source, high):
    meta = manifest(path)
    if (
        type(meta["format"]) is not int
        or meta["format"] not in (1, FORMAT)
        or (meta["classifier"] != CLASSIFIER_VERSION)
    ):
        raise Expired("version_changed")
    if (
        meta["source"] != source
        or type(meta["high"]) is not int
        or not 0 <= meta["high"] <= high
    ):
        raise Expired("source_changed")
    if meta["format"] == 1 and not current_boundary(db, meta):
        # Old projections have no per-source retention anchors. Conservatively
        # invalidate the generation after prefix deletion until offline upgrade.
        raise Expired("retention_changed")
    if meta["format"] == 1:
        return meta, hashlib.sha256(ns._json(meta)).hexdigest()
    if not re.fullmatch(r"[0-9a-f]{32}", meta["generation"]):
        raise Expired("index_changed")
    return meta, meta["generation"]


def sync_parent(path):
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _seal(path, obj):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".soc-seal-")
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(ns._json(obj))
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, marker(path))
        sync_parent(path)
    finally:
        Path(name).unlink(missing_ok=True)


def recover(path):
    """Offline only. Complete a seal interrupted on either side of rename."""
    if not os.path.lexists(marker(path)):
        if os.path.lexists(path):
            raise ValueError("unrecognized_index")
        return None
    obj = _read(marker(path))
    if not os.path.lexists(path):
        if (
            "pending" in obj
            and obj["previous"] is None
            and obj["pending"]["file"] == identity(stage(path), private=True)
        ):
            marker(path).unlink()
            sync_parent(path)
            return None
        raise ValueError("missing_index")
    active = _select(obj, identity(path, private=True))
    if "pending" in obj:
        _seal(path, active)
    return active


def publish(path, previous, obj):
    """Never publish a partial database. The directory lock excludes other builders."""
    if previous is None:
        if os.path.lexists(path) or os.path.lexists(marker(path)):
            raise FileExistsError("index_exists")
    elif manifest(path) != previous:
        raise Expired("index_changed")
    pending = {**obj, "file": identity(stage(path), private=True)}
    _seal(path, dict(previous=previous, pending=pending))
    os.replace(stage(path), path)
    sync_parent(path)
    sealed = {**obj, "file": identity(path, private=True)}
    if sealed["file"][:4] != pending["file"][:4]:
        raise Expired("index_changed")
    _seal(path, sealed)
    return sealed


def check_schema(db):
    if (
        db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
        or db.execute("PRAGMA user_version").fetchone()[0] != FORMAT
    ):
        raise Expired("version_changed")


def check_seal(db, meta):
    """Check the public seal against the private, committed checkpoint."""
    check_schema(db)
    row = db.execute(
        "SELECT data FROM checkpoint WHERE id=1 AND length(data)<=4096"
    ).fetchone()
    if row is None:
        raise Expired("index_changed")
    saved = json.loads(row[0])
    if any(meta[key] != saved[key] for key in SEALED_FIELDS):
        raise Expired("index_changed")


def read_db(path):
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=ns.BUSY_SECONDS)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        return db
    except BaseException:
        db.close()
        raise
