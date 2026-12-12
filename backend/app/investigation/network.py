"""Optional read-only index for retained network v2 observations.

Build in bounded read snapshots, never from a GET or during application startup.
The derived file contains keys and references, not stored observations. Checks
on use bind the local file generation, source, expiration boundary and schema.
"""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
from types import SimpleNamespace

from ..telemetry import network_search as ns
from ..telemetry.network_classify import CLASSIFIER_VERSION, classify_event

FORMAT = 1
BATCH = 256
MAX_TAIL = 256
SCHEMA = """
CREATE TABLE observations (
  source TEXT NOT NULL, peer TEXT NOT NULL, stamp INTEGER NOT NULL,
  seq INTEGER NOT NULL, transport TEXT NOT NULL, event TEXT NOT NULL,
  PRIMARY KEY(source,peer,stamp,seq)
) WITHOUT ROWID;
CREATE INDEX by_transport ON observations(source,peer,transport,stamp,seq);
"""
_COLUMNS = """SELECT source_id,seq,journal_realtime_us,collected_at_us,received_at_us,
    event_id,event_json FROM network_events """
_SEEK = """SELECT stamp,seq,transport,event FROM observations
    WHERE source=? AND peer=? {extra} AND (stamp,seq)>(?,?) AND stamp<=? AND seq<=?
    ORDER BY stamp,seq LIMIT ?"""


class Expired(ns.NetworkSearchUnavailable):
    """Snapshot changed during navigation or the derived data needs a rebuild."""


def _identity(path, *, private=False):
    info = os.stat(path, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or (
        private
        and (info.st_nlink != 1 or info.st_mode & 0o077 or info.st_uid != os.geteuid())
    ):
        raise ns.NetworkSearchUnavailable()
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _retention(db):
    # The store deletes a prefix of exactly this ordered index.
    row = db.execute(
        "SELECT seq,event_id,received_at_us FROM network_events "
        "INDEXED BY network_events_expiry ORDER BY received_at_us,seq LIMIT 1"
    ).fetchone()
    return list(row) if row else None


def _anchor(db, end):
    row = db.execute(
        "SELECT seq,event_id FROM network_events WHERE seq<=? ORDER BY seq DESC LIMIT 1",
        (end,),
    ).fetchone()
    return list(row) if row else None


def _new(path):
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)


def _marker(path):
    return path.with_name(path.name + ".seal")


def build(store, path, *, max_rows=1_000_000, max_bytes=256 * 1024 * 1024):
    """Build a *new* local generation. Interrupted/partial files are never eligible."""
    path = Path(path)
    if (
        type(max_rows) is not int
        or not 1 <= max_rows <= 10_000_000
        or type(max_bytes) is not int
        or not 65536 <= max_bytes <= 2**34
        or not path.is_absolute()
        or not path.parent.is_dir()
        or os.path.lexists(_marker(path))
        or any(os.path.lexists(str(path) + s) for s in ("-wal", "-shm", "-journal"))
    ):
        raise ValueError("invalid_index_destination")
    source = Path(store.path).resolve(strict=True)
    if str(path.resolve()) in {
        str(source) + s for s in ("", "-wal", "-shm", "-journal")
    }:
        raise ValueError("invalid_index_destination")
    ident = _identity(source)[:2]
    budget = ns._Budget()
    with ns._snapshot(store, budget) as db:
        ns._validate_schema(db, budget)
        end = ns._highwater(db)
        first = _retention(db)
        last = _anchor(db, end)
    os.close(_new(path))
    sealed = False
    try:
        with closing(sqlite3.connect(path)) as dest:
            dest.execute("PRAGMA trusted_schema=OFF")
            dest.execute("PRAGMA synchronous=FULL")
            dest.execute(
                f"PRAGMA max_page_count={max_bytes // dest.execute('PRAGMA page_size').fetchone()[0]}"
            )
            dest.executescript(SCHEMA)
            offset = count = 0
            while True:
                budget = ns._Budget()
                with ns._snapshot(store, budget) as db:
                    ns._validate_schema(db, budget)
                    if (
                        _identity(source)[:2] != ident
                        or ns._highwater(db) < end
                        or (first is not None and _retention(db) != first)
                        or _anchor(db, end) != last
                    ):
                        raise Expired()
                    rows = db.execute(
                        _COLUMNS + "WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?",
                        (offset, end, BATCH),
                    ).fetchall()
                if not rows:
                    break
                count += len(rows)
                if count > max_rows:
                    raise ValueError("index_row_limit")
                entries = []
                for row in rows:
                    event = ns._event(row, row["source_id"], budget)
                    entries.append(
                        (
                            row["source_id"],
                            event["src_ip"],
                            row["journal_realtime_us"],
                            row["seq"],
                            classify_event(event)["transport"],
                            row["event_id"],
                        )
                    )
                with dest:
                    dest.executemany(
                        "INSERT INTO observations VALUES(?,?,?,?,?,?)", entries
                    )
                offset = rows[-1]["seq"]
            if dest.execute("SELECT COUNT(*) FROM observations").fetchone()[
                0
            ] != count or dest.execute("PRAGMA quick_check(1)").fetchall() != [("ok",)]:
                raise ns.NetworkSearchUnavailable()
            plan = [
                r[3]
                for r in dest.execute(
                    "EXPLAIN QUERY PLAN " + _SEEK.format(extra=""),
                    ("", "", 0, 0, 1, 1, 10),
                )
            ]
        manifest = dict(
            format=FORMAT,
            classifier=CLASSIFIER_VERSION,
            file=_identity(path, private=True),
            source=ident,
            first=first,
            last=last,
            high=end,
            count=count,
        )
        with os.fdopen(_new(_marker(path)), "wb") as out:
            sealed = True
            out.write(ns._json(manifest))
            out.flush()
            os.fsync(out.fileno())
        return dict(format=FORMAT, count=count, high=end, plan=plan)
    except BaseException:
        if sealed:
            _marker(path).unlink(missing_ok=True)
        path.unlink(missing_ok=True)
        raise


def _load(path, db, ident, high, first):
    marker = _marker(path)
    _identity(marker, private=True)
    with os.fdopen(
        os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as file:
        data = file.read(2049)
    if len(data) > 2048:
        raise ns.NetworkSearchUnavailable()
    try:
        obj = json.loads(data)
        if (
            obj["format"] != FORMAT
            or obj["classifier"] != CLASSIFIER_VERSION
            or obj["source"] != ident
            or obj["file"] != _identity(path, private=True)
            or type(obj["high"]) is not int
            or not 0 <= obj["high"] <= high
            or (obj["first"] is not None and first != obj["first"])
            or obj["last"] != _anchor(db, obj["high"])
        ):
            raise Expired()
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ns.NetworkSearchUnavailable() from None
    return obj, hashlib.sha256(data).hexdigest()


def _indexed(db, budget, path, meta, query, lower, end, limit, snapshot):
    args = [query["source_id"], query["ip"]]
    transport = query.get("protocol")
    if transport:
        args.append(transport)
    sql = _SEEK.format(extra="AND transport=?" if transport else "")
    with ns._snapshot(SimpleNamespace(path=path), budget) as side:
        rows = side.execute(sql, (*args, *lower, end, snapshot, limit + 1)).fetchall()
    if _identity(path, private=True) != meta["file"]:
        raise Expired()
    items = []
    for ref in rows:
        row = db.execute(_COLUMNS + "WHERE seq=?", (ref["seq"],)).fetchone()
        if row is None or row["source_id"] != query["source_id"]:
            raise Expired()
        event = ns._event(row, query["source_id"], budget)
        if (
            row["event_id"] != ref["event"]
            or event["src_ip"] != query["ip"]
            or row["journal_realtime_us"] != ref["stamp"]
            or ref["seq"] > meta["high"]
            or classify_event(event)["transport"] != ref["transport"]
        ):
            raise Expired()
        items.append(event)
    # A bounded unindexed suffix admits new receipts without mutating an index
    # from a GET. Publish no partial results on overflow, even for a rare peer.
    tail = db.execute(
        _COLUMNS + "WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?",
        (meta["high"], snapshot, MAX_TAIL + 1),
    )
    for n, row in enumerate(tail):
        if n >= MAX_TAIL:
            raise Expired()
        key = (row["journal_realtime_us"], row["seq"])
        if row["source_id"] != query["source_id"] or not lower < key <= (end, snapshot):
            continue
        event = ns._event(row, query["source_id"], budget)
        if event["src_ip"] == query["ip"] and (
            not transport or classify_event(event)["transport"] == transport
        ):
            items.append(event)
    items.sort(key=lambda item: (item["journal_realtime_us"], item["seq"]))
    return items


def search(
    store,
    path=None,
    *,
    source_id,
    ip,
    start,
    end,
    limit=20,
    protocol=None,
    position=None,
    budget=None,
):
    """Position is private state, verified and scope-bound by the caller."""
    query, start, end, binding = ns._query(source_id, ip, start, end, limit, protocol)
    budget = budget or ns._Budget()
    try:
        with ns._snapshot(store, budget) as db:
            ns._validate_schema(db, budget)
            high = ns._highwater(db)
            first = _retention(db)
            ident = _identity(Path(store.path).resolve(strict=True))[:2]
            generation = "direct"
            if path is not None:
                path = Path(path)
                if not path.is_absolute():
                    raise ns.NetworkSearchUnavailable()
                meta, generation = _load(path, db, ident, high, first)
            snapshot = high if position is None else position["high"]
            guard = hashlib.sha256(
                ns._json([binding, ident, first, _anchor(db, snapshot), generation])
            ).hexdigest()
            if position is not None and (position["guard"] != guard or snapshot > high):
                raise Expired()
            boundary = position["after"] if position else None
            if path is None:
                items, token = ns._page(
                    db, budget, query, start, end, limit, binding, snapshot, boundary
                )
                more = token is not None
            else:
                result = _indexed(
                    db,
                    budget,
                    path,
                    meta,
                    query,
                    tuple(boundary or (start, 0)),
                    end,
                    limit,
                    snapshot,
                )
                items, more = result[:limit], len(result) > limit
            next_position = None
            if more:
                item = items[-1]
                next_position = dict(
                    high=snapshot,
                    guard=guard,
                    after=[item["journal_realtime_us"], item["seq"]],
                )
            source = db.execute(
                "SELECT accepted_total,received_at_us FROM network_sources WHERE source_id=?",
                (source_id,),
            ).fetchone()
            no_history = bool(
                source
                and source[0]
                and not db.execute(
                    "SELECT 1 FROM network_events WHERE source_id=? LIMIT 1",
                    (source_id,),
                ).fetchone()
            )
            return dict(
                items=items,
                position=next_position,
                indexed=path is not None,
                high=snapshot,
                history_expired=no_history,
                observed_through_us=source[1] if source else None,
                limitations=list(ns.LIMITATIONS),
            )
    except (
        OSError,
        sqlite3.Error,
        KeyError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ):
        raise ns.NetworkSearchUnavailable() from None
