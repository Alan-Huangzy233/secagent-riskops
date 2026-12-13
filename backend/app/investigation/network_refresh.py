"""Resumable offline projection publisher for synthetic network copies only.

A private, disposable SQLite file carries its own transactional checkpoint.
Publication never writes to the input database or to the active index inode.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile

from ..telemetry import network_search as ns
from ..telemetry.network_classify import CLASSIFIER_VERSION, classify_event
from . import network_projection as index

_SCHEMA = """
CREATE TABLE observations (
  source TEXT NOT NULL, peer TEXT NOT NULL, stamp INTEGER NOT NULL,
  seq INTEGER NOT NULL UNIQUE, transport TEXT NOT NULL, event TEXT NOT NULL,
  received INTEGER NOT NULL, PRIMARY KEY(source,peer,stamp,seq)
) WITHOUT ROWID;
CREATE INDEX by_transport ON observations(source,peer,transport,stamp,seq);
CREATE TABLE source_state (
  source TEXT PRIMARY KEY, high INTEGER, retained INTEGER, first_us INTEGER,
  first_seq INTEGER, first_event TEXT, last_event TEXT
) WITHOUT ROWID;
CREATE TABLE checkpoint (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL);
"""
_EMPTY = hashlib.sha256(b"soc-network-projection-v2").hexdigest()
_SIDECARS = ("-wal", "-shm", "-journal")


@contextmanager
def _exclusive(path):
    # Do not create or truncate an advisory lock file. A second publisher
    # targeting this directory must retry explicitly. Readers never take it.
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _validate_destination(path, source, refresh):
    stage = index.stage(path)
    names = [path, index.marker(path), stage]
    if (
        not path.is_absolute()
        or path.parent.resolve(strict=True) != path.parent
        or set(names) & {Path(str(source) + s) for s in ("", *_SIDECARS)}
        or any(os.path.lexists(str(path) + s) for s in _SIDECARS)
        or any(os.path.lexists(str(stage) + s) for s in ("-wal", "-shm"))
        or (not refresh and any(os.path.lexists(name) for name in names))
    ):
        raise ValueError("invalid_index_destination")
    journal = Path(str(stage) + "-journal")
    if os.path.lexists(journal):
        if not os.path.lexists(stage) or journal == source:
            raise ValueError("invalid_index_destination")
        index.identity(journal, private=True)


def _configure(db, max_bytes):
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA synchronous=FULL")
    limit = max_bytes // db.execute("PRAGMA page_size").fetchone()[0]
    if db.execute(f"PRAGMA max_page_count={limit}").fetchone()[0] > limit:
        raise ValueError("index_size_limit")


def _check_destination(path, active):
    # A seal alone never grants permission to replace another kind of file.
    with closing(index.read_db(path)) as db:
        app = db.execute("PRAGMA application_id").fetchone()[0]
        if app == index.APPLICATION_ID:
            if (
                active["format"] == index.FORMAT
                and active["classifier"] == CLASSIFIER_VERSION
            ):
                index.check_seal(db, active)
            return
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master LIMIT 3")}
        columns = [r[1] for r in db.execute("PRAGMA table_info(observations)")]
        if (
            app != 0
            or db.execute("PRAGMA user_version").fetchone()[0] != 0
            or names != {"observations", "by_transport"}
            or columns != ["source", "peer", "stamp", "seq", "transport", "event"]
        ):
            raise ValueError("unrecognized_index")


def _save(db, state):
    db.execute(
        "INSERT OR REPLACE INTO checkpoint VALUES(1,?)",
        (ns._json(state).decode("ascii"),),
    )


def _checkpoint(stage):
    if not os.path.lexists(stage):
        return None
    index.identity(stage, private=True)
    # Never ask SQLite to recover an unrelated database that merely happens
    # to have the staging name. The initialized stage already has a durable ID.
    with os.fdopen(os.open(stage, os.O_RDONLY | os.O_NOFOLLOW), "rb") as file:
        header = file.read(72)
    if header[:16] != b"SQLite format 3\x00" or header[
        68:72
    ] != index.APPLICATION_ID.to_bytes(4):
        raise ValueError("invalid_checkpoint")
    # Opening a known stage read/write permits SQLite to recover a hot journal
    # left by termination *inside* a batch. The live generation is read-only.
    with closing(sqlite3.connect(stage.as_uri() + "?mode=rw", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        index.check_schema(db)
        row = db.execute(
            "SELECT data FROM checkpoint WHERE id=1 AND length(data)<=4096"
        ).fetchone()
        if not row:
            raise ValueError("invalid_checkpoint")
        return json.loads(row[0])


def _initialize(path, state, active, max_bytes):
    # Rename only a fully initialized checkpoint. If initialization is
    # interrupted, neither a half-cloned database nor an empty file can resume.
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".soc-stage-")
    os.close(fd)
    tmp = Path(name)
    try:
        with closing(sqlite3.connect(tmp)) as dest:
            if state["kind"] == "incremental":
                if active["file"][2] > max_bytes:
                    raise ValueError("index_size_limit")
                with closing(index.read_db(path)) as src:
                    index.check_seal(src, active)
                    src.backup(dest)
                if index.manifest(path) != active:
                    raise index.Expired("index_changed")
                _configure(dest, max_bytes)
            else:
                _configure(dest, max_bytes)
                dest.execute(f"PRAGMA application_id={index.APPLICATION_ID}")
                dest.execute(f"PRAGMA user_version={index.FORMAT}")
                dest.executescript(_SCHEMA)
            with dest:
                _save(dest, state)
        os.replace(tmp, index.stage(path))
        index.sync_parent(path)
    finally:
        tmp.unlink(missing_ok=True)


def _reason(db, meta, source, high):
    if meta["format"] != index.FORMAT or meta["classifier"] != CLASSIFIER_VERSION:
        return "version_changed"
    if meta["source"] != source or meta["high"] > high:
        return "source_changed"
    if not index.current_boundary(db, meta):
        return "retention_changed"
    return None


def _target(store, source, active, saved):
    ident = index.identity(source)[:2]
    base = active["file"] if active else None
    budget = ns._Budget()
    with ns._snapshot(store, budget) as db:
        ns._validate_schema(db, budget)
        high = ns._highwater(db)
        if saved and saved["base"] == base and not _reason(db, saved, ident, high):
            return saved, True
        reason = _reason(db, active, ident, high) if active else "initial"
        if not reason and active["high"] == high:
            return {**active, "kind": "unchanged", "reason": "current"}, False
        incremental = not reason
        state = dict(
            format=index.FORMAT,
            classifier=CLASSIFIER_VERSION,
            generation=secrets.token_hex(16),
            kind="incremental" if incremental else "rebuild" if active else "initial",
            reason=reason or "pending_tail",
            base=base,
            source=ident,
            first=index.retention(db),
            last=index.anchor(db, high),
            high=high,
            expected=db.execute("SELECT count(*) FROM network_events").fetchone()[0],
            offset=active["high"] if incremental else 0,
            count=active["count"] if incremental else 0,
            checksum=active["checksum"] if incremental else _EMPTY,
        )
        return state, False


@contextmanager
def _snapshot(store, state):
    budget = ns._Budget()
    with ns._snapshot(store, budget) as db:
        ns._validate_schema(db, budget)
        ident = index.identity(Path(store.path).resolve(strict=True))[:2]
        reason = _reason(db, state, ident, ns._highwater(db))
        if reason:
            raise index.Expired(reason)
        yield db, budget


def _extend(checksum, entries):
    current = bytes.fromhex(checksum)
    for entry in entries:
        current = hashlib.sha256(current + ns._json(entry)).digest()
    return current.hex()


def _batch(store, dest, state):
    with _snapshot(store, state) as (db, budget):
        rows = db.execute(
            index.COLUMNS + "WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?",
            (ns.MAX_RECORD_BYTES, state["offset"], state["high"], index.BATCH),
        ).fetchall()
    if not rows:
        raise index.Expired("retention_changed")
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
                row["received_at_us"],
            )
        )
    state.update(
        count=state["count"] + len(entries),
        offset=rows[-1]["seq"],
        checksum=_extend(state["checksum"], entries),
    )
    if state["count"] > state["expected"]:
        raise index.Expired("source_changed")
    with dest:
        dest.executemany("INSERT INTO observations VALUES(?,?,?,?,?,?,?)", entries)
        _save(dest, state)
    return len(entries)


def _verify(db, state):
    # Re-read projected keys, never previously processed source JSON. Includes
    # all batches committed before an interruption and the copied prefix.
    if (
        state["count"] != state["expected"]
        or db.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
        != state["count"]
        or _extend(_EMPTY, db.execute("SELECT * FROM observations ORDER BY seq"))
        != state["checksum"]
    ):
        raise ValueError("inconsistent_projection")
    with db:
        db.execute("DELETE FROM source_state")
        db.execute(
            """INSERT INTO source_state
            WITH bounds AS (
                SELECT source, max(seq) AS high, count(*) AS retained,
                       min(received) AS first_us FROM observations GROUP BY source
            ), earliest AS (
                SELECT b.source, min(o.seq) AS first_seq FROM bounds b
                JOIN observations o ON o.source=b.source AND o.received=b.first_us
                GROUP BY b.source
            )
            SELECT b.source,b.high,b.retained,b.first_us,e.first_seq,f.event,l.event
            FROM bounds b JOIN earliest e ON e.source=b.source
            JOIN observations f ON f.seq=e.first_seq
            JOIN observations l ON l.seq=b.high"""
        )
    if db.execute("SELECT total(retained) FROM source_state").fetchone()[0] != state[
        "count"
    ] or db.execute("PRAGMA integrity_check(1)").fetchall() != [("ok",)]:
        raise ValueError("invalid_projection")


def _summary(store, dest, state, *, ready, resumed, batches, added):
    plan = [
        r[3]
        for r in dest.execute(
            "EXPLAIN QUERY PLAN " + index.SEEK.format(extra=""),
            ("", "", 0, 0, 1, 1, 10),
        )
    ]
    # Maintenance output only. Never expose the installation-wide counters,
    # file identities, receipt anchors or other source names over the web API.
    sql = (
        "SELECT source,high,retained,first_us FROM source_state ORDER BY source LIMIT 256"
        if ready
        else "SELECT source,max(seq),count(*),min(received) FROM observations "
        "GROUP BY source ORDER BY source LIMIT 256"
    )
    progress = {row[0]: row[1:] for row in dest.execute(sql)}
    with _snapshot(store, state) as (db, _):
        caught_up = ready and state["high"] == ns._highwater(db)
        names = db.execute(
            "SELECT source_id FROM network_sources ORDER BY source_id LIMIT 257"
        ).fetchall()
        by_source = []
        for (source,) in names[:256]:
            if not ns._ID.fullmatch(source):
                raise ValueError("invalid_source")
            high, retained, first = progress.get(source, (0, 0, None))
            backlog = db.execute(
                "SELECT count(*) FROM (SELECT 1 FROM network_events "
                "INDEXED BY network_events_source WHERE source_id=? AND seq>? LIMIT 257)",
                (source, high),
            ).fetchone()[0]
            by_source.append(
                dict(
                    source=source,
                    high=high,
                    retained=retained,
                    first_received_us=first,
                    backlog=backlog,
                    backlog_at_least=backlog == 257,
                )
            )
    return dict(
        format=index.FORMAT,
        generation=state["generation"],
        kind=state["kind"],
        reason=state["reason"],
        ready=ready,
        caught_up=caught_up,
        resumed=resumed,
        count=state["count"],
        high=state["high"] if ready else state["offset"],
        target_high=state["high"],
        target_remaining=0 if ready else state["expected"] - state["count"],
        batches=batches,
        added=added,
        plan=plan,
        sources=by_source,
        sources_truncated=len(names) > 256,
    )


def assemble(
    store,
    path,
    *,
    refresh,
    max_batches=None,
    max_rows=1_000_000,
    max_bytes=256 * 1024 * 1024,
):
    path = Path(path)
    if (
        type(max_rows) is not int
        or not 1 <= max_rows <= 10_000_000
        or type(max_bytes) is not int
        or not 65536 <= max_bytes <= 2**34
        or (
            max_batches is not None
            and (not refresh or type(max_batches) is not int or max_batches < 1)
        )
    ):
        raise ValueError("invalid_index_destination")
    source = Path(store.path).resolve(strict=True)
    with _exclusive(path):
        _validate_destination(path, source, refresh)
        active = index.recover(path)
        if active:
            _check_destination(path, active)
        stage = index.stage(path)
        saved = _checkpoint(stage)
        state, resumed = _target(store, source, active, saved)
        if state.get("expected", state["count"]) > max_rows:
            raise ValueError("index_row_limit")
        if state["kind"] == "unchanged":
            if active["file"][2] > max_bytes:
                raise ValueError("index_size_limit")
            with closing(index.read_db(path)) as db:
                index.check_seal(db, active)
                return _summary(
                    store, db, state, ready=True, resumed=False, batches=0, added=0
                )
        if not resumed:
            _initialize(path, state, active, max_bytes)
        with closing(sqlite3.connect(stage.as_uri() + "?mode=rw", uri=True)) as dest:
            _configure(dest, max_bytes)
            index.check_schema(dest)
            added = batches = 0
            while state["count"] < state["expected"]:
                if max_batches is not None and batches >= max_batches:
                    return _summary(
                        store,
                        dest,
                        state,
                        ready=False,
                        resumed=resumed,
                        batches=batches,
                        added=added,
                    )
                added += _batch(store, dest, state)
                batches += 1
            _verify(dest, state)
            result = _summary(
                store,
                dest,
                state,
                ready=True,
                resumed=resumed,
                batches=batches,
                added=added,
            )
        sealed = {key: state[key] for key in index.SEALED_FIELDS}
        with _snapshot(store, state):
            index.publish(path, active, sealed)
        return result
