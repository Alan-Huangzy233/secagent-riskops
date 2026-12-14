"""Optional read-only index for retained network v2 observations.

Only the explicit offline builder creates projections. Readers recheck scoped
retention anchors and hydrate authorized hits from one source database snapshot.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from ..telemetry import network_search as ns
from ..telemetry.network_classify import classify_event
from . import network_projection as index
from .network_projection import Expired as Expired

_marker = index.marker
FORMAT = index.FORMAT
BATCH = index.BATCH

MAX_TAIL = 256


def build(store, path, **limits):
    """Create a new generation only, preserving the original no-overwrite API."""
    from .network_refresh import assemble

    return assemble(store, path, refresh=False, **limits)


def refresh(store, path, **limits):
    """Explicit offline initial, incremental or recovery build."""
    from .network_refresh import assemble

    return assemble(store, path, refresh=True, **limits)


def _validate_retention(db, side, source_id, meta):
    if meta["format"] == 1:
        return
    index.check_seal(side, meta)
    boundary = side.execute(
        "SELECT * FROM source_state WHERE source=?", (source_id,)
    ).fetchone()
    if boundary is None:
        return
    # Prefix cleanup is ordered by received_at_us,seq, not by seq. If any
    # record in this source's indexed set was purged, its minimum is gone.
    if (
        not db.execute(
            "SELECT 1 FROM network_events WHERE source_id=? AND seq=? AND event_id=? "
            "AND received_at_us=?",
            (
                source_id,
                boundary["first_seq"],
                boundary["first_event"],
                boundary["first_us"],
            ),
        ).fetchone()
        or not db.execute(
            "SELECT 1 FROM network_events WHERE source_id=? AND seq=? AND event_id=?",
            (source_id, boundary["high"], boundary["last_event"]),
        ).fetchone()
    ):
        raise Expired("retention_changed")


def _event(db, budget, source_id, ref):
    row = db.execute(
        index.COLUMNS + "WHERE seq=? AND source_id=?",
        (ns.MAX_RECORD_BYTES, ref["seq"], source_id),
    ).fetchone()
    if row is None:
        raise Expired("retention_changed")
    return ns._event(row, source_id, budget)


def _indexed(db, budget, path, meta, generation, query, lower, end, limit, snapshot):
    source_id = query["source_id"]
    args = [source_id, query["ip"]]
    transport = query.get("protocol")
    if transport:
        args.append(transport)
    sql = index.SEEK.format(extra="AND transport=?" if transport else "")
    with ns._snapshot(SimpleNamespace(path=path), budget) as side:
        _validate_retention(db, side, source_id, meta)
        refs = side.execute(sql, (*args, *lower, end, snapshot, limit + 1)).fetchall()
    if index.identity(path, private=True) != meta["file"]:
        raise Expired("index_changed")

    # Apply both the source and the pinned receipt boundary *before* LIMIT.
    # Probe only small keys, so an overflowing group cannot spend the shared
    # JSON budget on its first 256 unusable rows.
    tail = db.execute(
        "SELECT seq,event_id,journal_realtime_us,received_at_us "
        "FROM network_events INDEXED BY network_events_source "
        "WHERE source_id=? AND seq>? AND seq<=? ORDER BY seq LIMIT ?",
        (source_id, meta["high"], snapshot, MAX_TAIL + 1),
    ).fetchall()
    if len(tail) > MAX_TAIL:
        raise Expired("tail_limit", generation, len(tail))

    items = []
    for ref in refs:
        event = _event(db, budget, source_id, ref)
        if (
            event["event_id"] != ref["event"]
            or event["src_ip"] != query["ip"]
            or event["journal_realtime_us"] != ref["stamp"]
            or ref["seq"] > meta["high"]
            or classify_event(event)["transport"] != ref["transport"]
        ):
            raise Expired("index_changed")
        items.append(event)
    for row in tail:
        key = (row["journal_realtime_us"], row["seq"])
        if not lower < key <= (end, snapshot):
            continue
        event = _event(db, budget, source_id, row)
        if event["src_ip"] == query["ip"] and (
            not transport or classify_event(event)["transport"] == transport
        ):
            items.append(event)
    items.sort(key=lambda item: (item["journal_realtime_us"], item["seq"]))
    projection = index.status(
        "pending_tail" if tail else "current", generation, len(tail)
    )
    return items, projection, [list(row) for row in tail]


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
    # A rename may land between reading a seal and opening the SQLite file,
    # or between the source snapshot and the seal. Retry once with the same
    # deadline, VM and byte counters. Never continue an old cursor in a new era.
    for retry in (True, False):
        try:
            return _read(
                store, path, query, start, end, limit, binding, position, budget
            )
        except Expired as exc:
            if (
                not retry
                or path is None
                or exc.projection["reason"] not in ("source_changed", "index_changed")
            ):
                raise
            budget.check()


def _read(store, path, query, start, end, limit, binding, position, budget):
    source_id = query["source_id"]
    try:
        source_path = Path(store.path).resolve(strict=True)
        ident = index.identity(source_path)[:2]
        with ns._snapshot(store, budget) as db:
            ns._validate_schema(db, budget)
            high = ns._highwater(db)
            generation = "direct"
            projection = None
            if path is not None:
                path = Path(path)
                if not path.is_absolute():
                    raise ns.NetworkSearchUnavailable()
                meta, generation = index.load(path, db, ident, high)
                # Pinned positions contain only an authorized source's last key.
                row = db.execute(
                    "SELECT seq FROM network_events INDEXED BY network_events_source "
                    "WHERE source_id=? ORDER BY seq DESC LIMIT 1",
                    (source_id,),
                ).fetchone()
                high = row[0] if row else 0
            snapshot = high if position is None else position["high"]
            if position is not None and (
                snapshot > high or position.get("generation") != generation
            ):
                raise Expired()
            boundary = position["after"] if position else None
            if path is None:
                guard_keys = [index.retention(db), index.anchor(db, snapshot)]
                items, token = ns._page(
                    db, budget, query, start, end, limit, binding, snapshot, boundary
                )
                more = token is not None
            else:
                result, projection, guard_keys = _indexed(
                    db,
                    budget,
                    path,
                    meta,
                    generation,
                    query,
                    tuple(boundary or (start, 0)),
                    end,
                    limit,
                    snapshot,
                )
                items, more = result[:limit], len(result) > limit
            guard = hashlib.sha256(
                ns._json([binding, ident, guard_keys, generation])
            ).hexdigest()
            if position is not None and position["guard"] != guard:
                raise Expired()
            next_position = None
            if more:
                item = items[-1]
                next_position = dict(
                    high=snapshot,
                    guard=guard,
                    generation=generation,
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
            if index.identity(Path(store.path).resolve(strict=True))[:2] != ident:
                raise Expired("source_changed")
            return dict(
                items=items,
                position=next_position,
                indexed=path is not None,
                projection=projection,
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
