"""Sparse, transactionally maintained time index over immutable batch reports.

Versioned keys in the existing metadata table keep the strict v2 schema and
the old reader compatible. A legacy writer leaves an observable sequence
discontinuity. Unindexed prefixes are verified under the caller's read budget.
"""
from __future__ import annotations

import json

HISTORY_SIGNALS = frozenset({"journal_cursor_unavailable", "profile_boundary", "coverage_start"})
FALLBACK_LIMIT = 4096


def _prefix(source):
    return f"coverage.v1:{len(source)}:{source}:"


def _tail(db, source, limit=1):
    return [row[0] for row in db.execute(
        "SELECT seq FROM network_batches INDEXED BY network_batches_source "
        "WHERE source_id=? ORDER BY seq DESC LIMIT ?", (source, limit))]


def _position(db, prefix, latest):
    row = db.execute("SELECT value FROM network_meta WHERE key=?", (prefix + "position",)).fetchone()
    if row:
        try:
            through, legacy = json.loads(row[0])
            if type(through) is int and type(legacy) is int and through == latest and 0 <= legacy <= through:
                return legacy
        except (ValueError, TypeError, RecursionError):
            pass  # A broken derived cursor must not prevent new durable receipts.
    return latest


def _save(db, prefix, latest, legacy):
    db.execute("INSERT OR REPLACE INTO network_meta VALUES(?,?)",
               (prefix + "position", json.dumps([latest, legacy])))


def _bounds(receipt, source):
    reports = receipt["reports"]
    collected, received = receipt["collected_at_us"], receipt["received_at_us"]
    if (receipt["source_id"] != source or not isinstance(reports, list)
            or type(collected) is not int or type(received) is not int):
        raise ValueError("invalid coverage input")
    if not HISTORY_SIGNALS.isdisjoint(reports):
        # Delayed delivery must not hide a signal collected inside the window.
        return min(collected, received), max(collected, received)
    return None


def _index(db, prefix, seq, bounds):
    if bounds:
        lower, upper = bounds
        key = f"{prefix}gap:{upper:020d}:{seq}"
        db.execute("INSERT OR REPLACE INTO network_meta VALUES(?,?)", (key, str(lower)))


def append(db, receipt):
    """Called only on first delivery, inside the original writer transaction."""
    source = receipt["source_id"]
    prefix = _prefix(source)
    latest, *previous = _tail(db, source, 2)
    legacy = _position(db, prefix, previous[0]) if previous else 0
    _index(db, prefix, latest, _bounds(receipt, source))
    _save(db, prefix, latest, legacy)


def _legacy(db, source, through, limit):
    return db.execute("SELECT seq,response_json FROM network_batches INDEXED BY network_batches_source "
                      "WHERE source_id=? AND seq<=? ORDER BY seq DESC LIMIT ?", (source, through, limit))


def backfill(store, source, *, limit=100):
    """One restartable page. False means the index still has an older prefix."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("invalid page size")
    prefix = _prefix(source)
    with store.write_connection() as db:
        tail = _tail(db, source)
        if not tail:
            raise ValueError("unknown source")
        legacy = _position(db, prefix, tail[0])
        rows = list(_legacy(db, source, legacy, limit + 1))
        for seq, raw in rows[:limit]:
            _index(db, prefix, seq, _bounds(json.loads(raw), source))
        pending = rows[limit][0] if len(rows) > limit else 0
        _save(db, prefix, tail[0], pending)
    return not pending


def window_gap(db, source, start, end):
    """True for overlap, False for verified absence, None when unverifiable."""
    prefix = _prefix(source)
    tail = _tail(db, source)
    if not tail:
        return None
    legacy = _position(db, prefix, tail[0])
    if db.execute("SELECT 1 FROM network_meta WHERE key>=? AND key<? AND CAST(value AS INTEGER)<=? LIMIT 1",
                  (prefix + f"gap:{max(0, start):020d}:", prefix + "gap;", end)).fetchone():
        return True
    if legacy:
        for index, (_, raw) in enumerate(_legacy(db, source, legacy, FALLBACK_LIMIT + 1)):
            if index >= FALLBACK_LIMIT:
                return None
            bounds = _bounds(json.loads(raw), source)
            if bounds and bounds[0] <= end and bounds[1] >= start:
                return True
    return False
