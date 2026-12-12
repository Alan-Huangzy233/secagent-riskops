"""Rebuildable event counters. Neither receipts nor cases are derived from them.

A composite primary-key prefix remains stable under VACUUM. While the initial
prefix is incomplete, readers use their original query. Writers, including an
older build, update only the covered part inside the transaction of the event.
"""
from __future__ import annotations

from collections import Counter
import sqlite3


def _change(ref):
    # Both identifiers below are constants, never caller-supplied SQL.
    increment = ref == "NEW"
    scope = f"""(SELECT ready OR
        (last_source IS NOT NULL AND ({ref}.source_id,{ref}.event_id)<=(last_source,last_event))
        FROM event_totals_progress WHERE id=1 AND enabled)"""
    if increment:
        return f"""INSERT INTO event_totals(source_id,kind,n)
            SELECT NEW.source_id, NEW.event_type, 1 WHERE {scope}
            ON CONFLICT(source_id,kind) DO UPDATE SET n=n+1;"""
    return f"""UPDATE event_totals SET n=n-1
        WHERE source_id=OLD.source_id AND kind=OLD.event_type AND {scope};"""


_TRIGGERS = {
    "event_total_add": ("INSERT", _change("NEW")),
    "event_total_remove": ("DELETE", _change("OLD")),
    "event_total_edit": ("UPDATE OF source_id,event_id,event_type", _change("OLD") + _change("NEW")),
}


def install(db: sqlite3.Connection):
    """Constant-sized installation in the caller's BEGIN IMMEDIATE."""
    existed = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='event_totals'").fetchone()
    db.execute("""CREATE TABLE IF NOT EXISTS event_totals(
        source_id TEXT NOT NULL, kind TEXT NOT NULL, n INTEGER NOT NULL CHECK(n>=0),
        PRIMARY KEY(source_id,kind)) WITHOUT ROWID""")
    db.execute("""CREATE TABLE IF NOT EXISTS event_totals_progress(
        id INTEGER PRIMARY KEY CHECK(id=1), ready INTEGER NOT NULL, enabled INTEGER NOT NULL,
        last_source TEXT, last_event TEXT)""")
    intact = bool(existed)
    for name, (event, body) in _TRIGGERS.items():
        row = db.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
        statement = f"CREATE TRIGGER {name} AFTER {event} ON events BEGIN {body} END"
        if row and row[0] == statement:
            continue
        intact = False
        db.execute(f"DROP TRIGGER IF EXISTS {name}")
        db.execute(statement)
    state = db.execute("SELECT enabled FROM event_totals_progress WHERE id=1").fetchone()
    if not state or not intact:
        # Do not trust a partial restore or scan historical events during startup.
        clean = not db.execute("SELECT 1 FROM event_totals LIMIT 1").fetchone()
        ready = clean and not db.execute("SELECT 1 FROM events LIMIT 1").fetchone()
        db.execute("INSERT OR REPLACE INTO event_totals_progress VALUES(1,?,?,NULL,NULL)",
                   (int(ready), state[0] if state else 1))


def read(db, source, failures, successes):
    if not db.execute("SELECT 1 FROM event_totals_progress WHERE id=1 AND enabled AND ready").fetchone():
        return None
    counts = [0, 0, 0]
    for kind, n in db.execute("SELECT kind,n FROM event_totals WHERE source_id=?", (source,)):
        counts[0] += n
        if kind in failures:
            counts[1] += n
        elif kind in successes:
            counts[2] += n
    return counts


def reset(store, *, disable=False):
    """Explicit rollback/rebuild. Only derived counters are discarded."""
    with store._connection(write=True, operation="summary_reset") as db:
        db.execute("UPDATE event_totals_progress SET enabled=?,ready=0,last_source=NULL,last_event=NULL",
                   (int(not disable),))
        db.execute("DELETE FROM event_totals")


def backfill(store, *, limit=500):
    if type(limit) is not int or not 1 <= limit <= 2000:
        raise ValueError("invalid event summary page size")
    with store._connection(write=True, operation="summary_backfill") as db:
        ready, enabled, source, event = db.execute(
            "SELECT ready,enabled,last_source,last_event FROM event_totals_progress WHERE id=1").fetchone()
        if not enabled:
            raise ValueError("summaries disabled")
        if ready:
            return {"processed": 0, "ready": True}
        if source is None:
            # Handle any untrusted remnants from partial restores in bounded pages.
            deleted = db.execute("""DELETE FROM event_totals WHERE (source_id,kind) IN (
                SELECT source_id,kind FROM event_totals LIMIT ?)""", (limit,)).rowcount
            if deleted == limit:
                return {"processed": 0, "ready": False}
        where, args = ("", ()) if source is None else (
            "WHERE (source_id,event_id)>(?,?)", (source, event))
        rows = db.execute(f"""SELECT source_id,event_id,event_type FROM events {where}
            ORDER BY source_id,event_id LIMIT ?""", (*args, limit + 1)).fetchall()
        page = rows[:limit]
        grouped = Counter((row[0], row[2]) for row in page)
        db.executemany("""INSERT INTO event_totals VALUES(?,?,?)
            ON CONFLICT(source_id,kind) DO UPDATE SET n=n+excluded.n""",
            [(s, kind, n) for (s, kind), n in grouped.items()])
        if page:
            source, event = page[-1][:2]
        done = len(rows) <= limit
        db.execute("UPDATE event_totals_progress SET ready=?,last_source=?,last_event=? WHERE id=1",
                   (int(done), source, event))
        return {"processed": len(page), "ready": done}


def verify(store):
    """Explicit full reconciliation in one coherent read snapshot."""
    with store._connection(operation="summary_verify") as db:
        ready, enabled = db.execute("SELECT ready,enabled FROM event_totals_progress WHERE id=1").fetchone()
        if not ready or not enabled:
            return {"ready": False, "differing_groups": None}
        different = db.execute("""WITH raw AS (
            SELECT source_id,event_type AS kind,count(*) AS n FROM events GROUP BY source_id,event_type),
            derived AS (SELECT source_id,kind,n FROM event_totals WHERE n>0)
            SELECT count(*) FROM (
                SELECT * FROM (SELECT * FROM raw EXCEPT SELECT * FROM derived)
                UNION ALL SELECT * FROM (SELECT * FROM derived EXCEPT SELECT * FROM raw))""").fetchone()[0]
        return {"ready": True, "differing_groups": different}
