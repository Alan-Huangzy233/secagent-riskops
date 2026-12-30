"""Remove the receipts of SSH lines and deliveries that can no longer come a second time.

A receipt outlives its line, so that a line which is sent again is recognized. But a
collector goes on where it stopped, repeats only its newest delivery, and after a lost
journal position reads back ten minutes. So a receipt leaves one day after its line has
expired, except:

* Of every server stay the receipts of the last day before its latest line, and its
  deliveries of the last day before its last contact, however long ago that was. So a copy
  that is put back after months still recognizes what is sent again.
* The receipt of a line that is evidence of an incident stays as long as the evidence.
* The newest receipt stays. Pages of the log view are bound to its row number, and once
  free that number would be given out again.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import threading
import time

FIRST_SECONDS = 600  # After a start the collectors catch up first.
STEP_SECONDS = 5     # Between two steps, and at least ten times as long as the last one took.
IDLE_SECONDS = 3600  # Nothing is old enough at the moment.
HELD_SECONDS = 60
RETRY_SECONDS = 600
# Looked at in one step. The names of deliveries are random, so nearly every one is on another page of the index.
ROWS = {"event_receipts": 5000, "batches": 500}
HELD_PAGES = 2000    # So much of the write-ahead log may wait for a long reader.

logger = logging.getLogger(__name__)

# The last subquery reads the index entry that will be deleted: then only a few neighbouring
# pages have to come from the disk while the lock is held.
_LOOK = {
    "event_receipts": """SELECT rowid,source_id,received_at,
        EXISTS (SELECT 1 FROM events e WHERE e.source_id=r.source_id AND e.event_id=r.event_id),
        EXISTS (SELECT 1 FROM incident_evidence i WHERE i.source_id=r.source_id AND i.event_id=r.event_id),
        (SELECT s.rowid FROM event_receipts s WHERE s.source_id=r.source_id AND s.event_id=r.event_id)
        FROM event_receipts r""",
    "batches": """SELECT rowid,source_id,received_at,0,0,
        (SELECT s.rowid FROM batches s WHERE s.source_id=r.source_id AND s.batch_id=r.batch_id)
        FROM batches r""",
}


def _iso(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _kept(db, before):
    """For each server the time from which on its receipts and its deliveries stay. A server that is not listed keeps all."""
    receipts, deliveries = {}, {}
    for source, line, contact in db.execute("SELECT source_id,last_event_at,last_seen FROM sources").fetchall():
        for kept, latest in (receipts, line), (deliveries, contact):
            if latest:
                kept[source] = min(before, _iso(datetime.fromisoformat(latest) - timedelta(days=1)))
    return {"event_receipts": receipts, "batches": deliveries}


def _ranges(rows, kept, before, now):
    """What may go, as ranges of row numbers, and the last row that is decided."""
    ranges, end, joined = [], None, False
    for row, source, received, stored, evidence, _ in rows:
        # A receipt from the future was written while this clock was ahead. It stays, but does not hold up the
        # others until its date has come. After a new start then, they wait until it is old enough itself.
        if received <= now and (stored or before <= received):
            break
        old = not evidence and received < kept.get(source, "")
        if old and joined:
            ranges[-1][1] = row
        elif old:
            ranges.append([row, row])
        end, joined = row, old
    return ranges, end


def trim(store, position, *, now=None):
    """One step in both tables. ``position`` holds the last decided row of each. True: there is more to look at."""
    now = now or datetime.now(timezone.utc)
    before = _iso(now - timedelta(days=store.retention_days + 1))
    # Only this module removes receipts, new ones get higher numbers, and only stored lines become
    # evidence. So what is decided here, without the lock, is still right when it is deleted.
    with store._connection(operation="receipt_look") as db:
        kept = _kept(db, before)
        found = {table: db.execute(f"{look} WHERE rowid>? AND rowid<(SELECT max(rowid) FROM {table}) ORDER BY rowid LIMIT ?",
                                   (position.get(table, 0), ROWS[table])).fetchall() for table, look in _LOOK.items()}
    more = False
    for table, rows in found.items():
        ranges, end = _ranges(rows, kept[table], before, _iso(now))
        if ranges:
            # The last connection writes the log back while it closes, and until then nobody can begin to read.
            # So a second one stays open and does that afterwards, while all others go on.
            with store._connection(transaction=False, operation="receipt_log") as log:
                with store._connection(write=True, operation="receipt_trim") as db:
                    db.execute("PRAGMA secure_delete=ON")  # The backup copies leave out pages of zeros.
                    db.executemany(f"DELETE FROM {table} WHERE rowid BETWEEN ? AND ?", ranges)
                _write_back(log)
        if end is not None:
            position[table] = end
            more = more or len(rows) == ROWS[table]
    return more


def _write_back(db):
    """Pages of the log that could not be written to the file, because somebody still reads from before them."""
    _, pages, written = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
    return pages - written


def held(store):
    """Whether a long reader, such as the nightly copy, keeps SQLite from starting its log anew.

    Until it has finished, every deletion would only make the log longer.
    """
    with store._connection(transaction=False, operation="receipt_log") as db:
        return _write_back(db) > HELD_PAGES


class TrimWorker:
    """One thread. It begins at the first row after every start and keeps no state in the database."""

    def __init__(self, store):
        self.store, self.stop, self.position = store, threading.Event(), {}
        self.thread = threading.Thread(target=self._run, name="receipt-trim", daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=35)

    def step(self):
        """How long to wait until the next one."""
        began = time.monotonic()
        try:
            if held(self.store):
                return HELD_SECONDS
            more = trim(self.store, self.position)
        except Exception as error:  # Trouble here must not stop anything else, and the thread has to go on.
            logger.warning("telemetry_receipts error=%s", type(error).__name__)
            return RETRY_SECONDS
        return max(STEP_SECONDS, 10 * (time.monotonic() - began)) if more else IDLE_SECONDS

    def _run(self):
        wait = FIRST_SECONDS
        while not self.stop.wait(wait):
            wait = self.step()
