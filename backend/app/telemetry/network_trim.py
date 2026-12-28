"""Remove delivery records once nothing reads them any more.

A batch answer and the receipts it created leave together, one day after the
events of their time. Every server keeps the last day before its second newest
batch, however long it stays silent: a collector repeats only its newest batch,
the nightly check also reads the one before it, and after a lost journal
position a server reads back ten minutes by its own clock. Records that its
newest batch names stay however old they are: the nightly check looks them up.
"""
from __future__ import annotations

import json

from . import network_incidents, network_totals

INTERVAL = 60   # seconds between two steps
BATCHES = 30    # answers per server in one step
RECEIPTS = 200  # per server in one step, rounded up to a whole batch
WINDOWS = 200   # settled analysis windows in one step
DAY_US = 86_400_000_000
_OWN_CONTEXT = """SELECT 1 FROM network_context c WHERE c.source_id=w.source_id AND c.boot_id=w.boot_id
    AND c.source_profile_revision=w.source_profile_revision AND c.src_ip=w.src_ip AND c.dst_ip=w.dst_ip
    AND c.monotonic_us BETWEEN w.monotonic_hour_us-? AND w.monotonic_hour_us+?"""


def trim(store, now):
    """One short transaction. A failure changes nothing and is tried again."""
    now_us = int(now * 1_000_000)
    with store.write_connection() as db:
        cutoff = now_us - store.retention_days * DAY_US
        event, context = (db.execute(f"SELECT coalesce(min(received_at_us),?) FROM {table}", (cutoff,)).fetchone()[0]
                          for table in ("network_events", "network_context"))
        before = min(cutoff, event) - DAY_US
        gone = [(source, *_deliveries(db, source, now_us, before)) for source, in db.execute(
            "SELECT source_id FROM network_sources ORDER BY source_id").fetchall()]
        # A window is analyzed again when its last context expires. A wrong clock may have
        # dated its own context later than all other context, so look for that as well.
        # A late record creates the window anew and still finds the loss of that hour.
        db.execute("DELETE FROM network_windows WHERE rowid IN (SELECT rowid FROM network_windows w "
                   f"WHERE dirty=0 AND updated_at<? AND NOT EXISTS ({_OWN_CONTEXT}) ORDER BY updated_at LIMIT ?)",
                   (min(before, context - DAY_US) / 1_000_000, network_incidents.WINDOW_US,
                    network_incidents.HOUR_US + network_incidents.WINDOW_US, WINDOWS))
        # Book last: in a full file the note may need a page, and the rows of one server
        # alone may free none, because they share their pages with the other servers.
        for source, kinds, answers in gone:
            if answers:
                network_totals.forget(db, source, kinds, answers)


def _deliveries(db, source, now_us, before):
    """Delete what one server no longer needs. Return what is still to be booked for it."""
    newest = db.execute("SELECT seq,received_at_us,response_json FROM network_batches WHERE source_id=? "
                        "ORDER BY seq DESC LIMIT 2", (source,)).fetchall()
    if len(newest) < 2:
        return [], []
    before = min(before, newest[1]["received_at_us"] - DAY_US)
    named = {item["event_id"] for item in json.loads(newest[0]["response_json"])["results"]}
    analyzed, last = (network_incidents.meta(db, name, 0) for name in ("cursor", "batch_cursor"))
    # The highest row number stays: once free it would be given out again, below
    # the analysis cursor, and that record would never be analyzed.
    highest = db.execute("SELECT max(rowid) FROM network_receipts").fetchone()[0]
    answers, receipts = [], []
    for seq, received, raw in db.execute(
            "SELECT seq,received_at_us,response_json FROM network_batches WHERE source_id=? AND seq<? AND seq<=? "
            "ORDER BY seq", (source, newest[1]["seq"], last)):
        if len(answers) >= BATCHES or len(receipts) >= RECEIPTS:
            break
        answer = json.loads(raw)
        if received >= before:
            # Dated while this clock was ahead: the date is still to come, or it has come but
            # the server's own clock says that the answer is old. It must not hold up the others.
            if received > now_us or answer["collected_at_us"] < before:
                continue
            break
        events = [item["event_id"] for item in answer["results"] if item["status"] != "duplicate"]
        # One lookup each: a join with the list makes SQLite read every receipt of the server.
        created = [row for event in events for row in db.execute(
            "SELECT rowid,kind FROM network_receipts WHERE source_id=? AND event_id=?", (source, event))]
        if any(row["rowid"] > analyzed for row in created):
            break
        if not named.isdisjoint(events) or any(row["rowid"] == highest for row in created):
            continue
        answers.append((seq, answer))
        receipts += created
    db.executemany("DELETE FROM network_receipts WHERE rowid=?", [(row["rowid"],) for row in receipts])
    db.executemany("DELETE FROM network_batches WHERE seq=?", [(seq,) for seq, _ in answers])
    return [row["kind"] for row in receipts], answers
