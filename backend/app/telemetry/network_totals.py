"""Read the v2 source counters and index quiet heartbeats without schema changes."""
from __future__ import annotations

import json

_KEY = "capacity.empty.v1"
_REMOVED = "trim.v1"


def removed(db):
    """Receipts deleted by network_trim: {source: [accepted, rejected]}. An older release ignores the key."""
    row = db.execute("SELECT value FROM network_meta WHERE key=?", (_REMOVED,)).fetchone()
    return json.loads(row[0]) if row else {}


def forget(db, source, kinds, answers):
    """In the transaction that deletes them: what is stored plus what is noted stays the lifetime total."""
    note = removed(db)
    accepted, rejected = note.get(source, (0, 0))
    events = kinds.count("event")
    note[source] = [accepted + events, rejected + len(kinds) - events]
    db.execute("INSERT OR REPLACE INTO network_meta VALUES(?,?)", (_REMOVED, json.dumps(note)))
    seq = _latest(db)
    legacy, total = _progress(db, seq)
    _save(db, seq, legacy, total - sum(_quiet(answer) for at, answer in answers if at > legacy))


def counts(db):
    # Both counters are updated transactionally with the immutable receipt.
    # The old format is append-only. A rowid discontinuity or an older import
    # disagrees with the high water mark, so consult the authoritative table.
    sources, receipts = db.execute(
        "SELECT count(*),coalesce(sum(accepted_total+rejected_total),0) FROM network_sources").fetchone()
    high = db.execute("SELECT coalesce(max(rowid),0) FROM network_receipts").fetchone()[0]
    if receipts != high:
        receipts = db.execute("SELECT count(*) FROM network_receipts").fetchone()[0]
    else:
        receipts -= sum(map(sum, removed(db).values()))
    return {"events": db.execute("SELECT count(*) FROM network_events").fetchone()[0],
            "batches": db.execute("SELECT count(*) FROM network_batches").fetchone()[0],
            "sources": sources, "receipts": receipts}


def _quiet(ack):
    # Exclude warnings, coverage boundaries and partial/catch-up deliveries.
    if not isinstance(ack["results"], list) or not isinstance(ack["reports"], list):
        raise ValueError("invalid network receipt")
    return int(ack["caught_up"] is True and not ack["results"] and not ack["reports"])


def _progress(db, latest):
    row = db.execute("SELECT value FROM network_meta WHERE key=?", (_KEY,)).fetchone()
    if row:
        try:
            seq, legacy, total = json.loads(row[0])
            if (all(type(v) is int for v in (seq, legacy, total))
                    and seq == latest and 0 <= legacy <= latest and 0 <= total <= latest - legacy):
                return legacy, total
        except (TypeError, ValueError, RecursionError):
            pass
    return latest, 0


def _latest(db):
    return db.execute("SELECT coalesce(max(seq),0) FROM network_batches").fetchone()[0]


def _save(db, seq, legacy, total):
    db.execute("INSERT OR REPLACE INTO network_meta VALUES(?,?)", (_KEY, json.dumps([seq, legacy, total])))


def append(db, response):
    seq, *prior = (r[0] for r in db.execute("SELECT seq FROM network_batches ORDER BY seq DESC LIMIT 2"))
    legacy, total = _progress(db, prior[0] if prior else 0)
    _save(db, seq, legacy, total + _quiet(response))


def empty_heartbeats(db):
    legacy, total = _progress(db, _latest(db))
    # The answers that were never counted are the oldest ones. Once all have been removed the number is right.
    uncounted = db.execute("SELECT 1 FROM network_batches WHERE seq<=? LIMIT 1", (legacy,)).fetchone()
    return None if uncounted else total


def backfill(store, *, limit=100):
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("invalid network summary page size")
    with store.write_connection() as db:
        seq = _latest(db)
        legacy, total = _progress(db, seq)
        processed = 0
        if legacy:
            rows = db.execute("SELECT seq,response_json FROM network_batches WHERE seq<=? "
                              "ORDER BY seq DESC LIMIT ?", (legacy, limit + 1))
            legacy = 0
            for n, (identity, raw) in enumerate(rows):
                if n == limit:
                    legacy = identity
                    break
                total += _quiet(json.loads(raw))
                processed += 1
            _save(db, seq, legacy, total)
        return {"processed": processed, "ready": not legacy}


def reset(store):
    with store.write_connection() as db:
        db.execute("DELETE FROM network_meta WHERE key=?", (_KEY,))


def verify(store):
    with store.connection() as db:
        if not db.in_transaction:
            db.execute("BEGIN")
        derived = counts(db)
        raw = {k: db.execute(f"SELECT count(*) FROM network_{k}").fetchone()[0] for k in derived}
        quiet = sum(_quiet(json.loads(r[0])) for r in db.execute("SELECT response_json FROM network_batches"))
        total = empty_heartbeats(db)
        # Opposite drift in two sources can cancel in a grand total.
        gone = removed(db)
        lifetime = {row[0]: [row[1], row[2]] for row in db.execute(
            "SELECT source_id,accepted_total,rejected_total FROM network_sources")}
        actual = {source: list(gone.get(source, (0, 0))) for source in lifetime}
        for source, rejection, number in db.execute(
                "SELECT source_id,kind='rejection',count(*) FROM network_receipts GROUP BY 1,2"):
            actual.setdefault(source, [0, 0])[rejection] += number
        drift = sum(lifetime.get(source) != numbers for source, numbers in actual.items())
        return {"ready": total is not None, "differing_groups": drift + sum(raw[k] != derived[k] for k in raw),
                "heartbeat_difference": None if total is None else total - quiet,
                "source_receipt_difference": sum(map(sum, lifetime.values())) - sum(map(sum, gone.values()))
                - raw["receipts"]}
