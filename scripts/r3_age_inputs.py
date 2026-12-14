"""Synthetic wall-clock collector run. This oracle has no application imports."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

if __package__:
    from . import r2_writes_plan as plan
else:
    import r2_writes_plan as plan

require = plan.require
BASE = 1735689600
STEPS = 60
CYCLES = 24
PERIOD = 15
HOLD = (4, 45)
BACKUP = 31
EXITS = ("closed", "uncommitted", "unanswered", "acknowledged")
STATUS = (0, 51, 52, 53)
CAP = 96 * 1024**2
RSS = 384 * 1024**2
EXPECTED_TRIGGERS = tuple(plan.TRIGGERS)


def stamp(i):
    return datetime.fromtimestamp(BASE + 1800 * i, timezone.utc)


def iso(i):
    return stamp(i).isoformat(timespec="microseconds").replace("+00:00", "Z")


def source(i):
    return plan.SOURCES[i % 3]


def width(i):
    return {5: 0, 9: 200}.get(i % 24, 20)


def record(i, n):
    return dict(
        event_id=f"record-{i:04d}-{n:03d}",
        timestamp=iso(i),
        message="Scheduled local check" if n % 3 else f"Sample {i} / {n}",
        identifier="systemd",
    )


def packet(i, *, legacy=False):
    if legacy:
        records = [record(i, 500)]
    else:
        records = [record(i, n) for n in range(width(i))]
        if records and i % 13 == 3:
            records.append(records[-1])
        # This new batch references an event whose raw row has expired.
        if i >= 16 * 48 and i % 5 == 0:
            records.append(record(i % 3, 0))
    return dict(
        source_id=source(i),
        hostname=plan.HOST,
        batch_id=("legacy-" if legacy else "batch-") + str(i),
        records=records,
        collected_at=iso(i),
    )


def ack(row):
    return {k: row[k] for k in ("accepted", "duplicates", "durable", "replayed_batch")}


def expected(i, *, legacy=False, replay=False):
    n = 0 if replay else 1 if legacy else width(i)
    return dict(
        accepted=n,
        duplicates=len(packet(i, legacy=legacy)["records"]) - n,
        durable=True,
        replayed_batch=replay,
    )


def digest_raw(value):
    return "sha256:" + plan.digest(value)


def _lines(rows):
    h = hashlib.sha256()
    for row in rows:
        h.update(plan.encode(row) + b"\n")
    return h.hexdigest()


class Oracle:
    """Model retention, raw record fingerprints and both kinds of replay."""

    def __init__(self):
        self.receipts = {}
        self.batches = {}
        self.events = {}
        self.accepted = Counter()
        self.duplicates = Counter()
        self.cleaned = None

    def advance(self, i, *, legacy=False, replay=False):
        body = packet(i, legacy=legacy)
        reply = expected(i, legacy=legacy, replay=replay)
        sid = body["source_id"]
        key = (sid, body["batch_id"])
        self.duplicates[sid] += reply["duplicates"]
        if replay:
            require(key in self.batches, "replay_without_receipt")
            return
        require(key not in self.batches, "repeated_batch")
        self.accepted[sid] += reply["accepted"]
        hashes = []
        added = 0
        for raw in body["records"]:
            fields = dict(raw, unit="", priority=None)
            fingerprint = digest_raw(fields)
            hashes.append(fingerprint)
            uid = sid, raw["event_id"]
            if uid in self.receipts:
                require(self.receipts[uid][0] == fingerprint, "conflicting_fixture")
                continue
            added += 1
            self.receipts[uid] = (fingerprint, iso(i))
            doc = dict(
                **fields,
                source_id=sid,
                hostname=plan.HOST,
                record_hash=fingerprint,
                event_type="non_sshd",
                ssh_user=None,
                src_ip=None,
                received_at=iso(i),
                message_hash="sha256:"
                + hashlib.sha256(raw["message"].encode()).hexdigest(),
                event_ts=stamp(i).timestamp(),
            )
            self.events[uid] = (i, plan.digest(doc))
        require(added == reply["accepted"], "fixture_count")
        payload = digest_raw(dict(hostname=plan.HOST, record_hashes=hashes, error=None))
        result = dict(
            **reply, source_id=sid, batch_id=key[1], last_seen=iso(i), incident_ids=[]
        )
        self.batches[key] = (payload, iso(i), len(hashes), plan.digest(result))

        # The collector removes up to 1,000 expired records per transaction.
        # A day is marked only after the complete expired prefix has gone.
        if self.cleaned != i // 48:
            stale = [
                uid for uid, (index, _) in self.events.items() if index < i - 14 * 48
            ]
            # All equal-time ties disappear on the next page before any
            # checkpoint at which we compare retained sets.
            for uid in stale[:1000]:
                del self.events[uid]
            if len(stale) <= 1000:
                self.cleaned = i // 48

    def snapshot(self):
        retained = Counter(s for s, _ in self.events)
        return dict(
            events=len(self.events),
            receipts=len(self.receipts),
            batches=len(self.batches),
            source_counts={
                s: [self.accepted[s], self.duplicates[s], retained[s]]
                for s in plan.SOURCES
            },
            event_sha256=_lines(
                (s, key, self.events[s, key][1]) for s, key in sorted(self.events)
            ),
            receipt_sha256=_lines(
                (*k, *self.receipts[k]) for k in sorted(self.receipts)
            ),
            batch_sha256=_lines((*k, *self.batches[k]) for k in sorted(self.batches)),
        )


def _stored_events(db):
    keys = (
        "source_id",
        "event_id",
        "hostname",
        "timestamp",
        "event_ts",
        "received_at",
        "event_type",
        "src_ip",
        "ssh_user",
    )
    for row in db.execute("""SELECT source_id,event_id,hostname,timestamp,event_ts,
        received_at,event_type,src_ip,ssh_user,record_json,incident_id
        FROM events ORDER BY source_id,event_id"""):
        doc = json.loads(row[-2])
        require(
            row[-1] is None and tuple(doc[k] for k in keys) == row[:-2], "event_columns"
        )
        yield row[0], row[1], plan.digest(doc)


def scan(db):
    """Read the live WAL-aware database without running any migrations."""
    require(
        db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
        and db.execute("PRAGMA foreign_key_check").fetchone() is None,
        "integrity",
    )
    require(
        db.execute(
            "SELECT ready,enabled FROM event_totals_progress WHERE id=1"
        ).fetchone()
        == (1, 1)
        and tuple(
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_schema WHERE tbl_name='events' AND type='trigger' ORDER BY name"
            )
        )
        == EXPECTED_TRIGGERS,
        "totals_disabled",
    )
    raw = dict(db.execute("SELECT source_id,count(*) FROM events GROUP BY source_id"))
    require(
        raw
        == dict(
            db.execute(
                "SELECT source_id,sum(n) FROM event_totals WHERE n>0 GROUP BY source_id"
            )
        ),
        "totals_drift",
    )
    sources = {
        s: [n, d, raw.get(s, 0)]
        for s, n, d in db.execute(
            "SELECT source_id,accepted_total,duplicate_total FROM sources"
        )
    }
    return dict(
        events=sum(raw.values()),
        receipts=db.execute("SELECT count(*) FROM event_receipts").fetchone()[0],
        batches=db.execute("SELECT count(*) FROM batches").fetchone()[0],
        source_counts=sources,
        event_sha256=_lines(_stored_events(db)),
        receipt_sha256=_lines(
            db.execute(
                "SELECT source_id,event_id,record_hash,received_at FROM event_receipts ORDER BY source_id,event_id"
            )
        ),
        batch_sha256=_lines(
            (s, k, h, at, n, plan.digest(json.loads(doc)))
            for s, k, h, at, n, doc in db.execute(
                "SELECT source_id,batch_id,payload_hash,received_at,record_count,response_json FROM batches ORDER BY source_id,batch_id"
            )
        ),
    )


def files():
    return {
        name: plan.sha_file(Path(__file__).resolve().with_name(name))
        for name in ("r3_age.py", "r3_age_inputs.py", "r3_age_worker.py")
    }
