"""Exercise the existing online backup helper against a private synthetic writer.

No database, input or output path is accepted. All files live in a newly
created temporary directory. This is a rehearsal of known receipt boundaries.
It cannot authorize the restore of a real system or identify an unknown head.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
from unittest.mock import patch

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.telemetry import store

HOST = "backup.example.invalid"
SOURCE = "snapshot-fixture"
START = datetime(2024, 2, 25, 9, 0, tzinfo=timezone.utc)
AT = (
    START,
    START + timedelta(seconds=1),
    START + timedelta(days=15),
    START + timedelta(days=15, seconds=3),
)
WIDTHS = (20, 65, 0, 1)
HELPER = Path(__file__).resolve().with_name("backup_telemetry.py")


def _require(condition, label):
    if not condition:
        raise ValueError(label)


def _encode(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )


def _hash(text):
    return "sha256:" + sha256(text.encode()).hexdigest()


def _stamp(i):
    return AT[i].isoformat(timespec="microseconds").replace("+00:00", "Z")


def _packet(i):
    return dict(
        source_id=SOURCE,
        hostname=HOST,
        batch_id=f"check-{i}",
        collected_at=_stamp(i),
        records=[
            dict(
                event_id=f"review-{i}-{n:03d}",
                timestamp=_stamp(i),
                identifier="systemd",
                unit="example.service",
                priority=5,
                message=f"合成记录 {n % 4}",
            )
            for n in range(WIDTHS[i])
        ],
    )


def _reply(i):
    return dict(
        accepted=WIDTHS[i],
        duplicates=0,
        durable=True,
        source_id=SOURCE,
        batch_id=f"check-{i}",
        incident_ids=[],
        last_seen=_stamp(i),
        replayed_batch=False,
    )


def _expected(prefix):
    """Recompute the precise acknowledged prefix, including expired events."""
    _require(type(prefix) is int and 1 <= prefix <= 3, "unknown_synthetic_prefix")
    events, receipts, batches = [], [], []
    for i in range(prefix):
        hashes = []
        for raw in _packet(i)["records"]:
            fingerprint = _hash(_encode(raw))
            hashes.append(fingerprint)
            receipts.append((SOURCE, raw["event_id"], fingerprint, _stamp(i)))
            if prefix < 3:
                doc = dict(
                    **raw,
                    source_id=SOURCE,
                    hostname=HOST,
                    received_at=_stamp(i),
                    record_hash=fingerprint,
                    message_hash=_hash(raw["message"]),
                    event_type="non_sshd",
                    src_ip=None,
                    ssh_user=None,
                    event_ts=AT[i].timestamp(),
                )
                events.append(
                    (
                        SOURCE,
                        raw["event_id"],
                        HOST,
                        _stamp(i),
                        AT[i].timestamp(),
                        _stamp(i),
                        "non_sshd",
                        None,
                        None,
                        _encode(doc),
                        None,
                    )
                )
        payload = _hash(_encode(dict(hostname=HOST, error=None, record_hashes=hashes)))
        batches.append(
            (SOURCE, f"check-{i}", payload, _stamp(i), WIDTHS[i], _encode(_reply(i)))
        )
    sources = [
        (
            SOURCE,
            HOST,
            _stamp(0),
            _stamp(prefix - 1),
            _stamp(min(prefix - 1, 1)),
            None,
            "ok",
            len(receipts),
            0,
        )
    ]
    return {
        "batches": batches,
        "event_receipts": receipts,
        "events": events,
        "sources": sources,
        "event_totals": [(SOURCE, "non_sshd", len(events))],
    }


def _check_copy(file, prefix):
    # Only immutable, self-contained, closed snapshots in this private drill.
    # Never use immutable=1 to read a live WAL database.
    _require(
        file.is_file()
        and not file.is_symlink()
        and file.stat().st_nlink == 1
        and not file.stat().st_mode & 0o077
        and not list(file.parent.glob(file.name + "-*")),
        "not_a_closed_copy",
    )
    expected = _expected(prefix)
    with closing(
        sqlite3.connect(file.as_uri() + "?mode=ro&immutable=1", uri=True)
    ) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        _require(
            db.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
            "snapshot_integrity",
        )
        _require(
            not db.execute("PRAGMA foreign_key_check").fetchall(), "snapshot_references"
        )
        for table, rows in expected.items():
            # The table names are constants from the synthetic receipt journal.
            seen = db.execute(f'SELECT * FROM "{table}" ORDER BY 1,2').fetchall()
            _require(_encode(seen) == _encode(rows), "unexpected_" + table)
    return dict(
        journal_sha256=sha256(_encode(expected).encode()).hexdigest(),
        batches=len(expected["batches"]),
        receipts=len(expected["event_receipts"]),
        raw=len(expected["events"]),
        integrity="ok",
        foreign_key_issues=0,
    )


def _backup(live, folder):
    before = set(folder.iterdir())
    subprocess.run(
        [
            sys.executable,
            "-ISB",
            str(HELPER),
            "--database",
            str(live),
            "--directory",
            str(folder),
            "--keep",
            "3",
        ],
        cwd=folder,
        env={
            "HOME": str(folder),
            "TMPDIR": str(folder),
            "LANG": "C.UTF-8",
            "TZ": "UTC",
        },
        stdout=subprocess.DEVNULL,
        check=True,
        timeout=60,
    )
    after = set(folder.iterdir())
    _require(before.issubset(after) and len(after) == len(before) + 1, "snapshot_files")
    (image,) = after - before
    _require(image.suffix == ".sqlite", "unexpected_file")
    return image


def _during_write(service, folder):
    """Wait after staging the multi-page write, before publishing its result."""
    staged, proceed = threading.Event(), threading.Event()
    detect = service._detect_advanced

    def rendezvous(db, rows, instant):
        _require(db.in_transaction, "missing_transaction")
        _require(
            db.execute("SELECT count(*) FROM event_receipts").fetchone()[0] == 85,
            "missing_staged_rows",
        )
        staged.set()
        _require(proceed.wait(timeout=90), "gate_timeout")
        return detect(db, rows, instant)

    with (
        patch.object(store, "_now", return_value=AT[1]),
        patch.object(service, "_detect_advanced", side_effect=rendezvous),
        ThreadPoolExecutor(max_workers=1) as worker,
    ):
        pending = worker.submit(service.ingest, **_packet(1))
        try:
            _require(staged.wait(timeout=30) and not pending.done(), "missing_barrier")
            early = _backup(Path(service.path), folder)
            report = _check_copy(early, 1)
            _require(not pending.done(), "premature_reply")
        finally:
            proceed.set()
        _require(
            _encode(pending.result(timeout=20)) == _encode(_reply(1)), "second_receipt"
        )
    return early, report


def _resume(verified, root):
    """Open a new file with the default path, then exercise the optional path."""
    before = sha256(verified.read_bytes()).digest()
    _check_copy(verified, 3)
    working = root / "disposable.sqlite"
    with verified.open("rb") as original, working.open("xb") as copy:
        shutil.copyfileobj(original, copy)
    working.chmod(0o600)
    with patch.object(store, "_now", return_value=AT[3]):
        with store.TelemetryStore(working) as default:
            ack = default.ingest(**_packet(1))
            _require(
                _encode(ack)
                == _encode(
                    dict(
                        _reply(1),
                        replayed_batch=True,
                        accepted=0,
                        duplicates=65,
                        last_seen=_stamp(3),
                    )
                ),
                "replay",
            )
        with store.TelemetryStore(working, batch_writes=True) as batch:
            _require(
                _encode(batch.ingest(**_packet(3))) == _encode(_reply(3)), "forward"
            )
            source = batch.get_source(SOURCE)
            _require(
                (
                    source["accepted_total"],
                    source["duplicate_total"],
                    source["event_count"],
                )
                == (86, 65, 1),
                "summary",
            )
    with closing(sqlite3.connect(working.as_uri() + "?mode=ro", uri=True)) as db:
        _require(
            db.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
            "resumed_integrity",
        )
        _require(
            db.execute("SELECT count(*) FROM event_receipts").fetchone() == (86,),
            "resumed_receipts",
        )
        _require(
            db.execute("SELECT count(*) FROM batches").fetchone() == (4,),
            "resumed_batches",
        )
    _require(before == sha256(verified.read_bytes()).digest(), "input_changed")
    return dict(
        repeated=65, reaccepted=0, appended=1, receipts=86, raw=1, input_preserved=True
    )


def run():
    with TemporaryDirectory(prefix="r3-snapshot-") as tmp:
        root = Path(tmp).resolve()
        live = root / "test.sqlite"
        folder = root / "copies"
        folder.mkdir(mode=0o700)
        with (
            patch.object(store, "_now", return_value=AT[0]),
            store.TelemetryStore(live, batch_writes=True) as writer,
        ):
            _require(
                _encode(writer.ingest(**_packet(0))) == _encode(_reply(0)),
                "first_receipt",
            )
            with closing(
                sqlite3.connect(live.as_uri() + "?mode=ro", uri=True)
            ) as reader:
                reader.execute("BEGIN")
                count = "SELECT count(*) FROM event_receipts"
                _require(reader.execute(count).fetchone() == (20,), "first_reader")
                early, during = _during_write(writer, folder)
                _require(reader.execute(count).fetchone() == (20,), "pinned_reader")
                wal_bytes = Path(str(live) + "-wal").stat().st_size
                _require(wal_bytes > 0, "missing_wal")
                committed = _check_copy(_backup(live, folder), 2)
                try:
                    _check_copy(early, 2)
                except ValueError as exc:
                    _require(str(exc) == "unexpected_batches", "wrong_negative_control")
                else:
                    raise ValueError("accepted_stale_snapshot")
                reader.rollback()
            with patch.object(store, "_now", return_value=AT[2]):
                _require(
                    _encode(writer.ingest(**_packet(2))) == _encode(_reply(2)), "expiry"
                )
            last = _backup(live, folder)
            expired = _check_copy(last, 3)
        resume = _resume(last, root)
        return dict(
            synthetic=True,
            helper_sha256=sha256(HELPER.read_bytes()).hexdigest(),
            before_commit=during,
            after_commit=committed,
            after_expiry=expired,
            held_reader_receipts=20,
            wal_bytes=wal_bytes,
            stale_copy_rejected=True,
            resume=resume,
            production_changes=0,
        )


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    os.umask(0o077)
    print(json.dumps(run(), sort_keys=True))


if __name__ == "__main__":
    main()
