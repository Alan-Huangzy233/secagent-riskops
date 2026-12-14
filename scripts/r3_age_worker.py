"""Isolated WAL writer for r3_age. Not an entry point for real collector data."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, ExitStack
import json
import os
from pathlib import Path
import resource
import sqlite3
import sys
import threading
import time


if __package__:
    from . import r2_writes_worker as io, r3_age_inputs as spec
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import r2_writes_worker as io
    import r3_age_inputs as spec

require = spec.require
clock = time.monotonic_ns


def emit(**row):
    print(spec.plan.encode(row).decode("ascii"), flush=True)


def usage(wal):
    stats = dict(
        wal=io._size(wal),
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
        fds=len(os.listdir("/proc/self/fd")),
    )
    require(
        stats["wal"] <= spec.CAP and stats["rss"] <= spec.RSS and stats["fds"] < 96,
        "resource_limit",
    )
    return stats


def capture_copy(path):
    name = path.with_name("temporary-backup.sqlite")
    require(not name.exists(), "existing_backup")
    with (
        closing(sqlite3.connect(path, isolation_level=None)) as db,
        closing(sqlite3.connect(name)) as copy,
    ):
        copy.execute("PRAGMA synchronous=FULL")
        db.backup(copy)
        snapshot = spec.scan(copy)
    name.unlink()
    return snapshot


def concurrent(service, i):
    gate = threading.Barrier(2, timeout=20)

    def read():
        gate.wait()
        before = clock()
        row = service.get_source(spec.source(i))
        return [row["accepted_total"] if row else 0, clock() - before]

    # Pool startup and teardown are outside the two calls. No SQLite
    # connection or transaction is shared between a reader and a writer.
    with ThreadPoolExecutor(max_workers=1) as pool:
        read_task = pool.submit(read)
        body = spec.packet(i)
        gate.wait()
        start = clock()
        receipt = service.ingest(**body)
        elapsed = clock() - start
        observed, reading = read_task.result(timeout=60)
    require(spec.ack(receipt) == spec.expected(i), "ack")
    return dict(
        ack=spec.ack(receipt), write_ns=elapsed, read_ns=reading, observed=observed
    )


def interrupt(service, i, mode, at, wal):
    connected = service._connection

    @contextmanager
    def cut(**options):
        with connected(**options) as db:
            yield db
            if mode == 1:
                require(db.in_transaction, "missing_transaction")
                emit(
                    index=i,
                    start_ns=at,
                    end_ns=clock(),
                    event=spec.EXITS[mode],
                    **usage(wal),
                )
                os._exit(spec.STATUS[mode])
        # A commit succeeded but ingest has not returned to its caller.
        emit(index=i, start_ns=at, end_ns=clock(), event=spec.EXITS[mode], **usage(wal))
        os._exit(spec.STATUS[mode])

    service._connection = cut
    service.ingest(**spec.packet(i))
    raise spec.plan.InvalidRun("interrupt_returned")


def segment(module, path, cycle, origin, period):
    mode = cycle % len(spec.EXITS)
    index = cycle * spec.STEPS
    module._now = lambda: spec.stamp(index)
    wal = Path(str(path) + "-wal")
    service = module.TelemetryStore(path, batch_writes=True)
    require(service.batch_writes, "writer_inactive")
    settings = io._settings(service)
    emit(event="open", cycle=cycle, pid=os.getpid(), **settings)
    with ExitStack() as handles:
        # Open only for the long-read scenario. A connection must not be
        # retained by the regular per-call measurement outside that scenario.
        for pos in range(spec.STEPS):
            index = cycle * spec.STEPS + pos
            due = origin + (index + 1) * period * 10**9
            if period and due > clock():
                time.sleep(max(0, due - clock()) / 1e9)
            at = clock()
            extra = {}
            if pos == spec.HOLD[0]:
                observer = handles.enter_context(
                    closing(sqlite3.connect(path, isolation_level=None))
                )
                observer.execute("PRAGMA synchronous=FULL")
                observer.execute("PRAGMA foreign_keys=ON")
                observer.execute("BEGIN")
            if spec.HOLD[0] <= pos <= spec.HOLD[1]:
                extra["frozen"] = observer.execute(
                    "SELECT count(*) FROM event_receipts"
                ).fetchone()[0]
            if pos == spec.STEPS - 1 and mode in (1, 2):
                interrupt(service, index, mode, at, wal)
            result = concurrent(service, index)
            if pos == spec.BACKUP:
                extra["backup"] = capture_copy(path)
            if pos == spec.HOLD[1]:
                with service._connection(transaction=False) as check:
                    extra["checkpoint"] = list(
                        check.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                    )
                    extra["held_bytes"] = io._size(wal)
                    observer.rollback()
                    observer.close()
                    extra["released"] = list(
                        check.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                    )
                    extra["remaining"] = io._size(wal)
            if pos == 12:
                bad = spec.packet(index)
                bad["batch_id"] += ".conflict"
                bad["records"][0]["message"] = "content changed"
                try:
                    service.ingest(**bad)
                except ValueError as exc:
                    require("event_id was already" in str(exc), "wrong_conflict")
                    extra["rejected"] = True
                else:
                    raise spec.plan.InvalidRun("conflict_accepted")
            emit(
                index=index,
                start_ns=at,
                end_ns=clock(),
                event="ack",
                **result,
                **extra,
                **usage(wal),
            )
    if mode == 3:
        os._exit(spec.STATUS[mode])
    service.close()
    require(not io._size(wal), "last_close")


def legacy(module, path, cycle):
    i = (cycle + 1) * spec.STEPS - 1
    module._now = lambda: spec.stamp(i)
    old = module.TelemetryStore(path)
    require(old.batch_writes is False, "prior_inactive")
    last = spec.ack(old.ingest(**spec.packet(i)))
    appended = spec.ack(old.ingest(**spec.packet(i, legacy=True)))
    emit(
        event="rollback",
        cycle=cycle,
        last=last,
        appended=appended,
        pid=os.getpid(),
        **usage(Path(str(path) + "-wal")),
    )


def main():
    os.umask(0o077)
    sys.addaudithook(io._offline)
    root = Path.cwd()
    try:
        request = json.loads(sys.stdin.buffer.read(8193))
        cycle = request["cycle"]
        require(
            root.name.startswith("r3-age-")
            and root.stat().st_uid == os.geteuid()
            and not root.stat().st_mode & 0o077
            and (root / ".run").read_text() == request["nonce"]
            and type(cycle) is int
            and 0 <= cycle < spec.CYCLES
            and request["period"] in (0, spec.PERIOD),
            "age_workspace",
        )
        module, _ = io._backend(Path(request["source"]), True, request["identity"])
        path = root / "collector.sqlite"
        require(
            not path.is_symlink() and (not path.exists() or path.stat().st_nlink == 1),
            "path",
        )
        if request["legacy"]:
            legacy(module, path, cycle)
        else:
            segment(module, path, cycle, request["origin"], request["period"])
    except Exception as exc:
        reason = (
            str(exc) if isinstance(exc, spec.plan.InvalidRun) else type(exc).__name__
        )
        emit(failure=reason)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
