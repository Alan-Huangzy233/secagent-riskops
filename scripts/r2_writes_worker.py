"""One long-lived, isolated Python process per writer under test."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import hashlib
import inspect
import json
import os
from pathlib import Path
import resource
import sqlite3
import sys
import threading
import time
from unittest.mock import patch

if __package__:
    from . import r2_writes_plan as plan
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import r2_writes_plan as plan

require = plan.require
FIELDS = ("event_id", "timestamp", "message", "unit", "priority", "identifier")
COUNTS = (
    "event_count",
    "accepted_total",
    "duplicate_total",
    "ssh_failure_count",
    "ssh_success_count",
)
RECEIPT = (
    "batch_id",
    "source_id",
    "durable",
    "replayed_batch",
    "accepted",
    "duplicates",
)


def _size(path):
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _observed(row):
    return {key: row[key] for key in COUNTS}


def _receipt(row):
    return {key: row[key] for key in RECEIPT}


def _checkpoint(path, times, clock):
    # This connection is opened after both measured calls have returned.
    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        times["checkpoint_sql_start"] = clock()
        row = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        times["checkpoint_sql_end"] = clock()
        return list(row)


def _settings(store):
    with store._connection() as db:
        settings = {
            k: db.execute(f"PRAGMA {k}").fetchone()[0]
            for k in (
                "journal_mode",
                "synchronous",
                "wal_autocheckpoint",
                "page_size",
                "busy_timeout",
                "foreign_keys",
            )
        }
        triggers = sorted(
            row[0]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='events'"
            )
            if row[0] in plan.TRIGGERS
        )
    return dict(settings=settings, triggers=triggers)


def _scan(store, totals, input_hash):
    """Check the committed rows, stored receipts and source counters separately."""
    sources = {row["source_id"]: _observed(row) for row in store.list_sources()}
    events = {s: hashlib.sha256() for s in plan.SOURCES}
    batches = {s: hashlib.sha256() for s in plan.SOURCES}
    mismatches = 0
    with store._connection() as db:
        require(
            db.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok", "database_check"
        )
        counts = {
            name: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for name, table in (
                ("events", "events"),
                ("receipts", "event_receipts"),
                ("batches", "batches"),
            )
        }
        for source, key, stored, raw in db.execute(
            "SELECT r.source_id,r.event_id,r.record_hash,e.record_json FROM event_receipts r "
            "JOIN events e USING(source_id,event_id) ORDER BY r.source_id,r.event_id"
        ):
            value = json.loads(raw)
            calculated = "sha256:" + plan.digest({k: value[k] for k in FIELDS})
            mismatches += int(
                not (
                    value["source_id"] == source
                    and value["event_id"] == key
                    and value["record_hash"] == stored == calculated
                )
            )
            plan.update_hash(events[source], key, stored)
        for source, key, size, stored in db.execute(
            "SELECT source_id,batch_id,record_count,payload_hash FROM batches ORDER BY source_id,batch_id"
        ):
            plan.update_hash(batches[source], key, size, stored)
    return dict(
        snapshot=dict(
            **counts,
            sources=sources,
            event_sha256={s: h.hexdigest() for s, h in events.items()},
            batch_sha256={s: h.hexdigest() for s, h in batches.items()},
            input_sha256=input_hash.hexdigest(),
        ),
        mismatches=mismatches,
        totals=totals.verify(store),
        **_settings(store),
    )


class _Measured(sqlite3.Connection):
    """The first connection statements install timestamps, not a hot SQL wrapper."""

    full = False

    def execute(self, sql, *args, **kwargs):
        if sql == "PRAGMA synchronous=FULL":
            self.full = True
        if sql != "BEGIN IMMEDIATE":
            return super().execute(sql, *args, **kwargs)
        require(self.full, "sync_changed")
        # Run the application's complete event loop on SQLite's native method.
        self.execute = super().execute
        self.times["lock_start"] = self.clock()
        result = self.execute(sql, *args, **kwargs)
        self.times["acquired"] = self.clock()
        return result

    def commit(self):
        self.times["commit_start"] = self.clock()
        super().commit()
        self.times["committed"] = self.clock()

    def close(self):
        self.times["probe_start"] = self.clock()
        self.sizes["at_close"] = _size(self.wal)
        self.times["close_start"] = self.clock()
        super().close()
        self.times["closed"] = self.clock()
        # Drop the bound method so collection does not depend on cyclic GC.
        self.__dict__.pop("execute", None)


@contextmanager
def _instrument(path, wal, times, sizes, clock):
    writer = threading.get_ident()
    original = sqlite3.connect

    def connect(database, *args, **kwargs):
        if threading.get_ident() != writer:
            return original(database, *args, **kwargs)
        require(
            str(database) == path
            and "connect_start" not in times
            and kwargs.get("factory", sqlite3.Connection) is sqlite3.Connection
            and kwargs["isolation_level"] is None
            and kwargs["timeout"] == 30,
            "connection_changed",
        )
        kwargs["factory"] = _Measured
        times["connect_start"] = clock()
        db = original(database, *args, **kwargs)
        times["connected"] = clock()
        db.times, db.sizes, db.clock, db.wal = times, sizes, clock, wal
        return db

    with patch.object(sqlite3, "connect", connect):
        yield


def measure(store, pool, body, origin, *, clock=time.perf_counter_ns):
    """One writer and one source read. No worker setup or IPC inside the timers."""
    times = {}
    wal = Path(store.path + "-wal")
    sizes = dict(before=_size(wal))
    gate = threading.Barrier(2, timeout=15)

    def reader():
        gate.wait()
        times["read_start"] = clock()
        result = store.get_source(body["source_id"])
        times["read_end"] = clock()
        return _observed(result)

    with _instrument(store.path, wal, times, sizes, clock):
        future = pool.submit(reader)
        gate.wait()
        start = clock()
        receipt = store.ingest(**body)
        times["returned"] = clock()
        sizes["after_writer"] = _size(wal)
        observed = future.result(timeout=45)
    sizes["after_calls"] = _size(wal)
    times["checkpoint_start"] = clock()
    checkpoint = _checkpoint(store.path, times, clock)
    times["checkpoint_end"] = clock()
    sizes["after_checkpoint"] = _size(wal)
    return dict(
        started_ns=start - origin,
        offsets_ns={k: t - start for k, t in times.items()},
        wal_bytes=sizes,
        checkpoint=checkpoint,
        read=observed,
        receipt=_receipt(receipt),
        input_sha256=plan.digest(body),
    )


def _backend(root, candidate, declared):
    require(
        not any(k == "app" or k.startswith("app.") for k in sys.modules),
        "mixed_backend",
    )
    require(plan.identity(root, baseline=not candidate) == declared, "source_changed")
    backend = root / "backend"
    sys.path.insert(0, str(backend))
    from app.telemetry import source_totals, store

    for name, module in tuple(sys.modules.items()):
        if name == "app" or name.startswith("app."):
            require(
                Path(module.__file__).resolve().is_relative_to(backend), "mixed_backend"
            )
    require(
        Path(store.__file__).resolve() == backend / "app/telemetry/store.py",
        "wrong_store",
    )
    if candidate:
        argument = inspect.signature(store.TelemetryStore).parameters.get(
            "batch_writes"
        )
        require(argument is not None and argument.default is False, "missing_opt_in")
    store._now = lambda: plan.FIXED_TIME
    return store, source_totals


def _open(module, path, arm):
    if arm == "candidate":
        store = module.TelemetryStore(path, batch_writes=True)
        require(store.batch_writes is True, "optimization_inactive")
        return store
    return module.TelemetryStore(path)


def _disable_experiment(store, totals, workspace):
    """Only the experimental, disposable clone can lose its three counters."""
    path = Path(store.path)
    require(
        workspace.name.startswith("r2-writes-")
        and workspace.resolve(strict=True) == workspace
        and not workspace.stat().st_mode & 0o077
        and (workspace / ".run").is_file()
        and path.name == "no_triggers.sqlite"
        and path.parent.parent == workspace
        and path.parent.name.startswith("r2-series-")
        and path.resolve() == path
        and path.stat().st_nlink == 1
        and tuple(sorted(totals._TRIGGERS)) == plan.TRIGGERS,
        "not_experiment",
    )
    totals.reset(store, disable=True)
    with store._connection(write=True) as db:
        for name in plan.TRIGGERS:
            db.execute(f"DROP TRIGGER {name}")


class Worker:
    def __init__(self, request, pool):
        self.workspace = Path(request["workspace"])
        path = self.workspace
        require(
            path.resolve(strict=True) == path
            and path.name.startswith("r2-writes-")
            and path.stat().st_uid == os.geteuid()
            and not path.stat().st_mode & 0o077
            and (path / ".run").read_text() == request["nonce"],
            "workspace_identity",
        )
        self.arm = request["arm"]
        require(self.arm in plan.ARMS, "arm")
        self.pool = pool
        self.design = plan.design(request["mode"])
        self.module, self.totals = _backend(
            Path(request["root"]), self.arm == "candidate", request["identity"]
        )
        self.store = None
        self.initial_input = None

    def prepare_seed(self):
        path = self.workspace / "seed.sqlite"
        require(self.arm == "rc" and not path.exists(), "seed_owner")
        db = _open(self.module, path, "rc")
        hashed = hashlib.sha256()
        for i in range(1, self.design["preload"] // plan.PAGE + 1):
            body = plan.batch("seed", i)
            plan.update_hash(hashed, body)
            response = _receipt(db.ingest(**body))
            require(response == plan.expected_receipt("seed", body), "seed_receipt")
        result = _scan(db, self.totals, hashed)
        require(not _size(Path(str(path) + "-wal")), "seed_wal")
        self.initial_input = hashed
        return dict(
            **result, seed_sha256=plan.sha_file(path), bytes=path.stat().st_size
        )

    def begin(self, request):
        folder = self.workspace / request["folder"]
        case = request["case"]
        require(
            self.store is None
            and case in plan.WIDTHS
            and folder.parent == self.workspace
            and folder.name.startswith("r2-series-")
            and folder.resolve(strict=True) == folder,
            "series_directory",
        )
        path = folder / (self.arm + ".sqlite")
        require(
            path.stat().st_nlink == 1 and plan.sha_file(path) == request["seed_sha256"],
            "copy_identity",
        )
        self.store = _open(self.module, path, self.arm)
        if self.arm == "no_triggers":
            _disable_experiment(self.store, self.totals, self.workspace)
        if self.initial_input is None:
            self.initial_input = hashlib.sha256()
            for i in range(1, self.design["preload"] // plan.PAGE + 1):
                plan.update_hash(self.initial_input, plan.batch("seed", i))
        self.hashed = self.initial_input.copy()
        self.index, self.case = 0, case
        return dict(
            seed_sha256=request["seed_sha256"],
            source_counts={
                sid: _observed(self.store.get_source(sid)) for sid in plan.SOURCES
            },
            batch_writes=getattr(self.store, "batch_writes", False),
            **_settings(self.store),
        )

    def sample(self, request):
        self.index += 1
        require(
            request["index"] == self.index <= self.design["pairs"][self.case],
            "request_order",
        )
        body = plan.batch(self.case, self.index)
        plan.update_hash(self.hashed, body)
        return measure(self.store, self.pool, body, request["origin"])

    def finish(self):
        require(self.index == self.design["pairs"][self.case], "series_short")
        result = _scan(self.store, self.totals, self.hashed)
        path = Path(self.store.path)
        self.store = None
        return dict(
            **result,
            bytes=path.stat().st_size,
            rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
        )


def _offline(event, _args):
    if event.startswith("socket.") or event in (
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "subprocess.Popen",
    ):
        raise plan.InvalidRun("external_io")


def main():
    os.umask(0o077)
    sys.addaudithook(_offline)
    instance = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        for line in sys.stdin.buffer:
            try:
                require(len(line) <= 8192, "request_size")
                request = json.loads(line)
                action = request["action"]
                if action == "init" and instance is None:
                    instance = Worker(request, pool)
                    pool.submit(lambda: None).result()
                    response = dict(
                        arm=instance.arm,
                        python=sys.version.split()[0],
                        sqlite=sqlite3.sqlite_version,
                        pid=os.getpid(),
                        loaded_store_sha256=plan.sha_file(
                            Path(instance.module.__file__)
                        ),
                        loaded_totals_sha256=plan.sha_file(
                            Path(instance.totals.__file__)
                        ),
                        harness=plan.harness_identity(),
                    )
                elif action == "seed":
                    response = instance.prepare_seed()
                elif action == "begin":
                    response = instance.begin(request)
                elif action == "sample":
                    response = instance.sample(request)
                elif action == "finish":
                    response = instance.finish()
                else:
                    raise plan.InvalidRun("unknown_action")
                print(plan.encode(response).decode(), flush=True)
            except Exception as error:
                reason = (
                    str(error)
                    if isinstance(error, plan.InvalidRun)
                    else type(error).__name__
                )
                print(json.dumps(dict(failure=reason)), flush=True)
                return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
