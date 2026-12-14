"""One process and one reader thread for each offline lifecycle comparison arm."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import resource
import sqlite3
import sys
import threading
from time import perf_counter_ns as clock

if __package__:
    from . import r2_writes_worker as io, r3_stream_report as report
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import r2_writes_worker as io
    import r3_stream_report as report

plan = report.plan
require = plan.require


class Stream:
    def __init__(self, arm, root, spec, pool):
        self.arm, self.spec, self.pool = arm, spec, pool
        self.source = report.source(root, baseline=arm != "window")
        self.module, self.totals = io._backend(root, True, self.source)
        self.store = self.path = None
        self.index = self.trial = 0
        self._input = hashlib.sha256()
        for i in self.seed_indices():
            plan.update_hash(self._input, plan.batch("seed", i))

    def seed_indices(self):
        return range(1, self.spec["preload"] // plan.PAGE + 1)

    def header(self):
        return dict(
            pid=os.getpid(),
            arm=self.arm,
            source=self.source,
            harness=report.harness(),
            sqlite=sqlite3.sqlite_version,
            python=sys.version.split()[0],
        )

    def seed(self):
        path = Path.cwd() / "seed.sqlite"
        require(
            self.arm == "default" and not path.exists() and not self.trial, "seed_owner"
        )
        store = self.module.TelemetryStore(path)
        for i in self.seed_indices():
            body = plan.batch("seed", i)
            reply = io._receipt(store.ingest(**body))
            require(reply == plan.expected_receipt("seed", body), "seed_ack")
        scan = io._scan(store, self.totals, self._input)
        require(not io._size(Path(str(path) + "-wal")), "seed_open")
        return dict(**scan, sha256=plan.sha_file(path), bytes=path.stat().st_size)

    def begin(self, trial, expected):
        require(
            self.path is None
            and self.store is None
            and self.trial + 1 == trial <= self.spec["trials"],
            "trial_order",
        )
        self.path = Path.cwd() / f"{trial}-{self.arm}.sqlite"
        self.wal = Path(str(self.path) + "-wal")
        self.initial = plan.sha_file(self.path)
        require(
            self.path.stat().st_nlink == 1 and self.initial == expected, "seed_copy"
        )
        self.trial, self.index = trial, 0
        self.hashed = self._input.copy()
        return dict(sha256=self.initial)

    def _open(self):
        return self.module.TelemetryStore(self.path, batch_writes=self.arm != "default")

    def _close(self):
        # bd26fc6 has no persistent handle. R3's explicit close must complete
        # before we stop the last timer or allow a new lifecycle to begin.
        if self.arm == "window":
            self.store.close()
        self.store = None

    def sample(self, index, origin):
        require(
            self.path is not None and self.index + 1 == index <= self.spec["pairs"],
            "pair_order",
        )
        body = plan.batch("new20", index)
        plan.update_hash(self.hashed, body)
        start, stop = report.boundaries(self.spec, index)
        times = {}
        sizes = dict(before=io._size(self.wal))
        gate = threading.Barrier(2, timeout=15)

        def reader():
            gate.wait()
            times["read_start"] = clock()
            observed = self.store.get_source(body["source_id"])
            times["read_end"] = clock()
            return io._observed(observed)

        times["begin"] = clock()
        if start:
            require(self.store is None, "double_open")
            self.store = self._open()
            times["prepared"] = clock()
            require(self.store.batch_writes is (self.arm != "default"), "batch_mode")
        else:
            times["prepared"] = times["begin"]
        with io._instrument(self.store.path, self.wal, times, sizes, clock):
            task = self.pool.submit(reader)
            gate.wait()
            zero = clock()
            receipt = self.store.ingest(**body)
            times["returned"] = clock()
            read = task.result(timeout=45)
        sizes["after_calls"] = io._size(self.wal)
        times["draining"] = clock()
        if stop:
            self._close()
            times["end"] = clock()
        else:
            times["end"] = times["draining"]
        sizes["after_drain"] = io._size(self.wal)
        self.index = index
        return dict(
            started_ns=zero - origin,
            offsets_ns={k: v - zero for k, v in times.items()},
            wal_bytes=sizes,
            read=read,
            receipt=io._receipt(receipt),
            input_sha256=plan.digest(body),
        )

    def finish(self):
        require(
            self.store is None
            and self.index == self.spec["pairs"]
            and not io._size(self.wal),
            "unclosed",
        )
        before = plan.sha_file(self.path)
        self.store = self._open()
        try:
            scan = io._scan(self.store, self.totals, self.hashed)
            batch = self.store.batch_writes
        finally:
            self._close()
        require(
            plan.sha_file(self.path) == before and not io._size(self.wal),
            "restart_changed_file",
        )
        size = self.path.stat().st_size
        self.path = None
        return dict(
            **scan,
            seed_sha256=self.initial,
            bytes=size,
            batch_writes=batch,
            file_sha256=before,
            rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
        )


def initialize(request, pool):
    directory = Path.cwd()
    require(
        directory.name.startswith("r3-stream-")
        and directory.stat().st_uid == os.geteuid()
        and not directory.stat().st_mode & 0o077
        and (directory / ".run").read_text() == request["nonce"]
        and request["arm"] in report.ARMS,
        "workspace",
    )
    spec = report.design(request["mode"], request["profile"], request["seed"])
    return Stream(request["arm"], Path(request["root"]), spec, pool)


def main():
    os.umask(0o077)
    sys.addaudithook(io._offline)
    worker = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        for raw in iter(lambda: sys.stdin.buffer.readline(8193), b""):
            try:
                require(raw.endswith(b"\n") and len(raw) <= 8192, "command_size")
                request = json.loads(raw)
                kind = request.pop("action")
                if worker is None:
                    require(kind == "init", "missing_init")
                    worker = initialize(request, pool)
                    pool.submit(lambda: None).result()
                    result = worker.header()
                else:
                    require(kind in ("seed", "begin", "sample", "finish"), "command")
                    result = getattr(worker, kind)(**request)
                print(plan.encode(result).decode("ascii"), flush=True)
            except Exception as exc:
                reason = (
                    str(exc) if isinstance(exc, plan.InvalidRun) else type(exc).__name__
                )
                print(json.dumps(dict(failure=reason)), flush=True)
                return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
