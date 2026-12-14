"""Six hours of offline WAL turnover, pinned snapshots and down-version retries.

This is a durability exercise, not a microbenchmark. The accelerated form
exercises the same transitions without certifying wall-clock time.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import select
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


if __package__:
    from . import r2_writes as lab, r3_age_inputs as spec, r3_stream as stream
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import r2_writes as lab
    import r3_age_inputs as spec
    import r3_stream as stream

plan = spec.plan
require = spec.require
clock = time.monotonic_ns
same = stream.report._same


def provenance(base, candidate):
    return dict(**stream.sources(base, candidate), exercise=spec.files())


def _frames(proc):
    """Read one bounded line at a time, including several in a single pipe read."""
    fd = proc.stdout.fileno()
    pending = bytearray()
    deadline = clock() + 125 * 10**9
    while True:
        timeout = (deadline - clock()) / 1e9
        require(timeout > 0 and select.select([fd], [], [], timeout)[0], "age_timeout")
        part = os.read(fd, 16384)
        if not part:
            require(not pending, "incomplete_line")
            return
        pending.extend(part)
        while b"\n" in pending:
            raw, _, pending = pending.partition(b"\n")
            require(0 < len(raw) < 8192, "line_size")
            row = json.loads(raw)
            if "failure" in row:
                code = row["failure"]
                require(
                    type(code) is str
                    and len(code) <= 64
                    and code.replace("_", "").isalnum(),
                    "worker_error",
                )
                raise plan.InvalidRun("worker_" + code)
            require(raw == plan.encode(row), "worker_encoding")
            yield row
            deadline = clock() + 125 * 10**9
        require(len(pending) < 8192, "line_size")


def worker(root, manifest, cycle, source, *, legacy, outcome=None):
    request = plan.encode(
        dict(
            nonce=manifest["nonce"],
            cycle=cycle,
            legacy=legacy,
            period=manifest["period"],
            origin=manifest["origin"],
            source=str(source),
            identity=manifest["sources"]["base" if legacy else "candidate"],
        )
    )
    command = [
        sys.executable,
        "-IB",
        "-X",
        "pycache_prefix=" + str(root / "empty-cache"),
        str(Path(__file__).resolve().with_name("r3_age_worker.py")),
    ]
    require(len(request) <= 8192, "request_size")
    with subprocess.Popen(
        command,
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
        env=dict(LANG="C.UTF-8", HOME=str(root), TMPDIR=str(root), TZ="UTC"),
    ) as proc:
        try:
            require(proc.stdin.write(request) == len(request), "request")
            proc.stdin.close()
            yield from _frames(proc)
            code = proc.wait(timeout=15)
            if outcome is not None:
                outcome["exit"] = code
            require(code == (0 if legacy else spec.STATUS[cycle % 4]), "worker_exit")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def _resources(row):
    require(
        type(row["rss"]) is type(row["fds"]) is type(row["wal"]) is int
        and 0 < row["rss"] <= spec.RSS
        and 0 < row["fds"] < 96
        and 0 <= row["wal"] <= spec.CAP,
        "resource_measurement",
    )


class Proof:
    def __init__(self, manifest):
        self.manifest = manifest
        self.timed = manifest["mode"] == "timed"
        source = manifest["sources"]
        require(
            manifest["format"] == "r3-age-1"
            and manifest["mode"] in ("timed", "compressed")
            and manifest["cycles"] == spec.CYCLES
            and manifest["steps"] == spec.STEPS
            and manifest["period"] == (spec.PERIOD if self.timed else 0)
            and type(manifest["origin"]) is int
            and manifest["origin"] > 0
            and source["base_commit"] == stream.report.BASE
            and source["base_tree"] == stream.report.BASE_TREE
            and source["base"]["app_sha256"] == stream.report.BASE_APP
            and plan.is_digest(source["candidate"]["app_sha256"])
            and source["candidate"]["store_sha256"] != source["base"]["store_sha256"]
            and set(source["exercise"]) == set(spec.files())
            and all(plan.is_digest(v) for v in source["exercise"].values()),
            "protocol",
        )
        self.oracle = spec.Oracle()
        self.last = manifest["origin"]
        self.head = plan.digest(manifest)
        self.write, self.read, self.delay = [], [], []
        self.max_wal = self.max_rss = self.max_fd = self.retired = 0
        self.release_frames = self.cycles = 0

    def check(self, cycle, rows, check):
        require(cycle == self.cycles < spec.CYCLES, "cycle_order")
        mode = cycle % 4
        opened, old = check["opened"], check["rollback"]
        require(
            len(rows) == spec.STEPS
            and type(check["cycle"]) is type(check["exit"]) is int
            and check["cycle"] == cycle
            and opened["event"] == "open"
            and old["event"] == "rollback"
            and type(opened["cycle"]) is type(old["cycle"]) is int
            and opened["cycle"] == old["cycle"] == cycle
            and opened["pid"] > 0
            and old["pid"] > 0
            and check["exit"] == spec.STATUS[mode]
            and same(opened["settings"], stream.report.SETTINGS)
            and opened["triggers"] == list(plan.TRIGGERS),
            "segment",
        )
        _resources(old)
        self.max_rss = max(self.max_rss, old["rss"])
        self.max_fd = max(self.max_fd, old["fds"])
        require(old["wal"] == 0, "prior_not_drained")
        opaque = None
        for pos, row in enumerate(rows):
            i = cycle * spec.STEPS + pos
            require(
                type(row["index"]) is int
                and row["index"] == i
                and row["previous"] == self.head,
                "receipt_chain",
            )
            self.head = plan.digest(row)
            require(
                type(row["start_ns"]) is type(row["end_ns"]) is int
                and self.last <= row["start_ns"] < row["end_ns"],
                "tick_order",
            )
            self.last = row["end_ns"]
            lag = (
                row["start_ns"]
                - self.manifest["origin"]
                - (i + 1) * self.manifest["period"] * 10**9
            )
            require(lag >= 0 and (not self.timed or lag < 120 * 10**9), "clock_drift")
            self.delay.append(lag)
            _resources(row)
            self.max_wal = max(self.max_wal, row["wal"])
            self.max_rss = max(self.max_rss, row["rss"])
            self.max_fd = max(self.max_fd, row["fds"])
            if pos == spec.HOLD[0]:
                opaque = len(self.oracle.receipts)
            if spec.HOLD[0] <= pos <= spec.HOLD[1]:
                require(row["frozen"] == opaque, "snapshot_changed")
            before = self.oracle.accepted[spec.source(i)]
            edge = pos == spec.STEPS - 1 and mode in (1, 2)
            if not edge or mode == 2:
                self.oracle.advance(i)
            if edge:
                require(
                    row["event"] == spec.EXITS[mode] and "ack" not in row, "unsafe_ack"
                )
            else:
                require(
                    row["event"] == "ack"
                    and same(row["ack"], spec.expected(i))
                    and type(row["observed"]) is int
                    and row["observed"] in (before, before + spec.width(i))
                    and all(
                        type(row[k]) is int
                        and 0 < row[k] <= row["end_ns"] - row["start_ns"]
                        for k in ("write_ns", "read_ns")
                    ),
                    "observation",
                )
                self.write.append(row["write_ns"])
                self.read.append(row["read_ns"])
            self.retired += int(i >= 16 * 48 and i % 5 == 0)
            if pos == 12:
                require(row["rejected"] is True, "lost_conflict")
            if pos == spec.BACKUP:
                require(same(row["backup"], self.oracle.snapshot()), "backup_drift")
            if pos == spec.HOLD[1]:
                busy, frames, copied = row["checkpoint"]
                require(
                    busy == 0
                    and frames > copied >= 0
                    and 0 < row["held_bytes"] <= spec.CAP
                    and same(row["released"], [0, 0, 0])
                    and row["remaining"] == 0,
                    "checkpoint",
                )
                self.max_wal = max(self.max_wal, row["held_bytes"])
                self.release_frames += frames - copied
        require(check["sample_head"] == self.head, "cut_chain")
        i = (cycle + 1) * spec.STEPS - 1
        require(
            same(
                check["before"],
                dict(
                    batches=len(self.oracle.batches),
                    receipts=len(self.oracle.receipts),
                    final_present=mode != 1,
                ),
            ),
            "pre_recovery",
        )
        require(
            same(old["last"], spec.expected(i, replay=mode != 1))
            and same(old["appended"], spec.expected(i, legacy=True)),
            "legacy_replay",
        )
        self.oracle.advance(i, replay=mode != 1)
        self.oracle.advance(i, legacy=True)
        require(
            same(check["snapshot"], self.oracle.snapshot()), "terminal_reconciliation"
        )
        require(self.last <= check["retry_ns"] <= check["end_ns"], "recovery_order")
        self.last = check["end_ns"]
        self.head = plan.digest(check)
        self.cycles += 1

    def report(self):
        require(self.cycles == spec.CYCLES, "incomplete_run")
        elapsed = self.last - self.manifest["origin"]
        require(
            not self.timed or elapsed >= spec.STEPS * spec.CYCLES * spec.PERIOD * 10**9,
            "short_run",
        )

        def stats(times):
            return {
                str(p): round(stream.report.r2.percentile(times, p) / 1e6, 6)
                for p in (50, 95, 99, 100)
            }

        return dict(
            certified_seconds=spec.STEPS * spec.CYCLES * spec.PERIOD
            if self.timed
            else 0,
            elapsed_seconds=round(elapsed / 1e9, 6),
            ticks=spec.STEPS * spec.CYCLES,
            cycles=spec.CYCLES,
            acknowledged_calls=len(self.write),
            precommit_stops=spec.CYCLES // 4,
            lost_replies=spec.CYCLES // 4,
            abrupt_after_ack=spec.CYCLES // 4,
            expired_event_replays=self.retired,
            pinned_frames=self.release_frames,
            peak_wal=self.max_wal,
            peak_rss=self.max_rss,
            peak_fds=self.max_fd,
            write_ms=stats(self.write),
            read_ms=stats(self.read),
            start_lag_ms=stats(self.delay) if self.timed else None,
            final=self.oracle.snapshot(),
            receipt_sha256=self.head,
        )


def _pre(db, i):
    return dict(
        batches=db.execute("SELECT count(*) FROM batches").fetchone()[0],
        receipts=db.execute("SELECT count(*) FROM event_receipts").fetchone()[0],
        final_present=bool(
            db.execute(
                "SELECT 1 FROM batches WHERE source_id=? AND batch_id=?",
                (spec.source(i), spec.packet(i)["batch_id"]),
            ).fetchone()
        ),
    )


def _append(fp, row):
    fp.write(plan.encode(row) + b"\n")
    lab._sync(fp)


def exercise(root, output, manifest, base, candidate, state):
    proof = Proof(manifest)
    path = root / "collector.sqlite"
    uri = path.as_uri() + "?mode=ro"
    with (
        lab._new(output / "ticks.jsonl") as log,
        lab._new(output / "cycles.jsonl") as checks,
    ):
        for cycle in range(spec.CYCLES):
            state.update(cycle=cycle, tick=0)
            rows = []
            head = proof.head
            opened = None
            outcome = {}
            for raw in worker(
                root, manifest, cycle, candidate, legacy=False, outcome=outcome
            ):
                if opened is None:
                    opened = raw
                    continue
                require(len(rows) < spec.STEPS, "too_many_ticks")
                entry = dict(previous=head, **raw)
                _append(log, entry)
                rows.append(entry)
                head = plan.digest(entry)
                state["tick"] += 1
            with closing(sqlite3.connect(uri, uri=True, isolation_level=None)) as db:
                before = _pre(db, (cycle + 1) * spec.STEPS - 1)
            (old,) = worker(root, manifest, cycle, base, legacy=True)
            retry_ns = clock()
            with closing(sqlite3.connect(uri, uri=True, isolation_level=None)) as db:
                snapshot = spec.scan(db)
            check = dict(
                cycle=cycle,
                sample_head=head,
                opened=opened,
                rollback=old,
                exit=outcome["exit"],
                before=before,
                snapshot=snapshot,
                retry_ns=retry_ns,
                end_ns=clock(),
            )
            _append(checks, check)
            proof.check(cycle, rows, check)
            print(
                json.dumps(
                    dict(
                        cycle=cycle + 1,
                        receipts=snapshot["receipts"],
                        peak_wal=proof.max_wal,
                        verified=True,
                    )
                ),
                file=sys.stderr,
                flush=True,
            )
    return proof.report()


def verify(output, base=None, candidate=None):
    require(not os.path.lexists(output / "failure.json"), "failed_run")
    manifest = lab._load(output / "manifest.json", single=True)
    expected = lab._load(output / "summary.json", single=True)
    rows = lab._load(output / "ticks.jsonl")
    checks = lab._load(output / "cycles.jsonl")
    require(
        len(rows) == spec.CYCLES * spec.STEPS and len(checks) == spec.CYCLES,
        "incomplete_run",
    )
    proof = Proof(manifest)
    for n, check in enumerate(checks):
        proof.check(n, rows[n * spec.STEPS : (n + 1) * spec.STEPS], check)
    actual = proof.report()
    require(same(expected, actual), "report_mismatch")
    require((base is None) == (candidate is None), "both_sources_required")
    if base is not None:
        require(
            same(provenance(base, candidate), manifest["sources"]), "source_mismatch"
        )
    return dict(
        verified=True,
        mode=manifest["mode"],
        sources_checked=base is not None,
        same_harness=same(spec.files(), manifest["sources"]["exercise"])
        and same(stream.report.harness(), manifest["sources"]["harness"]),
        **actual,
    )


def run(output, base, candidate, compressed):
    require(
        output.is_absolute()
        and output.parent.resolve(strict=True) == output.parent
        and output.parent.stat().st_uid == os.geteuid()
        and not output.parent.stat().st_mode & 0o077,
        "private_parent_required",
    )
    require(
        not any(output.is_relative_to(d) for d in (base, candidate, plan.ROOT)),
        "output_in_source",
    )
    output.mkdir(mode=0o700)
    state = dict(cycle=0, tick=0)
    try:
        identity = provenance(base, candidate)
        manifest = dict(
            format="r3-age-1",
            mode="compressed" if compressed else "timed",
            period=0 if compressed else spec.PERIOD,
            cycles=spec.CYCLES,
            steps=spec.STEPS,
            created_utc=datetime.now(timezone.utc).isoformat(),
            python=sys.version.split()[0],
            sqlite=sqlite3.sqlite_version,
            nonce=secrets.token_hex(16),
            sources=identity,
            origin=clock(),
        )
        lab._save(output / "manifest.json", manifest)
        with TemporaryDirectory(prefix="r3-age-") as tmp:
            root = Path(tmp).resolve()
            require(
                not any(root.is_relative_to(d) for d in (base, candidate, plan.ROOT)),
                "temp_in_source",
            )
            (root / ".run").write_text(manifest["nonce"])
            summary = exercise(root, output, manifest, base, candidate, state)
        require(provenance(base, candidate) == identity, "source_changed")
        lab._save(output / "summary.json", summary)
        return verify(output, base, candidate)
    except BaseException as exc:
        lab._save(output / "failure.json", dict(state, reason=lab._reason(exc)))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    op = parser.add_mutually_exclusive_group(required=True)
    op.add_argument("--output", type=Path)
    op.add_argument("--verify", type=Path)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--compressed", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    lab._limits()
    try:
        if args.verify:
            require(not args.compressed, "verification_options")
            result = verify(args.verify, args.base, args.candidate)
        else:
            require(args.base and args.candidate, "both_sources_required")
            result = run(args.output, args.base, args.candidate, args.compressed)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps(dict(failure=lab._reason(exc))), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
