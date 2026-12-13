"""Offline synthetic soak. A compressed run can never certify 90 minutes.

Run on an isolated, fixed checkout. Only the report directory is user-selected.
All application stores, queues, backlog and evidence live in one fresh temp tree.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import importlib
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import soak_r2_report as report
else:
    # Also works under python -IB, independent of environment paths.
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here), str(here.parent / "backend"), str(here.parent)]
    import soak_r2_report as report


def _utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@contextmanager
def _time_limit():
    """A stuck local integration cannot hold the scheduler indefinitely."""

    def expired(*_):
        raise report.StopRun("hook_timeout")

    prior = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, report.LIMITS["task_seconds"])
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prior)


def _hooks():
    expected = report.ROOT / "scripts" / "soak_r2_hooks.py"
    report.require(expected.is_file(), "hooks_missing")
    module = importlib.import_module(
        ".soak_r2_hooks" if __package__ else "soak_r2_hooks", package=__package__
    )
    report.require(Path(module.__file__).resolve() == expected, "wrong_hooks")
    return module.Hooks


def _workspace_bytes(root):
    size = 0
    for n, path in enumerate(root.rglob("*"), 1):
        info = path.lstat()
        report.require(
            n <= 4096 and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)),
            "workspace_layout",
        )
        size += info.st_size
        report.require(size <= report.LIMITS["workspace_bytes"], "workspace_full")
    return size


def _worker(root, **request):
    result = subprocess.run(
        report.worker_command(),
        cwd=report.ROOT,
        env={"LANG": "C.UTF-8", "TZ": "UTC", "HOME": str(root), "TMPDIR": str(root)},
        input=report.encode(dict(root=str(root), **request)),
        capture_output=True,
        timeout=report.LIMITS["task_seconds"],
    )
    report.require(0 < len(result.stdout) <= 8192, "worker_exited")
    row = json.loads(result.stdout)
    if result.returncode:
        reason = row.get("failure", "")
        if (
            type(reason) is str
            and reason.replace("_", "").isalnum()
            and len(reason) <= 64
        ):
            raise report.StopRun("worker_" + reason)
        raise report.StopRun("worker_failed")
    return row


def _line(stream, entry):
    stream.write(report.encode(entry) + b"\n")
    stream.flush()
    os.fsync(stream.fileno())


def _new(path):
    return os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb"
    )


def _save(path, value):
    with _new(path) as stream:
        _line(stream, value)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read(path):
    info = path.lstat()
    report.require(
        stat.S_ISREG(info.st_mode) and info.st_size <= 2 * 1024 * 1024, "report_size"
    )
    return path.read_bytes()


def _decode(line):
    record = json.loads(line)
    report.require(report.encode(record) == line, "noncanonical_record")
    return record


def _single(path):
    line = _read(path)
    report.require(line.endswith(b"\n"), "truncated_record")
    return _decode(line[:-1])


def verify(output):
    """Offline receipt check. A digest kept with its files is no external anchor."""
    report.require(not (output / "failure.json").exists(), "run_failed")
    manifest = _single(output / "manifest.json")
    summary = _single(output / "summary.json")
    lines = _read(output / "minutes.jsonl")
    report.require(lines.endswith(b"\n"), "truncated_journal")
    frames = [_decode(line) for line in lines[:-1].split(b"\n")]
    computed = report.summarize(
        manifest,
        frames,
        summary["terminal"],
        summary["elapsed_ms"],
        summary["source_sha256"],
    )
    report.require(
        report.encode(computed) == report.encode(summary), "summary_mismatch"
    )
    return dict(
        status="verified",
        mode=computed["mode"],
        formal_passed=computed["formal_passed"],
        batch_writes=computed.get("batch_writes", False),
        head_sha256=computed["head_sha256"],
        receipt_sha256=computed["receipt_sha256"],
        source_sha256=computed["source_sha256"],
        current_source_matches=report.digest(report.code_manifest())
        == computed["source_sha256"],
    )


def _wait_for(target_ns):
    while (remaining := target_ns - time.monotonic_ns()) > 0:
        time.sleep(remaining / 1e9)


def _exercise(root, output, manifest, hooks, progress):
    frames, head = [], report.digest(manifest)
    origin = time.monotonic_ns()
    timed = manifest["mode"] == "timed"
    spacing = manifest["cadence_seconds"] * 1_000_000_000

    def elapsed():
        return (time.monotonic_ns() - origin) // 1_000_000

    with _new(output / "minutes.jsonl") as journal:
        for minute in range(1, manifest["cycles"] * report.MINUTES_PER_CYCLE + 1):
            ticks = []
            for n in range(report.TICKS_PER_MINUTE):
                tick = (minute - 1) * report.TICKS_PER_MINUTE + n
                progress["tick"] = tick
                _wait_for(origin + tick * spacing)
                start = elapsed()
                if timed:
                    report.require(
                        start < 1000 * report.CADENCE * (tick + 1),
                        "missed_write_interval",
                    )
                row = _worker(
                    root,
                    run_id=manifest["run_id"],
                    action="tick",
                    tick=tick,
                    origin=origin,
                    batch_writes=manifest["batch_writes"],
                )
                report.require(
                    row.get("batch_writes") is manifest["batch_writes"], "writer_mode"
                )
                row["started_ms"] = start
                report.check_tick(tick, row, timed)
                ticks.append(row)
            snapshot = ticks[-1].pop("snapshot")
            snapshot["queue"]["network_backlog"] = next(
                row["detail"]["backlog"]
                for row in reversed(ticks)
                if "backlog" in row["detail"]
            )
            values = None
            if minute % report.MINUTES_PER_CYCLE == 0:
                with _time_limit():
                    values = hooks.cycle(minute // report.MINUTES_PER_CYCLE)
                report.check_hook(values)
                values = dict(values)
                report.require(
                    report.digest(report.code_manifest()) == manifest["source_sha256"],
                    "source_changed",
                )
            frame = dict(
                previous=head,
                minute=minute,
                observed_utc=_utc(),
                elapsed_ms=elapsed(),
                workspace_bytes=_workspace_bytes(root),
                supervisor_rss_bytes=report.peak_rss(),
                ticks=ticks,
                writes=report.write_metrics(ticks),
                snapshot=snapshot,
                hooks=values,
            )
            report.check_frame(frame, frames[-1] if frames else None, timed)
            _line(journal, frame)
            frames.append(frame)
            head = report.digest(frame)
            progress.update(minute=minute, head_sha256=head)
    # The final write starts at t=89m45s. Keep the clock open for its full slot,
    # then query both stores from a newly started verification process.
    _wait_for(origin + spacing * manifest["cycles"] * report.TICKS)
    terminal = _worker(
        root, run_id=manifest["run_id"], action="final", cycles=manifest["cycles"]
    )
    progress["terminal"] = terminal
    return report.summarize(
        manifest, frames, terminal, elapsed(), report.digest(report.code_manifest())
    )


def run(output, *, compressed_cycles=None, test_hooks=None, batch_writes=False):
    """An injected test double is permitted only for an explicitly short test."""
    report.require(type(batch_writes) is bool, "writer_mode")
    if compressed_cycles is None:
        report.require(test_hooks is None, "formal_hooks_required")
        cycles, mode = report.FORMAL_CYCLES, "timed"
    else:
        report.require(
            type(compressed_cycles) is int
            and 1 <= compressed_cycles <= report.FORMAL_CYCLES,
            "cycle_limit",
        )
        cycles = compressed_cycles
        mode = "test_double" if test_hooks is not None else "compressed"
    output = Path(output)
    report.require(
        output.is_absolute()
        and output.parent.resolve(strict=True) == output.parent
        and output.parent.stat().st_uid == os.geteuid()
        and not output.parent.stat().st_mode & 0o077,
        "private_parent_required",
    )
    output.mkdir(mode=0o700)
    progress = dict(mode=mode, minute=0)
    try:
        files = report.code_manifest()
        manifest = dict(
            format=1,
            batch_writes=batch_writes,
            mode=mode,
            cycles=cycles,
            run_id=secrets.token_hex(16),
            cadence_seconds=report.CADENCE if mode == "timed" else 0,
            created_utc=_utc(),
            limits=report.LIMITS,
            python=sys.version.split()[0],
            sqlite=sqlite3.sqlite_version,
            source_sha256=report.digest(files),
            files=files,
        )
        _save(output / "manifest.json", manifest)
        with tempfile.TemporaryDirectory(prefix="r2-soak-") as name:
            root = Path(name).resolve()
            (root / ".run").write_text(manifest["run_id"])
            (root / "hooks").mkdir(mode=0o700)
            with _time_limit():
                hook_type = test_hooks if test_hooks is not None else _hooks()
                hooks = hook_type(root / "hooks")
            summary = _exercise(root, output, manifest, hooks, progress)
        _save(output / "summary.json", summary)
        verify(output)
        return summary
    except BaseException as exc:
        _save(
            output / "failure.json",
            dict(progress, status="failed", reason=_reason(exc)),
        )
        raise


def _reason(error):
    return str(error) if isinstance(error, report.StopRun) else type(error).__name__


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument(
        "--output",
        type=Path,
        help="New absolute result directory under a private parent.",
    )
    modes.add_argument(
        "--verify", type=Path, help="Recheck the existing journal and final counts."
    )
    parser.add_argument(
        "--compressed-cycles",
        type=int,
        help="Run 1–30 complete synthetic cycles without waiting. Never a timed pass.",
    )
    parser.add_argument(
        "--batch-writes",
        action="store_true",
        help="Opt in to the synthetic SSH batch writer for every tick.",
    )
    args = parser.parse_args()
    os.umask(0o077)
    report.restrict(worker=False)
    try:
        if args.verify:
            report.require(
                args.compressed_cycles is None and not args.batch_writes,
                "verify_arguments",
            )
            answer = verify(args.verify)
        else:
            answer = run(
                args.output,
                compressed_cycles=args.compressed_cycles,
                batch_writes=args.batch_writes,
            )
    except Exception as exc:
        print(json.dumps(dict(status="failed", reason=_reason(exc))))
        return 2
    print(json.dumps(answer, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
