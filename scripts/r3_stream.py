"""Compare R2 default, R2 batch and R3 batch on local synthetic SQLite windows."""

from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

if __package__:
    from . import r2_writes as lab, r3_stream_report as report
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import r2_writes as lab
    import r3_stream_report as report

plan = report.plan
require = plan.require


def sources(base, candidate):
    require(base != candidate, "separate_sources")
    return dict(
        base_commit=report.BASE,
        base_tree=report.BASE_TREE,
        base=report.source(base, baseline=True),
        candidate=report.source(candidate),
        harness=report.harness(),
    )


def _response(pipe, timeout):
    end = time.monotonic() + timeout
    data = bytearray()
    fd = pipe.fileno()
    while not data.endswith(b"\n"):
        wait = end - time.monotonic()
        require(wait > 0 and select.select([fd], [], [], wait)[0], "worker_timeout")
        chunk = os.read(fd, 65536)
        require(chunk and len(data) + len(chunk) <= 65536, "worker_output")
        data.extend(chunk)
    result = json.loads(data)
    if "failure" in result:
        code = result["failure"]
        require(
            type(code) is str and code.replace("_", "").isalnum() and len(code) <= 64,
            "worker_error",
        )
        raise plan.InvalidRun("worker_" + code)
    return result


@contextmanager
def _worker(path):
    script = plan.ROOT / "scripts" / "r3_stream_worker.py"
    command = [
        sys.executable,
        "-I",
        "-B",
        "-X",
        "pycache_prefix=" + str(path / "empty-cache"),
        str(script),
    ]
    with subprocess.Popen(
        command,
        cwd=path,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
        env=dict(HOME=str(path), TMPDIR=str(path), LANG="C.UTF-8", TZ="UTC"),
    ) as child:

        def call(action, **payload):
            msg = plan.encode(dict(action=action, **payload)) + b"\n"
            require(
                len(msg) <= 8192 and child.stdin.write(msg) == len(msg), "worker_write"
            )
            return _response(child.stdout, 90 if action == "sample" else 600)

        try:
            yield call
            child.stdin.close()
            require(child.wait(timeout=15) == 0, "worker_exit")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def _exercise(path, output, data, clients, oracle, state):
    spec = data["design"]
    head = plan.digest(data)
    origin = time.perf_counter_ns()
    with (
        lab._new(output / "samples.jsonl") as samples,
        lab._new(output / "reconciliation.jsonl") as checks,
    ):
        for trial in range(1, spec["trials"] + 1):
            state.update(trial=trial, pair=0, arm=None)
            sha = data["seed"]["sha256"]
            for arm, call in clients.items():
                shutil.copyfile(path / "seed.sqlite", path / f"{trial}-{arm}.sqlite")
                require(
                    call("begin", trial=trial, expected=sha) == dict(sha256=sha), "copy"
                )
            truth = oracle.fork()
            for index, order in enumerate(report.orders(spec, trial), 1):
                body = plan.batch("new20", index)
                old, new = truth.advance("new20", body)
                for pos, arm in enumerate(order, 1):
                    state.update(pair=index, arm=arm)
                    raw = clients[arm]("sample", index=index, origin=origin)
                    state["sequence"] += 1
                    row = dict(
                        sequence=state["sequence"],
                        trial=trial,
                        pair=index,
                        arm=arm,
                        position=pos,
                        previous=head,
                        **raw,
                    )
                    samples.write(plan.encode(row) + b"\n")
                    report.measure(row, spec, body, old, new)
                    head = plan.digest(row)
            lab._sync(samples)
            terminal = {arm: call("finish") for arm, call in clients.items()}
            check = dict(
                trial=trial,
                sample_head=head,
                terminal=terminal,
                end_ns=time.perf_counter_ns() - origin,
            )
            checks.write(plan.encode(check) + b"\n")
            lab._sync(checks)
            for arm, item in terminal.items():
                report.r2.check_scan(item, truth.snapshot(), "rc", report.SETTINGS)
                # Each is a verified copy inside the private temporary directory.
                (path / f"{trial}-{arm}.sqlite").unlink()
            head = plan.digest(check)
            print(
                json.dumps(
                    dict(trial=trial, reconciled=True, samples=state["sequence"])
                ),
                file=sys.stderr,
                flush=True,
            )


def _summary(output, manifest):
    return report.summarize(
        manifest,
        lab._load(output / "samples.jsonl"),
        lab._load(output / "reconciliation.jsonl"),
    )


def verify(output, base=None, candidate=None):
    require(not os.path.lexists(output / "failure.json"), "failed_run")
    data = lab._load(output / "manifest.json", single=True)
    expected = lab._load(output / "summary.json", single=True)
    actual = _summary(output, data)
    require(plan.encode(actual) == plan.encode(expected), "summary_mismatch")
    require((base is None) == (candidate is None), "both_sources_required")
    if base is not None:
        require(sources(base, candidate) == data["sources"], "source_mismatch")
    return dict(
        status="verified",
        sources_checked=base is not None,
        harness_matches=data["sources"]["harness"] == report.harness(),
        **{k: v for k, v in actual.items() if k != "groups"},
    )


def run(
    output, base, candidate, *, smoke=False, profile="continuous", seed=report.SEEDS[0]
):
    require(
        output.is_absolute()
        and output.parent.resolve(strict=True) == output.parent
        and output.parent.stat().st_uid == os.geteuid()
        and not output.parent.stat().st_mode & 0o077,
        "private_parent_required",
    )
    require(
        not any(output.is_relative_to(x) for x in (base, candidate, plan.ROOT)),
        "output_inside_source",
    )
    output.mkdir(mode=0o700)
    state = dict(sequence=0)
    try:
        identity = sources(base, candidate)
        mode = "smoke" if smoke else "formal"
        spec = report.design(mode, profile, seed)
        oracle = plan.Oracle.preload(spec)
        with TemporaryDirectory(prefix="r3-stream-") as tmp, ExitStack() as stack:
            path = Path(tmp).resolve()
            require(
                not any(path.is_relative_to(x) for x in (base, candidate, plan.ROOT)),
                "temp_inside_source",
            )
            nonce = secrets.token_hex(16)
            (path / ".run").write_text(nonce)
            clients = {arm: stack.enter_context(_worker(path)) for arm in report.ARMS}
            workers = {
                arm: call(
                    "init",
                    arm=arm,
                    nonce=nonce,
                    mode=mode,
                    profile=profile,
                    seed=seed,
                    root=str(candidate if arm == "window" else base),
                )
                for arm, call in clients.items()
            }
            manifest = dict(
                format="r3-stream-1",
                clock="perf_counter_ns",
                created_utc=datetime.now(timezone.utc).isoformat(),
                design=spec,
                sources=identity,
                workers=workers,
                python=sys.version.split()[0],
                sqlite=sqlite3.sqlite_version,
                seed=clients["default"]("seed"),
            )
            lab._save(output / "manifest.json", manifest)
            report._manifest(manifest, oracle)
            _exercise(path, output, manifest, clients, oracle, state)
        require(sources(base, candidate) == identity, "source_changed")
        lab._save(output / "summary.json", _summary(output, manifest))
        return verify(output, base, candidate)
    except BaseException as exc:
        lab._save(output / "failure.json", dict(state, reason=lab._reason(exc)))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    op = parser.add_mutually_exclusive_group(required=True)
    op.add_argument("--output", type=Path)
    op.add_argument("--verify", type=Path)
    parser.add_argument("--base", type=Path, help="Clean bd26fc6 source root")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--profile", choices=report.PROFILES)
    parser.add_argument("--seed", type=int, choices=report.SEEDS)
    args = parser.parse_args()
    os.umask(0o077)
    lab._limits()
    try:
        if args.verify:
            require(
                not (args.smoke or args.seed or args.profile), "verification_options"
            )
            result = verify(args.verify, args.base, args.candidate)
        else:
            require(args.base and args.candidate, "both_sources_required")
            result = run(
                args.output,
                args.base,
                args.candidate,
                smoke=args.smoke,
                profile=args.profile or "continuous",
                seed=args.seed or report.SEEDS[0],
            )
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps(dict(failure=lab._reason(exc))), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
