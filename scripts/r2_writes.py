"""Offline, three-arm SQLite write experiment. Run only in an exclusive window."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import secrets
import select
import shutil
import sqlite3
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

if __package__:
    from . import r2_writes_plan as plan, r2_writes_report as report
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import r2_writes_plan as plan
    import r2_writes_report as report

require = plan.require
MAX_REPORT = 24 * 1024**2


def sources(rc, candidate):
    require(rc != candidate, "separate_roots")
    baseline = plan.identity(rc, baseline=True)
    current = plan.identity(candidate)
    require(baseline["store_sha256"] != current["store_sha256"], "identical_store")
    return dict(
        baseline_sha256=plan.RC_SHA256,
        rc=baseline,
        candidate=current,
        harness=plan.harness_identity(),
    )


def _new(path):
    return os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb"
    )


def _sync(stream):
    stream.flush()
    os.fsync(stream.fileno())


def _save(path, value):
    with _new(path) as stream:
        stream.write(plan.encode(value) + b"\n")
        _sync(stream)
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _load(path, *, single=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_REPORT, "report_size")
    data = path.read_bytes()
    require(data.endswith(b"\n"), "truncated_report")
    result = []
    for raw in data[:-1].split(b"\n"):
        item = json.loads(raw)
        require(plan.encode(item) == raw, "noncanonical_report")
        result.append(item)
    if single:
        require(len(result) == 1, "extra_document")
        return result[0]
    return result


def verify(output, rc=None, candidate=None):
    require(not (output / "failure.json").exists(), "failed_run")
    manifest = _load(output / "manifest.json", single=True)
    expected = _load(output / "summary.json", single=True)
    computed = report.summarize(
        manifest,
        _load(output / "samples.jsonl"),
        _load(output / "reconciliation.jsonl"),
    )
    require(plan.encode(computed) == plan.encode(expected), "summary_mismatch")
    if rc is not None:
        require(
            plan.identity(rc, baseline=True) == manifest["sources"]["rc"], "wrong_rc"
        )
    if candidate is not None:
        require(
            plan.identity(candidate) == manifest["sources"]["candidate"],
            "wrong_candidate",
        )
    return dict(
        status="verified",
        mode=computed["mode"],
        clock=computed["clock"],
        samples=computed["samples"],
        decision=computed["decision"],
        receipt_sha256=computed["receipt_sha256"],
        harness_matches=manifest["sources"]["harness"] == plan.harness_identity(),
        rc_checked=rc is not None,
        candidate_checked=candidate is not None,
    )


@contextmanager
def _worker(workspace):
    command = [
        sys.executable,
        "-I",
        "-B",
        "-X",
        "pycache_prefix=" + str(workspace / "empty-cache"),
        str(plan.ROOT / "scripts/r2_writes_worker.py"),
    ]
    with subprocess.Popen(
        command,
        cwd=workspace,
        env={
            "LANG": "C.UTF-8",
            "TZ": "UTC",
            "HOME": str(workspace),
            "TMPDIR": str(workspace),
        },
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
    ) as child:

        def call(action, **kwargs):
            request = plan.encode(dict(action=action, **kwargs)) + b"\n"
            require(
                len(request) <= 8192 and child.stdin.write(request) == len(request),
                "request_write",
            )
            timeout = 90 if action == "sample" else 600
            deadline = time.monotonic() + timeout
            raw = bytearray()
            fd = child.stdout.fileno()
            while not raw.endswith(b"\n"):
                remaining = deadline - time.monotonic()
                require(
                    remaining > 0 and select.select([fd], [], [], remaining)[0],
                    "worker_timeout",
                )
                part = os.read(fd, 65536)
                require(part and len(raw) + len(part) <= 65536, "worker_output")
                raw.extend(part)
            result = json.loads(raw)
            if "failure" in result:
                reason = result["failure"]
                require(
                    type(reason) is str
                    and reason.replace("_", "").isalnum()
                    and len(reason) <= 64,
                    "worker_failure",
                )
                raise plan.InvalidRun("worker_" + reason)
            return result

        try:
            yield call
            child.stdin.close()
            require(child.wait(timeout=15) == 0, "worker_exit")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def _setup(stack, root, nonce, rc, candidate, mode, identities):
    clients, workers = {}, {}
    for arm in plan.ARMS:
        rpc = stack.enter_context(_worker(root))
        key = "candidate" if arm == "candidate" else "rc"
        workers[arm] = rpc(
            "init",
            workspace=str(root),
            nonce=nonce,
            arm=arm,
            mode=mode,
            root=str(candidate if key == "candidate" else rc),
            identity=identities[key],
        )
        clients[arm] = rpc
    return clients, workers


def _group(
    root, clients, manifest, trial, case, oracle, origin, head, progress, stream
):
    design, seed = manifest["design"], manifest["seed"]
    first = {}
    with TemporaryDirectory(prefix="r2-series-", dir=root) as folder:
        for arm in plan.ARMS:
            shutil.copyfile(root / "seed.sqlite", Path(folder) / (arm + ".sqlite"))
            first[arm] = clients[arm](
                "begin",
                folder=Path(folder).name,
                case=case,
                seed_sha256=seed["seed_sha256"],
            )
            report.check_begin(first[arm], arm, seed)
        current = oracle.fork()
        for index, order in enumerate(plan.orders(design, trial, case), 1):
            body = plan.batch(case, index)
            before, after = current.advance(case, body)
            for position, arm in enumerate(order, 1):
                progress.update(pair=index, arm=arm)
                sample = clients[arm]("sample", index=index, origin=origin)
                progress["sequence"] += 1
                entry = dict(
                    sequence=progress["sequence"],
                    previous=head,
                    trial=trial,
                    case=case,
                    pair=index,
                    position=position,
                    arm=arm,
                    **sample,
                )
                stream.write(plan.encode(entry) + b"\n")
                report.check_sample(entry, body, case, before, after)
                head = plan.digest(entry)
        _sync(stream)
        terminal = {arm: clients[arm]("finish") for arm in plan.ARMS}
        return dict(
            trial=trial,
            case=case,
            sample_head=head,
            initial=first,
            terminal=terminal,
            end_ns=time.perf_counter_ns() - origin,
        ), current.snapshot()


def _exercise(root, output, manifest, oracle, clients, progress):
    head = plan.digest(manifest)
    origin = time.perf_counter_ns()
    with (
        _new(output / "samples.jsonl") as stream,
        _new(output / "reconciliation.jsonl") as checks,
    ):
        for trial in range(1, manifest["design"]["trials"] + 1):
            for case in plan.WIDTHS:
                progress.update(trial=trial, case=case, pair=0, arm=None)
                group, expected = _group(
                    root,
                    clients,
                    manifest,
                    trial,
                    case,
                    oracle,
                    origin,
                    head,
                    progress,
                    stream,
                )
                checks.write(plan.encode(group) + b"\n")
                _sync(checks)
                for arm, actual in group["terminal"].items():
                    report.check_scan(
                        actual, expected, arm, manifest["seed"]["settings"]
                    )
                head = plan.digest(group)
                print(
                    json.dumps(
                        dict(
                            trial=trial,
                            case=case,
                            samples=progress["sequence"],
                            checked=True,
                        )
                    ),
                    file=sys.stderr,
                    flush=True,
                )


def run(output, rc, candidate, *, smoke=False):
    require(
        output.is_absolute()
        and output.parent.resolve(strict=True) == output.parent
        and output.parent.stat().st_uid == os.geteuid()
        and not output.parent.stat().st_mode & 0o077,
        "private_parent_required",
    )
    require(
        not output.is_relative_to(rc) and not output.is_relative_to(candidate),
        "output_inside_source",
    )
    output.mkdir(mode=0o700)
    mode = "smoke" if smoke else "formal"
    progress = dict(mode=mode, sequence=0)
    try:
        identities = sources(rc, candidate)
        design = plan.design(mode)
        oracle = plan.Oracle.preload(design)
        with TemporaryDirectory(prefix="r2-writes-") as tmp, ExitStack() as stack:
            workspace = Path(tmp).resolve()
            require(
                not workspace.is_relative_to(rc)
                and not workspace.is_relative_to(candidate),
                "workspace_inside_source",
            )
            nonce = secrets.token_hex(16)
            (workspace / ".run").write_text(nonce)
            clients, workers = _setup(
                stack, workspace, nonce, rc, candidate, mode, identities
            )
            manifest = dict(
                format=1,
                clock="perf_counter_ns",
                created_utc=datetime.now(timezone.utc).isoformat(),
                design=design,
                sources=identities,
                workers=workers,
                python=sys.version.split()[0],
                sqlite=sqlite3.sqlite_version,
                seed=clients["rc"]("seed"),
            )
            _save(output / "manifest.json", manifest)
            report.check_manifest(manifest, oracle)
            _exercise(workspace, output, manifest, oracle, clients, progress)
        require(sources(rc, candidate) == identities, "source_changed")
        summary = report.summarize(
            manifest,
            _load(output / "samples.jsonl"),
            _load(output / "reconciliation.jsonl"),
        )
        _save(output / "summary.json", summary)
        return verify(output, rc, candidate)
    except BaseException as error:
        _save(output / "failure.json", dict(progress, reason=_reason(error)))
        raise


def _reason(error):
    return str(error) if isinstance(error, plan.InvalidRun) else type(error).__name__


def _limits():
    for key, limit in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_AS, 768 * 1024**2),
        (resource.RLIMIT_FSIZE, plan.MAX_FILE),
        (resource.RLIMIT_NOFILE, 128),
        (resource.RLIMIT_CPU, 1800),
    ):
        before = resource.getrlimit(key)
        ceiling = min([limit, *(v for v in before if v != resource.RLIM_INFINITY)])
        resource.setrlimit(key, (ceiling, ceiling))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--verify",
        type=Path,
        help="Recompute the receipt from a previous output directory.",
    )
    action.add_argument(
        "--output", type=Path, help="New absolute path under a private parent."
    )
    parser.add_argument("--rc", type=Path, help="Clean reference source root.")
    parser.add_argument(
        "--candidate",
        type=Path,
        help="Source root with the explicit batch_writes option.",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Reduced design only. Never a formal result.",
    )
    args = parser.parse_args()
    os.umask(0o077)
    _limits()
    try:
        rc = args.rc.resolve(strict=True) if args.rc else None
        candidate = args.candidate.resolve(strict=True) if args.candidate else None
        if args.verify:
            require(not args.smoke, "verify_arguments")
            result = verify(args.verify, rc, candidate)
        else:
            require(rc is not None and candidate is not None, "both_sources_required")
            result = run(args.output, rc, candidate, smoke=args.smoke)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        print(json.dumps(dict(status="failed", reason=_reason(error))))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
