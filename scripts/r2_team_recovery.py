"""Local cross-version rehearsal for a collaboration workspace with live business history.

Only trusted, pinned *source* paths are accepted. Every run starts from an empty
private directory. No listener, installed database, credentials or remote input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.r2_case_recovery import check
from scripts.r2_writes_plan import identity, sha_file

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL_STEPS = {"author", "restart_before_upgrade", "rollback_code"}
STEPS = (
    "author",
    "interrupt_upgrade",
    "restart_before_upgrade",
    "upgrade",
    "interrupt_switch",
    "rollback_code",
    "repair",
    "after_commit",
    "resume",
)
CRASHES = {"interrupt_upgrade": 91, "interrupt_switch": 92, "after_commit": 93}
CHILD = """
import sys
sys.path.insert(0,sys.argv[1])
from scripts.r2_team_recovery import _child
_child()
"""


def _offline(event, args):
    if event in {
        "socket.connect",
        "socket.getaddrinfo",
        "socket.sendto",
        "socket.bind",
        "subprocess.Popen",
        "os.system",
    }:
        raise PermissionError("offline_only")


def _interrupt(step):
    # Unwinding a context manager would clean up the SQLite transaction.
    # Leave both the in-flight journal and any unattached evidence as-is.
    marker = json.dumps(dict(interrupted=step, at_ns=time.monotonic_ns())).encode()
    os.write(1, marker)
    os._exit(CRASHES[step])


def _exercise(root, step, data, original):
    from scripts import r2_case_recovery as sample

    if step == "author":
        data.update(sample.prepare(root))
    t = sample.reopen(root, data)
    if step in {"author", "restart_before_upgrade"}:
        return sample.inspect(t, data, upgraded=False)
    if step == "rollback_code":
        if original:
            sample.reject_old(t)
            return dict(legacy_mount="rejected")
        # No inference about a legacy reader in candidate-only unit runs.
        return dict(legacy_mount="not_exercised")

    from app.team import generations
    from app.investigation.access import Rejected

    def kill(phase):
        if phase == "commit":
            _interrupt(step)

    if step == "interrupt_upgrade":
        sample.install(t, checkpoint=kill)
        raise RuntimeError("upgrade_fault_not_reached")
    if step == "upgrade":
        from scripts.r2_fixture import late_config

        sample.install(t)
        # Inspect immediately, before performing any new human workflow.
        before = sample.inspect(t, data, upgraded=False)
        check(
            before["schema"] == 2 and before["reviews"] == before["plans"] == 1,
            "install_lost_history",
        )
        sample.extra_writes(t, data)
        sample.reject_replacement(t)
        late = late_config(t.config, root / "late", source_id="west")
        preview = generations.preview(t.site, late, synthetic=True)
        check(
            preview["changed"] == 1 and preview["ordinal"] == 2, "expected_one_change"
        )
        data.update(ticket=preview["ticket"], expected=preview["generation"])
        return sample.inspect(t, data, upgraded=True)
    if step == "repair":
        return sample.inspect(t, data, upgraded=True)

    late = t.config.model_copy(
        update={"database_path": str(root / "late/telemetry.sqlite3")}
    )
    options = dict(synthetic=True)
    if step == "interrupt_switch":
        options.update(checkpoint=kill)
    response = generations.switch(t.site, late, data["ticket"], **options)
    check(
        response["generation"] == data["expected"] and response["ordinal"] == 2,
        "generation_pointer",
    )
    if step == "after_commit":
        check(response["applied"] and response["changed"] == 1, "commit_absent")
        _interrupt(step)
    check(
        step == "resume" and not response["applied"] and response["changed"] == 0,
        "replayed_evidence_switch",
    )
    prior = sample.inspect(t, data, upgraded=True)
    try:
        generations.preview(t.site, t.config, synthetic=True)
    except Rejected as exc:
        check(
            exc.code in {"history_conflict", "old_generation"},
            "unexpected_lineage_error",
        )
    else:
        raise RuntimeError("stale_lineage_accepted")
    sample.reject_replacement(t)
    sample.replay_receipt(t, data)
    current = sample.inspect(t, data, upgraded=True)
    for key in (
        "east",
        "west",
        "shift_events",
        "shift_receipts",
        "states",
        "reviews",
        "plans",
        "blind",
        "accounting",
        "generation",
    ):
        check(current[key] == prior[key], "replay_changed_work")
    return current


def _child():
    sys.addaudithook(_offline)
    source = Path(sys.argv[2])
    step = sys.argv[3]
    root = Path.cwd()
    check(step in STEPS and not root.stat().st_mode & 0o077, "child_contract")
    req = json.load(sys.stdin)
    check(
        hashlib.sha256((root / ".cohort").read_bytes()).hexdigest() == req["guard"],
        "child_directory",
    )
    sys.path[:0] = [str(source / "backend"), str(source / "scripts")]
    import app
    import team_fixture

    check(
        Path(app.__file__).resolve() == source / "backend/app/__init__.py"
        and Path(team_fixture.__file__).resolve() == source / "scripts/team_fixture.py",
        "import_drift",
    )
    result = _exercise(root, step, req["data"], req["original"])
    # Captured by the parent through an anonymous pipe. Only the strictly
    # selected business checks from 'result' are part of the public report.
    print(json.dumps(dict(data=req["data"], result=result), allow_nan=False))


def _dispatch(root, source, step, guard, data, original):
    result = subprocess.run(
        [
            sys.executable,
            "-IB",
            "-X",
            "pycache_prefix=" + str(root / "empty-cache"),
            "-c",
            CHILD,
            str(ROOT),
            str(source),
            step,
        ],
        input=json.dumps(dict(data=data, guard=guard, original=original)).encode(),
        cwd=root,
        timeout=150,
        capture_output=True,
        env=dict(HOME=str(root), TMPDIR=str(root), LANG="C.UTF-8", TZ="UTC"),
    )
    expected = CRASHES.get(step, 0)
    if result.returncode != expected:
        # Never echo a command input, traceback with synthetic identities or child stdout.
        raise RuntimeError(f"child_{step}_exit_{result.returncode}")
    value = json.loads(result.stdout)
    if expected:
        check(
            value["interrupted"] == step and set(value) == {"interrupted", "at_ns"},
            "bad_fault",
        )
        return data, value
    return value["data"], value["result"]


def _tools():
    return {
        name: sha_file(ROOT / "scripts" / (name + ".py"))
        for name in (
            "r2_team_recovery",
            "r2_case_recovery",
            "r2_writes_plan",
            "r2_recovery_proof",
            "r2_demo",
            "team_fixture",
            "rehearse_team",
            "r2_fixture",
        )
    }


def run(rc: Path | None = None):
    """A supplied RC is mandatory for a real rollback drill. No RC means unit scope."""
    original = rc.resolve(strict=True) if rc is not None else ROOT
    baseline = identity(original, baseline=rc is not None)
    candidate = identity(ROOT)
    scripts = _tools()
    started = time.monotonic_ns()
    steps = []
    seen = {}
    incidents = []
    active = None
    with TemporaryDirectory(prefix="team-continuity-") as work:
        root = Path(work).resolve()
        guard = os.urandom(32)
        with (root / ".cohort").open("xb") as file:
            file.write(guard)
        data = {}
        for step in STEPS:
            old = step in ORIGINAL_STEPS and rc is not None
            source = original if old else ROOT
            before = time.monotonic_ns()
            data, observed = _dispatch(
                root, source, step, hashlib.sha256(guard).hexdigest(), data, old
            )
            after = time.monotonic_ns()
            if step in CRASHES:
                instant = observed.pop("at_ns")
                check(
                    active is None and before <= instant <= after, "invalid_fault_clock"
                )
                active = (step, instant)
            elif step != "rollback_code":
                data.setdefault("anchors", []).append(
                    [observed["audit"], observed["head"]]
                )
                if active:
                    incidents.append(
                        dict(
                            fault=active[0],
                            verified_at=step,
                            elapsed_ms=(after - active[1]) / 1e6,
                        )
                    )
                    active = None
            seen[step] = observed
            steps.append(
                dict(
                    step=step,
                    source="18726ce" if old else "candidate",
                    exit_code=CRASHES.get(step, 0),
                    elapsed_ms=(after - before) / 1e6,
                    observations=observed,
                )
            )
    check(seen["author"] == seen["restart_before_upgrade"], "old_journal_rollback")
    check(seen["upgrade"] == seen["repair"], "upgraded_journal_rollback")
    old, new = seen["upgrade"], seen["resume"]
    check(
        len(incidents) == 3
        and old["schema_sha256"] == new["schema_sha256"]
        and old["schema_sha256"] != seen["author"]["schema_sha256"]
        and old["generation"] == 1
        and new["generation"] == 2
        and old["east"] == new["east"]
        and old["west"] + 1 == new["west"]
        and old["shift_receipts"] == new["shift_receipts"] == 2
        and old["shift_events"] + 1 == new["shift_events"],
        "recovery_drift",
    )
    check(
        baseline == identity(original, baseline=rc is not None)
        and candidate == identity(ROOT)
        and scripts == _tools(),
        "source_drift",
    )
    return dict(
        verified=True,
        cross_version=rc is not None,
        synthetic=True,
        source_apps=dict(original=baseline, candidate=candidate),
        scripts=scripts,
        steps=steps,
        fault_to_verification=incidents,
        recovery_ms=incidents[-1]["elapsed_ms"],
        elapsed_ms=(time.monotonic_ns() - started) / 1e6,
        acknowledged_lost=0,
        unresolved=new["accounting"]["unresolved"],
        reserved_micro=new["accounting"]["reserved_micro"],
        possible_loss="uncommitted_transaction_only_in_this_process_fault",
        snapshot_overwrite=False,
        network_requests=0,
        model_calls=0,
        real_actions=0,
        simulation_executed=0,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rc", required=True, type=Path, help="clean trusted 18726ce source directory"
    )
    args = parser.parse_args()
    print(json.dumps(run(args.rc), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
