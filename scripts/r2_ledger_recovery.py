"""Seven version transitions plus a later budget window on a synthetic owner.

Runs each step in a new interpreter. No site, key, policy file, live ledger or
provider channel is accepted. An old-source argument is a verified source tree.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.r2_recovery_proof import catalog, tables
from scripts.r2_writes_plan import identity, require, digest, sha_file

ROOT = Path(__file__).resolve().parents[1]
STEPS = (
    "open",
    "interrupt",
    "restart",
    "activate",
    "rollback",
    "repair",
    "receipt_replay",
    "next_month",
)
LEGACY = {"open", "restart", "rollback"}
CLOCK = 1792065900
CHILD = """
import sys
sys.path.insert(0,sys.argv[1])
from scripts.r2_ledger_recovery import _child
_child()
"""


def _proof(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        require(
            db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity"
        )
        owner = db.execute(
            "SELECT value FROM ai_meta WHERE name='alias_secret'"
        ).fetchone()[0]
        calls = db.execute("SELECT * FROM ai_calls ORDER BY id").fetchall()
        journal = db.execute("SELECT * FROM ai_audit ORDER BY seq").fetchall()
        state = tables(db)
        require(
            set(state) == {"ai_calls", "ai_audit", "ai_meta", "ai_jobs", "ai_attempts"}
            and db.execute("PRAGMA foreign_key_check").fetchone() is None,
            "unexpected_ledger",
        )
        return dict(
            binding=sha256(owner.encode()).hexdigest(),
            columns=len(calls[0]),
            calls=len(calls),
            entries=len(journal),
            committed=digest(state),
            schema_sha256=catalog(db),
            receipts=digest(calls),
            charged=sum(row[3] or 0 for row in calls),
            outstanding=sum(row[3] is None for row in calls),
            reserved=sum(row[2] for row in calls if row[3] is None),
        )


def _reserve(api, jobs, label, amount):
    bundle = dict(
        case=dict(incident_id=label, revision=label, kind="ssh"),
        meta=dict(execution_mode="offline"),
        local_refs={},
    )
    requested = jobs.enqueue(label, bundle, "fixture", "exercise-" + label, "operator")
    job = jobs.claim()
    require(job["id"] == requested, "wrong_job")
    ledger = api.Ledger(jobs, job)
    require(ledger.reserve(job["call_id"], amount) is None, "unexpected_replay")
    return job, ledger


def _record_timeout(api, jobs, name, amount):
    job, ledger = _reserve(api, jobs, name, amount)
    ledger.fail(job["call_id"], "timeout")
    jobs.finish(job, "uncertain")


def _stage(api, path, step, old):
    def now():
        return CLOCK + (32 * 86400 if step == "next_month" else 0)

    if step == "rollback":
        if old:
            try:
                api.Jobs(path, clock=now)
            except ValueError as error:
                require(str(error) == "analysis_queue_kind_mismatch", "wrong_refusal")
                return dict(legacy_mount="rejected")
            raise RuntimeError("legacy_writer_accepted")
        return dict(legacy_mount="not_exercised")
    jobs = api.Jobs(path, clock=now)
    if step == "open":
        jobs.set_budget(150, 120, monthly=True)
        item, ledger = _reserve(api, jobs, "settled", 25)
        ledger.complete(item["call_id"], 20, {"synthetic": 1})
        jobs.finish(item, "review")
        _record_timeout(api, jobs, "pending", 45)
        return {}
    if step == "restart":
        require(
            jobs.budget()["unresolved_calls"] == 1 and jobs.claim() is None, "old_retry"
        )
        return {}
    from app.telemetry.ai_weekly import WeeklyPolicy

    policy = WeeklyPolicy(
        scope="synthetic",
        unit="micro_usd",
        source="exercise",
        version=1,
        account="synthetic",
        timezone="UTC",
        reset_weekday=1,
        reset_time="00:00",
        limit=90,
    )
    if step == "interrupt":
        # Marker is last, after ALTER TABLE and backfill, in the same transaction.
        with jobs.connection(write=True) as db:
            db.execute("""CREATE TRIGGER interrupt BEFORE UPDATE OF value ON ai_meta
                          WHEN NEW.name='queue_kind' BEGIN SELECT RAISE(ABORT,'interrupted'); END""")
        try:
            jobs.set_budget(150, 120, monthly=True, weekly=policy)
        except sqlite3.IntegrityError as error:
            require(str(error) == "interrupted", "wrong_interrupt")
            fault = monotonic_ns()
        else:
            raise RuntimeError("marker_not_reached")
        with jobs.connection(write=True) as db:
            db.execute("DROP TRIGGER interrupt")
        return dict(fault_at_ns=fault)
    jobs.set_budget(150, 120, monthly=True, weekly=policy)
    if step == "activate":
        _record_timeout(api, jobs, "new", 25)
        require(jobs.budget()["weekly"]["left"] == 0, "undercharged")
        require(jobs.admission(1)[1], "exhausted_admission")
    else:
        with jobs.connection() as db:
            saved = dict(
                db.execute(
                    "SELECT * FROM ai_jobs WHERE incident_id='pending'"
                ).fetchone()
            )
        api.Ledger(jobs, saved).complete(saved["call_id"], 18, {"synthetic": 2})
        if step == "repair":
            # The paid late answer must be consumable from the durable cache.
            # This recovers the existing attempt, without a provider retry.
            cached = jobs.claim(recover_only=True)
            require(
                cached
                and cached["recovering"]
                and cached["id"] == saved["id"]
                and cached["attempt_count"] == saved["attempt_count"] == 1
                and cached["call_id"] == saved["call_id"],
                "not_original_attempt",
            )
            receipt = jobs.cached_call(cached)
            require(receipt == {"synthetic": 2}, "missing_late_result")
            jobs.finish(cached, "review", record=receipt)
        require(jobs.claim() is None, "automatic_retry")
    week = jobs.budget()["weekly"]
    expected = {"activate": 0, "repair": 27, "receipt_replay": 27, "next_month": 90}[
        step
    ]
    require(week["known"] is True and week["left"] == expected, "week_balance")
    require(
        week["all_reserved"] == (70 if step == "activate" else 25)
        and week["all_unsettled"] == (2 if step == "activate" else 1),
        "unresolved_reset",
    )
    return dict(
        cached_recoveries=int(step == "repair"),
        all_reserved=week["all_reserved"],
        week_left=week["left"],
        week_reserved=week["reserved"],
        week_charged=week["charged"],
        origin_week_active=step != "next_month",
    )


def _offline(event, _args):
    if event.startswith("socket.") or event in {"os.system", "subprocess.Popen"}:
        raise PermissionError("offline_only")


def _child():
    sys.addaudithook(_offline)
    source = Path(sys.argv[2])
    step = sys.argv[3]
    root = Path.cwd()
    require(
        step in STEPS
        and not root.stat().st_mode & 0o077
        and (root / ".cohort").read_bytes() == sys.stdin.buffer.read(32),
        "not_private_drill",
    )
    sys.path.insert(0, str(source / "backend"))
    from app.telemetry import ai_jobs as api

    require(
        Path(api.__file__).resolve() == source / "backend/app/telemetry/ai_jobs.py",
        "wrong_source",
    )
    path = root / "owner.sqlite"
    details = _stage(api, path, step, sys.argv[4] == "previous")
    result = _proof(path)
    expected = (
        (7, 20, 45, 1)
        if step in STEPS[:3]
        else ((12, 20, 70, 2) if step in STEPS[3:5] else (12, 38, 25, 1))
    )
    require(
        tuple(result[k] for k in ("columns", "charged", "reserved", "outstanding"))
        == expected,
        "reconciliation",
    )
    print(json.dumps({**result, **details}))


def _tools():
    return {
        name: sha_file(ROOT / "scripts" / (name + ".py"))
        for name in ("r2_ledger_recovery", "r2_writes_plan", "r2_recovery_proof")
    }


def run(rc: Path | None = None):
    previous = rc.resolve(strict=True) if rc is not None else ROOT
    before = identity(previous, baseline=rc is not None)
    now = identity(ROOT)
    scripts = _tools()
    rows = []
    owners = set()
    span = monotonic_ns()
    recovered = fault = None
    with TemporaryDirectory(prefix="ledger-recovery-") as tmp:
        root = Path(tmp).resolve()
        guard = os.urandom(32)
        with (root / ".cohort").open("xb") as stream:
            stream.write(guard)
        for step in STEPS:
            old = step in LEGACY and rc is not None
            source = previous if old else ROOT
            start = monotonic_ns()
            child = subprocess.run(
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
                    "previous" if old else "candidate",
                ],
                input=guard,
                cwd=root,
                env=dict(HOME=str(root), TMPDIR=str(root), LANG="C.UTF-8", TZ="UTC"),
                timeout=75,
                capture_output=True,
            )
            stop = monotonic_ns()
            require(child.returncode == 0, "drill_" + step)
            obj = json.loads(child.stdout)
            owners.add(obj.pop("binding"))
            if step == "interrupt":
                fault = obj.pop("fault_at_ns")
                require(start <= fault <= stop, "fault_clock")
            elif step == "restart":
                recovered = (stop - fault) / 1e6
            rows.append(
                dict(
                    step=step,
                    source="18726ce" if old else "candidate",
                    elapsed_ms=(stop - start) / 1e6,
                    **obj,
                )
            )
    require(
        before == identity(previous, baseline=rc is not None)
        and now == identity(ROOT)
        and scripts == _tools(),
        "source_change",
    )
    require(len(owners) == 1 and recovered and recovered > 0, "owner_change")
    require(rows[0]["schema_sha256"] != rows[3]["schema_sha256"], "missing_upgrade")
    for partition in rows[:3], rows[3:]:
        require(len({row["schema_sha256"] for row in partition}) == 1, "schema_drift")
    for group in rows[:3], rows[3:5], rows[5:]:
        require(len({r["committed"] for r in group}) == 1, "unexpected_mutation")
    return dict(
        verified=True,
        cross_version=rc is not None,
        unit="micro_usd",
        synthetic=True,
        same_owner=True,
        steps=rows,
        source_apps=dict(original=before, candidate=now),
        scripts=scripts,
        elapsed_ms=(monotonic_ns() - span) / 1e6,
        recovery_ms=recovered,
        model_calls=0,
        payment_requests=0,
        unresolved=1,
        reserved_micro=25,
        acknowledged_lost=0,
        automatic_retries=0,
        possible_loss="uncommitted_migration_only",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rc", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.rc), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
