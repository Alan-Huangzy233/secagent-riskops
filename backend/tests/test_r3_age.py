"""WAL aging and rollover fixtures. No real wait and no external source required."""

from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from copy import deepcopy
from itertools import count
import multiprocessing
import sqlite3
import time

import pytest

from app.telemetry import store
from scripts import r3_age as drill
from scripts import r3_age_inputs as spec

plan = spec.plan


def manifest():
    return dict(
        format="r3-age-1",
        mode="compressed",
        cycles=spec.CYCLES,
        steps=spec.STEPS,
        period=0,
        origin=1,
        sources=dict(
            base_commit=drill.stream.report.BASE,
            base_tree=drill.stream.report.BASE_TREE,
            base=dict(app_sha256=drill.stream.report.BASE_APP, store_sha256="0" * 64),
            candidate=dict(app_sha256="1" * 64, store_sha256="2" * 64),
            exercise=spec.files(),
        ),
    )


def tick_oracle():
    protocol = manifest()
    previous = plan.digest(protocol)
    model = spec.Oracle()
    rows = []
    now = count(100, 100)
    resources = dict(fds=10, rss=123456, wal=2048)
    opened = dict(
        event="open",
        cycle=0,
        pid=5000,
        settings=deepcopy(drill.stream.report.SETTINGS),
        triggers=list(plan.TRIGGERS),
    )
    for i in range(spec.STEPS):
        before = model.accepted[spec.source(i)]
        if i == spec.HOLD[0]:
            frozen = len(model.receipts)
        model.advance(i)
        entry = dict(
            index=i,
            event="ack",
            start_ns=next(now),
            end_ns=next(now),
            previous=previous,
            ack=spec.expected(i),
            observed=before,
            write_ns=20,
            read_ns=10,
            **resources,
        )
        if spec.HOLD[0] <= i <= spec.HOLD[1]:
            entry["frozen"] = frozen
        if i == spec.HOLD[1]:
            entry.update(
                checkpoint=[0, 1101, 3],
                held_bytes=9000,
                released=[0, 0, 0],
                remaining=0,
            )
        if i == spec.BACKUP:
            entry["backup"] = model.snapshot()
        if i == 12:
            entry["rejected"] = True
        rows.append(entry)
        previous = plan.digest(entry)
    before = dict(
        receipts=len(model.receipts), batches=len(model.batches), final_present=True
    )
    last = spec.STEPS - 1
    model.advance(last, replay=True)
    model.advance(last, legacy=True)
    old = dict(
        event="rollback",
        cycle=0,
        pid=5001,
        last=spec.expected(last, replay=True),
        appended=spec.expected(last, legacy=True),
        rss=12345,
        fds=4,
        wal=0,
    )
    check = dict(
        cycle=0,
        opened=opened,
        exit=0,
        sample_head=previous,
        rollback=old,
        before=before,
        snapshot=model.snapshot(),
        retry_ns=next(now),
        end_ns=next(now),
    )
    return protocol, rows, check


def test_cadence_and_expiry_are_separate_from_execution_time():
    assert spec.CYCLES * spec.STEPS * spec.PERIOD == 6 * 3600
    assert spec.CYCLES * spec.STEPS == 30 * 48
    oracle = spec.Oracle()
    for i in range(spec.STEPS * spec.CYCLES):
        oracle.advance(i)
        if (i + 1) % spec.STEPS == 0:
            oracle.advance(i, replay=True)
            oracle.advance(i, legacy=True)
    assert len(oracle.batches) == spec.CYCLES * (spec.STEPS + 1)
    assert (
        len(oracle.receipts) == sum(spec.width(i) for i in range(30 * 48)) + spec.CYCLES
    )
    assert len(oracle.events) < len(oracle.receipts)
    assert (spec.source(0), spec.record(0, 0)["event_id"]) not in oracle.events
    assert (spec.source(0), spec.record(0, 0)["event_id"]) in oracle.receipts
    assert all(index >= 15 * 48 for index, _ in oracle.events.values())


def test_exact_database_hashes_including_older_sender_and_default_replay(
    tmp_path, monkeypatch
):
    target = tmp_path / "collector.sqlite"
    oracle = spec.Oracle()
    monkeypatch.setattr(store, "_now", lambda: spec.stamp(i))
    i = 0
    with store.TelemetryStore(target, batch_writes=True) as service:
        for i in range(14):
            assert spec.ack(service.ingest(**spec.packet(i))) == spec.expected(i)
            oracle.advance(i)
    with store.TelemetryStore(target) as prior:
        assert spec.ack(prior.ingest(**spec.packet(i))) == spec.expected(i, replay=True)
        assert spec.ack(prior.ingest(**spec.packet(i, legacy=True))) == spec.expected(
            i, legacy=True
        )
        oracle.advance(i, replay=True)
        oracle.advance(i, legacy=True)
    with closing(sqlite3.connect(target)) as db:
        assert spec.scan(db) == oracle.snapshot()
        db.execute("UPDATE event_receipts SET record_hash='changed' WHERE rowid=1")
        assert spec.scan(db)["receipt_sha256"] != oracle.snapshot()["receipt_sha256"]
        db.rollback()
        db.execute("DELETE FROM event_totals")
        with pytest.raises(plan.InvalidRun, match="totals_drift"):
            spec.scan(db)


def test_snapshot_release_replay_and_cut_chain_are_all_mandatory():
    data, rows, check = tick_oracle()
    proof = drill.Proof(data)
    proof.check(0, rows, check)
    assert proof.head == plan.digest(check)
    assert proof.release_frames == 1098
    with pytest.raises(plan.InvalidRun, match="cycle_order"):
        proof.check(0, rows, check)
    with pytest.raises(plan.InvalidRun, match="incomplete_run"):
        proof.report()
    data.update(period=spec.PERIOD, mode="timed")
    with pytest.raises(plan.InvalidRun, match="receipt_chain|clock_drift"):
        drill.Proof(data).check(0, rows, check)


@pytest.mark.parametrize(
    "path,bad,reason",
    [
        ((0, "event"), "unanswered", "observation"),
        ((3, "rss"), spec.RSS + 1, "resource_measurement"),
        ((5, "frozen"), -1, "snapshot_changed"),
        ((12, "rejected"), False, "lost_conflict"),
        ((spec.BACKUP, "backup"), 0, "backup_drift"),
        ((spec.HOLD[1], "released"), [1, 1, 1], "checkpoint"),
        ((spec.HOLD[1], "remaining"), 17, "checkpoint"),
        ((spec.HOLD[1], "checkpoint"), [0, 1, 1], "checkpoint"),
        ((50, "start_ns"), 0, "tick_order"),
        ((54, "ack", "durable"), 1, "observation"),
        (("before", "final_present"), False, "pre_recovery"),
        (("rollback", "last", "replayed_batch"), False, "legacy_replay"),
        (("snapshot", "receipts"), 0, "terminal_reconciliation"),
    ],
)
def test_tampered_cycle_is_rejected_after_rehash(path, bad, reason):
    data, rows, check = tick_oracle()
    target = rows if isinstance(path[0], int) else check
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = bad
    head = plan.digest(data)
    for row in rows:
        row["previous"] = head
        head = plan.digest(row)
    check["sample_head"] = head
    with pytest.raises(plan.InvalidRun, match=reason):
        drill.Proof(data).check(0, rows, check)


def _compressed_cycle(root):
    identity = plan.identity(plan.ROOT)
    config = dict(
        nonce="fixture",
        origin=time.monotonic_ns(),
        period=0,
        sources=dict(candidate=identity, base=identity),
    )
    sample = list(drill.worker(root, config, 0, plan.ROOT, legacy=False))
    (legacy,) = drill.worker(root, config, 0, plan.ROOT, legacy=True)
    return sample, legacy


def test_real_compressed_worker_with_pinned_snapshot_and_backup(tmp_path):
    root = tmp_path / "r3-age-fixture"
    root.mkdir(mode=0o700)
    (root / ".run").write_text("fixture")
    # On Linux a direct child may start with the test runner's earlier RSS high-water
    # mark. As in the CLI, run both workers from a fresh controller process.
    # Each worker still measures and enforces its own original limits.
    with ProcessPoolExecutor(
        max_workers=1, mp_context=multiprocessing.get_context("spawn")
    ) as runner:
        (opening, *rows), legacy = runner.submit(_compressed_cycle, root).result(
            timeout=180
        )
    assert opening["settings"] == drill.stream.report.SETTINGS
    assert len(rows) == spec.STEPS
    assert rows[spec.HOLD[0]]["frozen"] == rows[spec.HOLD[1]]["frozen"]
    assert rows[spec.BACKUP]["backup"]["receipts"] > rows[spec.HOLD[1]]["frozen"]
    assert rows[spec.HOLD[1]]["released"] == [0, 0, 0]
    assert legacy["last"] == spec.expected(spec.STEPS - 1, replay=True)
    assert legacy["appended"] == spec.expected(spec.STEPS - 1, legacy=True)
    assert legacy["wal"] == 0


@pytest.mark.parametrize("metric", ["rss", "wal", "fds"])
def test_worker_resource_limits_are_enforced(metric):
    limits = dict(rss=384 * 1024**2, wal=96 * 1024**2, fds=95)
    drill._resources(limits)
    with pytest.raises(plan.InvalidRun, match="resource_measurement"):
        drill._resources({**limits, metric: limits[metric] + 1})
