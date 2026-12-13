"""Lifecycle measurement contracts on small generated records, without timing gates in CI."""

from collections import Counter
from copy import deepcopy
from fractions import Fraction
import json
from pathlib import Path
import sys
import sqlite3

import pytest

from scripts import r3_stream as runner
from scripts import r3_stream_report as report
from scripts import r3_stream_worker as worker

plan = report.plan


@pytest.mark.parametrize(
    "profile,count", [("continuous", 1), ("burst", 26), ("single", 201)]
)
@pytest.mark.parametrize("seed", report.SEEDS)
def test_lifecycle_balance_and_exact_capacity(profile, count, seed):
    spec = report.design("formal", profile, seed)
    assert spec["preload"] == 50000 and spec["pairs"] == 201
    assert spec["trials"] == 3 and not spec["probes"]
    assert spec["targets"] == dict(
        execute_p50_improvement=15, total_p95_regression=10, read_p50_regression=10
    )
    for trial in (1, 2, 3):
        orders = list(report.orders(spec, trial))
        assert len(orders) == 201
        assert all(sorted(row) == sorted(report.ARMS) for row in orders)
        assert orders == list(report.orders(spec, trial))
        for row in zip(*orders):
            assert Counter(row) == dict.fromkeys(report.ARMS, 67)
        boundary = [report.boundaries(spec, i) for i in range(1, 202)]
        assert boundary[0][0] and boundary[-1][1]
        assert sum(t[0] for t in boundary) == sum(t[1] for t in boundary) == count
        assert all(t[1] == u[0] for t, u in zip(boundary, boundary[1:]))


def _scan(expected):
    return dict(
        snapshot=expected.snapshot(),
        triggers=list(plan.TRIGGERS),
        settings=deepcopy(report.SETTINGS),
        mismatches=0,
        totals=dict(ready=True, differing_groups=0),
        bytes=1024000,
    )


def _bundle(profile="continuous"):
    # The harness is normally run by hand against an external, frozen tree.
    # Pure arithmetic fixtures do not need R2 source archives or Git in CI.
    spec = report.design("smoke", profile, report.SEEDS[0])
    oracle = plan.Oracle.preload(spec)
    base = dict(
        app_files=213,
        app_sha256=report.BASE_APP,
        store_sha256="1" * 64,
        totals_sha256="2" * 64,
        project_sha256="3" * 64,
    )
    candidate = dict(base, app_files=214, app_sha256="4" * 64, store_sha256="5" * 64)
    sources = dict(
        base_commit=report.BASE,
        base_tree=report.BASE_TREE,
        base=base,
        candidate=candidate,
        harness=report.harness(),
    )
    common = dict(python=sys.version.split()[0], sqlite=sqlite3.sqlite_version)
    workers = {
        arm: dict(
            pid=1000 + i,
            arm=arm,
            source=candidate if arm == "window" else base,
            harness=deepcopy(sources["harness"]),
            **common,
        )
        for i, arm in enumerate(report.ARMS)
    }
    data = dict(
        format="r3-stream-1",
        clock="perf_counter_ns",
        design=spec,
        sources=sources,
        workers=workers,
        **common,
        seed=dict(sha256="6" * 64, **_scan(oracle)),
    )
    head = plan.digest(data)
    rows = []
    for pair, order in enumerate(report.orders(spec, 1), 1):
        body = plan.batch("new20", pair)
        before, _ = oracle.advance("new20", body)
        start, stop = report.boundaries(spec, pair)
        for pos, arm in enumerate(order, 1):
            seq = len(rows) + 1
            phases = {
                end: n * 10 for n, (_, end) in enumerate(report.r2.PHASES.values(), 1)
            }
            phases.update(
                read_start=-1,
                read_end=9,
                begin=-55 if start else -5,
                prepared=-5,
                draining=110,
                end=310 if stop else 110,
            )
            hot = 8192 if arm == "window" else 0
            current = dict(
                sequence=seq,
                trial=1,
                pair=pair,
                arm=arm,
                position=pos,
                previous=head,
                started_ns=seq * 1000,
                offsets_ns=phases,
                wal_bytes=dict(
                    before=0 if start else hot,
                    at_close=8192,
                    after_calls=hot,
                    after_drain=0 if stop else hot,
                ),
                read=before,
                receipt=plan.expected_receipt("new20", body),
                input_sha256=plan.digest(body),
            )
            rows.append(current)
            head = plan.digest(current)
    terminal = {
        arm: dict(
            seed_sha256=data["seed"]["sha256"],
            batch_writes=arm != "default",
            file_sha256="7" * 64,
            rss_bytes=40000000,
            **_scan(oracle),
        )
        for arm in report.ARMS
    }
    return (
        data,
        rows,
        [dict(trial=1, sample_head=head, terminal=terminal, end_ns=19000)],
    )


@pytest.mark.parametrize("profile", ["continuous", "single"])
def test_charging_last_close_and_first_open_cannot_certify_smoke_runs(profile):
    data, entries, checks = _bundle(profile)
    result = report.summarize(data, entries, checks)
    assert result["samples"] == 18
    resets = 1 if profile == "continuous" else 6
    for arm in result["groups"][0]["metrics"].values():
        assert arm["restart_count"] == resets
        assert arm["aggregate_ms"]["charged"] == (600 + 250 * resets) / 1e6
        assert arm["aggregate_ms"]["span"] == (690 + 250 * resets) / 1e6
        assert arm["overlap_count"] == 6
    assert all(
        v == dict(status="smoke_only", confirmed=False)
        for v in result["decisions"].values()
    )


def _patch_and_rehash(bundle, path, value):
    data, entries, checks = bundle
    obj = bundle
    for name in path[:-1]:
        obj = obj[name]
    obj[path[-1]] = value
    head = plan.digest(data)
    for row in entries:
        row["previous"] = head
        head = plan.digest(row)
    checks[0]["sample_head"] = head


@pytest.mark.parametrize(
    "path,value,reason",
    [
        ((0, "design", "probes"), True, "design_changed"),
        ((0, "design", "pairs"), 3, "design_changed"),
        ((0, "sources", "base_tree"), "8" * 64, "provenance"),
        ((0, "workers", "batch", "pid"), 1000, "worker_identity"),
        ((0, "seed", "settings", "synchronous"), 1, "persistence_drift"),
        ((0, "seed", "settings", "wal_autocheckpoint"), 999, "persistence_drift"),
        ((1, 0, "sequence"), True, "sample_order"),
        ((1, 2, "offsets_ns", "begin"), -5, "window_accounting"),
        ((1, 17, "offsets_ns", "end"), 110, "window_accounting"),
        ((1, 3, "offsets_ns", "committed"), 0, "timer_order"),
        ((1, 0, "offsets_ns", "read_end"), False, "time_fields"),
        ((1, 0, "started_ns"), 1, "sample_overlap"),
        ((1, 0, "wal_bytes", "before"), 13, "wal_lifecycle"),
        ((1, 17, "wal_bytes", "after_drain"), 123, "wal_lifecycle"),
        ((1, 3, "receipt", "durable"), 1, "sample_content"),
        ((1, 4, "input_sha256"), "0" * 64, "sample_content"),
        ((2, 0, "terminal", "window", "batch_writes"), False, "trial_source"),
        (
            (2, 0, "terminal", "default", "totals", "differing_groups"),
            1,
            "source_reconciliation",
        ),
        ((2, 0, "terminal", "batch", "triggers"), [], "triggers_changed"),
        (
            (2, 0, "terminal", "window", "snapshot", "receipts"),
            0,
            "receipt_reconciliation",
        ),
    ],
)
def test_recalculated_digest_cannot_hide_invalid_measurements(path, value, reason):
    bundle = _bundle()
    _patch_and_rehash(bundle, path, value)
    with pytest.raises(plan.InvalidRun, match=reason):
        report.summarize(*bundle)


def test_full_order_and_chain_are_required():
    data, entries, checks = _bundle()
    with pytest.raises(plan.InvalidRun, match="sample_count"):
        report.summarize(data, entries[:-1], checks)
    entries[1]["previous"] = "0" * 64
    with pytest.raises(plan.InvalidRun, match="sample_order"):
        report.summarize(data, entries, checks)


def test_lifecycle_verification_recomputes_summary_and_fails_closed(tmp_path):
    data, entries, checks = _bundle()
    for name, lines in [
        ("manifest.json", [data]),
        ("samples.jsonl", entries),
        ("reconciliation.jsonl", checks),
    ]:
        (tmp_path / name).write_bytes(
            b"".join(plan.encode(row) + b"\n" for row in lines)
        )
    result = report.summarize(data, entries, checks)
    runner.lab._save(tmp_path / "summary.json", result)
    assert runner.verify(tmp_path)["sources_checked"] is False
    with pytest.raises(plan.InvalidRun, match="both_sources_required"):
        runner.verify(tmp_path, tmp_path)
    result["samples"] = 19
    (tmp_path / "summary.json").write_bytes(plan.encode(result) + b"\n")
    with pytest.raises(plan.InvalidRun, match="summary_mismatch"):
        runner.verify(tmp_path)
    (tmp_path / "failure.json").write_text(json.dumps({"reason": "failed"}))
    with pytest.raises(plan.InvalidRun, match="failed_run"):
        runner.verify(tmp_path)


def test_no_clock_cast_or_rounding_can_rescue_a_missing_gate():
    row = dict(
        execute=100000000,
        total=100000000,
        charged=100000000,
        span=100000000,
        read=100000000,
    )
    groups = {arm: [({}, dict(row))] for arm in report.ARMS}
    groups["window"][0][1].update(
        execute=85000000, total=110000000, charged=110000001, span=110000002
    )
    all_good = report.changes(groups, "batch", "total")
    assert report.r2.decision("formal", [all_good] * 3)["confirmed"]
    off = report.changes(groups, "batch", "charged")
    assert off["total_p95_regression"] == Fraction(10000001, 1000000)
    assert report.r2.decision("formal", [off] * 3)["status"] == "missed"
    assert report.r2.decision("formal", [all_good, off, off])["status"] == "missed"
    assert (
        report.r2.decision("formal", [all_good, all_good, off])["status"]
        == "unconfirmed"
    )


def test_cannot_substitute_another_tree_or_an_application_path(tmp_path, monkeypatch):
    with pytest.raises(plan.InvalidRun, match="separate_sources"):
        runner.sources(tmp_path, tmp_path)
    with pytest.raises(plan.InvalidRun, match="output_inside_source"):
        runner.run(tmp_path / "child", tmp_path, Path.cwd())
    fake = tmp_path / "wrong"
    (fake / "backend/app/telemetry").mkdir(parents=True)
    for target in (
        "pyproject.toml",
        "backend/app/telemetry/store.py",
        "backend/app/telemetry/source_totals.py",
    ):
        (fake / target).write_text("invalid")
    with pytest.raises(plan.InvalidRun, match="wrong_base"):
        report.source(fake, baseline=True)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(plan.InvalidRun, match="workspace"):
        worker.initialize({}, None)
