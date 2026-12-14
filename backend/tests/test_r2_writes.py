"""Functional and virtual-clock checks only. Never run a benchmark in pytest."""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from fractions import Fraction
from functools import partial
from itertools import count
import json
import shutil
import sqlite3
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.telemetry import source_totals, store
from scripts import r2_writes as runner
from scripts import r2_writes_plan as plan
from scripts import r2_writes_report as report
from scripts import r2_writes_worker as worker


def test_fixed_formal_design_balances_each_execution_position():
    design = plan.design("formal")
    assert design["preload"] == 50000 and len(design["sources"]) == 3
    assert design["trials"] == 3
    assert design["pairs"] == dict(new20=201, empty=21, new200=21, repeat20=21)
    assert sum(design["pairs"].values()) * 3 * 3 == 2376
    for case, pairs in design["pairs"].items():
        first = list(plan.orders(design, 1, case))
        assert first == list(plan.orders(design, 1, case))
        assert first != list(plan.orders(design, 2, case))
        assert len(first) == pairs and all(
            set(order) == set(plan.ARMS) for order in first
        )
        for pos in range(3):
            assert Counter(o[pos] for o in first) == dict.fromkeys(
                plan.ARMS, pairs // 3
            )
    assert plan.batch("repeat20", 4)["records"] == plan.batch("seed", 1)["records"][:20]
    assert plan.batch("repeat20", 4)["batch_id"] != plan.batch("seed", 1)["batch_id"]
    with pytest.raises(plan.InvalidRun, match="unknown_mode"):
        plan.design("shortened")


def test_source_identity_binds_relative_contents_and_mode(tmp_path):
    root = tmp_path / "app-copy"
    telemetry = root / "backend/app/telemetry"
    telemetry.mkdir(parents=True)
    (root / "pyproject.toml").write_text("fixture")
    (telemetry / "source_totals.py").write_text("fixture")
    file = telemetry / "store.py"
    file.write_text("initial")
    file.chmod(0o644)
    first = plan.identity(root)
    file.chmod(0o755)
    second = plan.identity(root)
    assert first["store_sha256"] == second["store_sha256"]
    assert first["app_sha256"] != second["app_sha256"]
    file.write_text("changed")
    assert plan.identity(root)["store_sha256"] != first["store_sha256"]
    with pytest.raises(plan.InvalidRun, match="wrong_rc"):
        plan.identity(root, baseline=True)
    with pytest.raises(plan.InvalidRun, match="separate_roots"):
        runner.sources(root, root)
    (telemetry / "alias.py").symlink_to(file)
    with pytest.raises(plan.InvalidRun, match="source_link"):
        plan.identity(root)


def test_already_loaded_backend_cannot_be_rebound():
    with pytest.raises(plan.InvalidRun, match="mixed_backend"):
        worker._backend(plan.ROOT, False, {})


def test_worker_rejects_wrong_workspace_before_source_import(tmp_path):
    with pytest.raises(plan.InvalidRun, match="worker_workspace_identity"):
        with runner._worker(tmp_path) as call:
            call("init", workspace=str(tmp_path), nonce="test")


def test_candidate_opt_in_must_take_effect(tmp_path):
    module = SimpleNamespace(
        TelemetryStore=Mock(return_value=SimpleNamespace(batch_writes=False))
    )
    with pytest.raises(plan.InvalidRun, match="optimization_inactive"):
        worker._open(module, tmp_path / "file", "candidate")
    module.TelemetryStore.assert_called_once_with(tmp_path / "file", batch_writes=True)
    module.TelemetryStore.reset_mock()
    worker._open(module, tmp_path / "file", "rc")
    module.TelemetryStore.assert_called_once_with(tmp_path / "file")


@pytest.fixture
def seed(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "_now", lambda: plan.FIXED_TIME)
    path = tmp_path / "seed.sqlite"
    db = store.TelemetryStore(path)
    design = plan.design("smoke")
    for i in range(1, 4):
        body = plan.batch("seed", i)
        assert worker._receipt(db.ingest(**body)) == plan.expected_receipt("seed", body)
    oracle = plan.Oracle.preload(design)
    scan = worker._scan(db, source_totals, oracle.input)
    report.check_scan(
        dict(**scan, bytes=path.stat().st_size),
        oracle.snapshot(),
        "rc",
        scan["settings"],
    )
    assert all(
        row["event_count"] == 200
        and row["ssh_success_count"] == row["ssh_failure_count"] == 1
        for row in scan["snapshot"]["sources"].values()
    )
    return db, oracle, scan["settings"]


def test_one_real_store_all_shapes_virtual_timestamps_only(tmp_path, monkeypatch):
    root = tmp_path / "r2-writes-fixture"
    root.mkdir(mode=0o700)
    (root / ".run").write_text("unit")
    monkeypatch.setattr(store, "_now", lambda: plan.FIXED_TIME)
    monkeypatch.setattr(worker, "_backend", lambda *_: (store, source_totals))
    monkeypatch.setattr(
        worker, "measure", partial(worker.measure, clock=count(100, 10).__next__)
    )
    design = plan.design("smoke")
    oracle = plan.Oracle.preload(design)
    connect = sqlite3.connect
    with ThreadPoolExecutor(1) as pool:
        client = worker.Worker(
            dict(
                workspace=str(root),
                nonce="unit",
                arm="rc",
                mode="smoke",
                root="",
                identity={},
            ),
            pool,
        )
        seed = client.prepare_seed()
        report.check_scan(seed, oracle.snapshot(), "rc", seed["settings"])
        for case in plan.WIDTHS:
            folder = root / ("r2-series-" + case)
            folder.mkdir(mode=0o700)
            shutil.copyfile(root / "seed.sqlite", folder / "rc.sqlite")
            first = client.begin(
                dict(folder=folder.name, case=case, seed_sha256=seed["seed_sha256"])
            )
            report.check_begin(first, "rc", seed)
            expected = oracle.fork()
            for index in range(1, 1 + design["pairs"][case]):
                body = plan.batch(case, index)
                before, after = expected.advance(case, body)
                observed = client.sample(dict(index=index, origin=0))
                assert sqlite3.connect is connect
                profile = report.check_sample(observed, body, case, before, after)
                assert sum(profile[k] for k in report.PHASES) == profile["total"]
                assert observed["receipt"]["duplicates"] == (
                    20 if case == "repeat20" else 0
                )
            report.check_scan(
                client.finish(), expected.snapshot(), "rc", seed["settings"]
            )


def test_only_a_disposable_experiment_can_remove_the_three_triggers(seed, tmp_path):
    original, oracle, settings = seed
    with pytest.raises(plan.InvalidRun, match="not_experiment"):
        worker._disable_experiment(original, source_totals, tmp_path)
    workspace = tmp_path / "r2-writes-test"
    workspace.mkdir(mode=0o700)
    (workspace / ".run").write_text("unit")
    folder = workspace / "r2-series-unit"
    folder.mkdir(mode=0o700)
    path = folder / "no_triggers.sqlite"
    shutil.copyfile(original.path, path)
    db = store.TelemetryStore(path)
    worker._disable_experiment(db, source_totals, workspace)
    scan = worker._scan(db, source_totals, oracle.input)
    report.check_scan(
        dict(**scan, bytes=path.stat().st_size),
        oracle.snapshot(),
        "no_triggers",
        settings,
    )
    assert worker._settings(original)["triggers"] == list(plan.TRIGGERS)
    assert source_totals.verify(original) == dict(ready=True, differing_groups=0)


def test_receipt_verification_rejects_changed_record_and_missing_row(seed):
    db, oracle, settings = seed
    with db._connection(write=True) as sql:
        sql.execute(
            "UPDATE events SET record_json=json_set(record_json,'$.message','wrong') "
            "WHERE source_id='alpha' AND event_id='p-000000'"
        )
    actual = worker._scan(db, source_totals, oracle.input)
    assert actual["mismatches"] == 1
    with pytest.raises(plan.InvalidRun, match="source_reconciliation"):
        report.check_scan(dict(**actual, bytes=1), oracle.snapshot(), "rc", settings)
    with db._connection(write=True) as sql:
        sql.execute(
            "DELETE FROM event_receipts WHERE source_id='alpha' AND event_id='p-000001'"
        )
    actual = worker._scan(db, source_totals, oracle.input)
    with pytest.raises(plan.InvalidRun, match="receipt_reconciliation"):
        report.check_scan(dict(**actual, bytes=1), oracle.snapshot(), "rc", settings)


def _virtual_times(execute=100):
    result = {}
    t = 0
    for phase, (_, key) in report.PHASES.items():
        t += execute if phase == "execute" else 10
        result[key] = t
    result.update(
        read_start=-1,
        read_end=100,
        checkpoint_start=t + 1,
        checkpoint_end=t + 4,
        checkpoint_sql_start=t + 2,
        checkpoint_sql_end=t + 3,
    )
    return result


def test_tail_quantiles_and_reference_denominator():
    values = list(range(1, 22))
    assert report.percentile(values, 95) == 20
    assert report.percentile(values, 99) == 21
    assert report.percentile([4, 2, 1, 3], 50) == 2.5
    profile = report._profile([1] * 20 + [400], values, units=1)
    assert profile["high_outlier_sequences"] == [21]
    assert profile["maximum"] == 400
    # The trigger experiment cannot become the denominator for a claim.
    groups = {
        arm: [dict(offsets_ns=_virtual_times(value))]
        for arm, value in zip(plan.ARMS, (1, 100, 85))
    }
    ratios = report.changes(groups, "candidate")
    assert ratios["execute_p50_improvement"] == 15
    assert ratios["total_p95_regression"] == Fraction(-1500, 190)


def test_thresholds_use_exact_percentages_and_reveal_trial_sensitivity():
    threshold = {key: Fraction(value) for key, value in plan.TARGETS.items()}
    assert report.decision("formal", [threshold] * 3)["confirmed"]
    for key in threshold:
        missed = threshold.copy()
        missed[key] += Fraction(-1 if key.startswith("execute") else 1, 10**8)
        result = report.decision("formal", [missed] * 3)
        assert result["status"] == "missed"
        sensitive = report.decision("formal", [missed, threshold, threshold])
        assert sensitive["numeric_targets_met"] and not sensitive["confirmed"]
        assert sensitive["sensitive_metrics"] == [key]
    assert report.decision("smoke", [threshold]) == dict(
        status="smoke_only", confirmed=False
    )


SETTINGS = dict(
    journal_mode="wal",
    synchronous=2,
    wal_autocheckpoint=1000,
    busy_timeout=30000,
    foreign_keys=1,
    page_size=4096,
)


def _terminal(oracle, arm):
    active = arm != "no_triggers"
    return dict(
        snapshot=oracle.snapshot(),
        mismatches=0,
        bytes=4096,
        rss_bytes=8192,
        totals=dict(ready=active, differing_groups=0 if active else None),
        settings=SETTINGS,
        triggers=list(plan.TRIGGERS) if active else [],
    )


@pytest.fixture(scope="module")
def virtual(tmp_path_factory):
    """Only exercise the report and scheduling logic with labeled fake timestamps."""
    output = tmp_path_factory.mktemp("virtual")
    design = plan.design("smoke")
    oracle = plan.Oracle.preload(design)
    origin = dict(
        app_sha256=plan.RC_APP_SHA256,
        app_files=184,
        store_sha256="a" * 64,
        totals_sha256="b" * 64,
        project_sha256="c" * 64,
    )
    candidate = {**origin, "store_sha256": "d" * 64, "app_sha256": "f" * 64}
    seed = {**_terminal(oracle, "rc"), "seed_sha256": "e" * 64}
    harness = plan.harness_identity()
    workers = {}
    for i, arm in enumerate(plan.ARMS, 1):
        identity = candidate if arm == "candidate" else origin
        workers[arm] = dict(
            arm=arm,
            pid=i,
            harness=harness,
            python="unit",
            sqlite="unit",
            loaded_store_sha256=identity["store_sha256"],
            loaded_totals_sha256=identity["totals_sha256"],
        )
    manifest = dict(
        format=1,
        clock="virtual",
        design=design,
        workers=workers,
        seed=seed,
        sources=dict(
            rc=origin,
            candidate=candidate,
            harness=harness,
            baseline_sha256=plan.RC_SHA256,
        ),
        python="unit",
        sqlite="unit",
    )
    rows, checks = [], []
    head = plan.digest(manifest)
    for case in plan.WIDTHS:
        expected = oracle.fork()
        for i, order in enumerate(plan.orders(design, 1, case), 1):
            body = plan.batch(case, i)
            before, _ = expected.advance(case, body)
            for pos, arm in enumerate(order, 1):
                seq = len(rows) + 1
                row = dict(
                    sequence=seq,
                    previous=head,
                    trial=1,
                    case=case,
                    pair=i,
                    position=pos,
                    arm=arm,
                    started_ns=1000 * seq,
                    offsets_ns=_virtual_times(),
                    receipt=plan.expected_receipt(case, body),
                    read=before,
                    wal_bytes=dict(
                        before=0,
                        at_close=4096,
                        after_writer=0,
                        after_calls=0,
                        after_checkpoint=0,
                    ),
                    checkpoint=[0, 0, 0],
                    input_sha256=plan.digest(body),
                )
                rows.append(row)
                head = plan.digest(row)
        check = dict(
            trial=1,
            case=case,
            sample_head=head,
            initial={},
            terminal={},
            end_ns=1000 * len(rows) + 500,
        )
        for arm in plan.ARMS:
            check["initial"][arm] = dict(
                batch_writes=arm == "candidate",
                settings=SETTINGS,
                triggers=[] if arm == "no_triggers" else list(plan.TRIGGERS),
                seed_sha256=seed["seed_sha256"],
                source_counts=oracle.snapshot()["sources"],
            )
            check["terminal"][arm] = _terminal(expected, arm)
        checks.append(check)
        head = plan.digest(check)
    summary = report.summarize(manifest, rows, checks)
    runner._save(output / "manifest.json", manifest)
    runner._save(output / "summary.json", summary)
    for name, items in (("samples", rows), ("reconciliation", checks)):
        (output / (name + ".jsonl")).write_bytes(
            b"".join(plan.encode(item) + b"\n" for item in items)
        )
    return output


def test_virtual_receipt_verifies_and_stays_explicitly_ineligible(virtual):
    result = runner.verify(virtual)
    assert result["clock"] == "virtual" and result["mode"] == "smoke"
    assert result["samples"] == 45 and not result["decision"]["confirmed"]
    proc = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(plan.ROOT / "scripts/r2_writes.py"),
            "--verify",
            str(virtual),
        ],
        timeout=15,
        check=True,
        capture_output=True,
    )
    assert json.loads(proc.stdout) == result
    manifest = runner._load(virtual / "manifest.json", single=True)
    manifest["design"] = plan.design("formal")
    with pytest.raises(plan.InvalidRun, match="design_changed"):
        report.check_manifest(manifest, plan.Oracle())


@pytest.mark.parametrize(
    "key,value,reason",
    [
        (("arm",), "different", "sample_order"),
        (("position",), 0, "sample_order"),
        (("previous",), "c" * 64, "sample_order"),
        (("receipt", "duplicates"), 1, "write_or_read_drift"),
        (("read", "accepted_total"), 12345, "write_or_read_drift"),
        (("input_sha256",), "a" * 64, "write_or_read_drift"),
        (("offsets_ns", "acquired"), -1, "phase_order"),
        (("checkpoint", 0), 1, "wal_state"),
        (("wal_bytes", "at_close"), 0, "wal_state"),
        (("started_ns",), 0, "arm_overlap"),
    ],
)
def test_raw_sample_checks_reject_unexplained_drift(virtual, key, value, reason):
    manifest = runner._load(virtual / "manifest.json", single=True)
    samples = runner._load(virtual / "samples.jsonl")
    checks = runner._load(virtual / "reconciliation.jsonl")
    target = samples[1]
    for item in key[:-1]:
        target = target[item]
    target[key[-1]] = value
    with pytest.raises(plan.InvalidRun, match=reason):
        report.summarize(manifest, samples, checks)


def test_worker_provenance_and_persistence_must_match(virtual):
    manifest = runner._load(virtual / "manifest.json", single=True)
    oracle = plan.Oracle.preload(manifest["design"])
    candidate = deepcopy(manifest)
    candidate["workers"]["rc"]["pid"] = manifest["workers"]["candidate"]["pid"]
    with pytest.raises(plan.InvalidRun, match="worker_isolation"):
        report.check_manifest(candidate, oracle)
    candidate = deepcopy(manifest)
    candidate["workers"]["rc"]["loaded_store_sha256"] = "e" * 64
    with pytest.raises(plan.InvalidRun, match="worker_identity"):
        report.check_manifest(candidate, oracle)
    check = runner._load(virtual / "reconciliation.jsonl")[0]
    initial = check["initial"]["candidate"]
    initial["settings"]["synchronous"] = 1
    with pytest.raises(plan.InvalidRun, match="persistence_drift"):
        report.check_begin(initial, "candidate", manifest["seed"])


def test_incomplete_and_modified_reports_fail_closed(virtual, tmp_path):
    copy = shutil.copytree(virtual, tmp_path / "altered")
    summary = runner._load(copy / "summary.json", single=True)
    summary["decision"]["confirmed"] = True
    (copy / "summary.json").write_bytes(plan.encode(summary) + b"\n")
    with pytest.raises(plan.InvalidRun, match="summary_mismatch"):
        runner.verify(copy)
    data = copy / "samples.jsonl"
    data.write_bytes(data.read_bytes()[:-1])
    with pytest.raises(plan.InvalidRun, match="truncated_report"):
        runner.verify(copy)
    (copy / "failure.json").write_text("{}")
    with pytest.raises(plan.InvalidRun, match="failed_run"):
        runner.verify(copy)


def test_bad_source_stops_before_any_measurement(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    out = tmp_path / "report"
    guard = Mock()
    monkeypatch.setattr(runner, "_setup", guard)
    with pytest.raises(plan.InvalidRun, match="invalid_root"):
        runner.run(out, tmp_path / "missing", tmp_path / "another", smoke=True)
    guard.assert_not_called()
    assert not (out / "samples.jsonl").exists()
    assert runner._load(out / "failure.json", single=True)["sequence"] == 0


def test_supervisor_orders_the_same_virtual_schedule(virtual, tmp_path, monkeypatch):
    manifest = runner._load(virtual / "manifest.json", single=True)
    rows = runner._load(virtual / "samples.jsonl")
    checks = runner._load(virtual / "reconciliation.jsonl")
    workspace = tmp_path / "schedule"
    workspace.mkdir()
    (workspace / "seed.sqlite").write_bytes(b"sentinel")
    ticks = iter([0] + [check["end_ns"] for check in checks])
    monkeypatch.setattr(runner, "time", SimpleNamespace(perf_counter_ns=ticks.__next__))
    progress = dict(sequence=0)
    by_case = {group["case"]: group for group in checks}

    def client(arm):
        def respond(method, **request):
            group = by_case[progress["case"]]
            if method == "begin":
                assert request["case"] == group["case"]
                assert (
                    workspace / request["folder"] / (arm + ".sqlite")
                ).read_bytes() == b"sentinel"
                return group["initial"][arm]
            if method == "finish":
                return group["terminal"][arm]
            assert method == "sample"
            row = rows[progress["sequence"]]
            assert request["index"] == row["pair"] and arm == row["arm"]
            return {
                k: v
                for k, v in row.items()
                if k
                not in (
                    "sequence",
                    "trial",
                    "pair",
                    "position",
                    "previous",
                    "arm",
                    "case",
                )
            }

        return respond

    runner._exercise(
        workspace,
        tmp_path,
        manifest,
        plan.Oracle.preload(manifest["design"]),
        {arm: client(arm) for arm in plan.ARMS},
        progress,
    )
    assert progress["sequence"] == 45
    for filename in ("samples.jsonl", "reconciliation.jsonl"):
        assert (tmp_path / filename).read_bytes() == (virtual / filename).read_bytes()


def test_read_interval_disambiguates_old_and_new_snapshot(virtual):
    row = runner._load(virtual / "samples.jsonl")[0]
    body = plan.batch("new20", 1)
    before, after = plan.Oracle.preload(plan.design("smoke")).advance("new20", body)
    row["read"] = after
    with pytest.raises(plan.InvalidRun, match="future_read"):
        report.check_sample(row, body, "new20", before, after)
    row["read"] = before
    t = row["offsets_ns"]
    t.update(read_start=t["committed"] + 1, read_end=t["committed"] + 2)
    with pytest.raises(plan.InvalidRun, match="stale_read"):
        report.check_sample(row, body, "new20", before, after)


@pytest.mark.parametrize(
    "key,value,reason",
    [
        ("batch_writes", False, "initial_state"),
        ("seed_sha256", "a" * 64, "initial_state"),
        ("triggers", [], "triggers_changed"),
    ],
)
def test_the_optimized_fixture_must_retain_its_initial_contract(
    virtual, key, value, reason
):
    seed = runner._load(virtual / "manifest.json", single=True)["seed"]
    first = runner._load(virtual / "reconciliation.jsonl")[0]["initial"]["candidate"]
    first[key] = value
    with pytest.raises(plan.InvalidRun, match=reason):
        report.check_begin(first, "candidate", seed)


def test_duplicate_or_skipped_samples_cannot_be_reclassified(virtual):
    manifest = runner._load(virtual / "manifest.json", single=True)
    rows = runner._load(virtual / "samples.jsonl")
    checks = runner._load(virtual / "reconciliation.jsonl")
    with pytest.raises(plan.InvalidRun, match="sample_count"):
        report.summarize(manifest, rows[:-1], checks)
    rows[1] = rows[0]
    with pytest.raises(plan.InvalidRun, match="sample_order"):
        report.summarize(manifest, rows, checks)
