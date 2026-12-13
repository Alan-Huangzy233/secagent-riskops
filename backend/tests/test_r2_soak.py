"""Real local collection and replay. No sleeping, external transports or paid calls."""

from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from unittest.mock import Mock, patch

import pytest

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts import soak_r2 as runner
from scripts import soak_r2_report as report


def hook_result():
    # The suite exercises the interface. Only the real hooks are eligible for
    # the timed CLI. These test values intentionally differ from nominal rates.
    return dict(
        evidence_switches=1,
        evidence_replays=3,
        evidence_mismatches=0,
        reservations=2,
        settlements=2,
        receipt_replays=4,
        duplicate_charges=0,
        charged_microusd=17003,
        expected_microusd=17003,
        unresolved=0,
    )


def frames(output):
    return [
        json.loads(line)
        for line in (output / "minutes.jsonl").read_bytes().splitlines()
    ]


def _create_sample(private):
    output = private / "report"
    double = Mock()
    double.cycle.return_value = hook_result()

    def make_hooks(folder):
        assert folder.is_dir() and not any(folder.iterdir())
        return double

    factory = Mock(side_effect=make_hooks)
    worker = runner._worker
    copied = private / "r2-soak-check"
    copied.mkdir(mode=0o700)

    def copy_after_terminal(root, **request):
        result = worker(root, **request)
        if request["action"] == "final":
            # All writers are closed. A separate synthetic copy is used for
            # destructive negative checks and cannot affect the receipt.
            for name in ("ssh.db", "net.db"):
                shutil.copyfile(root / name, copied / name)
            (copied / ".run").write_text("check")
        return result

    with patch.object(runner, "_worker", copy_after_terminal):
        result = runner.run(output, compressed_cycles=1, test_hooks=factory)
    factory.assert_called_once()
    double.cycle.assert_called_once_with(1)
    assert not factory.call_args.args[0].parent.exists()
    assert json.loads((output / "summary.json").read_bytes()) == result


@pytest.fixture(scope="module")
def rehearsal(tmp_path_factory):
    private = tmp_path_factory.mktemp("soak")
    private.chmod(0o700)
    # On Linux the first exec can inherit a large pytest process's RSS high
    # water mark. Start the supervisor from a fresh lightweight interpreter.
    # Keep the actual resource limits and the real worker checks unchanged.
    launch = """
import subprocess, sys
subprocess.run([sys.executable, "-IB", *sys.argv[1:]], check=True, timeout=180)
"""
    subprocess.run(
        [
            sys.executable,
            "-IB",
            "-c",
            launch,
            str(Path(__file__).resolve()),
            str(private),
        ],
        cwd=report.ROOT,
        check=True,
        timeout=200,
    )
    output = private / "report"
    summary = json.loads((output / "summary.json").read_bytes())
    return output, summary, private / "r2-soak-check"


def test_short_real_collection_has_an_ineligible_receipt(rehearsal):
    output, summary, _ = rehearsal
    assert summary["mode"] == "test_double" and not summary["formal_passed"]
    assert summary["hooks"] == hook_result()
    assert summary["minute_records"] == 3
    assert summary["ticks"] == 12 and summary["worker_restarts"] == 11
    assert summary["stages"] == {step: 1 for step in report.STEPS}
    assert summary["terminal"]["ssh_verified"] == 447
    assert summary["terminal"]["network_verified"] == 257
    assert summary["terminal"]["notifications"] == 1
    assert summary["acceptance"] == dict(
        confirmed_loss=0,
        duplicate_notifications=0,
        duplicate_charges=0,
        unexplained_differences=0,
    )
    assert summary["commit_count"] >= 12
    assert all(
        len(v) == 1 and 0 < v[0] < summary["elapsed_ms"]
        for v in summary["recovery_ms"].values()
    )
    assert runner.verify(output)["current_source_matches"]
    cli = subprocess.run(
        [
            sys.executable,
            "-IB",
            str(report.ROOT / "scripts/soak_r2.py"),
            "--verify",
            str(output),
        ],
        timeout=20,
        capture_output=True,
        check=True,
    )
    verified = json.loads(cli.stdout)
    assert not verified["formal_passed"]
    assert verified["receipt_sha256"] == summary["receipt_sha256"]
    assert sorted(p.name for p in output.iterdir()) == [
        "manifest.json",
        "minutes.jsonl",
        "summary.json",
    ]
    for path in output.iterdir():
        assert not path.stat().st_mode & 0o077
        raw = path.read_bytes()
        assert (
            b"198.51.100." not in raw
            and b"Synthetic heartbeat" not in raw
            and b"training" not in raw
        )
        assert str(output.parent).encode() not in raw


def test_minute_reconciliation_covers_real_retries(rehearsal):
    output, summary, _ = rehearsal
    log = frames(output)
    assert [row["snapshot"]["queue"]["source_backlog"] for row in log] == [207, 7, 0]
    assert [row["snapshot"]["queue"]["network_backlog"] for row in log] == [100, 257, 0]
    assert [row["snapshot"]["queue"]["pending_rows"] for row in log] == [200, 0, 0]
    assert [row["snapshot"]["queue"]["notification_pending"] for row in log] == [
        1,
        0,
        0,
    ]
    assert [row["snapshot"]["counts"]["events"] for row in log] == [280, 360, 447]
    assert [row["snapshot"]["counts"]["retried_records"] for row in log] == [
        0,
        200,
        200,
    ]
    assert [row["snapshot"]["counts"]["notification_inbox"] for row in log] == [0, 1, 1]
    assert [row["snapshot"]["cursors"]["burst"] for row in log] == [
        None,
        "burst-0001-199",
        "burst-0001-206",
    ]
    assert sum(row["writes"]["commits"] for row in log) == summary["commit_count"]
    rows = [tick for row in log for tick in row["ticks"]]
    details = [tick["detail"] for tick in rows]
    assert details[0]["busy_code"] in (5, 6)
    assert (
        details[0]["body_sha256"]
        == details[1]["body_sha256"]
        == details[4]["body_sha256"]
    )
    assert details[1]["status"] == "timeout" and details[4]["replay"]
    assert details[2]["inbox_writes"] and not details[2]["visible"]
    assert details[6]["visible"] and details[6]["delivered"] == 1
    assert details[11]["visible"] and not details[11]["inbox_writes"]
    assert details[7]["status"] == details[9]["status"] == "tail_limit"
    assert details[9]["generation"] == details[10]["generation"]
    assert details[9]["added"] == 256 and details[10]["added"] == 1
    assert details[10]["resumed"] and details[10]["old_page"] == "cursor_changed"
    assert summary["recovery_ms"]["backlog"] == [
        rows[8]["completed_ms"] - rows[0]["completed_ms"]
    ]


def test_terminal_detects_a_missing_receipt_duplicate_notice_and_corrupted_data(
    rehearsal,
):
    output, summary, root = rehearsal
    with closing(sqlite3.connect(root / "ssh.db")) as db:
        db.execute(
            "DELETE FROM event_receipts WHERE source_id='pulse' AND event_id='pulse-0001-000'"
        )
        db.execute(
            "INSERT INTO notification_inbox(topic,revision,kind,payload_json,delivered_at) "
            "SELECT topic,revision+1,kind,payload_json,delivered_at FROM notification_inbox"
        )
        db.execute(
            "UPDATE events SET record_json=json_set(record_json, '$.message', 'changed') "
            "WHERE source_id='burst' AND event_id='burst-0001-001'"
        )
        db.commit()
    actual = runner._worker(root, action="final", run_id="check", cycles=1)
    assert actual["confirmed_loss"] == 1
    assert actual["duplicate_notifications"] == 1
    assert actual["mismatches"] >= 2
    with pytest.raises(report.StopRun, match="terminal_reconciliation"):
        report.summarize(
            json.loads((output / "manifest.json").read_bytes()),
            frames(output),
            actual,
            summary["elapsed_ms"],
            summary["source_sha256"],
        )


@pytest.mark.parametrize(
    "change",
    [
        dict(evidence_replays=0),
        dict(evidence_switches=0),
        dict(evidence_mismatches=1),
        dict(reservations=0, settlements=0),
        dict(reservations=3),
        dict(receipt_replays=0),
        dict(duplicate_charges=1),
        dict(charged_microusd=0, expected_microusd=0),
        dict(charged_microusd=17),
        dict(unresolved=1),
        dict(unresolved=False),
        dict(extra=0),
    ],
)
def test_hooks_must_report_actual_matched_activity(change):
    with pytest.raises(report.StopRun, match="hook_"):
        report.check_hook({**hook_result(), **change})


@pytest.mark.parametrize(
    "change, reason",
    [
        ("truncated", "truncated_journal"),
        ("reordered", "journal_chain"),
        ("canonical", "noncanonical_record"),
        ("tampered", "journal_chain"),
        ("terminal", "summary_mismatch"),
        ("summary", "summary_mismatch"),
        ("failure", "run_failed"),
    ],
)
def test_verify_refuses_altered_artifacts(rehearsal, tmp_path, change, reason):
    output, _, _ = rehearsal
    copy = shutil.copytree(output, tmp_path / "changed")
    journal = copy / "minutes.jsonl"
    summary = copy / "summary.json"
    if change == "truncated":
        journal.write_bytes(journal.read_bytes()[:-1])
    elif change == "reordered":
        lines = journal.read_bytes().splitlines(keepends=True)
        journal.write_bytes(b"".join(lines[::-1]))
    elif change == "canonical":
        journal.write_bytes(b" " + journal.read_bytes())
    elif change == "tampered":
        rows = frames(copy)
        rows[0]["supervisor_rss_bytes"] += 1
        journal.write_bytes(b"".join(report.encode(row) + b"\n" for row in rows))
    elif change == "failure":
        (copy / "failure.json").write_text("{}")
    else:
        data = json.loads(summary.read_bytes())
        if change == "terminal":
            data["terminal"]["rss_bytes"] -= 1
        else:
            data["formal_passed"] = True
        summary.write_bytes(report.encode(data) + b"\n")
    with pytest.raises(report.StopRun, match=reason):
        runner.verify(copy)


@pytest.mark.parametrize(
    "path, value, reason",
    [
        (("snapshot", "queue", "pending_rows"), 0, "minute_queues"),
        (("snapshot", "counts", "event_receipts"), 0, "minute_counts"),
        (("snapshot", "cursors", "burst"), "ahead", "minute_cursors"),
        (("writes", "commits"), 0, "minute_writes"),
        (
            ("ticks", 0, "wal_bytes"),
            report.LIMITS["wal_bytes"] + 1,
            "write_or_resource_limit",
        ),
        (("ticks", 1, "detail", "body_sha256"), "c" * 64, "busy_retry_identity"),
    ],
)
def test_minute_checks_do_not_rely_on_hash_alone(rehearsal, path, value, reason):
    row = frames(rehearsal[0])[0]
    item = row
    for key in path[:-1]:
        item = item[key]
    item[path[-1]] = value
    with pytest.raises(report.StopRun, match=reason):
        report.check_frame(row, None, timed=False)


def test_restarts_and_timed_windows_are_mandatory(rehearsal):
    row = frames(rehearsal[0])[0]
    first, second = row["ticks"][:2]
    second["pid"] = first["pid"]
    with pytest.raises(report.StopRun, match="worker_restart"):
        report.check_frame(row, None, timed=False)
    second.update(started_ms=0, completed_ms=100)
    with pytest.raises(report.StopRun, match="missed_write_interval"):
        report.check_tick(1, second, timed=True)
    second.update(started_ms=30_000, completed_ms=30_100)
    with pytest.raises(report.StopRun, match="missed_write_interval"):
        report.check_tick(1, second, timed=True)


def test_no_mock_or_compressed_certification(rehearsal, tmp_path):
    with pytest.raises(report.StopRun, match="formal_hooks_required"):
        runner.run(tmp_path / "never", test_hooks=Mock())
    output, summary, _ = rehearsal
    manifest = json.loads((output / "manifest.json").read_bytes())
    manifest["files"]["scripts/soak_r2_hooks.py"] = "d" * 64
    manifest.update(
        mode="timed", cadence_seconds=15, source_sha256=report.digest(manifest["files"])
    )
    with pytest.raises(report.StopRun, match="elapsed_not_formal"):
        report.summarize(
            manifest,
            frames(output),
            summary["terminal"],
            5_400_000,
            manifest["source_sha256"],
        )
    assert not (tmp_path / "never").exists()


@pytest.mark.parametrize("cycles", [0, True, -1, 31])
def test_invalid_duration_rejected_early(tmp_path, cycles):
    with pytest.raises(report.StopRun, match="cycle_limit"):
        runner.run(tmp_path / "no", compressed_cycles=cycles)
    assert not (tmp_path / "no").exists()


def test_missing_integration_never_skips(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "ROOT", tmp_path)
    with pytest.raises(report.StopRun, match="hooks_missing"):
        runner._hooks()


def test_report_creation_is_exclusive_and_private(tmp_path):
    tmp_path.chmod(0o755)
    with pytest.raises(report.StopRun, match="private_parent_required"):
        runner.run(tmp_path / "public", compressed_cycles=1, test_hooks=Mock())
    tmp_path.chmod(0o700)
    protected = tmp_path / "existing"
    protected.write_text("preserved")
    with pytest.raises(FileExistsError):
        runner.run(protected, compressed_cycles=1, test_hooks=Mock())
    assert protected.read_text() == "preserved"


def test_first_resource_overrun_stops_and_preserves_failure(
    rehearsal, tmp_path, monkeypatch
):
    tmp_path.chmod(0o700)
    output = tmp_path / "stopped"
    row = frames(rehearsal[0])[0]["ticks"][0]
    row.update(rss_bytes=report.LIMITS["rss_bytes"] + 1, completed_ms=1000)
    worker = Mock(return_value=row)
    monkeypatch.setattr(runner, "_worker", worker)
    with pytest.raises(report.StopRun, match="write_or_resource_limit"):
        runner.run(output, compressed_cycles=1, test_hooks=Mock())
    worker.assert_called_once()
    failure = json.loads((output / "failure.json").read_bytes())
    assert failure["reason"] == "write_or_resource_limit"
    assert failure["tick"] == failure["minute"] == 0
    assert not (output / "summary.json").exists()


def test_real_minute_deadline_and_serial_order(rehearsal):
    first, second, _ = frames(rehearsal[0])
    second["ticks"][0]["started_ms"] = first["elapsed_ms"] - 1
    with pytest.raises(report.StopRun, match="minute_overlap"):
        report.check_frame(second, first, timed=False)
    for i, tick in enumerate(first["ticks"]):
        tick.update(started_ms=15_000 * i, completed_ms=15_000 * i + 1000)
    first["elapsed_ms"] = 60_000
    with pytest.raises(report.StopRun, match="late_minute"):
        report.check_frame(first, None, timed=True)


def test_receipt_identifies_another_checkout(rehearsal, monkeypatch):
    monkeypatch.setattr(report, "code_manifest", lambda: {"different.py": "b" * 64})
    result = runner.verify(rehearsal[0])
    assert result["status"] == "verified" and not result["current_source_matches"]


def test_worker_rejects_an_unrelated_directory(tmp_path):
    with pytest.raises(report.StopRun, match="worker_workspace_identity"):
        runner._worker(tmp_path, action="final", run_id="check", cycles=1)
    assert not any(tmp_path.iterdir())


def test_offline_guard_rejects_synthetic_audit_events():
    # Trigger the audit events directly. No socket, external executable or
    # destination is required for this check.
    check = """
import sys
sys.path.insert(0, "scripts")
import soak_r2_report as r
r.restrict(worker=False)
for name, args in [("socket.connect", ()), ("os.system", ()), ("subprocess.Popen", ("", []))]:
    try:
        sys.audit(name, *args)
    except r.StopRun as e:
        assert str(e) in ("external_io", "external_process")
    else:
        raise RuntimeError("unexpected allowance")
"""
    subprocess.run(
        [sys.executable, "-IB", "-c", check], cwd=report.ROOT, check=True, timeout=10
    )


@pytest.mark.parametrize("invalid", [0, 1, "on", None])
def test_requesting_a_writer_requires_an_explicit_boolean(tmp_path, invalid):
    with pytest.raises(report.StopRun, match="writer_mode"):
        runner.run(tmp_path / "reject", compressed_cycles=1, batch_writes=invalid)
    assert not (tmp_path / "reject").exists()


def test_writer_selection_is_bound_to_each_tick_and_prior_proofs_remain_readable(
    rehearsal,
):
    output, summary, _ = rehearsal
    manifest = json.loads((output / "manifest.json").read_bytes())
    assert manifest["batch_writes"] is summary["batch_writes"] is False
    rows = frames(output)
    assert all(t["batch_writes"] is False for row in rows for t in row["ticks"])

    def check(values):
        previous = report.digest(manifest)
        for row in values:
            row["previous"] = previous
            previous = report.digest(row)
        return report.summarize(
            manifest,
            values,
            summary["terminal"],
            summary["elapsed_ms"],
            manifest["source_sha256"],
        )

    rows[1]["ticks"][2]["batch_writes"] = True
    with pytest.raises(report.StopRun, match="writer_mode"):
        check(rows)
    for row in rows:
        for tick in row["ticks"]:
            del tick["batch_writes"]
    with pytest.raises(report.StopRun, match="writer_mode"):
        check(rows)
    del manifest["batch_writes"]
    assert "batch_writes" not in check(rows)


def test_do_not_accept_fallback_for_opted_in_run(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    worker = Mock(return_value=dict(batch_writes=False))
    monkeypatch.setattr(runner, "_worker", worker)
    target = tmp_path / "stopped"
    with pytest.raises(report.StopRun, match="writer_mode"):
        runner.run(target, compressed_cycles=1, batch_writes=True, test_hooks=Mock())
    assert worker.call_args.kwargs["batch_writes"] is True
    assert json.loads((target / "failure.json").read_bytes())["reason"] == "writer_mode"
    assert not (target / "summary.json").exists()


if __name__ == "__main__":
    _create_sample(Path(sys.argv[1]))
