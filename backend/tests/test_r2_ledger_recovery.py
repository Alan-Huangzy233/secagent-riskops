"""Real SQLite exercise on disposable files, without a provider or any supplied owner."""

import json

import pytest
from scripts import r2_ledger_recovery as trial
from scripts.r2_writes_plan import InvalidRun


def test_migration_recovery_consumes_paid_cache_preserves_unknown_origin():
    output = trial.run()
    assert (
        output["verified"] and output["same_owner"] and output["cross_version"] is False
    )
    assert (
        not output["payment_requests"]
        and not output["model_calls"]
        and not output["automatic_retries"]
    )
    by_stage = {r["step"]: r for r in output["steps"]}
    assert list(by_stage) == list(trial.STEPS)
    old, new = by_stage["open"]["schema_sha256"], by_stage["activate"]["schema_sha256"]
    assert old != new
    assert [r["schema_sha256"] for r in by_stage.values()] == [old] * 3 + [new] * 5
    assert by_stage["rollback"]["legacy_mount"] == "not_exercised"
    assert [r["columns"] for r in by_stage.values()] == [7, 7, 7, 12, 12, 12, 12, 12]
    assert (
        by_stage["open"]["committed"]
        == by_stage["restart"]["committed"]
        == by_stage["interrupt"]["committed"]
    )
    assert (
        by_stage["activate"]["reserved"] == 70
        and by_stage["activate"]["week_left"] == 0
    )
    assert (
        by_stage["repair"]["cached_recoveries"] == 1
        and by_stage["repair"]["week_left"] == 27
    )
    assert (
        by_stage["next_month"]["week_left"] == 90
        and by_stage["next_month"]["all_reserved"] == 25
    )
    assert (
        len(
            {
                by_stage[k]["committed"]
                for k in ("repair", "receipt_replay", "next_month")
            }
        )
        == 1
    )
    assert output["recovery_ms"] > 0 and output["acknowledged_lost"] == 0
    assert output["unresolved"] == 1 and output["reserved_micro"] == 25
    assert all(
        word not in json.dumps(output)
        for word in ("alias_secret", "call_id", "record_json", "owner.sqlite", "/tmp/")
    )


def test_require_fixed_recovery_source_and_no_network(tmp_path, monkeypatch):
    monkeypatch.setattr(
        trial.subprocess, "run", lambda *a, **k: pytest.fail("unexpected process")
    )
    with pytest.raises(InvalidRun):
        trial.run(tmp_path)
    for event in ["socket.connect", "socket.sendto", "subprocess.Popen", "os.system"]:
        with pytest.raises(PermissionError):
            trial._offline(event, None)


def test_late_result_must_keep_original_attempt(tmp_path, monkeypatch):
    from app.telemetry import ai_jobs

    path = tmp_path / "exercise.sqlite"
    for stage in ("open", "activate"):
        trial._stage(ai_jobs, path, stage, False)
    before = trial._proof(path)
    claim = ai_jobs.Jobs.claim

    def impersonate(*args, **kwargs):
        row = claim(*args, **kwargs)
        return dict(row, attempt_count=2)

    monkeypatch.setattr(ai_jobs.Jobs, "claim", impersonate)
    with pytest.raises(InvalidRun, match="not_original_attempt"):
        trial._stage(ai_jobs, path, "repair", False)
    end = trial._proof(path)
    assert before["calls"] == end["calls"] == 3 and end["reserved"] == 25
