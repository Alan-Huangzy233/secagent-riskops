"""Invoke the actual offline drill from a new process and check the public counters."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import recovery_package


def test_recovery_exercise_covers_replay_and_ledger_mismatch():
    repo = Path(__file__).resolve().parents[2]
    run = subprocess.run([sys.executable, "scripts/rehearse_recovery.py"], cwd=repo,
                         capture_output=True, text=True, timeout=60, umask=0o022)
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["components"] == 8 and summary["checkpoints_verified"] == 2
    assert summary["joint_revalidated"] and summary["joint_revision"] == 1
    assert summary["possible_loss_seconds"] == 90 and summary["unsnapshotted_ssh_rows"] == 1
    assert summary["restore_and_replay_ms"] > 0 and summary["pending_replayed"] == 2
    assert summary["network"]["events"] == 10 and summary["ssh_events"] == 3
    assert summary["duplicate_events"] == summary["duplicate_notifications"] == summary["remote_requests"] == 0
    assert summary["model_calls"] == 0 and summary["chain_continuous"]
    assert len(summary["faults"]) == 4
    ledger = summary["original_owner_restart"]
    assert not ledger["paid_enabled"] and ledger["additional_charges"] == 0
    assert ledger["synthetic_reserved_microusd"] == 20 and ledger["unsettled"] == 1
    assert ledger["copied_owner"] == "shared_budget_owner_mismatch"
    assert ledger["audit_after"] > ledger["audit_before"] and ledger["continuous"]
    assert str(repo) not in run.stdout and "fixture.invalid" not in run.stdout


def test_stable_copy_refuses_existing_inode(tmp_path):
    a, b = tmp_path / "input", tmp_path / "output"
    a.write_bytes(b"authored")
    b.write_bytes(b"prior")
    with pytest.raises(FileExistsError):
        recovery_package.stable_copy(a, b)
    assert b.read_bytes() == b"prior"
