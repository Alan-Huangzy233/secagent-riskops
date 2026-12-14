"""Run the packaged self-contained collaboration acceptance command."""

import json
from pathlib import Path
import subprocess
import sys


def test_offline_workflow_drill_and_cli_pin(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    target = tmp_path / "evidence"
    run = subprocess.run(
        [sys.executable, "scripts/rehearse_team.py", "--evidence", str(target)],
        cwd=repo,
        timeout=120,
        capture_output=True,
        text=True,
        umask=0o022,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary == json.loads((target / "report.json").read_text())
    assert summary["offline"] and not summary["trusted_legacy_backend"]
    assert summary["success"] == "verified" and summary["failure"] == "restored"
    assert all(
        summary[key]
        for key in (
            "pilot_unchanged",
            "interruption_recovered",
            "idempotent_upgrade",
            "chain_verified",
        )
    )
    assert summary["ledger_simulated"]["reserved_micro"] == 20
    assert summary["ledger_simulated"]["old_approvals"] == 1
    assert summary["states"]["simulation.started"] == 2
    assert summary["external_actions"] == summary["real_calls"] == 0
    assert (
        summary["clean_cutback"] == "sealed"
        and summary["cutback_after_review"] == "refused"
    )
    assert (
        summary["self_approval"]
        == summary["repeated_execution"]
        == summary["foreign_scope"]
        == "refused"
    )
    assert all(not source.stat().st_mode & 0o077 for source in target.iterdir())
    result = subprocess.run(
        [
            sys.executable,
            "scripts/verify_team_audit.py",
            str(target / "audit.json"),
            "--anchor",
            str(target / "anchor.json"),
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert (
        result.returncode == 0
        and f"Verified {summary['audit_count']} events" in result.stdout
    )
    assert (
        str(repo) not in run.stdout
        and "passphrase" not in run.stdout
        and "password" not in run.stdout
    )
