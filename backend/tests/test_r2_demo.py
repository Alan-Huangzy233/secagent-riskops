"""Black-box synthetic demo verification. No persistent fixture identifiers."""

import json
from pathlib import Path
import subprocess
import sys

from scripts.r2_demo import free_preview, run
from scripts.r2_fixture import START, joint_source


def _receipt(result):
    assert result["status"] == "passed" and result["synthetic"]
    assert result["source_digests_unchanged"]
    assert result["archive_reserved_micro"] == 20
    assert result["audit_events"] >= 20
    assert (
        result["real_model_calls"]
        == result["external_actions"]
        == result["simulated_actions"]
        == 0
    )
    assert result["steps"] == [
        dict(step="find", rank=7, matches=1),
        dict(step="claim", references=3, claim_replays=1),
        dict(step="handoff", returns=1, owner="bob"),
        dict(step="archive", archived=2),
        dict(step="preview", changed=1),
        dict(step="switch", before=4, after=5, reopened=1, replay_changes=0),
        dict(
            step="weekly",
            reason="weekly_exhausted",
            simulation=True,
            weekly_left_micro=1,
            worst_case_micro=12288,
            free_preview=True,
            queued=0,
            reservations=0,
            sends=0,
        ),
    ]


def test_replayed_demo_has_the_same_redacted_receipt(tmp_path):
    seen = []
    result = run(lambda key, text: seen.append((key, text)))
    _receipt(result)
    assert [label for label, _ in seen] == [step["step"] for step in result["steps"]]
    assert all(text for _, text in seen)
    script = Path(__file__).resolve().parents[2] / "scripts/r2_demo.py"
    # Isolated Python, arbitrary empty working directory, no installed project.
    cli = subprocess.run(
        [sys.executable, "-IB", script, "--json"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        timeout=120,
    )
    assert json.loads(cli.stdout) == result
    assert not list(tmp_path.iterdir())


def test_week_unknown_remains_a_free_preview_without_guessing_the_balance(tmp_path):
    sample = joint_source(tmp_path)
    receipt = free_preview(
        tmp_path,
        sample.source.config,
        sample.east,
        int(START.timestamp()) + 300,
        known=False,
    )
    assert receipt == dict(
        simulation=True,
        reason="weekly_unknown",
        weekly_left_micro=None,
        worst_case_micro=None,
        free_preview=True,
        queued=0,
        reservations=0,
        sends=0,
    )


def test_optional_briefs_keep_the_full_exercise_and_withhold_identifiers(tmp_path):
    script = Path(__file__).resolve().parents[2] / "scripts" / "r2_demo.py"
    result = subprocess.run(
        [sys.executable, "-IB", script, "--json", "--briefs"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        timeout=165,
    )
    receipt = json.loads(result.stdout)
    steps = receipt["steps"]
    assert steps.pop(2) == dict(
        step="pending_brief", identical=True, other_user_refused=True
    )
    assert steps.pop(-2) == dict(
        step="updated_brief",
        stale_link_refused=True,
        reopened=1,
        archive_pending_micro="20",
    )
    _receipt(receipt)
    for denied in (
        b"/brief#",
        b"passphrase",
        b"csrf",
        b"staff-",
        b"case-",
        b"fee-",
        b"192.0.2.",
    ):
        assert denied not in result.stdout
    assert not list(tmp_path.iterdir())
