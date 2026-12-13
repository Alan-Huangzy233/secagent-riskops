"""Run the public demo as a user would, with no state under the caller's directory."""

import json
from pathlib import Path
import subprocess
import sys


def test_offline_standalone_batch_and_calendar_demo(tmp_path):
    source = Path(__file__).resolve().parents[2] / "scripts/r3_demo.py"
    process = subprocess.run(
        [sys.executable, "-IB", str(source), "--json"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        timeout=120,
    )
    receipt = json.loads(process.stdout)
    assert receipt == dict(
        synthetic=True,
        status="passed",
        cases=28,
        open=27,
        eligible=25,
        feasible_deadlines=24,
        missing_personal_slots=21,
        timely_with_assistance_from_zero=[1, 2, 3, 3],
        today=4,
        newly_in_time=3,
        batches=dict(accepted=112, replayed=40, commits=6),
        categories=dict(expired=0, too_late=1, at_risk=21, in_time=3, unknown=0),
        restricted_cases=14,
        forecast_writes=0,
        stale_cursor_rejected=True,
        manual_steps=5,
        changed_cases=1,
        confirmed_version=6,
        independent_review=True,
        source_digests_unchanged=True,
        external_actions=0,
        real_model_calls=0,
    )
    assert not list(tmp_path.iterdir())
    assert b"passphrase" not in process.stdout and b"SSH-" not in process.stdout
