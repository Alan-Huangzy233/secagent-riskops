"""An independent, per-entry arithmetic example on a static private copy."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from app.telemetry.ai_jobs import Jobs, Ledger
from test_ai_shared_budget import claimed
from weekly_fixture import simulated_week

ROOT = Path(__file__).resolve().parents[2]
AT = 1_800_921_600  # 2027-01-26 UTC. The example uses Monday resets.


def command(path, *, at=AT, reserve=1):
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts/reconcile_weekly.py"), "--database", str(path),
         "--at", str(at), "--reserve-micro", str(reserve)],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )


def files(folder):
    return {p.name: (p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes()) for p in folder.iterdir()}


def test_read_only_tool_recounts_without_exporting_private_records(tmp_path):
    now = [AT - 7 * 86400]
    owner = Jobs(tmp_path / "owner.db", clock=lambda: now[0])
    owner.set_budget(1_200, 800, weekly=simulated_week(limit=500))
    # (age in days, worst amount, actual). Two liabilities survive the cutoff.
    for index, (age, reserve, paid) in enumerate(((7, 160, 140), (7, 60, None), (0, 280, 110), (0, 70, None))):
        now[0] = AT - age * 86400
        job = claimed(owner, "private-dossier-" + str(index))
        ledger = Ledger(owner, job)
        ledger.reserve(job["call_id"], reserve)
        if paid is None:
            ledger.fail(job["call_id"], "timeout")
            owner.finish(job, "uncertain")
        else:
            ledger.complete(job["call_id"], paid, {"private_note": "not-shown"})
            owner.finish(job, "review")
    before = files(tmp_path)
    allowed = command(owner.path, reserve=320)
    assert allowed.returncode == 0 and not allowed.stderr
    report = json.loads(allowed.stdout)
    assert report["read_only"] and report["reconciled"] and report["blockers"] == []
    assert report["totals"] == dict(
        daily=180, period_charged=250, period_reserved=130, weekly_charged=110, weekly_reserved=70,
        all_charged=250, all_reserved=130, all_unsettled=2, uncertain=2, conflicts=0, conflict_extra=0)
    assert report["budget"]["weekly"]["left"] == 320
    assert len({r["ref"] for r in report["entries"]}) == len(report["entries"]) == 4
    for private in (str(tmp_path), "private-dossier-", "not-shown", job["call_id"], owner.secret().hex()):
        assert private not in allowed.stdout
    refused = command(owner.path, reserve=321)
    assert refused.returncode == 2 and json.loads(refused.stdout)["blockers"] == ["weekly_exhausted"]
    assert files(tmp_path) == before
    print(json.dumps(dict(rows=report["entries"], totals=report["totals"], weekly=report["budget"]["weekly"]),
                     sort_keys=True))


def test_legacy_report_marks_unknown_and_never_installs_a_policy(tmp_path):
    owner = Jobs(tmp_path / "old.db", clock=lambda: AT)
    owner.set_budget(100, 50)
    before = files(tmp_path)
    result = command(owner.path)
    assert result.returncode == 2
    data = json.loads(result.stdout)
    assert data["blockers"] == ["weekly_unknown"] and data["budget"]["weekly"]["left"] is None
    assert files(tmp_path) == before


@pytest.mark.parametrize("failure", ["alias", "open_tail", "public", "missing", "wrong_week"])
def test_refuses_unsafe_or_inconsistent_inputs_without_repair(tmp_path, failure):
    owner = Jobs(tmp_path / "owner.db", clock=lambda: AT)
    owner.set_budget(100, 100, weekly=simulated_week(limit=100))
    job = claimed(owner)
    Ledger(owner, job).reserve(job["call_id"], 10)
    path = owner.path
    if failure == "alias":
        path = tmp_path / "alias"
        path.symlink_to(owner.path)
    elif failure == "open_tail":
        Path(str(path) + "-wal").write_bytes(b"unmerged")
    elif failure == "public":
        path.chmod(0o644)
    elif failure == "missing":
        path = tmp_path / "absent.db"
    else:
        with owner.connection(write=True) as db:
            db.execute("UPDATE ai_calls SET week_start=week_start-604800")
    before = files(tmp_path)
    result = command(path)
    assert result.returncode == 1 and json.loads(result.stdout)["reconciled"] is False
    assert not result.stderr and str(tmp_path) not in result.stdout
    assert files(tmp_path) == before


def test_conflicting_receipt_reports_first_charge_and_possible_extra_separately(tmp_path):
    owner = Jobs(tmp_path / "owner.db", clock=lambda: AT)
    owner.set_budget(100, 100, weekly=simulated_week(limit=100))
    job = claimed(owner)
    ledger = Ledger(owner, job)
    ledger.reserve(job["call_id"], 75)
    ledger.complete(job["call_id"], 30, {"usage": 30})
    with pytest.raises(ValueError, match="settlement changed"):
        ledger.complete(job["call_id"], 55, {"usage": 55})
    before = files(tmp_path)
    result = command(owner.path)
    assert result.returncode == 2
    data = json.loads(result.stdout)
    assert data["blockers"] == ["ledger_halted", "reconciliation_required"]
    assert data["totals"]["all_charged"] == 30
    assert data["totals"]["all_reserved"] == 0
    assert data["totals"]["conflicts"] == 1
    assert data["totals"]["conflict_extra"] == 45
    assert data["entries"][0]["charged"] == 30 and data["entries"][0]["conflict_extra"] == 45
    assert files(tmp_path) == before
