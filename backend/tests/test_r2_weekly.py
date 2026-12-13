"""Civil-week, upgrade and durable accounting checks. No transport is used."""

from datetime import datetime
import json
import sqlite3
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from app.agents.model_triage import BudgetExceeded
from app.agents.triage_budget import CallUncertain
from app.telemetry import ai_weekly as week
from app.telemetry.ai_jobs import Jobs, Ledger
from test_ai_shared_budget import _legacy_kind_guard, claimed, rows
from weekly_fixture import simulated_week


def epoch(value):
    return int(datetime.fromisoformat(value + "+00:00").timestamp())


@pytest.fixture
def clock():
    return SimpleNamespace(now=epoch("2027-01-31T23:59:58"))


def pair(path, clock, *, policy=None, monthly=True, daily=120, total=150):
    owner = Jobs(path / "owner.db", clock=lambda: clock.now)
    owner.set_budget(total, daily, monthly=monthly, weekly=policy)
    joint = Jobs(path / "joint.db", clock=lambda: clock.now + 9 * 86400,
                 queue_kind="joint", budget_owner=owner)
    return owner, joint


def reserve(queue, amount, label):
    job = claimed(queue, label)
    ledger = Ledger(queue, job)
    assert ledger.reserve(job["call_id"], amount) is None
    return job, ledger


@pytest.mark.parametrize("change", [
    dict(source=""), dict(account="x/y"), dict(scope="local_owner"), dict(unit="USD"),
    dict(timezone="Unsupported/NotAZone"), dict(timezone="../bad"), dict(reset_time="24:00"),
    dict(reset_time="0:00"), dict(reset_time="00:60"), dict(reset_weekday=0), dict(reset_weekday=8),
    dict(version=False), dict(version="1"), dict(limit=0), dict(limit=-1), dict(limit=True),
    dict(limit=1.1), dict(limit="100"), dict(extra="x"),
])
def test_policy_fields_are_explicit_and_strict(change):
    with pytest.raises(ValidationError):
        simulated_week(**change)


@pytest.mark.parametrize("at,start,end", [
    # A missing 02:30 shifts to 03:30. The repeated 02:30 uses the first occurrence.
    ("2027-03-28T01:29:59", "2027-03-21T01:30:00", "2027-03-28T01:30:00"),
    ("2027-03-28T01:30:00", "2027-03-28T01:30:00", "2027-04-04T00:30:00"),
    ("2027-10-31T00:29:59", "2027-10-24T00:30:00", "2027-10-31T00:30:00"),
    ("2027-10-31T00:30:00", "2027-10-31T00:30:00", "2027-11-07T01:30:00"),
    ("2027-10-31T01:10:00", "2027-10-31T00:30:00", "2027-11-07T01:30:00"),
    ("2027-10-31T01:30:00", "2027-10-31T00:30:00", "2027-11-07T01:30:00"),
])
def test_dst_civil_dates_fold_and_gap(at, start, end):
    policy = simulated_week(timezone="Europe/Berlin", reset_weekday=7, reset_time="02:30")
    assert policy.window(epoch(at)) == (epoch(start), epoch(end))


@pytest.mark.parametrize("monthly", [True, False])
def test_late_result_stays_in_its_original_week_and_period(tmp_path, clock, monthly):
    policy = simulated_week(limit=70)
    owner, joint = pair(tmp_path, clock, policy=policy, monthly=monthly)
    old, ledger = reserve(joint, 70, "old")
    ledger.fail(old["call_id"], "timeout")
    joint.finish(old, "uncertain")
    original = owner.budget()["weekly"]
    assert original["left"] == 0 and original["all_reserved"] == original["reserved"] == 70
    assert original["uncertain"] == original["all_unsettled"] == 1
    assert original["reset_at"] == clock.now + 2
    denied = claimed(owner, "near")
    with pytest.raises(BudgetExceeded, match="weekly_exhausted"):
        Ledger(owner, denied).reserve(denied["call_id"], 1)
    clock.now += 2
    owner, joint = pair(tmp_path, clock, policy=policy, monthly=monthly)
    current = owner.budget()["weekly"]
    assert current["left"] == 70 and current["reserved"] == 0 and current["all_reserved"] == 70
    assert current["all_unsettled"] == 1 and current["start_at"] == original["reset_at"]
    new, fresh = reserve(owner, 62, "new")
    fresh.complete(new["call_id"], 15, {"status": "new"})
    assert joint.budget()["weekly"]["left"] == 55
    with pytest.raises(CallUncertain):
        Ledger(joint, old).reserve(old["call_id"], 70)
    receipt = {"status": "late"}
    Ledger(joint, old).complete(old["call_id"], 50, receipt)
    before = rows(owner, "ai_calls"), rows(joint, "ai_audit")
    Ledger(joint, old).complete(old["call_id"], 50, receipt)
    assert (rows(owner, "ai_calls"), rows(joint, "ai_audit")) == before
    money = joint.budget()
    assert money == owner.budget()
    assert money["weekly"]["left"] == 55 and money["weekly"]["all_reserved"] == 0
    assert money["weekly"]["uncertain"] == money["weekly"]["all_unsettled"] == 0
    assert money["today_committed_usd"] == 15 / 1e6
    assert money["charged_usd"] == (15 if monthly else 65) / 1e6
    assert sorted((row["week_start"], row["charged"]) for row in before[0]) == [
        (original["start_at"], 50), (current["start_at"], 15)]
    recovered = joint.claim(recover_only=True)
    assert recovered["call_id"] == old["call_id"] and joint.cached_call(recovered) == receipt
    assert len(rows(owner, "ai_calls")) == 2 and not rows(joint, "ai_calls")


def test_daily_and_lifetime_can_each_bind_while_week_still_has_room(tmp_path, clock):
    owner, joint = pair(tmp_path, clock, policy=simulated_week(limit=500), monthly=False, daily=80)
    first, lf = reserve(owner, 80, "first")
    lf.complete(first["call_id"], 75, {"usage": 75})
    owner.finish(first, "complete")
    assert owner.admission(5)[1] == []
    assert owner.admission(6)[1] == ["insufficient_budget"]
    with pytest.raises(BudgetExceeded, match="insufficient_budget"):
        reserve(joint, 6, "daily")
    clock.now += 86400
    assert owner.budget()["weekly"]["left"] == 500
    assert joint.admission(75)[1] == []
    reserve(joint, 75, "total")
    assert owner.admission(1)[1] == ["insufficient_budget"]
    with pytest.raises(BudgetExceeded, match="insufficient_budget"):
        reserve(owner, 1, "after-total")


def test_owner_clock_rollback_blocks_new_spending_but_allows_late_charge(tmp_path, clock):
    policy = simulated_week(limit=100)
    _, joint = pair(tmp_path, clock, policy=policy)
    old, late = reserve(joint, 30, "old")
    clock.now += 3
    reserve(joint, 12, "future")
    clock.now -= 1
    owner, joint = pair(tmp_path, clock, policy=policy)
    assert owner.admission(1)[1] == ["clock_rollback"]
    assert joint.budget()["weekly"]["left"] is None
    with pytest.raises(BudgetExceeded, match="clock_rollback"):
        reserve(owner, 1, "rollback")
    late.complete(old["call_id"], 7, {"ok": True})
    assert owner.admission(1)[1] == ["clock_rollback"]
    clock.now += 1
    assert joint.admission(88)[1] == []


@pytest.mark.parametrize("change", [
    dict(limit=101), dict(limit=99), dict(source="other"), dict(account="other"),
    dict(version=2), dict(timezone="Asia/Kathmandu"), dict(reset_weekday=2), dict(reset_time="07:13")
])
def test_no_reset_or_rebinding_by_config(tmp_path, clock, change):
    owner, joint = pair(tmp_path, clock, policy=simulated_week(limit=100))
    reserve(joint, 65, "hold")
    before = rows(owner, "ai_meta"), rows(owner, "ai_calls")
    with pytest.raises(ValueError, match="weekly_policy_changed"):
        owner.set_budget(150, 120, monthly=True, weekly=simulated_week(**(dict(limit=100) | change)))
    assert (rows(owner, "ai_meta"), rows(owner, "ai_calls")) == before
    with pytest.raises(ValueError, match="shared_budget_owner_controls_limits"):
        joint.set_budget(150, 120, monthly=True, weekly=simulated_week(limit=100))
    assert joint.budget()["weekly"]["left"] == 35


def test_legacy_migration_is_atomic_preserves_bindings_and_refuses_old_worker(tmp_path, clock):
    owner, joint = pair(tmp_path, clock)
    paid, ledger = reserve(owner, 25, "old")
    ledger.complete(paid["call_id"], 20, {"ok": 1})
    pending, late = reserve(joint, 45, "unknown")
    late.fail(pending["call_id"], "timeout")
    joint.finish(pending, "uncertain")
    alias, binding = owner.secret(), rows(joint, "ai_meta")
    original = rows(owner, "ai_calls")
    with owner.connection(write=True) as db:
        db.execute("""CREATE TRIGGER stop_weekly BEFORE UPDATE OF value ON ai_meta
                   WHEN NEW.name='queue_kind' BEGIN SELECT RAISE(ABORT,'stop'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="stop"):
        owner.set_budget(150, 120, monthly=True, weekly=simulated_week(limit=70))
    assert rows(owner, "ai_calls") == original
    with owner.connection(write=True) as db:
        _legacy_kind_guard(SimpleNamespace(queue_kind="ssh"), db)
        db.execute("DROP TRIGGER stop_weekly")
    owner, joint = pair(tmp_path, clock, policy=simulated_week(limit=70))
    assert owner.secret() == alias and rows(joint, "ai_meta") == binding
    with owner.connection() as db:
        week.validate_archive(db)
        with pytest.raises(ValueError, match="kind_mismatch"):
            _legacy_kind_guard(SimpleNamespace(queue_kind="ssh"), db)
    assert owner.budget()["weekly"]["left"] == 5
    assert joint.budget()["weekly"]["uncertain"] == 1
    assert all(row["channel"] == "legacy" and row["reserved_at_us"] is None for row in rows(owner, "ai_calls"))
    assert [{k: row[k] for k in original[0]} for row in rows(owner, "ai_calls")] == original
    Ledger(joint, pending).complete(pending["call_id"], 18, {"ok": 2})
    assert owner.budget()["weekly"]["left"] == 32
    # Loading a stored policy is insufficient to reauthorize a worker.
    unconfigured = Jobs(owner.path, clock=owner.clock)
    assert "weekly_mismatch" in unconfigured.admission(1)[1]
    with pytest.raises(BudgetExceeded, match="weekly_mismatch"):
        reserve(unconfigured, 1, "no-approval")


def test_ambiguous_old_day_never_invents_a_reservation_time(tmp_path, clock):
    owner, _ = pair(tmp_path, clock)
    reserve(owner, 70, "earlier")
    policy = simulated_week(limit=80, reset_weekday=7, reset_time="12:00")
    owner, joint = pair(tmp_path, clock, policy=policy)
    weekly = joint.budget()["weekly"]
    assert weekly["ambiguous"] == 1 and weekly["left"] is None
    assert weekly["reason"] == "reconciliation_required" and weekly["all_reserved"] == 70
    with pytest.raises(BudgetExceeded, match="reconciliation_required"):
        reserve(joint, 1, "ambiguous")
    clock.now += 7 * 86400
    assert owner.budget()["weekly"]["left"] == 80
    assert owner.budget()["weekly"]["all_reserved"] == 70


def test_conflicting_receipt_preserves_original_and_requires_review_even_after_reset(tmp_path, clock):
    policy = simulated_week(limit=80)
    _, joint = pair(tmp_path, clock, policy=policy)
    old, ledger = reserve(joint, 55, "old")
    receipt = {"synthetic": "first"}
    ledger.complete(old["call_id"], 17, receipt)
    clock.now += 10
    with pytest.raises(ValueError, match="settlement changed"):
        ledger.complete(old["call_id"], 42, {"synthetic": "conflict"})
    owner, joint = pair(tmp_path, clock, policy=policy)
    original, = rows(owner, "ai_calls")
    assert original["charged"] == 17 and json.loads(original["record"]) == receipt
    assert original["status"] == "conflict" and original["conflict_extra"] == 38
    before = rows(owner, "ai_calls"), rows(joint, "ai_audit")
    with pytest.raises(ValueError, match="settlement changed"):
        ledger.complete(old["call_id"], 42, {"synthetic": "conflict"})
    assert before == (rows(owner, "ai_calls"), rows(joint, "ai_audit"))
    assert joint.budget()["weekly"]["conflicts"] == 1
    assert "reconciliation_required" in owner.admission(1)[1]
    assert joint.budget()["halted"]
    with pytest.raises(BudgetExceeded):
        reserve(joint, 1, "after")


def test_copied_owner_and_lost_marker_cannot_become_a_new_pool(tmp_path, clock):
    owner, joint = pair(tmp_path, clock, policy=simulated_week(limit=70))
    reserve(joint, 35, "copy")
    original = owner.path.with_suffix(".original")
    owner.path.rename(original)
    owner.path.write_bytes(original.read_bytes())
    owner.path.chmod(0o600)
    with pytest.raises(ValueError, match="owner_mismatch"):
        owner.budget()
    with pytest.raises(ValueError, match="owner_mismatch"):
        Jobs(owner.path)
    with pytest.raises(ValueError, match="owner_mismatch"):
        joint.budget()
    original.replace(owner.path)
    with owner.connection(write=True) as db:
        db.execute("UPDATE ai_meta SET value='ssh' WHERE name='queue_kind'")
    with pytest.raises(ValueError, match="weekly_policy_inconsistent"):
        Jobs(owner.path)


def test_legacy_team_pilot_and_upgraded_archive_preserve_financial_rows(tmp_path):
    from scripts.team_fixture import START, pilot

    sample = pilot(tmp_path)
    owner = Jobs(sample.jobs, clock=START.timestamp)
    legacy = rows(owner, "ai_calls")
    assert [row["status"] for row in legacy] == ["settled", "uncertain"]
    assert all(len(row) == 7 for row in legacy)
    assert owner.admission(1)[1] == ["weekly_unknown"]
    with owner.connection() as db:
        assert week.stored_policy(db) is None
    owner.set_budget(1_000_000, 500_000, weekly=simulated_week(limit=40))
    with owner.connection() as db:
        week.validate_archive(db)
        assert week.stored_policy(db).scope == "synthetic"
    after = rows(owner, "ai_calls")
    assert [{k: row[k] for k in legacy[0]} for row in after] == legacy
    assert all(len(row) == 12 and row["channel"] == "legacy" for row in after)
    assert owner.budget()["weekly"]["left"] == 8
    assert owner.budget()["weekly"]["uncertain"] == 1
    with owner.connection(write=True) as db:
        db.execute("UPDATE ai_calls SET week_start=week_start-604800")
    with owner.connection() as db, pytest.raises(ValueError, match="invalid_origin"):
        week.validate_archive(db)


def test_last_submicrosecond_stays_with_its_original_day_and_week(tmp_path, clock):
    import math

    boundary = clock.now + 2
    clock.now = math.nextafter(float(boundary), 0)
    owner, _ = pair(tmp_path, clock, policy=simulated_week(limit=50))
    reserve(owner, 30, "just-before")
    assert owner.budget()["weekly"]["left"] == 20
    call, = rows(owner, "ai_calls")
    assert call["day"] == "2027-01-31"
    assert call["reserved_at_us"] == boundary * 1_000_000 - 1
    clock.now = boundary
    current = owner.budget()
    assert current["weekly"]["left"] == 50
    assert current["weekly"]["all_reserved"] == 30
    assert current["today_committed_usd"] == current["reserved_usd"] == 0


@pytest.mark.parametrize("damage", [
    "DELETE FROM ai_meta WHERE name='queue_kind'",
    "UPDATE ai_meta SET value='0' WHERE name='weekly_seen_us'",
    "UPDATE ai_calls SET channel='legacy'",
    "UPDATE ai_calls SET status='settled'",
    "UPDATE ai_calls SET conflict_extra=-1",
])
def test_damaged_accounting_or_marker_never_restores_capacity(tmp_path, clock, damage):
    owner, _ = pair(tmp_path, clock, policy=simulated_week(limit=100))
    job, ledger = reserve(owner, 50, "original")
    ledger.complete(job["call_id"], 20, {"usage": 20})
    with owner.connection(write=True) as db:
        db.execute(damage)
    with pytest.raises(ValueError):
        Jobs(owner.path, clock=owner.clock).admission(1)


@pytest.mark.parametrize("jump,reason", [
    (-5, "clock_rollback"), (2, "budget_period_changed"),
])
def test_owner_clock_is_rechecked_after_the_transaction_snapshot(tmp_path, clock, monkeypatch, jump, reason):
    owner, joint = pair(tmp_path, clock, policy=simulated_week(limit=50))
    job = claimed(joint)
    original = week.snapshot

    def moved(db, now, **kwargs):
        snapshot = original(db, now, **kwargs)
        clock.now += jump
        return snapshot

    monkeypatch.setattr(week, "snapshot", moved)
    with pytest.raises(BudgetExceeded, match=reason):
        Ledger(joint, job).reserve(job["call_id"], 40)
    assert not rows(owner, "ai_calls")
    assert "budget_reserved" not in {entry["event"] for entry in rows(joint, "ai_audit")}
