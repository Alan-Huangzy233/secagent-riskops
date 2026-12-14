"""Synthetic UTC clocks and disposable queues exercise shared monthly accounting."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from threading import Barrier
from types import SimpleNamespace

import pytest

from app.agents.model_triage import BudgetExceeded
from app.agents.triage_budget import CallUncertain
from app.telemetry.ai_jobs import Jobs, Ledger
from test_ai_shared_budget import claimed, rows


def utc(date):
    return datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp()


def queues(tmp_path, tick, *, monthly=True):
    owner = Jobs(tmp_path / "owner.sqlite", clock=lambda: tick.value)
    owner.set_budget(100, 60, monthly=monthly)
    # Only the owner defines the budget calendar. The joint clock is deliberately ahead.
    joint = Jobs(tmp_path / "joint.sqlite", queue_kind="joint", budget_owner=owner,
                 clock=lambda: tick.value + 86400)
    return owner, joint


@pytest.fixture
def tick():
    return SimpleNamespace(value=utc("2028-02-28T23:59:59"))


def reserve(queue, name, amount):
    job = claimed(queue, name)
    ledger = Ledger(queue, job)
    assert ledger.reserve(job["call_id"], amount) is None
    return job, ledger


def test_daily_then_monthly_boundary_with_shared_charged_and_unresolved_calls(tmp_path, tick):
    owner, joint = queues(tmp_path, tick)
    paid, ledger = reserve(owner, "ssh-payment", 40)
    ledger.complete(paid["call_id"], 30, {"synthetic": True})
    owner.finish(paid, "complete")
    pending, uncertain = reserve(joint, "joint-unknown", 30)
    uncertain.fail(pending["call_id"], "synthetic_timeout")
    joint.finish(pending, "uncertain")
    assert joint.budget() == owner.budget() == {
        "period": "monthly", "month": "2028-02", "total_usd": 100 / 1e6, "daily_usd": 60 / 1e6,
        "charged_usd": 30 / 1e6, "reserved_usd": 30 / 1e6, "today_committed_usd": 60 / 1e6,
        "halted": False, "unresolved_calls": 1,
    }
    retry = claimed(owner, "next-payment")
    with pytest.raises(BudgetExceeded):
        Ledger(owner, retry).reserve(retry["call_id"], 1)
    tick.value += 1  # Leap day begins, resetting the daily cap only.
    assert joint.budget()["today_committed_usd"] == 0
    assert joint.budget()["reserved_usd"] == 30 / 1e6
    with pytest.raises(BudgetExceeded):
        Ledger(owner, retry).reserve(retry["call_id"], 41)
    Ledger(owner, retry).reserve(retry["call_id"], 40)
    owner.finish(retry, "uncertain")

    owner, joint = queues(tmp_path, tick)
    assert owner.budget() == joint.budget()
    assert joint.budget()["reserved_usd"] == 70 / 1e6 and joint.budget()["unresolved_calls"] == 2
    tick.value = utc("2028-02-29T23:59:59")
    with pytest.raises(BudgetExceeded):
        reserve(joint, "still-february", 1)
    tick.value += 1
    assert owner.budget()["month"] == "2028-03"
    assert joint.budget()["charged_usd"] == joint.budget()["reserved_usd"] == 0
    assert joint.budget()["today_committed_usd"] == 0
    assert joint.budget()["unresolved_calls"] == 0
    reserve(owner, "march", 60)
    with pytest.raises(BudgetExceeded):
        reserve(joint, "daily-cap", 1)
    # A fresh monthly allowance does not erase or re-submit earlier uncertain calls.
    with pytest.raises(CallUncertain):
        Ledger(joint, pending).reserve(pending["call_id"], 30)
    assert len(rows(owner, "ai_calls")) == 4
    assert not rows(joint, "ai_calls")


@pytest.mark.parametrize("last_day,next_month", [
    ("2027-02-28", "2027-03"), ("2028-02-29", "2028-03"),
    ("2028-04-30", "2028-05"), ("2028-12-31", "2029-01"),
])
def test_late_receipt_stays_on_reservation_date_after_restart(tmp_path, tick, last_day, next_month):
    tick.value = utc(last_day + "T23:59:59")
    _, joint = queues(tmp_path, tick)
    job, ledger = reserve(joint, "before", 60)
    ledger.fail(job["call_id"], "synthetic_timeout")
    joint.finish(job, "uncertain")
    tick.value += 1
    owner, joint = queues(tmp_path, tick)
    assert owner.budget()["month"] == next_month
    reserve(owner, "current", 60)
    before = owner.budget()
    receipt = {"synthetic": "late"}
    Ledger(joint, job).complete(job["call_id"], 58, receipt)
    assert joint.budget() == before
    recovered = joint.claim(recover_only=True)
    assert recovered["call_id"] == job["call_id"] and recovered["attempt_count"] == 1
    assert joint.cached_call(recovered) == receipt
    assert Ledger(joint, recovered).reserve(recovered["call_id"], 60) == receipt
    assert {r["day"]: r["charged"] for r in rows(owner, "ai_calls")} == {
        last_day: 58, next_month + "-01": None}
    assert joint.budget() == before


@pytest.mark.parametrize("prior,amount", [(0, 60), (60, 40)])
def test_concurrent_last_daily_or_monthly_slot_is_committed_once(tmp_path, tick, prior, amount):
    owner, joint = queues(tmp_path, tick)
    if prior:
        job, ledger = reserve(owner, "earlier-day", prior)
        ledger.complete(job["call_id"], prior, {"synthetic": True})
        owner.finish(job, "complete")
        tick.value += 1
    attempts = [(q, claimed(q, "race")) for q in (owner, joint)]
    gate = Barrier(2, timeout=10)

    def attempt(pair):
        queue, job = pair
        gate.wait()
        try:
            Ledger(queue, job).reserve(job["call_id"], amount)
        except BudgetExceeded:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, attempts)) == [False, True]
    assert joint.budget() == owner.budget()
    assert joint.budget()["today_committed_usd"] == joint.budget()["reserved_usd"] == amount / 1e6
    assert joint.budget()["charged_usd"] == prior / 1e6
    assert len(rows(owner, "ai_calls")) == 1 + bool(prior)
    assert not rows(joint, "ai_calls")


@pytest.mark.parametrize("monthly", [False, True])
def test_period_and_owner_binding_persist_and_cannot_be_changed_by_config(tmp_path, tick, monthly):
    owner, joint = queues(tmp_path, tick, monthly=monthly)
    reserve(joint, "before", 33)
    binding = json.loads(next(r["value"] for r in rows(joint, "ai_meta") if r["name"] == "shared_budget_owner"))
    assert binding["version"] == (2 if monthly else 1)
    original = rows(owner, "ai_meta")
    owner, joint = queues(tmp_path, tick, monthly=monthly)
    with pytest.raises(ValueError, match="period changed"):
        owner.set_budget(100, 60, monthly=not monthly)
    with pytest.raises(ValueError, match="limits changed"):
        owner.set_budget(101, 60, monthly=monthly)
    with pytest.raises(ValueError, match="shared_budget_owner_controls_limits"):
        joint.set_budget(100, 60, monthly=monthly)
    assert rows(owner, "ai_meta") == original
    assert joint.budget()["reserved_usd"] == 33 / 1e6
    tick.value = utc("2028-03-01")
    if monthly:
        assert joint.budget()["reserved_usd"] == 0
    else:
        assert "period" not in joint.budget() and "month" not in joint.budget()
        assert joint.budget()["reserved_usd"] == 33 / 1e6


@pytest.mark.parametrize("change", ["lifetime", "unknown"])
def test_corrupt_monthly_owner_fails_closed_for_live_and_reopened_joint(tmp_path, tick, change):
    owner, joint = queues(tmp_path, tick)
    pending = claimed(joint)
    with owner.connection(write=True) as db:
        db.execute("UPDATE ai_meta SET value=? WHERE name='budget_period'", (change,))
    for action in [joint.budget, lambda: Ledger(joint, pending).reserve(pending["call_id"], 10),
                   lambda: Jobs(joint.path, queue_kind="joint", budget_owner=owner)]:
        with pytest.raises(ValueError, match="shared_budget"):
            action()
    if change == "unknown":
        with pytest.raises(ValueError, match="invalid_budget_period"):
            owner.budget()
        with pytest.raises(ValueError, match="invalid_budget_period"):
            reserve(owner, "bad-period", 1)
    assert not rows(owner, "ai_calls")


def test_late_overrun_cannot_be_forgotten_by_a_new_month(tmp_path, tick):
    _, joint = queues(tmp_path, tick)
    job, ledger = reserve(joint, "overrun", 10)
    tick.value = utc("2028-03-01")
    ledger.complete(job["call_id"], 11, {"synthetic": True})
    owner, joint = queues(tmp_path, tick)
    assert joint.budget()["charged_usd"] == 0 and owner.budget()["halted"]
    recovered = joint.claim(recover_only=True)
    assert recovered["call_id"] == job["call_id"]
    joint.finish(recovered, "review", record=joint.cached_call(recovered))
    for queue in (owner, joint):
        with pytest.raises(BudgetExceeded):
            reserve(queue, "after-overrun", 1)
    assert len(rows(owner, "ai_calls")) == 1


@pytest.mark.parametrize("flag", [0, 1, "false", "true", None])
def test_monthly_switch_does_not_coerce_legacy_values(tmp_path, flag):
    owner = Jobs(tmp_path / "owner.sqlite")
    before = rows(owner, "ai_meta")
    with pytest.raises(ValueError):
        owner.set_budget(100, 60, monthly=flag)
    assert rows(owner, "ai_meta") == before


@pytest.mark.parametrize("settled", [False, True])
def test_an_orphaned_legacy_receipt_cannot_be_adopted_into_new_monthly_pool(tmp_path, tick, settled):
    owner = Jobs(tmp_path / "owner.sqlite", clock=lambda: tick.value)
    owner.set_budget(100, 60)
    job, ledger = reserve(owner, "prior-month", 60)
    if settled:
        ledger.complete(job["call_id"], 58, {"synthetic": True})
    with owner.connection(write=True) as db:
        db.execute("DELETE FROM ai_meta WHERE name IN ('total_limit','daily_limit')")
    before = rows(owner, "ai_calls"), rows(owner, "ai_meta")
    tick.value = utc("2028-03-01")
    with pytest.raises(ValueError, match="period changed"):
        Jobs(owner.path, clock=owner.clock).set_budget(100, 60, monthly=True)
    assert (rows(owner, "ai_calls"), rows(owner, "ai_meta")) == before


@pytest.mark.parametrize("bound", [False, True])
def test_local_budget_period_alone_conflicts_with_shared_binding(tmp_path, tick, bound):
    owner = Jobs(tmp_path / "owner.sqlite", clock=lambda: tick.value)
    owner.set_budget(100, 60, monthly=True)
    joint = Jobs(tmp_path / "joint.sqlite", queue_kind="joint", budget_owner=owner if bound else None)
    with joint.connection(write=True) as db:
        db.execute("INSERT INTO ai_meta VALUES('budget_period','monthly')")
    if bound:
        with pytest.raises(ValueError, match="shared_budget_local_accounting"):
            joint.budget()
    with pytest.raises(ValueError, match="shared_budget_local_accounting"):
        Jobs(joint.path, queue_kind="joint", budget_owner=owner)
    assert owner.budget()["month"] == "2028-02" and not rows(owner, "ai_calls")
