"""Never send after a new stop condition, even with a committed reservation."""

from copy import copy
import json

import httpx
import pytest

from app.agents.model_triage import BudgetExceeded
from app.telemetry.ai_jobs import Jobs, Ledger
from test_ai_shared_budget import rows
from test_manual_ai_triage import enqueue, world as world
from test_r2_weekly_services import approval_policy, worker


@pytest.fixture
def pending(world, monkeypatch):
    monkeypatch.setattr(httpx, "Client", lambda **k: pytest.fail("no external client"))
    service = worker(world, approval_policy(world))
    enqueue(world, service)
    job = service.jobs.claim()
    ledger = Ledger(service.jobs, job, service=service)
    profile = service.profile
    fixture = json.loads(service.settings.keys_file.read_text())[profile.key_name]
    args = profile, fixture, profile.request(json.loads(job["dossier_json"]))
    assert ledger.reserve_api(job["call_id"], *args, None) is None
    return ledger, args


def _used(ledger):
    return [r for r in rows(ledger.jobs, "ai_audit") if r["event"] == "dispatch_authorized"]


def test_duplicate_permission_can_be_consumed_once_across_worker_copies(pending):
    ledger, args = pending
    duplicate = copy(ledger)
    ledger.consume_permit(*args)
    with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
        duplicate.consume_permit(*args)
    assert len(_used(ledger)) == 1
    assert len(rows(ledger.jobs, "ai_calls")) == 1


@pytest.mark.parametrize("change", [
    "paused", "halted", "credential", "uncertain", "receipt", "rollback", "expiration", "settings",
])
def test_recheck_the_committed_reservation_before_dispatch(world, pending, change):
    ledger, args = pending
    call = ledger.job["call_id"]
    if change == "paused":
        with ledger.jobs.connection(write=True) as db:
            db.execute("INSERT INTO ai_meta VALUES('payments_paused','1')")
    elif change == "halted":
        with ledger.jobs.connection(write=True) as db:
            db.execute("UPDATE ai_meta SET value='1' WHERE name='halted'")
    elif change == "uncertain":
        ledger.fail(call, "synthetic_timeout")
    elif change == "receipt":
        ledger.complete(call, 13, {"settled": True})
    elif change == "credential":
        ledger.service.settings.keys_file.write_text("{}")
    elif change == "settings":
        ledger.service.settings = ledger.service.settings.model_copy(update=dict(allow_external=False))
    elif change == "rollback":
        world.tick.value -= 1
    else:
        world.tick.value += 60
    with pytest.raises(BudgetExceeded):
        ledger.consume_permit(*args)
    with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
        ledger.consume_permit(*args)
    assert not _used(ledger)
    charge, = rows(ledger.jobs, "ai_calls")
    assert charge["reserved"] == args[0].reservation()
    assert charge["charged"] == (13 if change == "receipt" else None)



def test_no_second_charge_when_the_last_reservation_consumes_the_entire_week(world, monkeypatch):
    monkeypatch.setattr(httpx, "Client", lambda **k: pytest.fail("no external client"))
    policy = approval_policy(world).model_copy(update={"limit": 12288})
    service = worker(world, policy)
    enqueue(world, service)
    job = service.jobs.claim()
    ledger = Ledger(service.jobs, job, service=service)
    profile = service.profile
    fixture = json.loads(service.settings.keys_file.read_text())[profile.key_name]
    args = profile, fixture, profile.request(json.loads(job["dossier_json"]))
    assert ledger.reserve_api(job["call_id"], *args, None) is None
    held = service.jobs.budget()["weekly"]
    assert held["left"] == 0 and held["reserved"] == profile.reservation()
    ledger.consume_permit(*args)
    assert len(_used(ledger)) == 1
    assert held == service.jobs.budget()["weekly"]


def test_failed_audit_cannot_consume_or_release_a_reservation(pending, monkeypatch):
    ledger, args = pending
    original = ledger.jobs._audit

    def interrupt(*a, **kw):
        original(*a, **kw)
        raise RuntimeError("audit_interrupted")

    monkeypatch.setattr(ledger.jobs, "_audit", interrupt)
    with pytest.raises(RuntimeError, match="audit_interrupted"):
        ledger.consume_permit(*args)
    assert not _used(ledger)
    with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
        ledger.consume_permit(*args)
    assert ledger.jobs.budget()["weekly"]["all_reserved"] == args[0].reservation()


def test_clock_rollback_after_dispatch_keeps_original_hold_and_accepts_late_receipt(world, pending):
    """The authorization can be committed several seconds after the initial hold."""
    ledger, args = pending
    amount = args[0].reservation()
    world.tick.value += 10
    ledger.consume_permit(*args)
    assert len(_used(ledger)) == 1
    world.tick.value -= 5  # Still after reserve, but earlier than the durable permission.
    observed = ledger.jobs.budget()["weekly"]
    assert observed["reason"] == "clock_rollback"
    assert observed["known"] is False and observed["all_reserved"] == amount
    reopened = Jobs(ledger.jobs.path, clock=ledger.jobs.clock)
    assert reopened.budget()["weekly"] == observed
    assert "clock_rollback" in ledger.jobs.admission(1)[1]
    ledger.complete(ledger.job["call_id"], 13, {"settled": True})
    blocked = ledger.jobs.budget()["weekly"]
    assert blocked["reason"] == "clock_rollback"
    assert blocked["all_reserved"] == 0
    world.tick.value += 5
    recovered = ledger.jobs.budget()["weekly"]
    assert recovered["known"] and recovered["charged"] == 13
    assert recovered["reserved"] == 0 and len(_used(ledger)) == 1
