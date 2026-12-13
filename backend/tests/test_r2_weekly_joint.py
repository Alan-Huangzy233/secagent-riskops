"""The joint worker never opens a second pool or sends during authorization checks."""

import hashlib
import json

import httpx
import pytest

from app.agents import joint_triage_api
from app.agents.model_triage import BudgetExceeded
from app.telemetry import ai_weekly
from app.telemetry.ai_jobs import Jobs, Ledger
from app.telemetry.ai_triage import Service as SSH
from app.telemetry.joint_ai_service import JointAIPausedError, Service
from test_joint_ai_live_service import (
    configured as configured, enqueue, no_network as no_network, rows, saved as saved,
    scheduled as scheduled, sources as sources, store_clock as store_clock, world as world,
)
from weekly_fixture import simulated_week


def pair(w, path, policy, *, transport=None):
    cfg = w.ssh.settings.model_copy(update=dict(database_path=path / "owner.db", weekly=policy))
    w.ssh = SSH(w.ssh.telemetry, cfg, clock=lambda: w.tick.value)
    settings = w.settings.model_copy(update=dict(database_path=path / "joint.db"))
    w.service = Service(w.spec, settings, ssh_service=w.ssh, transport=transport, clock=lambda: w.tick.value)


@pytest.mark.parametrize("policy, reason", [
    (None, "weekly_unknown"), (simulated_week(limit=1), "weekly_exhausted"),
])
def test_joint_rejects_legacy_or_depleted_budget_before_key_reads(world, tmp_path, monkeypatch, policy, reason):
    w = world
    pair(w, tmp_path, policy, transport=w.transport)
    monkeypatch.setattr("app.telemetry.joint_ai_service.read_key", lambda *a: pytest.fail("blocked key read"))
    budget = w.ssh.status()["budget"]["weekly"]
    before = w.ssh.jobs.path.read_bytes(), w.service.jobs.path.read_bytes()
    status = w.service.preview(w.case_id, 1)["execution"]
    assert reason in status["blockers"] and not status["external_calls"] and not status["paid_available"]
    assert status["budget"]["weekly"] == budget
    if not policy:
        assert "reserved_usd" not in status["budget"] and "all_unsettled" not in budget
    with pytest.raises(JointAIPausedError):
        enqueue(w)
    assert not w.requests
    assert (w.ssh.jobs.path.read_bytes(), w.service.jobs.path.read_bytes()) == before
    assert not w.service.run_once()
    assert not rows(w.service.jobs, "ai_jobs") and not rows(w.ssh.jobs, "ai_calls")


@pytest.mark.parametrize("revoked", [True, False])
def test_joint_owner_rechecks_approval_in_write_transaction_without_http(world, tmp_path, monkeypatch, revoked):
    w = world
    monkeypatch.setattr(httpx, "Client", lambda **k: pytest.fail("no external client"))
    owner = Jobs(tmp_path / "owner.db", clock=lambda: w.tick.value)
    owner.set_budget(1_000_000, 1_000_000)
    fixture = json.loads(w.ssh.settings.keys_file.read_text())[w.ssh.profile.key_name]
    with owner.connection() as db:
        approval = dict(owner_sha256=ai_weekly.owner_sha256(db, owner.path),
                        opening_sha256=ai_weekly.opening_sha256(db),
                        credential_sha256=hashlib.sha256(fixture.encode()).hexdigest(),
                        profile_sha256=ai_weekly.digest(w.ssh.profile.model_dump(mode="json")),
                        valid_from=int(w.tick.value) - 10, valid_until=int(w.tick.value) + 60)
    pair(w, tmp_path, simulated_week(scope="local_owner", approval=approval))
    assert w.service.status()["paid_available"]
    task = enqueue(w)
    job = w.service.jobs.claim()
    assert job["id"] == task["id"]
    ledger = Ledger(w.service.jobs, job, service=w.service)
    body = joint_triage_api.request(w.ssh.profile, json.loads(job["dossier_json"]))
    args = job["call_id"], w.ssh.profile, fixture, body, None
    if revoked:
        with w.ssh.jobs.connection(write=True) as db:
            db.execute("INSERT INTO ai_meta VALUES('payments_paused','1')")
        with pytest.raises(BudgetExceeded, match="paused"):
            ledger.reserve_api(*args)
        assert not rows(w.ssh.jobs, "ai_calls")
    else:
        assert ledger.reserve_api(*args) is None
        w.tick.value += 4
        ledger.consume_permit(w.ssh.profile, fixture, body)
        # An authorization in the joint queue must advance the SSH owner's
        # clock guard. A later timeout must not move it backwards again.
        w.tick.value -= 1
        assert "clock_rollback" in w.ssh.jobs.admission(1)[1]
        ledger.fail(job["call_id"], "synthetic_timeout")
        assert w.service.jobs.budget()["weekly"]["reason"] == "clock_rollback"
        w.tick.value += 1
        assert w.service.jobs.budget()["weekly"]["known"]
        charge, = rows(w.ssh.jobs, "ai_calls")
        assert charge["channel"] == "joint" and charge["status"] == "uncertain"
        assert w.service.jobs.budget() == w.ssh.jobs.budget()
    assert not rows(w.service.jobs, "ai_calls") and not w.requests
