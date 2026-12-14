"""Real APITriage / MockTransport receipts, bounded local authority and SSH disposition."""
from dataclasses import replace
import json

import httpx
import pytest

from app.telemetry import ai_policy
from app.telemetry.ai_triage import Service
from test_manual_ai_triage import PEER, SOURCE, USER, api_service, enqueue, world as world


def answer(case):
    observed = [r["event_id"] for r in case["evidence"] if r["kind"] == "auth_failure"]
    approvals = [r["event_id"] for r in case["evidence"] if r["kind"] == "authorization"]
    return {
        "verdict": "dismiss", "confidence": "high", "revision": case["revision"],
        "rationale": "Synthetic authorized maintenance.",
        "dismissal_basis": "authorized_activity", "evidence_ids": observed,
        "claims": [{"kind": "activity_authorized", "evidence_ids": approvals}],
        "attack_techniques": [],
    }


def automated(w, *, edit=None, during_call=None, usage=None, **options):
    """Reuse the mock HTTP transport and the real API ledger from the manual workflow."""
    def respond(request, case):
        proposal = answer(case)
        if edit:
            edit(proposal)
        if during_call:
            during_call(request)
        return httpx.Response(200, json={
            "model": json.loads(request.content)["model"], "status": "completed",
            "output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(proposal)}]}],
            "usage": usage or {"input_tokens": 1000, "output_tokens": 100},
        })

    base, sent = api_service(w, handler=respond)
    settings = base.settings.model_copy(update={"auto_resolve": True, **options})
    return Service(w.store, settings, provider=base.provider, clock=lambda: w.tick.value), sent


def approval(w, service, enabled=True):
    preview = service.preview(w.iid)
    return ai_policy.approve_snapshot(service, w.iid, preview["preview_key"], "operator", enabled)


def execute(w, service):
    submitted = enqueue(w, service)
    assert service.run_once()
    return service.job(submitted["id"])


def outcome(job):
    return next(e["details"]["outcome"] for e in job["audit"] if e["event"] == "resolution_policy")


def pending(w):
    assert w.store.ai_resolution_status(w.iid) is None
    assert w.store.get_incident(w.iid)["triage_status"] == "pending"


def test_verified_paid_receipt_and_exact_approval_resolve_once(world):
    service, sent = automated(world)
    old = service.preview(world.iid)
    current = approval(world, service)
    assert current["preview_key"] != old["preview_key"] and current["meta"]["authorization_expires"]
    assert not sent
    with pytest.raises(ValueError):
        service.enqueue(world.iid, old["preview_key"], "operator")
    job = execute(world, service)
    assert len(sent) == 1
    assert all(secret not in json.dumps(sent) for secret in (PEER, SOURCE, USER, "Failed password", "private-cursor"))
    assert job["state"] == "complete" and job["result"]["verdict"] == "dismiss"
    assert outcome(job) == "resolved"
    assert job["resolution"]["job_id"] == job["id"] and job["resolution"]["state"] == "resolved"
    audit = [r["event"] for r in reversed(job["audit"])]
    assert audit.index("budget_settled") < audit.index("complete") < audit.index("resolution_policy")
    assert service.jobs.budget()["charged_usd"] > 0 and not service.jobs.budget()["reserved_usd"]
    assert enqueue(world, service)["id"] == job["id"]
    assert not service.run_once()
    assert len(world.store.get_incident(world.iid)["triage_log"]) == 1


@pytest.mark.parametrize("edit", [
    lambda x: x.update(confidence="medium"),
    lambda x: x.update(confidence="low"),
    lambda x: x["evidence_ids"].pop(),
    lambda x: x.update(revision="wrong"),
    lambda x: x.update(claims=[]),
    lambda x: x.update(attack_techniques=["T0000"]),
    lambda x: x["evidence_ids"].append("made-up"),
])
def test_uncertain_or_partial_proposals_never_close(world, edit):
    service, sent = automated(world, edit=edit)
    approval(world, service)
    job = execute(world, service)
    assert len(sent) == 1 and job["state"] in {"complete", "review"}
    assert job["state"] == "review" or outcome(job) in {"manual_only", "unsafe_evidence"}
    pending(world)


@pytest.mark.parametrize("change", ["revoked", "new_evidence", "expired"])
def test_single_revision_approval_invalidation_before_send_costs_nothing(world, change):
    service, sent = automated(world)
    approved = approval(world, service)
    queued = enqueue(world, service)
    if change == "revoked":
        approval(world, service, False)
    elif change == "expired":
        world.tick.value += 3601
    else:
        world.add("new", offset=30, count=1)
    with pytest.raises(ValueError):
        ai_policy.approve_snapshot(service, world.iid, approved["preview_key"], "operator", True)
    assert not service.preview(world.iid)["meta"]["authorization_expires"]
    assert service.run_once() and not sent
    assert service.job(queued["id"])["state"] == "stale"
    assert service.jobs.budget()["charged_usd"] == 0
    pending(world)


@pytest.mark.parametrize("change", ["revoked", "new_evidence", "expired", "operator"])
def test_approval_or_evidence_change_during_http_cannot_race_the_decision(world, change):
    def intervene(_request):
        if change == "revoked":
            approval(world, service, False)
        elif change == "expired":
            world.tick.value += 901
        elif change == "operator":
            world.store.set_triage([world.iid], "acknowledged", actor="operator")
        else:
            world.add("late", offset=5, count=1)

    service, sent = automated(world, during_call=intervene)
    approval(world, service)
    job = execute(world, service)
    assert len(sent) == 1 and job["state"] == "complete" and job["result"]["verdict"] == "dismiss"
    assert outcome(job) == {"expired": "expired", "operator": "prior_triage"}.get(change, "stale")
    assert service.jobs.budget()["charged_usd"] > 0
    if change == "operator":
        assert world.store.get_incident(world.iid)["triage_status"] == "acknowledged"
    else:
        pending(world)


def test_uncertain_payment_never_authorizes_automatic_closure_or_rebilling(world):
    def fail(request):
        raise httpx.ReadTimeout("synthetic timeout", request=request)

    service, sent = automated(world, during_call=fail)
    approval(world, service)
    job = execute(world, service)
    assert job["state"] == "uncertain" and job["resolution"] is None
    assert service.jobs.budget()["unresolved_calls"] == 1
    assert enqueue(world, service)["id"] == job["id"]
    assert not service.run_once() and len(sent) == 1
    pending(world)


def test_above_reservation_stops_closure_even_with_a_complete_verdict(world):
    service, sent = automated(world, usage={"input_tokens": 1_000_000, "output_tokens": 100})
    approval(world, service)
    job = execute(world, service)
    assert job["state"] == "complete" and len(sent) == 1 and service.jobs.budget()["halted"]
    assert outcome(job) == "prior_review"
    pending(world)


def test_automatic_close_requires_the_same_proposal_that_was_paid_for(world):
    service, sent = automated(world, edit=lambda value: value.update(confidence="medium"))
    approval(world, service)
    transport = service.provider

    def inconsistent_adapter(case, job, ledger):
        call = transport(case, job, ledger)
        # The paid receipt contains a medium-confidence suggestion. The
        # adapter must not silently replace it before local validation.
        proof = call.metadata["evidence_validation"]
        edited = {**proof, "proposal": {**proof["proposal"], "confidence": "high"}}
        return replace(call, confidence="high", metadata={**call.metadata, "evidence_validation": edited})

    service.provider = inconsistent_adapter
    job = execute(world, service)
    assert outcome(job) == "receipt_mismatch"
    assert len(sent) == 1 and service.jobs.budget()["charged_usd"] > 0
    pending(world)


def test_approval_is_not_inferred_from_a_low_score_or_model_text(world):
    service, sent = automated(world)
    job = execute(world, service)
    assert len(sent) == 1 and job["state"] == "review"
    assert not any(r["kind"] == "authorization" for r in sent[0]["evidence"])
    pending(world)


def test_authority_rechecked_inside_disposition_transaction(world, monkeypatch):
    context = world.path / "context.json"
    context.write_text(json.dumps({"records": []}))
    context.chmod(0o600)
    service, _ = automated(world, context_file=context)
    approval(world, service)
    original = world.store.resolve_ai

    def changed_before_commit(*args, **kwargs):
        context.write_text(json.dumps({"records": [
            {"kind": "account_context", "event_id": "inventory", "host": SOURCE,
             "account": USER, "classification": "generic"}]}))
        return original(*args, **kwargs)

    monkeypatch.setattr(world.store, "resolve_ai", changed_before_commit)
    job = execute(world, service)
    assert outcome(job) == "authorization_changed"
    pending(world)


def test_context_change_while_acquiring_ledger_lock_forbids_auto_close(world, monkeypatch):
    context = world.path / "context.json"
    context.write_text(json.dumps({"records": []}))
    context.chmod(0o600)
    service, _ = automated(world, context_file=context)
    approval(world, service)
    original = ai_policy.inventory

    def updated_inventory(path):
        context.write_text(json.dumps({"records": [
            {"kind": "account_context", "event_id": "inventory", "host": SOURCE,
             "account": USER, "classification": "generic"}]}))
        return original(path)

    monkeypatch.setattr(ai_policy, "inventory", updated_inventory)
    job = execute(world, service)
    assert outcome(job) == "authorization_changed"
    pending(world)


def test_active_inventory_authorization_covers_only_the_known_account_and_window(world):
    context = world.path / "context.json"
    start = int(world.tick.value) - 150
    context.write_text(json.dumps({"records": [{
        "kind": "authorization", "event_id": "approved-maintenance", "host": SOURCE,
        "source": PEER, "accounts": [USER], "paths": [], "methods": [],
        "valid_from": start, "valid_until": start + 180,
    }]}))
    context.chmod(0o600)
    service, sent = automated(world, context_file=context)
    job = execute(world, service)
    assert len(sent) == 1 and outcome(job) == "resolved"
    assert job["resolution"]["job_id"] == job["id"]
    assert "approved-maintenance" not in json.dumps(sent)


def test_prior_human_feedback_blocks_resolution_for_revised_dossier(world):
    service, sent = automated(world)
    initial = execute(world, service)
    assert initial["state"] == "review"
    service.feedback(initial["id"], "needs_more", "Keep this incident open", "operator")
    approval(world, service)
    job = execute(world, service)
    assert len(sent) == 2 and job["id"] != initial["id"] and job["result"]["verdict"] == "dismiss"
    assert outcome(job) == "prior_review"
    pending(world)


def test_conflicting_json_fields_require_review(world):
    from app.agents import triage_evidence

    service, _ = automated(world)
    case = approval(world, service)["case"]
    raw = json.dumps(answer(case))
    for duplicate in ['{"verdict":"escalate",' + raw[1:], raw.replace('"kind":', '"kind":"unexpected","kind":')]:
        verdict, proof = triage_evidence.validate(duplicate, case)
        assert verdict["verdict"] == "abstain" and proof["proposal"] is None
