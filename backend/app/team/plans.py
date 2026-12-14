"""Two-person, expiring authorizations for a database-only rehearsal label.

No path in this module dispatches a command, submits a job or contacts a host.
All transitions, workflow objects, audit events and label writes are atomic.
"""

from __future__ import annotations

import secrets
from typing import Literal
from pydantic import Field

from ..core.hashing import policy_hash
from ..investigation import cases
from ..investigation.access import Rejected, Viewer, digest
from ..policy.engine import PolicyEngine
from ..policy.reason_codes import ReasonCode
from ..schemas.enums import (
    ActionPlanStatus,
    AutonomyLevel,
    FlowStatus,
    PolicyEffect,
    RiskLevel,
    RunStatus,
)
from ..schemas.models import ActionPlan, ActionRequest, Approval, AssessmentScope
from ..schemas.workflow import Flow
from . import audit, evidence
from .base import (
    ACTIVE,
    IDENTIFIER,
    ROLES,
    SHA,
    checked,
    frozen,
    intact,
    make_row,
    require,
    stamp,
)
from .identity import Command, Confirm, principal, user


class Preview(Command):
    incident_id: str = Field(min_length=1, max_length=256)
    version: str = Field(pattern=SHA)
    label: Literal["watch", "priority"]
    reason: Literal["follow_up", "verify_coverage"]
    ttl: int = Field(ge=60, le=3600)
    replaces: str | None = Field(default=None, pattern=IDENTIFIER)


class Apply(Preview, Confirm):
    issued: int = Field(gt=0, lt=253402214400)
    ticket: str = Field(pattern=SHA)
    idem: str = Field(pattern=IDENTIFIER)


class Select(Command):
    id: str = Field(pattern=IDENTIFIER)


class Page(Command):
    after: str | None = Field(default=None, min_length=1, max_length=2048)


class Decide(Select, Confirm):
    action: Literal["approve", "reject", "revoke", "simulate"]
    version: int = Field(ge=1, le=1000)
    plan_hash: str = Field(pattern=SHA)
    reason: Literal[
        "checked", "insufficient", "withdrawn", "conditions_changed", "manual_test"
    ]
    idem: str = Field(pattern=IDENTIFIER)


def _label(db, site, iid):
    row = db.execute(
        "SELECT * FROM team_simulation WHERE incident=?", (iid,)
    ).fetchone()
    if row:
        site.check("simulation", [iid, row["label"]], row["mac"])
        return row["label"]
    return None


def _mark(db, site, iid, label):
    if label is None:
        db.execute("DELETE FROM team_simulation WHERE incident=?", (iid,))
    else:
        db.execute(
            "INSERT OR REPLACE INTO team_simulation VALUES(?,?,?)",
            (iid, label, site.mac("simulation", [iid, label])),
        )


def _scope(site, proposal):
    proof = proposal["proof"]
    rules = dict(
        version=site.policy_version,
        allowed={k: sorted(v) for k, v in ROLES.items()},
        action="simulate_label",
        autonomy=int(AutonomyLevel.EXECUTE_AFTER_APPROVAL),
        risk="medium",
        target=proposal["target"],
        actor=proposal["applicant"],
        sources=proof["sources"],
        settings=proposal["settings"],
        start=proposal["issued"],
        end=proposal["expires"],
        binding=proposal["binding"],
    )
    return AssessmentScope(
        scope_id=site.mac("scope", proof["sources"]),
        scope_version=site.policy_version,
        policy_hash=policy_hash(rules),
        approved=True,
        autonomy_level=AutonomyLevel.EXECUTE_AFTER_APPROVAL,
        allowed_actors=(proposal["applicant"],),
        target_allowlist=(proposal["target"],),
        valid_from=stamp(proposal["issued"]),
        valid_until=stamp(proposal["expires"]),
    )


def _policy(site, proposal, approved, now):
    scope = _scope(site, proposal)
    intact(scope.policy_hash == proposal["policy"])
    request = ActionRequest(
        request_id=digest(proposal),
        actor=proposal["applicant"],
        action_type="simulate_label",
        risk_level=RiskLevel.MEDIUM,
        target=proposal["target"],
        action_plan_id=digest(proposal),
        has_approval=approved,
        at=stamp(now),
    )
    result = PolicyEngine(frozen(now)).evaluate(request, scope)
    if approved:
        require(
            result.effect == PolicyEffect.ALLOW
            and result.reason_code == ReasonCode.ALLOW_OK,
            "policy_denied",
            409,
        )
    else:
        require(
            result.effect == PolicyEffect.DENY
            and result.reason_code == ReasonCode.APPROVAL_REQUIRED,
            "policy_denied",
            409,
        )
    return result


def _parameters(command):
    return command.model_dump(include=set(Preview.model_fields))


def _proposal(db, site, state, actor, viewer, command, issued):
    actor.need("request")
    proof = evidence.binding(db, site, state, viewer, command.incident_id)
    require(proof["version"] == command.version, "evidence_changed", 409)
    old = _label(db, site, proof["incident"])
    require(old != command.label, "unchanged", 409)
    target = "case-" + site.mac("target", proof["incident"])[:32] + ".example.invalid"
    data = dict(
        proof=proof,
        applicant=actor.name,
        binding=actor.binding,
        issued=issued,
        expires=issued + command.ttl,
        target=target,
        previous=old,
        settings=evidence.settings(db, site)["version"],
        policy_version=site.policy_version,
        parameters=_parameters(command),
    )
    data["policy"] = _scope(site, data).policy_hash
    _policy(site, data, False, issued)
    return data


def preview(db, site, state, actor, viewer, command):
    now = site.now()
    data = _proposal(db, site, state, actor, viewer, command, now)
    nonce = secrets.token_hex(16)
    return dict(
        proposal=data,
        plan_hash=digest(data),
        issued=now,
        ticket=nonce + site.mac("preview", [nonce, actor.session, data])[:32],
        confirm_before=min(now + 90, data["expires"]),
    )


def _load(site, row):
    require(row, "not_found", 404)
    doc = checked(site, "plan", row)
    p = doc["proposal"]
    intact(
        all(row[k] == doc[k] for k in ("id", "state", "idem", "ticket_ref"))
        and row["incident"] == p["proof"]["incident"]
        and row["expires"] == p["expires"]
        and row["applicant"] == p["applicant"]
        and doc["hash"] == digest(p)
    )
    return doc


def _get(db, site, request_id):
    return _load(
        site,
        db.execute("SELECT * FROM team_plans WHERE id=?", (request_id,)).fetchone(),
    )


def _can_read(db, state, viewer, doc):
    p = doc["proposal"]["proof"]
    require(set(p["sources"]) <= viewer.sources, "not_found", 404)
    cases.scope(db, state.config, viewer, p["incident"])


def _write(db, site, doc, before):
    data = doc["proposal"]
    body, mac = make_row(site, "plan", doc)
    if before is None:
        result = db.execute(
            "INSERT INTO team_plans VALUES(?,?,?,?,?,?,?,?,?)",
            (
                doc["id"],
                data["proof"]["incident"],
                data["applicant"],
                doc["idem"],
                doc["ticket_ref"],
                doc["state"],
                data["expires"],
                body,
                mac,
            ),
        )
    else:
        result = db.execute(
            "UPDATE team_plans SET state=?,body=?,mac=? WHERE id=? AND state=?",
            (doc["state"], body, mac, doc["id"], before),
        )
    intact(result.rowcount == 1 and _get(db, site, doc["id"]) == doc)


def _move(db, site, actor, doc, new, reason):
    p = doc["proposal"]
    proof = p["proof"]
    before = doc["state"]
    intact(
        new
        in {
            None: {"pending"},
            "pending": {"approved", "rejected", "revoked", "invalidated", "expired"},
            "approved": {
                "verified",
                "rolled_back",
                "revoked",
                "invalidated",
                "expired",
            },
        }.get(before, set())
    )
    doc.update(state=new, version=doc["version"] + 1, state_reason=reason)
    event = audit.record(
        db,
        site,
        actor,
        "plan." + new,
        flow=doc["flow"],
        subject=doc["id"],
        reason=reason,
        before=before,
        after=new,
        version=doc["version"],
        applicant=p["applicant"],
        approver=doc.get("approver"),
        plan=doc["hash"],
        request=doc["id"],
        alert=proof["alert"],
        score=proof["score"],
        policy=p["policy"],
        scope=digest(proof["sources"]),
        expires=p["expires"],
        evidence=proof["evidence"],
        revision=proof["version"],
        review=proof["review"],
        review_hash=proof["review_hash"],
        action=p["parameters"]["label"],
        **evidence.refs(site, proof["incident"], proof["job"]),
    )
    doc["last_event"] = event
    if new == "pending":
        doc["created_event"] = event
    if new == "approved":
        doc["approval_event"] = event
    _write(db, site, doc, before)
    return doc


def _runtime(db, site, doc):
    docs, runtime = audit.workflow(db, site, site.now())
    flow = Flow.model_validate(docs.get("flows", doc["flow"]))
    intact(flow.flow_id == doc["flow"])
    return docs, runtime, flow


def _cancel(db, site, actor, doc, new, reason):
    _, runtime, flow = _runtime(db, site, doc)
    runtime.set_flow_status(flow, FlowStatus.CANCELLED)
    return _move(db, site, actor, doc, new, reason)


def _active(db, site, iid=None):
    sql = "SELECT * FROM team_plans WHERE state IN ('pending','approved')"
    for row in db.execute(
        sql + (" AND incident=?" if iid is not None else ""),
        (iid,) if iid is not None else (),
    ).fetchall():
        yield _load(site, row)


def invalidate_case(db, site, actor, iid):
    for doc in _active(db, site, iid):
        _cancel(db, site, actor, doc, "invalidated", "review_changed")


def invalidate_user(db, site, actor, name):
    for doc in _active(db, site):
        if name in (doc["proposal"]["applicant"], doc.get("approver")):
            _cancel(db, site, actor, doc, "invalidated", "authority_changed")


def invalidate_all(db, site, actor, *, reason="settings_changed"):
    for doc in _active(db, site):
        _cancel(db, site, actor, doc, "invalidated", reason)


def _decision(db, site, doc):
    """A mutable status bit is never sufficient proof of authority."""
    docs, runtime, flow = _runtime(db, site, doc)
    p = doc["proposal"]
    plan = ActionPlan.model_validate(docs.get("plans", doc["id"]))
    intact(
        plan.action_plan_id == doc["id"]
        and plan.parameters["hash"] == doc["hash"]
        and plan.created_from == p["proof"]["incident"]
        and plan.requires_approval
        and plan.parameters["label"] == p["parameters"]["label"]
        and plan.target == {"case": p["target"]}
        and plan.action_type == "simulate_label"
    )
    created = audit.entry(db, site, doc["created_event"])
    intact(
        created["event_type"] == "plan.pending"
        and created["subject_ref"] == doc["id"]
        and created["actor"] == p["applicant"]
        and created["payload"]["plan"] == doc["hash"]
    )
    if doc["state"] == "approved":
        approval = Approval.model_validate(docs.get("approvals", doc["id"]))
        event = audit.entry(db, site, doc["approval_event"])
        intact(
            approval.decision == "approved"
            and approval.subject_ref == doc["id"]
            and approval.approver == doc["approver"] != p["applicant"]
            and approval.plan_hash == doc["hash"]
            and approval.policy_hash == p["policy"]
            and approval.approval_id == doc["approval_id"]
            and flow.status == FlowStatus.RUNNING
            and event["event_type"] == "plan.approved"
            and event["actor"] == doc["approver"]
            and event["payload"]["plan"] == doc["hash"]
            and event["subject_ref"] == doc["id"]
        )
    else:
        intact(flow.status == FlowStatus.WAITING_FOR_APPROVAL)
    return docs, runtime, flow


def _stale(db, site, state, enrolled, doc):
    p = doc["proposal"]
    now = site.now()
    if now >= p["expires"]:
        return "expired", "deadline"
    if now < p["issued"]:
        return "invalidated", "clock_changed"
    if (
        _scope(site, p).policy_hash != p["policy"]
        or evidence.settings(db, site)["version"] != p["settings"]
    ):
        return "invalidated", "policy_changed"
    a = user(db, site, p["applicant"])
    if not a or not a["enabled"] or principal(a, enrolled).binding != p["binding"]:
        return "invalidated", "authority_changed"
    if doc["state"] == "approved":
        b = user(db, site, doc["approver"])
        if (
            not b
            or not b["enabled"]
            or principal(b, enrolled).binding != doc["approver_binding"]
        ):
            return "invalidated", "authority_changed"
    proof = p["proof"]
    owner = Viewer(a["name"], "verification", frozenset(a["sources"]), True, False)
    try:
        latest = evidence.binding(db, site, state, owner, proof["incident"])
    except Rejected:
        return "invalidated", "evidence_changed"
    if latest != proof:
        return "invalidated", "evidence_changed"
    if _label(db, site, proof["incident"]) != p["previous"]:
        return "invalidated", "simulation_changed"
    _decision(db, site, doc)
    return None


def _refresh(db, site, state, enrolled, actor, doc):
    if doc["state"] in ACTIVE:
        result = _stale(db, site, state, enrolled, doc)
        if result:
            _cancel(db, site, actor, doc, *result)
            return Rejected(doc["state"], 409)


def view(doc):
    keys = (
        "id",
        "flow",
        "version",
        "state",
        "state_reason",
        "proposal",
        "approver",
        "reason",
        "verified",
        "rolled_back",
    )
    return dict(plan_hash=doc["hash"], **{k: doc.get(k) for k in keys})


def submit(db, site, state, enrolled, actor, viewer, cmd):
    actor.need("request")
    previous = db.execute(
        "SELECT * FROM team_plans WHERE applicant=? AND idem=?", (actor.name, cmd.idem)
    ).fetchone()
    if previous:
        doc = _load(site, previous)
        _can_read(db, state, viewer, doc)
        require(
            doc["proposal"]["parameters"] == _parameters(cmd)
            and doc["proposal"]["issued"] == cmd.issued
            and doc["ticket_ref"] == digest(cmd.ticket),
            "idempotency_conflict",
            409,
        )
        _refresh(db, site, state, enrolled, actor, doc)
        return {**view(doc), "replayed": True}
    now = site.now()
    require(
        cmd.issued <= now < cmd.issued + 90 and now < cmd.issued + cmd.ttl,
        "preview_expired",
        409,
    )
    p = _proposal(db, site, state, actor, viewer, cmd, cmd.issued)
    require(
        secrets.compare_digest(
            cmd.ticket[32:],
            site.mac("preview", [cmd.ticket[:32], actor.session, p])[:32],
        ),
        "preview_changed",
        409,
    )
    ticket_ref = digest(cmd.ticket)
    require(
        not db.execute(
            "SELECT 1 FROM team_plans WHERE ticket_ref=?", (ticket_ref,)
        ).fetchone(),
        "preview_consumed",
        409,
    )
    active = list(_active(db, site, cmd.incident_id))
    if active:
        other = active[0]
        refused = _refresh(db, site, state, enrolled, actor, other)
        if refused and cmd.replaces:
            return refused
        if not refused:
            require(
                other["proposal"]["applicant"] == actor.name
                and cmd.replaces == other["id"],
                "active_request",
                409,
            )
            _cancel(db, site, actor, other, "invalidated", "plan_revised")
    else:
        require(cmd.replaces is None, "stale", 409)
    docs, runtime = audit.workflow(db, site, now)
    flow = runtime.start_flow("collaboration", "offline_label")
    request_id = secrets.token_hex(16)
    doc = dict(
        id=request_id,
        idem=cmd.idem,
        ticket_ref=ticket_ref,
        hash=digest(p),
        proposal=p,
        state=None,
        version=0,
        flow=flow.flow_id,
        reason=cmd.reason,
        operations={},
    )
    typed = ActionPlan(
        action_plan_id=request_id,
        title="offline_label",
        action_type="simulate_label",
        risk_level=RiskLevel.MEDIUM,
        status=ActionPlanStatus.PROPOSED,
        target={"case": p["target"]},
        parameters={"hash": doc["hash"], "label": cmd.label},
        rollback="restore_previous_label",
        created_from=cmd.incident_id,
        evidence_ids=[p["proof"]["evidence"]],
        created_at=stamp(now),
    )
    docs.save("plans", request_id, typed)
    runtime.add_artifact(flow, "plan_sha256", doc["hash"])
    runtime.set_flow_status(flow, FlowStatus.WAITING_FOR_APPROVAL)
    return view(_move(db, site, actor, doc, "pending", cmd.reason))


def _observed(db, site, iid, expected):
    """Separate read-back, replaceable by a failing verifier only in offline tests."""
    return _label(db, site, iid) == expected


def _simulate(db, site, actor, doc, reason):
    p = doc["proposal"]
    now = site.now()
    if not p["issued"] <= now < p["expires"]:
        _cancel(db, site, actor, doc, "expired", "deadline")
        return Rejected("expired", 409)
    db.execute("SAVEPOINT before_simulation")
    docs, runtime, flow = _decision(db, site, doc)
    decision = _policy(site, p, True, now)
    docs.save("decisions", doc["id"], decision)
    task = runtime.add_task(flow, "verify_offline_label")
    step = runtime.add_step(flow, task, "compare_and_restore", "local")
    iid = p["proof"]["incident"]
    old = p["previous"]
    new = p["parameters"]["label"]
    params = dict(
        flow=flow.flow_id,
        subject=doc["id"],
        plan=doc["hash"],
        case=site.mac("case", iid),
        policy=p["policy"],
    )
    audit.record(
        db,
        site,
        actor,
        "simulation.started",
        **params,
        reason=reason,
        decision=decision.reason_code,
        before=old,
        after=new,
    )
    if not p["issued"] <= site.now() < p["expires"]:
        db.execute("ROLLBACK TO before_simulation")
        db.execute("RELEASE before_simulation")
        _cancel(db, site, actor, doc, "expired", "deadline")
        return Rejected("expired", 409)
    db.execute("RELEASE before_simulation")
    _mark(db, site, iid, new)
    ok = _observed(db, site, iid, new)
    intact(type(ok) is bool)
    expired = not p["issued"] <= site.now() < p["expires"]
    ok = ok and not expired
    failure = "deadline" if expired else "verification_failed"
    audit.record(
        db,
        site,
        actor,
        "simulation.checked",
        **params,
        verified=ok,
        reason="readback" if ok else failure,
    )
    runtime.tool_call(
        flow,
        step,
        "label_readback",
        {"plan_hash": doc["hash"]},
        {"verified": ok},
        evidence_ids=[p["proof"]["evidence"]],
        status=RunStatus.OK if ok else RunStatus.ERROR,
    )
    doc.update(verified=ok, rolled_back=False)
    if not ok:
        _mark(db, site, iid, old)
        intact(_label(db, site, iid) == old)
        doc.update(rolled_back=True)
        audit.record(
            db,
            site,
            actor,
            "simulation.restored",
            **params,
            before=new,
            after=old,
            verified=True,
            reason=failure,
        )
        runtime.set_flow_status(flow, FlowStatus.FAILED)
        return view(_move(db, site, actor, doc, "rolled_back", failure))
    intact(_label(db, site, iid) == new)
    runtime.set_flow_status(flow, FlowStatus.COMPLETED)
    return view(_move(db, site, actor, doc, "verified", "readback"))


def _allowed(actor, doc, action, reason):
    applicant = doc["proposal"]["applicant"]
    if action in ("approve", "reject"):
        require(actor.name != applicant, "self_approval", 403)
        actor.need("vote")
        allowed = (
            {"checked"}
            if action == "approve"
            else {"insufficient", "conditions_changed"}
        )
    elif action == "revoke":
        if actor.name == applicant:
            actor.need("withdraw")
        else:
            actor.need("revoke")
            require(actor.name == doc.get("approver"))
        allowed = {"withdrawn", "conditions_changed"}
    else:
        actor.need("simulate")
        require(actor.name == applicant)
        allowed = {"manual_test"}
    require(reason in allowed, "invalid_reason", 422)


def decide(db, site, state, enrolled, actor, viewer, cmd):
    actor.need("decisions")
    doc = _get(db, site, cmd.id)
    _can_read(db, state, viewer, doc)
    _allowed(actor, doc, cmd.action, cmd.reason)
    require(doc["hash"] == cmd.plan_hash, "stale", 409)
    refused = _refresh(db, site, state, enrolled, actor, doc)
    if refused:
        return refused
    operation = site.mac("operation", [actor.name, cmd.idem])
    claim = digest(cmd.model_dump(exclude={"passphrase"}))
    if operation in doc["operations"]:
        require(doc["operations"][operation] == claim, "idempotency_conflict", 409)
        require(cmd.action != "simulate", "already_executed", 409)
        return {**view(doc), "replayed": True}
    require(
        doc["state"] in ACTIVE and doc["version"] == cmd.version,
        doc["state"] if doc["state"] not in ACTIVE else "stale",
        409,
    )
    doc["operations"][operation] = claim
    doc["reason"] = cmd.reason
    if cmd.action == "revoke":
        return view(_cancel(db, site, actor, doc, "revoked", cmd.reason))
    if cmd.action == "simulate":
        require(doc["state"] == "approved", "approval_required", 409)
        return _simulate(db, site, actor, doc, cmd.reason)
    require(doc["state"] == "pending", "stale", 409)
    p = doc["proposal"]
    now = site.now()
    if now >= p["expires"]:
        _cancel(db, site, actor, doc, "expired", "deadline")
        return Rejected("expired", 409)
    docs, runtime, flow = _decision(db, site, doc)
    allowed = cmd.action == "approve"
    _policy(site, p, allowed, now)
    new = "approved" if allowed else "rejected"
    approval = Approval(
        approval_id=secrets.token_hex(16),
        subject_ref=cmd.id,
        decision=new,
        approver=actor.name,
        plan_hash=doc["hash"],
        policy_hash=p["policy"],
        decided_at=stamp(now),
    )
    docs.save("approvals", doc["id"], approval)
    doc.update(
        approver=actor.name,
        approver_binding=actor.binding,
        approval_id=approval.approval_id,
    )
    runtime.set_flow_status(
        flow, FlowStatus.RUNNING if allowed else FlowStatus.CANCELLED
    )
    return view(_move(db, site, actor, doc, new, cmd.reason))


def read(db, site, state, enrolled, actor, viewer, cmd):
    actor.need("decisions")
    doc = _get(db, site, cmd.id)
    _can_read(db, state, viewer, doc)
    _refresh(db, site, state, enrolled, actor, doc)
    return view(doc)


def listing(db, site, state, enrolled, actor, viewer, cmd):
    """Bound each page; SQL excludes unrelated scopes before pagination."""
    import json

    actor.need("decisions")
    items = []
    after = None
    binding = digest(["decisions", viewer.binding, site.policy_version])
    before = 2**63 - 1
    expires = None
    if cmd.after:
        group, last_id, expires = state.soc_navigation.open(cmd.after, binding)
        require(group == "decisions", "expired", 409)
        last = db.execute(
            "SELECT rowid,* FROM team_plans WHERE id=?", (last_id,)
        ).fetchone()
        require(last, "expired", 409)
        _can_read(db, state, viewer, _load(site, last))
        before = last["rowid"]
    rows = db.execute(
        """SELECT rowid,* FROM team_plans AS p WHERE rowid<?
        AND NOT EXISTS (SELECT 1 FROM json_each(p.body,'$.proposal.proof.sources') s
                        WHERE s.value NOT IN (SELECT value FROM json_each(?)))
        ORDER BY rowid DESC LIMIT 26""",
        (before, json.dumps(sorted(viewer.sources))),
    ).fetchall()
    for row in rows[:25]:
        doc = _load(site, row)
        try:
            _can_read(db, state, viewer, doc)
        except Rejected:
            continue
        _refresh(db, site, state, enrolled, actor, doc)
        items.append(view(doc))
    if len(rows) > 25:
        after = state.soc_navigation.issue(
            binding, "decisions", rows[24]["id"], expires
        )
    return dict(items=items, after=after)


def trace(db, site, state, enrolled, actor, viewer, cmd):
    """Case-scoped reconstructions are extracts, never advertised as full chains."""
    actor.need("audit")
    doc = read(db, site, state, enrolled, actor, viewer, cmd)
    proof = doc["proposal"]["proof"]
    case = site.mac("case", proof["incident"])
    events = audit.flow_records(db, site, doc["flow"], case, proof)
    intact(
        any(
            e["event_type"] == "plan." + doc["state"]
            and e["subject_ref"] == doc["id"]
            and e["payload"]["plan"] == doc["plan_hash"]
            for e in events
        )
    )
    return dict(plan=doc, events=events, complete_chain=False)
