"""Durable two-party state machine, competing requests, replay and atomic rollback."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import sqlite3
import threading

import pytest

from app.team import plans
from app.team.api import create_team_app
from app.team.base import transaction
from app.team.migration import cutback
from app.investigation.access import Rejected
from team_support import (
    ROOT,
    account,
    decision,
    detail,
    proposal,
    read,
    request,
    review,
    send,
    session,
    team as team,
    vote,
)


@pytest.fixture
def pair(team):
    c = session(team, "analyst")
    checker = session(team, "checker")
    review(c, team.east)
    return c, checker


def race(left, right, path, first, second):
    ready = threading.Barrier(2)

    def submit(c, body):
        ready.wait(15)
        return c.post(ROOT + path, json={**body, "passphrase": c.passphrase})

    with ThreadPoolExecutor(max_workers=2) as workers:
        a = workers.submit(submit, left, first)
        b = workers.submit(submit, right, second)
        return a.result(timeout=25), b.result(timeout=25)


def test_independent_preview_proof_plan_version_and_change_requires_reapproval(
    team, pair
):
    analyst, checker = pair
    body = proposal(analyst, team.east)
    send(
        analyst, "plans/submit", {**body, "label": "priority"}, status=409, confirm=True
    )
    send(analyst, "plans/submit", {**body, "ttl": 301}, status=409, confirm=True)
    send(session(team, "analyst"), "plans/submit", body, status=409, confirm=True)
    original = send(analyst, "plans/submit", body, confirm=True)
    send(
        analyst, "plans/submit", {**body, "label": "priority"}, status=409, confirm=True
    )
    action = decision(original, "approve")
    send(
        checker,
        "plans/decide",
        {**action, "plan_hash": "9" * 64},
        status=409,
        confirm=True,
    )
    send(checker, "plans/decide", {**action, "version": 30}, status=409, confirm=True)
    send(
        checker,
        "plans/decide",
        {**action, "reason": "withdrawn"},
        status=422,
        confirm=True,
    )
    approval = vote(checker, original)
    replacement = request(analyst, team.east, label="priority", replaces=original["id"])
    assert read(checker, original)["state"] == "invalidated"
    assert (
        replacement["state"] == "pending"
        and approval["plan_hash"] != replacement["plan_hash"]
    )
    assert vote(analyst, approval, "simulate", status=409)["code"] == "invalidated"
    vote(analyst, replacement, "simulate", status=409)
    assert vote(analyst, vote(checker, replacement), "simulate")["state"] == "verified"
    with pytest.raises(Rejected, match="reconcile_required"):
        cutback(team.site, team.old.config, jobs=team.old.jobs)


def test_timeout_retry_after_commit_cross_session_and_restart(team, pair):
    analyst, checker = pair
    body = proposal(analyst, team.east)
    # Treat a committed response as lost. A new session cannot create a second row.
    submitted = send(analyst, "plans/submit", body, confirm=True)
    app = create_team_app(team.site, enabled=True)
    fresh = session(team, "analyst", app=app)
    team.tick.value += 100
    assert send(fresh, "plans/submit", body, confirm=True) == {
        **submitted,
        "replayed": True,
    }
    cmd = decision(submitted, "approve")
    response = send(checker, "plans/decide", cmd, confirm=True)
    restarted = session(team, "checker", app=create_team_app(team.site, enabled=True))
    assert send(restarted, "plans/decide", cmd, confirm=True) == {
        **response,
        "replayed": True,
    }
    attempt = decision(response, "simulate")
    assert send(fresh, "plans/decide", attempt, confirm=True)["state"] == "verified"
    assert (
        send(analyst, "plans/decide", attempt, confirm=True, status=409)["code"]
        == "already_executed"
    )
    assert read(restarted, response)["state"] == "verified"
    with transaction(team.site) as db:
        for table in ("team_plans", "team_simulation"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 1
        for kind in ("approvals", "decisions", "tool_calls"):
            assert (
                db.execute(
                    "SELECT count(*) FROM team_work WHERE collection=?", (kind,)
                ).fetchone()[0]
                == 1
            )


@pytest.mark.parametrize("challenge", ["requests", "decision", "execute"])
def test_concurrency_only_one_winner(team, pair, challenge):
    a, b = pair
    if challenge == "requests":
        params = proposal(a, team.east)
        responses = race(a, a, "plans/submit", params, params)
        assert all(r.status_code == 200 for r in responses)
        assert {r.json().get("replayed", False) for r in responses} == {True, False}
        assert len({r.json()["id"] for r in responses}) == 1
    else:
        item = request(a, team.east)
        if challenge == "decision":
            responses = race(
                b,
                session(team, "second"),
                "plans/decide",
                decision(item, "approve"),
                decision(item, "reject"),
            )
            assert read(a, item)["state"] in ("approved", "rejected")
        else:
            approval = vote(b, item)
            responses = race(
                a,
                session(team, "analyst"),
                "plans/decide",
                decision(approval, "simulate"),
                decision(approval, "simulate"),
            )
            assert read(a, item)["state"] == "verified"
        assert sorted(r.status_code for r in responses) == [200, 409]
    with transaction(team.site) as db:
        assert db.execute("SELECT count(*) FROM team_plans").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM team_simulation").fetchone()[0] == int(
            challenge == "execute"
        )


@pytest.mark.parametrize(
    "terminal", ["rejected", "withdrawn", "revoked", "expired", "decision_expired"]
)
def test_terminal_states_are_durable_and_never_execute(team, pair, terminal):
    a, b = pair
    doc = request(a, team.east, ttl=60)
    if terminal == "rejected":
        result = vote(b, doc, "reject")
    elif terminal == "withdrawn":
        result = vote(a, doc, "revoke")
    elif terminal == "revoked":
        approved = vote(b, doc)
        vote(session(team, "second"), approved, "revoke", status=403)
        result = vote(b, approved, "revoke")
    else:
        approved = vote(b, doc) if terminal == "decision_expired" else None
        team.tick.value += 60
        if approved:
            vote(a, approved, "simulate", status=409)
        else:
            vote(b, doc, status=409)
        result = read(a, doc)
    expected = {"withdrawn": "revoked", "decision_expired": "expired"}.get(
        terminal, terminal
    )
    assert result["state"] == expected
    assert (
        read(
            session(team, "analyst", app=create_team_app(team.site, enabled=True)), doc
        )["state"]
        == expected
    )
    vote(a, doc, "simulate", status=409)
    vote(b, doc, status=409)


def test_review_required_and_expired_confirmation(team):
    analyst = session(team, "analyst")
    current = detail(analyst, team.east)["case"]["version"]
    send(
        analyst,
        "plans/preview",
        dict(
            incident_id=team.east,
            version=current,
            ttl=90,
            reason="verify_coverage",
            label="watch",
        ),
        status=409,
    )
    # Retained pilot acknowledgment alone is never collaboration proof.
    other = session(team, "other")
    west = detail(other, team.west)["case"]["version"]
    send(
        other,
        "plans/preview",
        dict(
            incident_id=team.west,
            version=west,
            ttl=90,
            reason="verify_coverage",
            label="watch",
        ),
        status=409,
    )
    review(analyst, team.east)
    data = proposal(analyst, team.east)
    team.tick.value += 90
    assert (
        send(analyst, "plans/submit", data, status=409, confirm=True)["code"]
        == "preview_expired"
    )
    review(analyst, team.east, version=current, status=409)
    assert not send(analyst, "plans/list")["items"]


@pytest.mark.parametrize(
    "changed",
    [
        "review",
        "role",
        "disable",
        "policy",
        "settings",
        "evidence",
        "ai",
        "simulated_state",
    ],
)
def test_post_vote_changes_invalidate_authorization(team, pair, changed):
    a, b = pair
    item = vote(b, request(a, team.east))
    if changed == "review":
        review(a, team.east, state="pending")
    elif changed in ("role", "disable"):
        account(
            session(team, "manager"),
            "checker",
            **({"role": "analyst"} if changed == "role" else {"enabled": False}),
        )
    elif changed == "policy":
        old = team.site
        team.site = replace(old, policy_version=2)
        app = create_team_app(team.site, enabled=True)
        assert a.get(ROOT + "me").status_code == 503
        with pytest.raises(Rejected, match="policy_changed"):
            create_team_app(old, enabled=True)
        a = session(team, "analyst", app=app)
    elif changed == "settings":
        send(
            session(team, "manager"),
            "settings",
            dict(history=False, version=1),
            confirm=True,
        )
    else:
        with transaction(team.site, write=True) as db:
            if changed == "evidence":
                db.execute(
                    """UPDATE incident_evidence SET snapshot_json=json_set(snapshot_json,'$.record_hash','later')
                              WHERE incident_id=?""",
                    (team.east,),
                )
            elif changed == "ai":
                db.execute("DROP TRIGGER freeze_ai_jobs_UPDATE")
                db.execute("UPDATE ai_jobs SET result_json=NULL")
            else:
                plans._mark(db, team.site, team.east, "priority")
    assert vote(a, item, "simulate", status=409)["code"] == "invalidated"
    assert read(a, item)["state"] == "invalidated"
    with transaction(team.site) as db:
        assert (
            db.execute(
                "SELECT count(*) FROM team_work WHERE collection='decisions'"
            ).fetchone()[0]
            == 0
        )


def test_approval_missing_evidence_or_result_is_refused(team, pair):
    a, b = pair
    first = request(a, team.east)
    with transaction(team.site, write=True) as db:
        db.execute("DELETE FROM incident_evidence WHERE incident_id=?", (team.east,))
    assert vote(b, first, status=409)["code"] == "invalidated"


def test_failed_readback_restores_exact_previous_state_and_records_verification(
    team, pair, monkeypatch
):
    a, b = pair
    assert vote(a, vote(b, request(a, team.east)), "simulate")["state"] == "verified"
    item = vote(b, request(a, team.east, label="priority"))

    def fail(db, site, iid, expected):
        assert plans._label(db, site, iid) == expected == "priority"
        return False

    monkeypatch.setattr(plans, "_observed", fail)
    result = vote(a, item, "simulate")
    assert result["rolled_back"] and not result["verified"]
    assert result["state"] == "rolled_back"
    vote(a, item, "simulate", status=409)
    with transaction(team.site) as db:
        assert plans._label(db, team.site, team.east) == "watch"
    trace = send(session(team, "auditor"), "audit/trace", {"id": item["id"]})
    restored = next(
        row for row in trace["events"] if row["event_type"] == "simulation.restored"
    )
    assert restored["payload"]["verified"] and restored["payload"]["after"] == "watch"


def test_busy_store_and_resume_same_key_no_action_on_error(team, pair):
    a, b = pair
    doc = vote(b, request(a, team.east))
    cmd = decision(doc, "simulate")
    hold = sqlite3.connect(team.site.path)
    try:
        hold.execute("BEGIN IMMEDIATE")
        send(a, "plans/decide", cmd, confirm=True, status=503)
    finally:
        hold.close()
    assert read(a, doc)["state"] == "approved"
    assert send(a, "plans/decide", cmd, confirm=True)["state"] == "verified"


def test_one_preview_can_only_create_one_request_even_after_withdrawal(team, pair):
    actor, _ = pair
    params = proposal(actor, team.east)
    first = send(actor, "plans/submit", params, confirm=True)
    vote(actor, first, "revoke")
    distinct = {**params, "idem": "f" * 32}
    assert (
        send(actor, "plans/submit", distinct, confirm=True, status=409)["code"]
        == "preview_consumed"
    )
    assert send(actor, "plans/submit", params, confirm=True)["state"] == "revoked"
    assert request(actor, team.east)["state"] == "pending"


@pytest.mark.parametrize("point", ["before_mark", "during_readback"])
def test_expiry_during_simulation_keeps_original_state(team, pair, monkeypatch, point):
    a, b = pair
    approved = vote(b, request(a, team.east, ttl=60))
    deadline = approved["proposal"]["expires"]
    if point == "before_mark":
        original = plans.audit.record

        def wrapped(db, site, actor, event, **details):
            seq = original(db, site, actor, event, **details)
            if event == "simulation.started":
                team.tick.value = deadline
            return seq

        monkeypatch.setattr(plans.audit, "record", wrapped)
        assert vote(a, approved, "simulate", status=409)["code"] == "expired"
        assert read(a, approved)["state"] == "expired"
    else:

        def late(*args):
            team.tick.value = deadline
            return True

        monkeypatch.setattr(plans, "_observed", late)
        assert vote(a, approved, "simulate")["state"] == "rolled_back"
        assert read(a, approved)["state_reason"] == "deadline"
    with transaction(team.site) as db:
        assert not db.execute("SELECT 1 FROM team_simulation").fetchone()


def test_approval_queue_pagination_is_bound_to_session_and_ignores_newer_rows(
    team, pair
):
    applicant, checker = pair
    expected = []
    for _ in range(27):
        item = request(applicant, team.east)
        expected.append(item["id"])
        vote(applicant, item, "revoke")
    first = send(checker, "plans/list")
    assert len(first["items"]) == 25 and first["after"]
    cursor = {"after": first["after"]}
    send(applicant, "plans/list", cursor, status=409)
    send(session(team, "checker"), "plans/list", cursor, status=409)
    send(checker, "plans/list", {"after": first["after"] + "a"}, status=409)
    newest = request(applicant, team.east)
    second = send(checker, "plans/list", cursor)
    assert not second["after"] and len(second["items"]) == 2
    assert [r["id"] for r in first["items"] + second["items"]] == list(
        reversed(expected)
    )
    assert send(checker, "plans/list")["items"][0]["id"] == newest["id"]
    assert send(session(team, "other"), "plans/list") == dict(items=[], after=None)
    team.app.state.soc_navigation.clock = lambda: 2**40
    send(checker, "plans/list", cursor, status=409)
