"""A real two-person API round trip, including proof and independent audit verification."""

from app.team import audit
from app.team.base import transaction
from team_support import (
    ROOT,
    detail,
    read,
    request,
    review,
    send,
    session,
    team as team,
    vote,
)


def test_independent_request_vote_simulation_and_reconstruction(team):
    analyst = session(team, "analyst")
    checker = session(team, "checker")
    auditor = session(team, "auditor")
    work = detail(analyst, team.east)
    assert len(work["events"]) == 4 and work["ai"]["history"] == "archived"
    assert work["ai"]["jobs"][0]["id"] == team.old.job
    assert work["ai"]["jobs"][0]["validated"]["verdict"] == "abstain"
    assert work["ai"]["jobs"][0]["action_authorized"] is False
    approved_revision = review(analyst, team.east)
    plan = request(analyst, team.east)
    assert plan["state"] == "pending"
    proof = plan["proposal"]["proof"]
    assert (
        proof["review"] == approved_revision["review"]
        and proof["job"]["job"] == team.old.job
    )
    assert proof["version"] == approved_revision["version"]
    assert vote(analyst, plan, status=403)["code"] == "self_approval"
    assert vote(analyst, plan, "simulate", status=409)["code"] == "approval_required"
    approval = vote(checker, plan)
    assert approval["state"] == "approved"
    with transaction(team.site) as db:
        assert db.execute("SELECT count(*) FROM team_simulation").fetchone()[0] == 0
    outcome = vote(analyst, approval, "simulate")
    assert (
        outcome["state"] == "verified"
        and outcome["verified"]
        and not outcome["rolled_back"]
    )
    assert read(auditor, plan) == outcome
    vote(analyst, approval, "simulate", status=409)
    trace = send(auditor, "audit/trace", dict(id=plan["id"]))
    assert not trace["complete_chain"] and trace["plan"] == outcome
    events = trace["events"]
    selection = [
        (r["event_type"], r["actor"]) for r in events if r["actor"] != "system"
    ]
    assert selection == [
        ("case.reviewed", "analyst"),
        ("plan.pending", "analyst"),
        ("plan.approved", "checker"),
        ("simulation.started", "analyst"),
        ("simulation.checked", "analyst"),
        ("plan.verified", "analyst"),
    ]
    chain = send(auditor, "audit/export", confirm=True)["events"]
    anchor = auditor.get(ROOT + "audit/anchor").json()
    assert audit.verify(chain, anchor)
    for value in (
        team.east,
        team.old.job,
        "192.0.2.",
        analyst.passphrase,
        "synthetic-private-review",
        "legacy-private-reason",
        "legacy-private-annotation",
        "token_hash",
        "passphrase",
        "password",
        "alias_secret",
    ):
        assert value not in str(chain)
    with transaction(team.site) as db:
        assert db.execute("SELECT label FROM team_simulation").fetchone()[0] == "watch"
        assert db.execute("SELECT count(*) FROM ai_calls").fetchone()[0] == 2
