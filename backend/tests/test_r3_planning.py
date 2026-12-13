"""Scoped, reversible personal time estimates do not become assignments."""

from collections import Counter
from copy import deepcopy
import json
import random

import pytest
from pydantic import ValidationError

from app.investigation.access import Navigation, Rejected
from app.team import audit, shift_planning as planning, shift_state
from app.team.api import create_team_app
from app.team.base import transaction
from r2_reading_support import prepare, stream
from scripts.r2_fixture import shift_policy, shift_team
from team_support import ROOT, account, send, session
from test_r2_shifts import action

DAY = 86400


def plan_args(team, capacity=4, **kwargs):
    return dict(day_utc=team.site.now() // DAY, remaining_today=capacity, **kwargs)


def enable(team, *, guided=False):
    team.app = create_team_app(
        team.site, enabled=True, shifts=True, guided_review=guided, review_planning=True
    )
    return team


def estimate(client, team, capacity=4, *, status=200, **params):
    return send(
        client, "shifts/plan", plan_args(team, capacity, **params), status=status
    )


@pytest.fixture
def ready(tmp_path):
    return enable(shift_team(tmp_path, policy=shift_policy(case_seconds=7200)))


def item(i, wait, due, action="claim", status="unclaimed"):
    return dict(
        incident_id=f"test-{i:05}",
        actions=[action] if action else [],
        status=status,
        wait_seconds=wait,
        due=due,
        version=1,
    )


def compute(rows, now, capacity=4, *, nav=None, limit=20, cursor=None):
    cmd = planning.Estimate(
        day_utc=now // DAY, remaining_today=capacity, limit=limit, cursor=cursor
    )
    return planning.project(
        rows,
        {"open": len(rows)},
        "view",
        cmd,
        nav or Navigation(b"k" * 32),
        now,
        guided=False,
    )


def test_every_category_and_inaccessible_work_stays_out_of_capacity():
    now = 7 * 3600
    work = [
        item(1, 901, now),
        item(2, 900, now + 900),
        item(3, 899, now + 2000),
        item(4, 800, now + 10000),
        item(5, 799, None),
        item(6, 0, None, None, "archived"),
        item(7, 60, now, "cancel", "pending"),
        item(8, 100, now + 400, None, "working"),
    ]
    before = deepcopy(work)
    result = compute(work, now)
    assert work == before
    plan = result["projection"]
    assert plan["visible"] == 8 and plan["today"] == 4 and plan["eligible"] == 5
    assert plan["categories"] == dict(
        expired=1, too_late=1, at_risk=1, in_time=1, unknown=1
    )
    assert plan["excluded"] == dict(archived=1, pending=1, not_actionable=1)
    assert plan["newly_in_time"] == 1
    assert plan["first_at_risk"] and plan["first_excluded"]
    assert plan["finish"] == DAY + 21600 + 900
    assert [r["estimate"].get("rank") for r in result["items"]] == [
        1,
        2,
        3,
        4,
        5,
        None,
        None,
        None,
    ]
    assert result["items"][2]["estimate"]["wait_seconds"] == 899 + 1800
    assert result["items"][4]["due"] is None
    assert result["items"][5]["estimate"] == dict(excluded="archived")


@pytest.mark.parametrize(
    "now,remaining,today,first",
    [
        (0, 0, 0, DAY + 21600),
        (0, 1, 1, 21600),
        (0, 4, 4, 21600),
        (21601, 3, 3, 21601),
        (64400, 4, 1, 64400),
        (64800, 2, 1, 64800),
        (64801, 4, 0, DAY + 21600),
        (DAY - 1, 0, 0, DAY + 21600),
    ],
)
def test_service_boundary_and_no_borrowing(now, remaining, today, first):
    rows = [item(n, 0, None) for n in range(12)]
    page = compute(rows, now, remaining)
    positions = [r["estimate"] for r in page["items"]]
    assert positions[0]["start"] == first
    assert page["projection"]["today"] == today
    used = Counter(x["start"] // DAY for x in positions)
    assert used[0] == today and max(used.values()) <= 4
    assert all(
        n["start"] <= n["fixed_start"] and n["finish"] == n["start"] + 900
        for n in positions
    )
    assert all(a["finish"] <= b["start"] for a, b in zip(positions, positions[1:]))


def test_wait_order_unknown_ties_and_20k_snapshot_page_consistency():
    now = 20 * DAY + 40000
    rows = [item(i, i // 40, None if i % 2 else now + 150000) for i in range(20000)]
    random.Random(10).shuffle(rows)
    nav = Navigation(b"z" * 32)
    first = compute(rows, now, 2, nav=nav)
    assert first["projection"]["visible"] == 20000
    assert first["projection"]["categories"]["unknown"] == 10000
    assert first["projection"]["today"] == 2
    assert first["projection"]["offset"] == 0 and first["previous"] is None
    assert first["items"][0]["incident_id"] == "test-19960"
    later = [dict(row, wait_seconds=row["wait_seconds"] + 150) for row in rows]
    second = compute(later, now + 150, 2, nav=nav, cursor=first["next"])
    assert second["projection"]["offset"] == 20
    assert second["as_of"] == now and second["items"][0]["estimate"]["rank"] == 21
    assert second["items"][0]["incident_id"] == "test-19980"
    assert second["projection"]["finish"] == first["projection"]["finish"]
    assert second["previous"] and second["next"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("remaining_today", True),
        ("remaining_today", 1.0),
        ("remaining_today", "2"),
        ("remaining_today", None),
        ("remaining_today", 5),
        ("remaining_today", -1),
        ("day_utc", True),
        ("day_utc", -1),
        ("limit", 21),
        ("limit", 0),
        ("cursor", "!"),
        ("as_of", 1000),
        ("service_seconds", 1),
        ("reviewers", 2),
        ("assign", True),
        ("actor", "other"),
        ("sources", ["west"]),
        ("filters", {"cursor": "a" * 43}),
    ],
)
def test_no_capacity_or_identity_overrides(field, value):
    with pytest.raises(ValidationError):
        planning.Estimate.model_validate(
            {"day_utc": 1, "remaining_today": 4, field: value}
        )


def test_cursor_expires_on_server_time_or_rollback():
    nav = Navigation(b"k" * 32, clock=lambda: 1)
    rows = [item(0, 0, None), item(1, 0, None)]
    now = 31000
    token = compute(rows, now, nav=nav, limit=1)["next"]
    for later in (now - 1, now + 300):
        with pytest.raises(Rejected, match="expired"):
            compute(rows, later, nav=nav, limit=1, cursor=token)


def test_ordinary_shift_desk_has_no_projection_unless_enabled(tmp_path):
    team = shift_team(tmp_path)
    client = session(team, "alice")
    assert "review_planning" not in client.get(ROOT + "me").json()
    estimate(client, team, status=404)
    site = create_team_app(team.site, enabled=True, shifts=True, review_planning=1)
    estimate(session(team, "alice", app=site), team, status=404)
    with pytest.raises(Rejected):
        create_team_app(team.site, enabled=True, review_planning=True)


def test_estimate_requires_role_session_origin_and_csrf(ready):
    for name in ("observer", "auditor", "manager"):
        client = session(ready, name)
        assert "review_planning" not in client.get(ROOT + "me").json()
        assert estimate(client, ready, status=403) == {"code": "forbidden"}
    for name in ("checker", "alice"):
        c = session(ready, name)
        assert c.get(ROOT + "me").json()["review_planning"] is True
        headers = c.headers
        headers["Origin"] = "https://other.example.invalid"
        estimate(c, ready, status=403)
        headers["Origin"] = ready.site.origin
        del headers["X-RiskOps-CSRF"]
        estimate(c, ready, status=403)
        c.cookies.clear()
        estimate(c, ready, status=401)


def test_two_views_one_queue_and_no_writes_or_export_grant(ready):
    t = ready
    alice = session(t, "alice")
    before = send(alice, "shifts/list")

    def records():
        with transaction(t.site) as db:
            return (
                list(shift_state.rows(db, t.site)),
                audit.export(db, t.site),
                db.execute("select count(*) from team_shift_receipts").fetchone()[0],
            )

    saved = records()
    response = alice.post(ROOT + "shifts/plan", json=plan_args(t))
    assert (
        response.status_code == 200 and response.headers["cache-control"] == "no-store"
    )
    result = response.json()
    assert result["projection"]["eligible"] == 2
    assert result["counts"] == before["counts"]
    assert "snapshot" not in result and "groups" not in result
    actual = [{k: v for k, v in r.items() if k != "estimate"} for r in result["items"]]
    assert sorted(actual, key=lambda x: x["incident_id"]) == sorted(
        before["items"], key=lambda x: x["incident_id"]
    )
    assert estimate(alice, t, 0)["projection"]["today"] == 0
    assert send(alice, "shifts/list") == before
    assert records() == saved
    send(
        alice,
        "shifts/action",
        dict(incident_id=t.east, version=1, action="claim"),
        status=422,
    )
    send(
        alice,
        "shifts/export",
        dict(filters={}, snapshot=result["here"]),
        confirm=True,
        status=422,
    )


def test_select_before_scheduling_with_principal_change_and_linked_source(ready):
    t = ready
    a, b, manager = [session(t, x) for x in ("alice", "bob", "manager")]
    action(a, t.east, "claim")
    ref = send(a, "shifts/references", dict(incident_id=t.east))["items"][0]
    assert ref["kind"] == "http"
    action(a, t.east, "attach", reference=ref["reference"])
    initial = estimate(a, t, limit=1)
    token = initial["next"]
    assert initial["projection"]["visible"] == 2 and token
    account(manager, "alice", sources=["ssh/east"])
    estimate(a, t, status=401)
    new = session(t, "alice")
    limited = estimate(new, t)
    assert not limited["items"] and not any(limited["counts"].values())
    assert limited["projection"]["visible"] == limited["projection"]["eligible"] == 0
    assert limited["projection"]["finish"] is None
    assert all(
        v not in json.dumps(limited)
        for v in (t.east, t.west, ref["reference"], "http/")
    )
    assert not estimate(new, t, filters=dict(source="ssh/west"))["items"]
    estimate(new, t, limit=1, cursor=token, status=409)
    send(new, "shifts/read", dict(incident_id=t.east, version=3), status=404)
    assert estimate(b, t)["projection"]["visible"] == 2


def test_cursors_bind_filters_capacity_person_version_and_session(ready):
    t = ready
    a, b = session(t, "alice"), session(t, "bob")
    first = estimate(a, t, limit=1)
    token = first["next"]
    assert token and first["here"]
    for client, args in (
        (b, {}),
        (session(t, "alice"), {}),
        (a, {"filters": {"tab": "all"}}),
        (a, {"filters": {"priority": "unranked"}}),
        (a, {"capacity": 3}),
    ):
        estimate(client, t, limit=1, cursor=token, status=409, **args)
    estimate(a, t, cursor=token, status=409)
    send(a, "shifts/list", dict(cursor=token, limit=1), status=409)
    ordinary = send(a, "shifts/list", dict(limit=1))["next"]
    estimate(a, t, cursor=ordinary, limit=1, status=409)
    t.tick.value += 30
    second = estimate(a, t, limit=1, cursor=token)
    assert second["as_of"] == first["as_of"]
    assert second["items"][0]["estimate"]["start"] == first["as_of"] + 900
    assert second["items"][0]["wait_seconds"] == 30
    assert 0 < second["projection"]["valid_seconds"] <= 270
    current = second["items"][0]
    action(b, current["incident_id"], "claim")
    estimate(a, t, limit=1, cursor=token, status=409)
    send(
        a,
        "shifts/read",
        dict(incident_id=current["incident_id"], version=current["version"]),
        status=409,
    )


def test_owner_waiting_for_handoff_and_offer_due_are_separate(ready):
    t = ready
    a, b, c = [session(t, x) for x in ("alice", "bob", "checker")]
    action(a, t.east, "claim")
    action(a, t.east, "offer", target="bob")
    sender = estimate(a, t, filters={"tab": "mine"})
    assert sender["items"][0]["estimate"] == dict(excluded="pending")
    assert sender["projection"]["eligible"] == 0
    receiver = estimate(b, t, filters={"tab": "incoming"})
    one = receiver["items"][0]
    assert one["actions"] == ["accept", "decline"]
    assert one["due"] == one["handoff_due"] < one["case_due"]
    assert one["estimate"]["category"] == "too_late"
    assert estimate(c, t)["projection"]["eligible"] == 0
    t.tick.value += 90
    estimate(b, t, filters={"tab": "incoming"}, cursor=receiver["here"], status=409)
    action(b, t.east, "accept", version=one["version"], status=409)
    assert estimate(b, t, filters={"tab": "incoming"})["items"][0]["actions"] == [
        "reassign"
    ]


def test_person_only_review_and_no_implicit_deadline(tmp_path):
    t = enable(
        shift_team(
            tmp_path, policy=shift_policy(case_seconds=None, handoff_seconds=None)
        )
    )
    a, b, c = [session(t, x) for x in ("alice", "bob", "checker")]
    action(a, t.east, "claim")
    action(a, t.east, "submit")
    sender = estimate(a, t, filters={"owner": "alice"})
    assert sender["items"][0]["estimate"] == {"excluded": "pending"}
    approval = estimate(c, t)
    row = approval["items"][0]
    assert row["incident_id"] == t.east and row["estimate"]["category"] == "unknown"
    assert row["due"] is row["overdue"] is None
    assert approval["projection"]["eligible"] == 1
    action(a, t.east, "archive", status=403)
    action(c, t.east, "archive")
    history = estimate(b, t, filters={"tab": "all"})
    assert history["projection"]["excluded"]["archived"] == 1
    assert history["items"][-1]["estimate"] == {"excluded": "archived"}
    assert history["items"][-1]["version"] > row["version"]


def test_midnight_clears_instead_of_carrying_a_previous_declaration(ready):
    t = ready
    t.tick.value += DAY - 1 - t.site.now() % DAY
    user = session(t, "bob")
    old = plan_args(t, capacity=2)
    page = estimate(user, t, capacity=2)
    assert page["projection"]["today"] == 0
    assert page["projection"]["valid_seconds"] == 1
    t.tick.value += 1
    send(user, "shifts/plan", old, status=409)
    estimate(user, t, cursor=page["here"], status=409)
    assert estimate(user, t, capacity=2)["projection"]["today"] == 2


def test_guided_plan_preserves_every_version_and_restores_grouping(tmp_path):
    data = stream(tmp_path, 1)
    t = enable(
        prepare(tmp_path / "private", data, guided=True, workflow=False), guided=True
    )
    bob = session(t, "bob")
    grouped = send(bob, "shifts/groups")
    assert len(grouped["groups"]) == 5
    page = estimate(bob, t, limit=3)
    seen = []
    while True:
        assert page["separated"] is True
        assert [g["ids"] for g in page["groups"]] == [
            [i["incident_id"]] for i in page["items"]
        ]
        for i in page["items"]:
            seen.append(
                (i["incident_id"], i["version"], i["evidence"], i["estimate"]["rank"])
            )
        if not page["next"]:
            break
        page = estimate(bob, t, limit=3, cursor=page["next"])
    assert [k[3] for k in seen] == list(range(1, 11))
    assert {k[:3] for k in seen} == {
        (i["incident_id"], i["version"], i["evidence"]) for i in grouped["items"]
    }
    assert send(bob, "shifts/groups")["groups"] == grouped["groups"]
    limited = estimate(session(t, "limited"), t)
    assert limited["projection"]["visible"] == 4
    assert all(row["sources"] == ["ssh/west"] for row in limited["items"])
