"""Deadline relief uses only today's already visible appointments."""

from copy import deepcopy
from dataclasses import replace
from itertools import permutations, product

import pytest

from app.investigation.review_calendar import Booking, Job, flexible
from app.team.day_exchange import preview
from scripts.r2_fixture import shift_policy, shift_team
from team_support import account, session
from test_r2_shifts import action
from test_r3_planning import compute, enable, estimate, item

NOW = 12 * 3600


def tasks(offsets, now=NOW):
    return [
        item(i, 20 - i, None if due is None else now + due)
        for i, due in enumerate(offsets)
    ]


def bookings(offsets, now=NOW):
    return flexible(
        [
            Job(row["incident_id"], now - row["wait_seconds"], row["due"])
            for row in tasks(offsets, now)
        ],
        reviewers=1,
        as_of=now,
    )


def audit_every_order(due):
    """Evaluate each placement by original item, independent of server ranking."""
    n = len(due)
    options = []
    for positions in permutations(range(n)):
        ahead = []
        later = []
        eligible = True
        saved = 0
        margins = [6 * 3600 - 900 * (n - 1)]
        for old, position in enumerate(positions):
            d = due[old]
            before = d is not None and 900 * (old + 1) < d
            after = d is not None and 900 * (position + 1) < d
            if position != old:
                if position < old:
                    ahead.append(old)
                    eligible &= not before and after
                else:
                    later.append(old)
                    eligible &= before and after and position - old == 1
            if after:
                margins.append(d - 900 * (position + 1) - 1)
                saved += int(not before)
        if eligible and saved and min(margins) > 0:
            order = [positions.index(i) + 1 for i in range(n)]
            assert saved == len(ahead)
            options.append((-saved, len(later), -min(margins), order))
    return min(options) if options else None


def test_all_four_place_assignments_agree_with_independent_feasible_set():
    coverage = 0
    for deadlines in product(
        (None, 0, 900, 901, 901 + 1, 1800, 2701, 3600, 7200), repeat=4
    ):
        ordered = bookings(deadlines)
        expected = audit_every_order(deadlines)
        result = preview(ordered, NOW)
        if not expected:
            assert result is None
            continue
        coverage += 1
        improved, delayed, extra, order = expected
        assert result == dict(
            order=order,
            saved=-improved,
            delayed=delayed,
            start_by=NOW - extra,
            usable_seconds=-extra,
        )
        assert preview(ordered, NOW + result["usable_seconds"]) != result
    assert coverage > 50


@pytest.mark.parametrize(
    ("offsets", "order", "gain", "delay", "spare"),
    [
        ([7200, 1400, 7200, 3200], [2, 1, 4, 3], 2, 2, 499),
        ([3500, 3600, 4500, 1400], [4, 1, 2, 3], 1, 3, 499),
        ([None, 4000, 2400, 600], [1, 3, 2, 4], 1, 1, 599),
        ([1802, 1400], [2, 1], 1, 1, 1),
        ([36000, 1800], [2, 1], 1, 1, 899),
    ],
)
def test_suggestions_leave_all_references_waits_and_deadlines_untouched(
    offsets, order, gain, delay, spare
):
    original = tasks(offsets)
    before = deepcopy(original)
    data = compute(original, NOW)
    p = data["projection"]
    assert p["today_option"] == dict(
        order=order,
        saved=gain,
        delayed=delay,
        start_by=NOW + spare,
        usable_seconds=spare,
    )
    assert p["categories"]["at_risk"] >= gain
    assert original == before
    assert [r["incident_id"] for r in data["items"]] == [
        r["incident_id"] for r in before
    ]
    assert [r["estimate"]["rank"] for r in data["items"]] == list(
        range(1, len(before) + 1)
    )


@pytest.mark.parametrize(
    ("offsets", "now", "capacity", "limit"),
    [
        ([None, 1200], NOW, 4, 20),
        ([1200, None], NOW, 4, 20),
        ([0, 1200], NOW, 4, 20),
        ([1800, 1200], NOW, 4, 20),
        ([1801, 1200], NOW, 4, 20),
        ([9999, 901], NOW, 4, 20),
        ([9999, 1200], NOW, 4, 1),
        ([9999, 1200], NOW, 0, 20),
        ([9999, 1200], NOW, 1, 20),
        ([9999, 1200], 18 * 3600, 4, 20),
        ([9999, 1200], 18 * 3600 - 900, 4, 20),
        ([9999, 1200], 18 * 3600 - 899, 4, 20),
        ([9999, 9999, 9999, 9999, 1200], NOW, 4, 20),
        ([1200, 1200, 1200, 1200], NOW, 4, 20),
    ],
)
def test_unknown_expired_other_days_short_pages_and_no_safe_slack(
    offsets, now, capacity, limit
):
    result = compute(tasks(offsets, now), now, capacity, limit=limit)
    assert result["projection"]["today_option"] is None


def test_evening_and_preopening_use_the_actual_opening_and_closing_bounds():
    last = 18 * 3600 - 901
    proposal = preview(bookings([7200, 1200], last), last)
    assert proposal["usable_seconds"] == 1 and proposal["start_by"] == last + 1
    early = 4 * 3600
    plan = preview(bookings([14400, 8400], early), early)
    assert plan["start_by"] == 6 * 3600 + 299
    assert plan["usable_seconds"] == 2 * 3600 + 299


def test_never_compare_another_reviewer_day_or_unrelated_slots():
    a, b = bookings([3600, 1300])
    assert preview([a, b], NOW)
    for rows in (
        [a],
        [],
        [a, b, b, b, b],
        [a, replace(b, start=b.start + 1)],
        [replace(a, reviewer=2), b],
        [a, Booking(b.job, b.start + 86400, 1)],
    ):
        assert not preview(rows, NOW)
    assert not preview([a, b], NOW + 86400)


def exchange_team(root, *, guided=False, duration=1200):
    t = enable(
        shift_team(
            root, policy=shift_policy(case_seconds=7200, handoff_seconds=duration)
        ),
        guided=guided,
    )
    t.tick.value += 10
    with session(t, "bob") as bob:
        action(bob, t.east, "claim")
        action(bob, t.east, "offer", target="alice")
    return t


def test_scope_only_known_eligible_and_time_limited(tmp_path):
    t = exchange_team(tmp_path)
    with session(t, "alice") as a, session(t, "bob") as b:
        result = estimate(a, t)
        option = result["projection"]["today_option"]
        assert option["order"] == [2, 1] and option["usable_seconds"] == 299
        assert result["items"][1]["actions"] == ["accept", "decline"]
        assert result["items"][0]["incident_id"] == t.west
        assert estimate(b, t)["projection"]["today_option"] is None
        assert (
            estimate(a, t, filters={"tab": "incoming"})["projection"]["today_option"]
            is None
        )
        assert estimate(a, t, limit=1)["projection"]["today_option"] is None
        t.tick.value += 298
        remaining = estimate(a, t, cursor=result["here"])["projection"]["today_option"]
        assert remaining["usable_seconds"] == 1
        t.tick.value += 1
        assert (
            estimate(a, t, cursor=result["here"])["projection"]["today_option"] is None
        )
        assert estimate(a, t)["projection"]["today_option"] is None


def test_scope_reduction_revokes_old_option_and_hides_every_unrelated_rank(tmp_path):
    t = exchange_team(tmp_path)
    with session(t, "alice") as a:
        old = estimate(a, t)
        assert old["projection"]["today_option"]
        with session(t, "manager") as boss:
            account(boss, "alice", sources=["ssh/east"])
        estimate(a, t, cursor=old["here"], status=401)
    with session(t, "alice") as a:
        restricted = estimate(a, t)
        assert [row["incident_id"] for row in restricted["items"]] == [t.east]
        assert restricted["projection"]["today_option"] is None
        estimate(a, t, cursor=old["here"], status=409)
