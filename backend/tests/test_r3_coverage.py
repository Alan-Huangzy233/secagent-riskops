"""Roster windows, caps and independent small maximum-matching checks."""

from collections import Counter
from itertools import repeat
from random import Random

import pytest

from app.investigation import review_calendar as cal
from app.investigation.review_coverage import DUE, POLICIES, Roster, bounds, simulate

H = 3600
D = 86400
Q = 900


def jobs(times):
    return [cal.Job(f"case-{k:06}", at, at + DUE) for k, at in enumerate(times)]


def check(items, plan, roster):
    ordered = sorted(items, key=lambda x: (x.available, x.key))
    assert len(plan) == len(ordered)
    assert [p.job for p in plan] == ordered
    assert [p.start for p in plan] == sorted(p.start for p in plan)
    last, daily, person, night = {1: 0, 2: 0, 3: 0}, Counter(), Counter(), Counter()
    for r in plan:
        day, sec = divmod(r.start, D)
        who = r.reviewer
        assert r.start >= last[who] and r.wait >= 0 and r.finish == r.start + Q
        assert not r.rescued and r.finish <= D * (day + 1)
        assert who != 2 or day not in roster.absent
        last[who] = r.finish
        daily[day] += 1
        person[day, who] += 1
        assert daily[day] <= (12 if roster.policy == "extra" else 8) - (
            4 if day in roster.absent else 0
        )
        assert person[day, who] <= 4
        if roster.policy == "fixed":
            assert who in (1, 2) and sec in (6 * H, 10 * H, 14 * H, 18 * H)
        elif roster.policy == "split":
            assert who in (1, 2) and (who - 1) * 12 * H <= sec <= who * 12 * H - Q
        elif who in (1, 2):
            assert 6 * H <= sec <= 18 * H
        else:
            assert who == 3 and (sec <= 6 * H - Q or sec >= 18 * H + Q)
            cap = 4 if roster.policy == "extra" else int(roster.policy[-1])
            key = day - (sec < 6 * H)
            night[key] += 1
            assert person[day, 3] <= cap and night[key] <= cap
    limit = bounds(items, roster)
    assert limit["late_at_least"] <= sum(r.late for r in plan)
    assert limit["peak_at_least"] <= cal.peak(plan)


def test_ends_are_inclusive_but_service_cannot_straddle_boundaries():
    roster = Roster("night_4")
    for start, expect, person in [
        (0, 0, 3),
        (6 * H - Q, 6 * H - Q, 3),
        (6 * H - Q + 1, 6 * H, 1),
        (6 * H, 6 * H, 1),
        (18 * H, 18 * H, 1),
        (18 * H + 1, 18 * H + Q, 3),
        (18 * H + Q, 18 * H + Q, 3),
        (D - Q, D - Q, 3),
        (D - Q + 1, D, 3),
        (D, D, 3),
    ]:
        [row] = simulate(jobs([start]), roster)
        assert (row.start, row.reviewer) == (expect, person)
    [row] = simulate(jobs([12 * H - Q + 1]), Roster("split"))
    assert (row.start, row.reviewer) == (12 * H, 2)


@pytest.mark.parametrize("cap", [1, 2, 3, 4])
def test_cross_midnight_shift_and_utc_limits_are_independent(cap):
    roster = Roster("night_" + str(cap))
    # Exhaust the previous evening, which is still the current shift at 00.
    times = [20 * H] * cap + [D + H]
    workload = jobs(times)
    plan = simulate(workload, roster)
    check(workload, plan, roster)
    assert plan[-1].start == D + 6 * H
    # Now exhaust the UTC limit in the early hours. A fresh evening shift
    # on that same date cannot let this worker exceed the UTC limit.
    times = [H] * cap + [20 * H]
    plan = simulate(jobs(times), roster)
    assert plan[-1].start == D
    plan = simulate(jobs([19 * H] * cap + [3 * D + 3]), roster)
    assert plan[-1].start == 3 * D + 3


@pytest.mark.parametrize("absent", [False, True])
def test_shared_day_budget_is_not_the_sum_of_worker_limits(absent):
    items = jobs([0] * 16)
    missing = frozenset({0}) if absent else frozenset()
    for name in POLICIES:
        p = Roster(name, missing)
        forecast = simulate(reversed(items), p)
        check(items, forecast, p)
        expected = (12 if name == "extra" else 8) - 4 * absent
        assert sum(b.start < D for b in forecast) == expected
        assert forecast[expected].start >= D


def test_split_can_hurt_a_daytime_worker_and_is_not_a_substitute():
    items = jobs([12 * H] * 5)
    split = simulate(items, Roster("split"))
    assert split[-1].late and split[-1].start == D
    assert all(not row.late for row in simulate(items, Roster("flex")))
    assert all(not row.late for row in simulate(items, Roster("night_4")))


def test_zero_load_and_singletons():
    for choice in POLICIES:
        plan = Roster(choice)
        assert not simulate([], plan)
        assert not any(bounds([], plan).values())
    group = jobs([22 * H, 22 * H + Q - 1, 22 * H + Q])
    assert bounds(group, Roster("flex")) == dict(
        no_window=2, additional_daily_limit=0, late_at_least=2, peak_at_least=1
    )
    assert not simulate([group[-1]], Roster("flex"))[0].late
    assert bounds(jobs([7 * H] * 13), Roster("flex")) == dict(
        no_window=0, additional_daily_limit=5, late_at_least=5, peak_at_least=13
    )


def test_offline_baselines_match_original_both_people_at_all_ties():
    rng = Random(704103)
    for n in (1, 3, 29, 101, 233):
        entries = jobs(
            [rng.randrange(40 * D) for _ in range(n)] + [0] * 3 + [D + 1] * 9
        )
        assert simulate(entries, Roster("fixed")) == cal.fixed(entries)
        assert simulate(entries, Roster("flex")) == cal.flexible(entries)


@pytest.mark.parametrize("missing", [frozenset(), frozenset({0, 3, 7, 11})])
def test_fifo_stability_no_new_lateness_and_unknown_future(missing):
    rng = Random(941903)
    cases = [
        jobs([rng.randrange(12 * D) for _ in range(n)]) for n in (3, 15, 64, 127, 231)
    ]
    cases.append(
        jobs([0, 6 * H, 6 * H, 18 * H, D - Q, D - 1, D] + [D + 1] * 17 + [10 * D] * 11)
    )
    for items in cases:
        reference = simulate(items, Roster("flex", missing))
        for name in POLICIES:
            roster = Roster(name, missing)
            result = simulate(items, roster)
            check(items, result, roster)
            for i in (0, 1, len(items) // 2, len(items)):
                assert simulate((b.job for b in result[:i]), roster) == result[:i]
            if name.startswith("night_") or name == "extra":
                assert all(
                    r.start <= b.start for r, b in zip(result, reference, strict=True)
                )


def independent_bound(items, roster):
    # Build an ordinary bipartite matching between jobs and abstract daily
    # seats. This intentionally knows nothing about the production greedy pass.
    seats = []
    blocked = 0
    for item in items:
        possible = []
        for day in (item.available // D, item.available // D + 1):
            zero = day * D
            amount = (12 if roster.policy == "extra" else 8) - 4 * (
                day in roster.absent
            )
            possible_hours = []
            if roster.policy == "fixed":
                possible_hours = [(t * H, t * H + Q) for t in (6, 10, 14, 18)]
            elif roster.policy == "split":
                possible_hours = [(0, 12 * H)]
                if day not in roster.absent:
                    possible_hours.append((12 * H, D))
            else:
                possible_hours = [(6 * H, 18 * H + Q)]
                if roster.policy != "flex":
                    possible_hours.extend([(0, 6 * H), (18 * H + Q, D)])
            if any(
                max(item.available, a + zero) + Q <= min(item.due, b + zero)
                for a, b in possible_hours
            ):
                possible.extend((day, n) for n in range(amount))
        seats.append(possible)
        blocked += not possible
    assigned = {}

    def place(i, seen):
        for slot in seats[i]:
            if slot in seen:
                continue
            seen.add(slot)
            if slot not in assigned or place(assigned[slot], seen):
                assigned[slot] = i
                return True
        return False

    matched = sum(place(i, set()) for i in reversed(range(len(items))))
    return len(items) - matched, blocked


@pytest.mark.parametrize("name", POLICIES)
def test_volume_lower_bound_with_independent_matcher(name):
    rng = Random(106553)
    for days in (frozenset(), frozenset({0, 1, 3})):
        roster = Roster(name, days)
        for n in range(1, 32):
            items = jobs(
                [rng.randrange(D * 2) for _ in range(n)] + [D - Q, D - 1, 0, 6 * H]
            )
            limits = bounds(items, roster)
            assert (limits["late_at_least"], limits["no_window"]) == independent_bound(
                items, roster
            )


@pytest.mark.parametrize(
    "value", [None, True, 1, [], "unknown", "night_0", "night_5", "night_4 "]
)
def test_invalid_plan(value):
    with pytest.raises(ValueError, match="policy"):
        Roster(value)


@pytest.mark.parametrize(
    "absent",
    [
        {1},
        [0],
        None,
        frozenset({-1}),
        frozenset({True}),
        frozenset({1.5}),
        frozenset(range(3661)),
    ],
)
def test_invalid_absence(absent):
    with pytest.raises(ValueError, match="absences"):
        Roster("flex", absent)


@pytest.mark.parametrize("operation", [simulate, bounds])
def test_bounded_typed_input(operation):
    worker = jobs([1])[0]
    with pytest.raises(ValueError, match="duplicate_review_id"):
        operation([worker, worker], Roster("fixed"))
    with pytest.raises(ValueError, match="invalid_review_jobs"):
        operation(repeat(worker), Roster("night_4"))
    with pytest.raises(ValueError, match="invalid_roster"):
        operation([], "flex")
    with pytest.raises(ValueError, match="invalid_review_jobs"):
        operation([dict(id="bad")], Roster("split"))


def test_bound_rejects_heterogeneous_deadlines_instead_of_claiming_improvement():
    job = cal.Job("late", 6 * H, None)
    assert simulate([job], Roster("night_4"))[0].late is None
    with pytest.raises(ValueError, match="eight_hour_sla"):
        bounds([job], Roster("night_4"))
