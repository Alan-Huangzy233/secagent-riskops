"""Exact count, delay, per-person and coverage limits for the capacity study."""

from dataclasses import replace
from itertools import combinations_with_replacement
import random

import pytest

from app.investigation import review_calendar as cal
from app.investigation import review_coverage as original
from scripts import r3_capacity_model as model

HALF = 43_200
DAY = 86_400
END = 30 * DAY


def by_worker(arrivals, am, pm):
    """Choose the longest idle eligible individual independently at each offer."""
    remaining = {}
    result = []
    for time in arrivals:
        part = time // HALF
        while True:
            offset = am if part % 2 else 0
            staff = pm if part % 2 else am
            choices = []
            for seat in range(offset + 1, offset + staff + 1):
                free, left, used_at = remaining.get((part, seat), (part * HALF, 4, -1))
                if left and max(time, free) + 900 <= (part + 1) * HALF:
                    choices.append((free, used_at, seat, left))
            if choices:
                free, _, seat, left = min(choices)
                start = max(free, time)
                remaining[part, seat] = (start + 900, left - 1, len(result))
                result.append((start, seat))
                break
            part += 1
    return result


@pytest.mark.parametrize("m,p", model.ROSTERS.values())
def test_feasible_windows_match_individual_credits_and_do_not_see_future(m, p):
    rng = random.Random(954 + 10 * m + p)
    for times in [
        [0] * 280,
        [END - 900] * 17 + [END - 1] * 34,
        sorted(rng.randrange(5 * DAY) for _ in range(120)),
        [0, HALF - 901, HALF - 900, HALF - 899, HALF, DAY - 1, DAY, 29 * DAY],
        [HALF * n + i for n in (0, 1, 3, 8, 9) for i in (0, 0, 30, 901, 901, 901)],
    ]:
        schedule = model.relay(times, m, p)
        assert list(zip(schedule.starts, schedule.workers, strict=True)) == by_worker(
            times, m, p
        )
        for cut in (1, 3, len(times) // 2):
            prefix = model.relay(times[:cut], m, p)
            assert prefix.starts == schedule.starts[:cut]
            assert prefix.workers == schedule.workers[:cut]


def test_all_short_equal_time_and_just_too_late_starts_match_previous_split():
    for times in combinations_with_replacement(
        (0, 1, HALF - 900, HALF - 899, HALF, DAY - 1, DAY), 6
    ):
        offers = [cal.Job(str(i), t, t + 28800) for i, t in enumerate(times)]
        booked = original.simulate(offers, original.Roster("split"))
        result = model.relay(times, 1, 1)
        assert list(result.starts) == [v.start for v in booked]
        assert list(result.workers) == [v.reviewer for v in booked]


@pytest.mark.parametrize(
    "m,p", [(0, 1), (1.0, 2), (5, 2), (4, True), (1, None), (-2, 2)]
)
def test_all_staff_counts_are_bounded_integers(m, p):
    with pytest.raises(ValueError, match="staffing"):
        model.relay([0], m, p)


@pytest.mark.parametrize(
    "bad",
    [[False], [1.0], [0, -1], [2, 1], [32 * DAY], [], {}, [0] * 20001],
    ids=["bool", "float", "negative", "unordered", "late", "empty", "map", "large"],
)
def test_invalid_work_is_rejected(bad):
    with pytest.raises(ValueError, match="arrivals"):
        model.schedules(bad)


def test_maximum_queue_is_fully_served_without_borrowing_another_person():
    row = model.relay([0] * 20000, 1, 1)
    assert row.starts[-1] == (2500 * DAY - HALF) + 2700
    days = model._account(row, "1+1")
    assert len(days) == 2500
    assert days[0] == [20000, [4, 4], 19992] and days[-1] == [0, [4, 4], 0]


def test_budget_exhausts_even_when_others_can_work_in_next_shift():
    plan = model.schedules([0] * 9)
    assert plan["1+1"].starts == (0, 900, 1800, 2700, 43200, 44100, 45000, 45900, 86400)
    assert plan["2+1"].starts == (0, 0, 900, 900, 1800, 1800, 2700, 2700, 43200)
    assert model.timeline(plan)["rosters"]["1+1"]["days"][0] == [9, [4, 4], 1]
    summary = model.report([plan])
    assert summary["policies"]["1+1"]["peak"] == 9
    assert summary["policies"]["1+1"]["late"] == 5
    assert summary["least_staff"] == ["3+1"]
    assert summary["least_staff_preserving_start"] == ["3+1"]


def test_inclusive_offline_deadline_and_equal_second_offers():
    schedule = model.Series((0, 0, 0), (0, 27900, 27901), (1, 1, 1))
    stats = model._summary([schedule], "1+1")
    assert stats["late"] == 1 and stats["peak"] == 3
    assert stats["p50"] == 27900 and stats["p95"] == 27901
    old = replace(schedule, starts=(1, 27901, 27900))
    assert model._delta([schedule], [old]) == dict(
        earlier=2, later=1, newly_late=1, newly_timely=1, worst_delay=1
    )
    with pytest.raises(ValueError, match="changed"):
        model._delta([schedule], [replace(old, arrivals=(1, 1, 1))])


def test_calculations_keep_outside_the_period_separate_and_do_not_average_quantiles():
    first = model.schedules([END - 899] * 30 + [END, END + 1])
    second = model.schedules([0])
    result = model.report([first, second])
    single = result["policies"]["1+1"]
    assert single["completed"] == 33
    assert single["arrival_after_period"] == 2
    assert single["waiting_at_period_end"] == 30
    assert single["clearance_after_period_seconds"] == 3 * DAY + HALF + 3600
    all_waits = sorted(
        at - t
        for group in (first, second)
        for t, at in zip(group["1+1"].arrivals, group["1+1"].starts, strict=True)
    )
    assert single["p95"] == all_waits[31]
    assert single["backlog_seconds"] == sum(all_waits)
    assert single["peak"] == 31
    assert result["least_staff"] == result["least_staff_preserving_start"] == []


def test_one_more_on_time_in_the_aggregate_can_still_hide_a_delay():
    plan = model.report([model.schedules([0, 21600, 21600, 21600, 21600])])
    vs = plan["policies"]["1+1"]["versus_flex"]
    assert vs["earlier"] and vs["later"]
    assert plan["least_staff"] == ["1+1"]
    assert plan["least_staff_preserving_start"] == ["2+1"]


def test_tied_minimum_is_a_set_of_rosters_and_never_an_average():
    # A five-way burst at 08:00 can start in either period before its deadline.
    cases = model.report([model.schedules([28800] * 9)])
    assert cases["least_staff"] == ["1+2", "2+1"]
    assert cases["least_staff_preserving_start"] == ["2+1"]


def test_duration_floor_counts_only_due_jobs_and_cannot_certify_clearance():
    stats = model.report([model.schedules([0] * 250 + [END - 1] * 10)])
    day = stats["policies"]["flex"]
    assert day["late_at_least"] == 10
    assert day["waiting_at_least"] == day["waiting_at_period_end"] == 20
    assert day["clearance_after_period_seconds"] > 0
    assert day["late"] > day["late_at_least"]


@pytest.mark.parametrize(
    "starts,people",
    [
        ((0, 0), (1, 1)),
        ((0, 900), (0, 1)),
        ((900, 0), (1, 1)),
        ((0, 900), (1, 3)),
        ((0, HALF - 899), (1, 1)),
        ((0, DAY), (2, 2)),
        ((0,), (1,)),
        ((0, 900, 1800, 2700, 3600), (1, 1, 1, 1, 1)),
        ((0, 900), (1, True)),
    ],
)
def test_independent_accounting_detects_missing_overlapping_or_ineligible_shifts(
    starts, people
):
    offers = (0,) * max(2, len(starts))
    with pytest.raises(ValueError):
        model._account(model.Series(offers, starts, people), "1+1")


def test_no_vacuous_recommendation():
    with pytest.raises(ValueError, match="empty"):
        model.report([])


def test_equal_free_times_keep_the_oldest_idle_reviewer_first():
    # At 1800 both are free. Preferring worker 1 by number leaves that
    # worker a single credit, delaying the final review of the 06:00 burst.
    times = [0, 900, 900, 900, 21600, 21600, 21600, 21600]
    row = model.relay(times, 2, 2)
    assert row.starts == (0, 900, 900, 1800, 21600, 21600, 22500, 22500)
    assert row.workers == (1, 2, 1, 2, 1, 2, 1, 2)
    assert list(zip(row.starts, row.workers, strict=True)) == by_worker(times, 2, 2)
