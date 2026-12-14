"""The fixed calendar must exactly reproduce the published R2 FIFO protocol."""

from collections import Counter
from itertools import combinations_with_replacement
import math
import random

import pytest

from app.evaluation import mixed_metrics
from app.investigation import review_calendar as calendar

DAY = 86400
SHIFT = (6 * 3600, 10 * 3600, 14 * 3600, 18 * 3600)
DUE = 8 * 3600


def jobs(arrivals):
    return [
        calendar.Job(f"case-{n:05d}", at, at + DUE) for n, at in enumerate(arrivals)
    ]


def original(work):
    return mixed_metrics.schedule([{"id": j.key, "at": j.available} for j in work])


def shape(x):
    return dict(
        id=x.job.key,
        arrived=x.job.available,
        start=x.start,
        finish=x.finish,
        wait=x.wait,
        late=x.late,
    )


def conform(work, booked):
    assert Counter(j.key for j in work) == Counter(b.job.key for b in booked)
    assert all(b.reviewer in (1, 2) for b in booked)
    used = Counter()
    end = {}
    for row in booked:
        assert row.wait >= 0 and row.finish - row.start == 900
        assert SHIFT[0] <= row.start % DAY <= SHIFT[-1]
        assert row.start >= end.get(row.reviewer, 0)
        end[row.reviewer] = row.finish
        used[(row.reviewer, row.start // DAY)] += 1
    assert all(n <= 4 for n in used.values())
    changes = sorted([(j.available, 0) for j in work] + [(x.start, 1) for x in booked])
    pending = high = 0
    for _, is_start in changes:
        pending += -1 if is_start else 1
        high = max(high, pending)
        assert pending >= 0
    assert pending == 0 and high == calendar.peak(booked)


def compare(work):
    published = calendar.fixed(work)
    urgent = calendar.fixed(work, rescue=True)
    mobile = calendar.flexible(work)
    old_peak, old_rows = original(work)
    assert [shape(x) for x in published] == old_rows
    assert calendar.peak(published) == old_peak
    assert [x.start for x in urgent] == [x.start for x in published]
    assert calendar.peak(urgent) == old_peak
    assert calendar.peak(mobile) <= old_peak
    for line in (published, urgent, mobile):
        conform(work, line)
    assert all(
        a.job == b.job and a.start >= b.start
        for a, b in zip(published, mobile, strict=True)
    )
    earlier = {x.job.key: x for x in published}
    for b in urgent:
        a = earlier[b.job.key]
        if b.start > a.start:
            assert a.late and b.late and b.wait <= 12 * 3600
        if b.rescued:
            assert a.late and not b.late
        assert a.late or not b.late


@pytest.mark.parametrize("seed", [1667, 1933, 1973, 2551, 4129])
def test_calendar_equivalence_no_future_knowledge_and_coverage(seed):
    rng = random.Random(seed)
    times = [
        d * DAY
        + rng.choice([0, 1, 21599, 21600, 21601, 64800, 64801, rng.randint(0, DAY - 1)])
        for d in range(30)
        for _ in range(rng.randrange(1, 17))
    ]
    work = jobs(times)
    rng.shuffle(work)
    compare(work)
    for plan in (
        calendar.fixed,
        lambda w: calendar.fixed(w, rescue=True),
        calendar.flexible,
    ):
        full = plan(work)
        for epoch in (DAY + 21600, DAY * 8 + 36001, DAY * 20 + 64800):
            prefix = plan(j for j in work if j.available <= epoch)
            assert [x for x in prefix if x.start <= epoch] == [
                x for x in full if x.start <= epoch
            ]


def test_same_second_boundary_overnight_and_burst_exhaustive():
    points = [0, 21599, 21600, 21601, 36001, 64800, 64801, DAY + 1]
    for count in range(6):
        for series in combinations_with_replacement(points, count):
            compare(jobs(series))
    compare(jobs([1] * 33 + [DAY * 3 + 21599] * 17))
    assert calendar.peak(calendar.fixed(jobs([21600] * 19))) == 19


def test_idle_appointments_cannot_be_borrowed_and_clock_never_runs_backwards():
    arrivals = [6 * 3600 + 1] * 8 + [18 * 3600 + 1] * 2
    fixed = calendar.fixed(jobs(arrivals))
    assert [x.start for x in fixed[:6]] == [36000, 36000, 50400, 50400, 64800, 64800]
    mobile = calendar.flexible(jobs(arrivals))
    assert [x.start for x in mobile] == [
        21601,
        21601,
        22501,
        22501,
        23401,
        23401,
        24301,
        24301,
        DAY + 21600,
        DAY + 21600,
    ]
    assert mobile[-1].late and fixed[4].late
    assert all(not row.late for row in mobile[:8])
    assert calendar.earliest(64800) == 64800
    assert calendar.earliest(64801) == DAY + 21600
    assert calendar.earliest(DAY) == DAY + 21600
    assert calendar.earliest(21599) == 21600
    assert calendar.earliest(21601) == 21601


def test_equality_meets_due_and_unknown_is_distinct_from_overdue():
    a, b, c = calendar.flexible(
        [
            calendar.Job("a", 0, 22500),
            calendar.Job("b", 0, 22499),
            calendar.Job("c", 1, None),
        ]
    )
    assert a.late is False and b.late is True and c.late is None
    early = calendar.Job("old", 10000, 100)
    assert calendar.flexible([early])[0].late is True


def test_rescue_only_when_one_late_task_can_yield_without_a_new_miss():
    # 10:00 UTC. Two jobs are already beyond rescue, a third can still be
    # completed today if it starts at 10:00 but not if it waits for 14:00.
    items = jobs([3600, 7200, 14400, 15000])
    # Fill both 06:00 appointments, leaving the four items above for 10:00.
    items += [calendar.Job("first", 1, 1 + DUE), calendar.Job("second", 2, 2 + DUE)]
    a = calendar.fixed(items)
    b = calendar.fixed(items, rescue=True)
    assert sum(x.late for x in a) == 2 + 2
    assert sum(x.late for x in b) == 3
    assert b[2].job == items[0] and b[3].job == items[2]
    assert b[3].rescued and not b[3].late
    assert b[4].job == items[1] and b[4].wait == 12 * 3600
    assert all(x.start == y.start for x, y in zip(a, b, strict=True))
    compare(items)


def test_protect_the_oldest_and_refuse_to_defer_overnight():
    items = jobs([0] * 7 + [14 * 3600 + 1] * 3)
    compare(items)
    a = calendar.fixed(items, rescue=True)
    assert all(not x.rescued for x in a)
    assert a[6].job == items[6]
    assert calendar.peak([]) == 0


@pytest.mark.parametrize("remaining", [0, 1, 2, 3, 4])
def test_live_projection_does_not_reuse_elapsed_slots_or_lost_credits(remaining):
    work = jobs([1] * 9)
    view = calendar.flexible(work, reviewers=1, as_of=64000, remaining=remaining)
    assert len(view) == 9
    assert sum(x.start < DAY for x in view) == min(remaining, 1)
    assert all(
        x.wait == x.start - 1 and x.start >= 64000 and x.reviewer == 1 for x in view
    )
    assert view[min(remaining, 1)].start == DAY + 21600
    assert sum(DAY <= x.start < 2 * DAY for x in view) == 4
    conform(work, view)


@pytest.mark.parametrize(
    "params",
    [
        dict(reviewers=True),
        dict(reviewers=3),
        dict(as_of=False),
        dict(as_of=1.5),
        dict(as_of=-1),
        dict(remaining=4),
        dict(reviewers=2, as_of=100, remaining=1),
        dict(reviewers=1, as_of=100, remaining=5),
        dict(reviewers=1, as_of=100, remaining=-1),
        dict(reviewers=1, as_of=100, remaining=True),
    ],
)
def test_bad_capacities_never_expand_a_shift(params):
    with pytest.raises(ValueError):
        calendar.flexible([], **params)


@pytest.mark.parametrize(
    "fields",
    [
        ("", 0, 1),
        ("a\0b", 0, 1),
        (" ", 0, 1),
        ("a" * 257, 1, None),
        (1, 0, None),
        ("a", False, None),
        ("a", -1, None),
        ("a", math.nan, 3),
        ("a", 0, True),
        ("a", 0, 253402300800),
    ],
)
def test_invalid_inputs_do_not_create_advice(fields):
    with pytest.raises(ValueError):
        calendar.Job(*fields)


def test_reject_duplicates_excess_jobs_and_nonboolean_rescue():
    row = calendar.Job("one", 0, None)
    for call in (calendar.fixed, calendar.flexible):
        with pytest.raises(ValueError, match="duplicate"):
            call([row, row])
        with pytest.raises(ValueError, match="jobs"):
            call([{}])
        with pytest.raises(ValueError, match="jobs"):
            call(calendar.Job(str(i), 0, None) for i in range(20001))
    with pytest.raises(ValueError):
        calendar.fixed([row], rescue=1)


def test_largest_team_cohort_drains_without_lookahead_or_hidden_work():
    work = jobs([21601] * 20000)
    booked = calendar.flexible(work)
    assert len(booked) == 20000 and booked[0].start == 21601
    assert booked[-1].start // DAY == 2499
    assert calendar.peak(booked) == 20000
    assert all(x.reviewer == (i % 2) + 1 for i, x in enumerate(booked))
