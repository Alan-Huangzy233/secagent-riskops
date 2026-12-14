"""Retrospective capacity estimates for anonymous, independent reviews.

An input position represents one decision, even if many arrivals coincide.
The only alternatives are two existing day schedules and sixteen ways of
staffing consecutive 12-hour windows. All estimates exhaust the backlog.
No observation, label or choice of roster can affect the production queue.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass
from itertools import product

from app.investigation import review_calendar as calendar

DAY = 86_400
HALF = DAY // 2
HORIZON = 30 * DAY
SERVICE = 900
ALLOWANCE = 4
SLA = 8 * 3600
SIZES = (1, 2, 3, 4)
ROSTERS = {f"{m}+{p}": (m, p) for m, p in product(SIZES, repeat=2)}
POLICIES = ("fixed", "flex", *ROSTERS)


@dataclass(frozen=True, slots=True)
class Series:
    """Aligned by stable input index. Worker numbers restart each date."""

    arrivals: tuple[int, ...]
    starts: tuple[int, ...]
    workers: tuple[int, ...]


def _times(arrivals):
    if (
        type(arrivals) not in (tuple, list)
        or not 1 <= len(arrivals) <= calendar.MAX_JOBS
        or any(type(t) is not int or not 0 <= t < 32 * DAY for t in arrivals)
        or any(a > b for a, b in zip(arrivals, arrivals[1:]))
    ):
        raise ValueError("invalid_capacity_arrivals")
    return tuple(arrivals)


def relay(arrivals, morning: int, afternoon: int) -> Series:
    """Serve each release at its first feasible time without reading ahead.

    Workers within a half have identical openings, service times and quotas.
    Their free times in cyclic order are nondecreasing. Placing the next item
    with the first worker moves that worker to the end, preserving the order
    (the previous starts are no later). When this choice cannot fit, no later
    worker in that half can help. A full round is the only quota boundary.
    """
    arrivals = _times(arrivals)
    if any(type(n) is not int or n not in SIZES for n in (morning, afternoon)):
        raise ValueError("invalid_capacity_staffing")
    starts, workers = [], []
    window = -1
    placed = 0
    for t in arrivals:
        period = max(window, t // HALF)
        while True:
            if period != window:
                window, placed = period, 0
            staff = afternoon if period % 2 else morning
            if placed < staff * ALLOWANCE:
                ready = period * HALF if placed < staff else starts[-staff] + SERVICE
                start = max(t, ready)
                if start + SERVICE <= (period + 1) * HALF:
                    starts.append(start)
                    offset = morning if period % 2 else 0
                    workers.append(offset + placed % staff + 1)
                    placed += 1
                    break
            period += 1
    return Series(arrivals, tuple(starts), tuple(workers))


def _day(arrivals, policy):
    jobs = [calendar.Job(f"job-{i:06d}", t, t + SLA) for i, t in enumerate(arrivals)]
    rows = (calendar.fixed if policy == "fixed" else calendar.flexible)(jobs)
    if [row.job for row in rows] != jobs:
        raise ValueError("reordered_day_reviews")
    return Series(
        arrivals, tuple(r.start for r in rows), tuple(r.reviewer for r in rows)
    )


def _people(policy):
    return sum(ROSTERS[policy]) if policy in ROSTERS else 2


def _account(series: Series, policy: str):
    """Verify distinct worker time and day limits. Reconcile through final start."""
    arrivals, starts, workers = series.arrivals, series.starts, series.workers
    usage = Counter()
    free = Counter()
    previous = -1
    for ready, at, who in zip(arrivals, starts, workers, strict=True):
        day, offset = divmod(at, DAY)
        if (
            type(at) is not int
            or type(who) is not int
            or not 1 <= who <= _people(policy)
            or at < max(ready, previous, free[who])
            or usage[day, who] >= ALLOWANCE
        ):
            raise ValueError("staff_slot_conflict")
        if policy in ROSTERS:
            edge = 0 if who <= ROSTERS[policy][0] else HALF
            fits = edge <= offset <= edge + HALF - SERVICE
        elif policy == "fixed":
            fits = offset in (21600, 36000, 50400, 64800)
        else:
            fits = 21600 <= offset <= 64800
        if not fits:
            raise ValueError("staff_out_of_hours")
        previous, free[who] = at, at + SERVICE
        usage[day, who] += 1
    waiting = 0
    days = []
    offers = Counter(t // DAY for t in arrivals)
    for day in range(max(HORIZON // DAY, starts[-1] // DAY + 1)):
        used = [usage[day, n + 1] for n in range(_people(policy))]
        waiting += offers[day] - sum(used)
        if waiting < 0:
            raise ValueError("staff_missing_arrivals")
        days.append([offers[day], used, waiting])
    if waiting:
        raise ValueError("unfinished_reviews")
    return days


def schedules(arrivals):
    times = _times(arrivals)
    options = {key: _day(times, key) for key in ("fixed", "flex")}
    options.update({key: relay(times, *seats) for key, seats in ROSTERS.items()})
    return options


def timeline(options):
    """The complete schedule of each row, including the tail beyond day 30."""
    return dict(
        arrivals=options["flex"].arrivals,
        rosters={
            key: dict(starts=row.starts, workers=row.workers, days=_account(row, key))
            for key, row in options.items()
        },
    )


def _delta(current, reference):
    advanced = delayed = new_late = saved = worst = 0
    for row, prior in zip(current, reference, strict=True):
        if row.arrivals != prior.arrivals:
            raise ValueError("changed_capacity_demand")
        for t, at, then in zip(row.arrivals, row.starts, prior.starts, strict=True):
            cutoff = t + SLA - SERVICE
            advanced += at < then
            delayed += at > then
            new_late += then <= cutoff < at
            saved += at <= cutoff < then
            worst = max(worst, at - then)
    return dict(
        earlier=advanced,
        later=delayed,
        newly_late=new_late,
        newly_timely=saved,
        worst_delay=worst,
    )


def _summary(series, policy):
    """Pool times, never percentiles. Simultaneous offers precede every start."""
    seats = _people(policy) * ALLOWANCE
    waits = []
    peak = simultaneous = tail = drain = 0
    month_end = late_floor = waiting_floor = outside = 0
    for row in series:
        arrivals, starts = row.arrivals, row.starts
        for i, (ready, at) in enumerate(zip(arrivals, starts, strict=True), 1):
            waits.append(at - ready)
            peak = max(peak, i - bisect_left(starts, ready))
        simultaneous = max(simultaneous, max(Counter(arrivals).values()))
        by_end = bisect_left(arrivals, HORIZON)
        outside += len(arrivals) - by_end
        month_end += by_end - bisect_left(starts, HORIZON)
        tail = max(tail, starts[-1] + SERVICE - HORIZON)
        drain = max(drain, starts[-1] + SERVICE - arrivals[-1])
        # Even granting all seats at midnight, the first 30 days have a
        # limited total. Only count *due* work when bounding lateness.
        budget = seats * (HORIZON // DAY)
        late_floor += max(0, bisect_right(arrivals, HORIZON - SLA) - budget)
        waiting_floor += max(0, by_end - budget)
    waits.sort()
    n = len(waits)
    late = n - bisect_right(waits, SLA - SERVICE)
    if peak < simultaneous or late < late_floor or month_end < waiting_floor:
        raise ValueError("capacity_bound_violated")
    return dict(
        reviewers=_people(policy),
        places_per_day=seats,
        completed=n,
        service_seconds=SERVICE * n,
        late=late,
        late_at_least=late_floor,
        peak=peak,
        peak_at_least=simultaneous,
        waiting_at_period_end=month_end,
        waiting_at_least=waiting_floor,
        arrival_after_period=outside,
        clearance_after_period_seconds=tail,
        drain_seconds=drain,
        backlog_seconds=sum(waits),
        longest_wait=waits[-1],
        **{f"p{p}": waits[(p * n - 1) // 100] for p in (50, 95, 99)},
    )


def minimum(table, *, preserve):
    feasible = [
        name
        for name in ROSTERS
        if not table[name]["late"]
        and (not preserve or not table[name]["versus_flex"]["later"])
    ]
    smallest = min((sum(ROSTERS[k]) for k in feasible), default=None)
    return [k for k in feasible if sum(ROSTERS[k]) == smallest]


def report(groups):
    """Find all ties for the minimum across every stream in this group."""
    if not groups:
        raise ValueError("empty_capacity_group")
    table = {}
    for key in POLICIES:
        samples = [g[key] for g in groups]
        table[key] = dict(
            **_summary(samples, key),
            versus_flex=_delta(samples, [g["flex"] for g in groups]),
            versus_pair=_delta(samples, [g["1+1"] for g in groups]),
        )
    return dict(
        streams=len(groups),
        policies=table,
        least_staff=minimum(table, preserve=False),
        least_staff_preserving_start=minimum(table, preserve=True),
    )
