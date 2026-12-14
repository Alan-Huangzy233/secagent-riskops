"""Project sealed review jobs without reading any conclusions or labels."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter

from ..investigation import review_calendar as cal
from .mixed_intake import require

DUE = 8 * 3600
POLICIES = ("fifo", "rescue", "flex", "staggered")
MODES = ("primary", "expanded")


def _staggered(ordered):
    """Distinct coverage assumption. One appointment every three hours."""
    period = 3 * 3600
    free = 0
    for job in ordered:
        free = max(free, (job.available + period - 1) // period)
        yield cal.Booking(job, free * period, 1 + (free % 8) // 4)
        free += 1


def fixed_timely_bound(ordered):
    """Maximum timely count with no fairness requirement at fixed appointments.

    All deadlines have the same offset from arrival. In any feasible matching
    of timely jobs, crossing pairs can be exchanged since both endpoints of
    each eligibility interval are non-decreasing. Taking the first available
    appointment for each feasible job therefore preserves an optimum. Jobs
    which cannot meet their deadline are charged no slots here. They still
    receive independent reviews in *every* actual projection.
    """
    free, accepted, last = 0, 0, -1
    for job in ordered:
        require(
            job.available >= last and job.due == job.available + DUE,
            "invalid_bound_order_or_deadline",
        )
        last = job.available
        day, offset = divmod(last, cal.DAY)
        slot = max(free, day * 8 + 2 * bisect_left(cal.SLOTS, offset))
        d, n = divmod(slot, 8)
        if d * cal.DAY + cal.SLOTS[n // 2] + cal.SERVICE <= job.due:
            accepted += 1
            free = slot + 1
    return accepted


def _row(b):
    return dict(
        id=b.job.key,
        arrived=b.job.available,
        start=b.start,
        finish=b.finish,
        wait=b.wait,
        late=b.late,
        reviewer=b.reviewer,
        rescued=b.rescued,
    )


def _checked(rows, jobs, policy):
    require(
        Counter(r.job for r in rows) == Counter(jobs),
        "candidate_set_changed",
    )
    quota = Counter()
    end = {}
    prev = -1
    for b in rows:
        start, person = b.start, b.reviewer
        d, seconds = divmod(start, cal.DAY)
        quota[d, person] += 1
        require(
            b.wait >= 0
            and start >= prev
            and person in (1, 2)
            and start >= end.get(person, 0)
            and quota[d, person] <= 4
            and b.finish == start + 900
            and (policy == "rescue" or not b.rescued),
            "infeasible_shift",
        )
        if policy == "staggered":
            require(
                seconds % 10800 == 0 and seconds // 43200 == person - 1,
                "staggered_hours",
            )
        elif policy == "flex":
            require(21600 <= seconds <= 64800, "flex_hours")
        else:
            require(seconds in (21600, 36000, 50400, 64800), "fixed_hours")
        prev, end[person] = start, b.finish
    return dict(peak=cal.peak(rows), rows=[_row(b) for b in rows])


def allocate(jobs):
    """The only inputs are opaque keys, observable arrival and a fixed SLA."""
    jobs = list(jobs)
    baseline = cal.fixed(jobs)
    ordered = [b.job for b in baseline]
    bound = fixed_timely_bound(ordered)
    plans = dict(
        fifo=baseline,
        rescue=cal.fixed(jobs, rescue=True),
        flex=cal.flexible(jobs),
        staggered=list(_staggered(ordered)),
    )
    return dict(
        fixed_max_timely=bound,
        impossible_if_alone=sum(cal.earliest(j.available) + 900 > j.due for j in jobs),
        policies={k: _checked(bookings, ordered, k) for k, bookings in plans.items()},
    )


def plan(items):
    return {
        mode: allocate(
            cal.Job(r["id"], r["at"], r["at"] + DUE)
            for r in items
            if mode == "expanded" or r["origin"] == "primary"
        )
        for mode in MODES
    }
