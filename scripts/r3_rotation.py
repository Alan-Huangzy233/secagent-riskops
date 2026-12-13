"""Eight independent 15-minute appointments with two four-slot reviewers.

The comparison is confined to completed offline queues. The only plan fitted
to observations is fitted once to the anonymous development arrivals.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from itertools import product

from scripts import r3_appointments_inputs as spec
from scripts import r3_capacity_model as cm

PHASES = tuple(range(0, 180, 15))
EVEN = (90, 90)
PAIRED = tuple(6 * 3600 * i + offset for i in range(4) for offset in (9900, 10800))
POLICIES = ("fixed", "flex", "even", "paired", "fitted", "1+1")


def offsets(half_days):
    if (
        type(half_days) not in (list, tuple)
        or len(half_days) != 2
        or any(type(x) is not int or x not in PHASES for x in half_days)
    ):
        raise ValueError("invalid_appointment_phase")
    return tuple(3 * 3600 * index + half_days[index // 4] * 60 for index in range(8))


def _book(arrivals, slots):
    """Next unused appointment, without consulting later days or labels."""
    cursor = 0
    start, worker = [], []
    for ready in arrivals:
        day, second = divmod(ready, cm.DAY)
        assign = max(cursor, 8 * day + bisect_left(slots, second))
        day, index = divmod(assign, 8)
        start.append(day * cm.DAY + slots[index])
        worker.append(1 + index // 4)
        cursor = assign + 1
    return cm.Series(arrivals, tuple(start), tuple(worker))


def _score(training, phase):
    slots = offsets(phase)
    late = Counter()
    harm = wait = 0
    for shape, original in training:
        new = _book(original.arrivals, slots)
        for t, at, before in zip(
            new.arrivals, new.starts, original.starts, strict=True
        ):
            final = t + cm.SLA - cm.SERVICE
            late[shape] += at > final
            harm += before <= final < at
            wait += at - t
    objective = [
        max(late.values()),
        sum(late.values()),
        harm,
        wait,
        sum(abs(k - 90) for k in phase),
        *phase,
    ]
    return dict(phase=phase, late=dict(late), objective=objective)


def fit():
    """There is intentionally no parameter for supplying or choosing data."""
    training = [
        (group, cm._day(tuple(times), "fixed"))
        for group, _, times in spec.demands("development")
        if group.endswith("-7")
    ]
    scores = [_score(training, phases) for phases in product(PHASES, repeat=2)]
    return min(scores, key=lambda row: row["objective"])["phase"], scores


def appointments(times, phase):
    arrivals = cm._times(times)
    return {
        "fixed": cm._day(arrivals, "fixed"),
        "flex": cm._day(arrivals, "flex"),
        "even": _book(arrivals, offsets(EVEN)),
        "paired": _book(arrivals, PAIRED),
        "fitted": _book(arrivals, offsets(phase)),
        "1+1": cm.relay(arrivals, 1, 1),
    }


def timeline(plans, phase):
    slots = {"even": offsets(EVEN), "paired": PAIRED, "fitted": offsets(phase)}
    if set(plans) != set(POLICIES):
        raise ValueError("incomplete_appointments")
    arrivals = plans["fixed"].arrivals
    packed = {}
    for key, series in plans.items():
        if series.arrivals != arrivals:
            raise ValueError("changed_appointment_demand")
        if key in slots and series != _book(arrivals, slots[key]):
            raise ValueError("appointment_changed")
        # All new fixed appointments are inside the same two half-day
        # windows. Reuse the worker, capacity and daily balance checks.
        calendar = "1+1" if key in slots else key
        packed[key] = dict(
            starts=series.starts,
            workers=series.workers,
            days=cm._account(series, calendar),
        )
    return dict(arrivals=arrivals, rosters=packed)


def summarize(groups):
    if not groups:
        raise ValueError("empty_appointments")
    original = [row["fixed"] for row in groups]
    combined = {}
    for key in POLICIES:
        batch = [row[key] for row in groups]
        hours = "1+1" if key not in ("fixed", "flex") else key
        measures = cm._summary(batch, hours)
        early_late = sum(
            not 21600 <= start % cm.DAY <= 64800
            for row in batch
            for start in row.starts
        )
        combined[key] = dict(
            **measures, versus_fixed=cm._delta(batch, original), off_hours=early_late
        )
    return combined


def verdict(summary):
    a, b = summary["fixed"], summary["even"]
    tests = dict(
        same_service=a["completed"] == b["completed"]
        and a["service_seconds"] == b["service_seconds"],
        fewer_late=b["late"] < a["late"],
        shorter_p95=b["p95"] < a["p95"],
    )
    return dict(
        checks=tests,
        met=all(tests.values()),
        newly_late=b["versus_fixed"]["newly_late"],
    )
