"""Reserve one-hour relief only when an existing FIFO appointment would be late.

All times refer to synthetic UTC days. No service, account, or dispatch interface.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from heapq import heappop, heappush
from typing import NamedTuple

from scripts import r3_capacity_model as model
from scripts import r3_reserve_inputs as inputs

DAY = model.DAY
STEP = model.SERVICE
HOUR = 4 * STEP
WAIT = model.SLA - STEP
REST = 11 * HOUR
STAFF = {"keep": 1, "one": 1, "two": 2}
OPTIONS = {f"{key}_{lead}": (key, lead) for key in STAFF for lead in inputs.LEADS}


class Visit(NamedTuple):
    """First assignment, worker, booked hour and the prior best unconsumed time."""

    index: int
    worker: int
    at: int
    alternative: int


@dataclass(frozen=True, slots=True)
class Plan:
    series: model.Series
    visits: tuple[Visit, ...]
    # Nonnegative indices identify an original daytime slot. Negative ones
    # encode the extra visit number (first is -1), in booking order.
    origin: tuple[int, ...]


def _validate(standard, mode, lead_hours):
    if (
        type(mode) is not str
        or mode not in STAFF
        or type(lead_hours) is not int
        or lead_hours not in inputs.LEADS
    ):
        raise ValueError("invalid_relief_settings")
    if not isinstance(standard, model.Series):
        raise ValueError("invalid_original_day")
    size = len(standard.arrivals)
    if not (
        1 <= size <= model.calendar.MAX_JOBS
        and size == len(standard.workers) == len(standard.starts)
        and all(type(v) is int and 0 <= v < 35 * DAY for v in standard.arrivals)
        and all(a <= b for a, b in zip(standard.arrivals, standard.arrivals[1:]))
        and all(type(v) is int and 0 <= v < (35 + size) * DAY for v in standard.starts)
    ):
        raise ValueError("invalid_original_day")
    model._account(standard, "flex")


def _opening(after):
    at = (after + STEP - 1) // STEP * STEP
    if at % DAY > DAY - HOUR:
        return (at // DAY + 1) * DAY
    return at


def reserve(standard: model.Series, mode: str, lead_hours: int) -> Plan:
    """Consume available reserved times in order with a separate helper pool.

    At step i, daytime slot i is made available. Inductively it cannot precede
    the previous chosen start, because that start was bounded by slot i-1.
    Thus it is always possible to preserve the old promise. No later row
    can take an already-used slot. The helper heap contains at most three
    unconsumed places per helper once expired appointments are removed.
    """
    _validate(standard, mode, lead_hours)
    keep = mode == "keep"
    day_slots = deque()
    places = []
    free = {i + 3: 0 for i in range(STAFF[mode])}
    starts, workers, visits, origins = [], [], [], []
    previous = 0
    for i, (arrival, due, _) in enumerate(
        zip(standard.arrivals, standard.starts, standard.workers, strict=True)
    ):
        earliest = max(arrival, previous, due // DAY * DAY if keep else 0)
        day_slots.append((due, i))
        while day_slots and day_slots[0][0] < earliest:
            day_slots.popleft()
        if not day_slots:
            raise ValueError("invalid_original_day")
        while places and places[0][0] < earliest:
            heappop(places)
        chosen = day_slots[0][0]
        if places:
            chosen = min(chosen, places[0][0])
        if chosen > arrival + WAIT:
            # Exact notice cutoffs are excluded. Do not promise help that
            # needs to have been arranged before this job became available.
            limit = max(earliest, arrival + lead_hours * HOUR + 1)
            start, who = min(
                (_opening(max(limit, t)), person) for person, t in free.items()
            )
            if start < chosen:
                visits.append(Visit(i, who, start, chosen))
                free[who] = max((start // DAY + 1) * DAY, start + HOUR + REST)
                for slot in range(start, start + HOUR, STEP):
                    heappush(places, (slot, who, -len(visits)))
        # Reuse a day slot on a tie. Each slot is consumed at most once.
        if places and places[0][0] < day_slots[0][0]:
            at, worker, origin = heappop(places)
        else:
            at, origin = day_slots.popleft()
            worker = standard.workers[origin]
        starts.append(at)
        workers.append(worker)
        origins.append(origin)
        previous = at
    projected = model.Series(standard.arrivals, tuple(starts), tuple(workers))
    return Plan(projected, tuple(visits), tuple(origins))


def inspect(standard: model.Series, trial: Plan, mode: str, lead_hours: int):
    """Reconcile every projected assignment with its source and daily limit."""
    _validate(standard, mode, lead_hours)
    count = STAFF[mode]
    keep = mode == "keep"
    at = trial.series
    check(
        at.arrivals == standard.arrivals
        and len(at.arrivals) == len(at.starts) == len(at.workers) == len(trial.origin),
        "reservation_inputs",
    )
    used, booked = Counter(), Counter()
    recent = {}
    stats = Counter()
    gaps = []
    for number, v in enumerate(trial.visits):
        check(
            all(type(n) is int for n in v)
            and 0 <= v.index < len(at.arrivals)
            and (number == 0 or v.index > trial.visits[number - 1].index),
            "booking_index",
        )
        now = at.arrivals[v.index]
        check(
            v.at % STEP == 0
            and v.at % DAY <= DAY - HOUR
            and v.worker in range(3, 3 + count)
            and v.at > now + lead_hours * HOUR
            and v.at < v.alternative <= standard.starts[v.index]
            and v.alternative > now + WAIT,
            "invalid_booking",
        )
        check(
            at.starts[v.index] == v.at and trial.origin[v.index] == -1 - number,
            "unused_booking",
        )
        if v.worker in recent:
            gap = v.at - recent[v.worker] - HOUR
            check(
                gap >= REST and v.at // DAY > recent[v.worker] // DAY, "support_break"
            )
            gaps.append(gap)
        recent[v.worker] = v.at
        booked[v.at // DAY] += 1
        stats["late_triggers"] += v.at > now + WAIT
        stats["off_hours_calls"] += not (6 * HOUR <= now % DAY <= 18 * HOUR)
    previous = 0
    until = Counter()
    seen = set()
    for i, (release, stamp, who, original, index) in enumerate(
        zip(
            at.arrivals,
            at.starts,
            at.workers,
            standard.starts,
            trial.origin,
            strict=True,
        )
    ):
        day = stamp // DAY
        check(
            type(stamp) is int
            and type(who) is int
            and type(index) is int
            and max(release, previous, until[who]) <= stamp <= original
            and (not keep or day == original // DAY),
            "reservation_delay",
        )
        previous = stamp
        until[who] = stamp + STEP
        used[day, who] += 1
        check(used[day, who] <= 4, "worker_limit")
        if index >= 0:
            check(
                index <= i
                and index not in seen
                and who in (1, 2)
                and (stamp, who) == (standard.starts[index], standard.workers[index])
                and 6 * HOUR <= stamp % DAY <= 18 * HOUR,
                "regular_slot",
            )
            seen.add(index)
            stats["reused_daytime"] += index < i
        else:
            check(-index <= len(trial.visits), "relief_index")
            visit = trial.visits[-index - 1]
            check(
                visit.index <= i
                and who == visit.worker
                and stamp in range(visit.at, visit.at + HOUR, STEP),
                "relief_slot",
            )
            stats["served_by_help"] += 1
        stats["prior_date"] += day < original // DAY
        stats["changed_worker"] += who != standard.workers[i]
    days = []
    waiting = 0
    arrivals = Counter(t // DAY for t in at.arrivals)
    for d in range(max(inputs.DAYS, at.starts[-1] // DAY + 1)):
        owners = [used[d, j] for j in range(1, 3 + count)]
        started = sum(owners)
        check(
            started <= (8 if keep else 8 + count * 4)
            and booked[d] <= sum(owners[2:]) <= 4 * booked[d],
            "day_limits",
        )
        waiting += arrivals[d] - started
        check(waiting >= 0, "not_available")
        days.append([arrivals[d], owners, waiting, booked[d]])
        stats["beyond_eight"] += max(0, started - 8)
        stats["days_over_eight"] += started > 8
    check(waiting == 0 and sum(booked.values()) == len(trial.visits), "uncleared")
    facts = {
        key: stats[key]
        for key in (
            "beyond_eight",
            "days_over_eight",
            "prior_date",
            "reused_daytime",
            "served_by_help",
            "changed_worker",
            "off_hours_calls",
            "late_triggers",
        )
    }
    return dict(days=days, shortest_gap=min(gaps, default=None), **facts)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)
