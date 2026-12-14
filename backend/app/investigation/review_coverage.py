"""What-if FIFO projections over individual, already-authorized review jobs.

All policies use identical job durations and preserve the full input. Extra
coverage is an explicit staffing assumption. No booking changes any system.
The synthetic identifiers 1, 2 and 3 describe positions, not user identities.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Iterable

from . import review_calendar as cal

DAY = cal.DAY
SERVICE = cal.SERVICE
DUE = 8 * 3600
OPEN = cal.SLOTS[0]
CLOSE = cal.SLOTS[-1] + SERVICE
NOON = DAY // 2
NIGHT_LIMITS = {"night_1": 1, "night_2": 2, "night_3": 3, "night_4": 4, "extra": 4}
POLICIES = ("fixed", "flex", "split", *NIGHT_LIMITS)
MAX_ABSENCES = 3660


@dataclass(frozen=True, slots=True)
class _Window:
    person: int
    first: int
    last: int
    shift: int


@dataclass(frozen=True, slots=True)
class Roster:
    """Person 2 can be unavailable on a finite set of absolute UTC days.

    An absence removes all four of that person's places, including under a
    shared day cap. A night worker cannot replenish a shift at midnight.
    """

    policy: str
    absent: frozenset[int] = frozenset()

    def __post_init__(self):
        if type(self.policy) is not str or self.policy not in POLICIES:
            raise ValueError("unknown_coverage_policy")
        if (
            type(self.absent) is not frozenset
            or len(self.absent) > MAX_ABSENCES
            or any(
                type(day) is not int or not 0 <= day < 2932897 for day in self.absent
            )
        ):
            raise ValueError("invalid_absences")

    def budget(self, day: int) -> int:
        return (12 if self.policy == "extra" else 8) - 4 * (day in self.absent)

    @property
    def night_limit(self):
        return NIGHT_LIMITS.get(self.policy, 0)

    def _windows(self, day):
        midnight = day * DAY
        people = (1,) if day in self.absent else (1, 2)
        if self.policy == "fixed":
            for slot in cal.SLOTS:
                for person in people:
                    yield _Window(person, midnight + slot, midnight + slot, day)
            return
        if self.policy == "split":
            for person in people:
                start = midnight + (person - 1) * NOON
                yield _Window(person, start, start + NOON - SERVICE, day)
            return
        # Split the night at midnight for UTC accounting. Both pieces belong
        # to the same overnight shift when seen on consecutive days.
        if self.night_limit:
            yield _Window(3, midnight, midnight + OPEN - SERVICE, day - 1)
        for person in people:
            yield _Window(person, midnight + OPEN, midnight + CLOSE - SERVICE, day)
        if self.night_limit:
            yield _Window(3, midnight + CLOSE, midnight + DAY - SERVICE, day)


class _Today:
    """Only the current day and its two adjacent night segments can matter."""

    def __init__(self, roster, day, previous_shift):
        self.windows = tuple(roster._windows(day))
        self.quota = roster.budget(day)
        self.left = {1: 4, 2: 4, 3: roster.night_limit}
        self.nights = {day - 1: previous_shift, day: roster.night_limit}
        self.free = {1: 0, 2: 0, 3: 0}

    def place(self, job):
        if not self.quota:
            return None
        choices = []
        for w in self.windows:
            who = w.person
            if not self.left[who] or (who == 3 and not self.nights[w.shift]):
                continue
            ready = max(self.free[who], w.first)
            start = max(ready, job.available)
            if start <= w.last:
                # Prefer the longer-idle person at a tied flexible start.
                # At a fixed appointment both people become eligible then.
                choices.append((start, ready, who, w.shift))
        if not choices:
            return None
        at, _, who, shift = min(choices)
        self.quota -= 1
        self.left[who] -= 1
        self.free[who] = at + SERVICE
        if who == 3:
            self.nights[shift] -= 1
        return cal.Booking(job, at, who)


def simulate(jobs: Iterable[cal.Job], roster: Roster) -> list[cal.Booking]:
    """Earliest feasible start in FIFO order. A future arrival cannot alter a prefix."""
    if type(roster) is not Roster:
        raise ValueError("invalid_roster")
    day = -2
    current = None
    result = []
    for job in cal._ordered(jobs):
        candidate = max(day, job.available // DAY)
        while True:
            if day != candidate:
                carry = (
                    current.nights[day]
                    if current is not None and day + 1 == candidate
                    else roster.night_limit
                )
                day = candidate
                current = _Today(roster, day, carry)
            booking = current.place(job)
            if booking is not None:
                result.append(booking)
                break
            candidate += 1
    return result


def bounds(jobs: Iterable[cal.Job], roster: Roster) -> dict[str, int]:
    """Lower bounds on late jobs and peak queue. These are never a dispatch policy.

    For the common eight-hour SLA a feasible date is today or tomorrow. Relax
    reviewer and shift quotas and all within-day contention, retaining each
    day's aggregate limit and at least one feasible opening. Ordered releases
    imply ordered deadlines. For two crossed assignments one may exchange the
    days: the earlier job can use the later job's earlier feasible start and
    conversely. Thus taking the first free eligible date maximizes the number
    feasible in the relaxation. A missed item is never removed from simulate().
    """
    if type(roster) is not Roster:
        raise ValueError("invalid_roster")
    ordered = cal._ordered(jobs)
    capacity = Counter()
    blocked = volume = 0
    for job in ordered:
        if job.due != job.available + DUE:
            raise ValueError("expected_eight_hour_sla")
        last = job.due - SERVICE
        feasible = False
        for day in range(job.available // DAY, last // DAY + 1):
            if not any(
                max(job.available, w.first) <= min(last, w.last)
                for w in roster._windows(day)
            ):
                continue
            feasible = True
            if capacity[day] < roster.budget(day):
                capacity[day] += 1
                break
        else:
            if feasible:
                volume += 1
            else:
                blocked += 1
    return dict(
        no_window=blocked,
        additional_daily_limit=volume,
        late_at_least=volume + blocked,
        peak_at_least=max(Counter(j.available for j in ordered).values(), default=0),
    )
