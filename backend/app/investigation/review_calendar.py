"""Deterministic service projections over already-authorized, independent items.

The inputs deliberately exclude detector scores, labels, names, groups, outcomes
and sources. A booking grants no rights and never changes a case. An unavailable
reviewer, planned break or non-transferable appointment can invalidate the
flexible-hours assumption; keep the fixed calendar visible alongside it.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import deque
from dataclasses import dataclass
from itertools import islice
from typing import Iterable

DAY = 86_400
SLOTS = (6 * 3600, 10 * 3600, 14 * 3600, 18 * 3600)
SERVICE = 900
MAX_DEFERRED_WAIT = 12 * 3600
MAX_JOBS = 20_000


@dataclass(frozen=True, slots=True)
class Job:
    key: str
    available: int
    due: int | None

    def __post_init__(self):
        if (
            type(self.key) is not str
            or not self.key
            or len(self.key) > 256
            or not self.key.strip()
            or "\0" in self.key
        ):
            raise ValueError("invalid_review_id")
        _time(self.available)
        if self.due is not None:
            # A handoff can become actionable after its case was already due.
            _time(self.due)


@dataclass(frozen=True, slots=True)
class Booking:
    job: Job
    start: int
    reviewer: int
    rescued: bool = False

    @property
    def finish(self) -> int:
        return self.start + SERVICE

    @property
    def wait(self) -> int:
        return self.start - self.job.available

    @property
    def late(self) -> bool | None:
        if self.job.due is None:
            return None
        return self.finish > self.job.due


def _time(value):
    if type(value) is not int or not 0 <= value < 253402300800:
        raise ValueError("invalid_review_time")


def _ordered(jobs: Iterable[Job]):
    work = list(islice(jobs, MAX_JOBS + 1))
    if len(work) > MAX_JOBS or any(type(job) is not Job for job in work):
        raise ValueError("invalid_review_jobs")
    if len({job.key for job in work}) != len(work):
        raise ValueError("duplicate_review_id")
    return sorted(work, key=lambda job: (job.available, job.key))


def _next_slot(at: int) -> int:
    day, second = divmod(at, DAY)
    slot = bisect_left(SLOTS, second)
    return (day + 1) * DAY + SLOTS[0] if slot == len(SLOTS) else day * DAY + SLOTS[slot]


def _rescue(pending, at, later):
    """The oldest job has already started. Displace at most one other job.

    The displaced job is now the oldest at the next appointment. It must be
    unable to finish on time even now, and the next start must still be within
    the deferral ceiling. Look at just the next pair of already-arrived jobs.
    """
    displaced = pending[0]
    if (
        displaced.due is None
        or at + SERVICE <= displaced.due
        or later - displaced.available > MAX_DEFERRED_WAIT
    ):
        return None
    for index in range(1, min(len(pending), 3)):
        due = pending[index].due
        if due is not None and at + SERVICE <= due < later + SERVICE:
            urgent = pending[index]
            del pending[index]
            return urgent
    return None


def fixed(jobs: Iterable[Job], *, rescue: bool = False) -> list[Booking]:
    """Two reviewers at four exact UTC appointments. Idle places expire."""
    if type(rescue) is not bool:
        raise ValueError("invalid_review_policy")
    upcoming = deque(_ordered(jobs))
    pending = deque()
    booked = []
    at = 0
    while pending or upcoming:
        if not pending:
            at = _next_slot(max(at, upcoming[0].available))
        while upcoming and upcoming[0].available <= at:
            pending.append(upcoming.popleft())
        booked.append(Booking(pending.popleft(), at, 1))
        later = _next_slot(at + 1)
        if pending:
            option = _rescue(pending, at, later) if rescue else None
            booked.append(
                Booking(option or pending.popleft(), at, 2, option is not None)
            )
        at = later
    return booked


def earliest(available: int) -> int:
    """When could a single job start in an otherwise empty flexible shift?"""
    _time(available)
    day, second = divmod(available, DAY)
    if second > SLOTS[-1]:
        return (day + 1) * DAY + SLOTS[0]
    return day * DAY + max(second, SLOTS[0])


def flexible(
    jobs: Iterable[Job],
    *,
    reviewers: int = 2,
    as_of: int | None = None,
    remaining: int | None = None,
) -> list[Booking]:
    """Earliest FIFO starts under identical daily work and coverage limits.

    In the single-reviewer view, as_of fixes the earliest possible start and
    remaining is the number of appointments that person reports left today.
    Historical availability is retained when calculating the wait. Future
    days always reset to four, with no carry-over or borrowing.
    """
    if type(reviewers) is not int or reviewers not in (1, 2):
        raise ValueError("invalid_reviewers")
    if as_of is not None:
        _time(as_of)
    if remaining is not None and (
        reviewers != 1
        or as_of is None
        or type(remaining) is not int
        or not 0 <= remaining <= len(SLOTS)
    ):
        raise ValueError("invalid_remaining_reviews")
    day = -1
    free = []
    booked = []
    for job in _ordered(jobs):
        reached = max(job.available, as_of or 0)
        current = max(day, reached // DAY)
        while True:
            if current != day:
                day = current
                quota = (
                    remaining
                    if (remaining is not None and day == as_of // DAY)
                    else len(SLOTS)
                )
                first = day * DAY + SLOTS[0]
                free = [(first, n, quota) for n in range(1, reviewers + 1) if quota]
            if free:
                instant, who, left = min(free)
                start = max(instant, reached)
                if start <= day * DAY + SLOTS[-1]:
                    free.remove((instant, who, left))
                    if left > 1:
                        free.append((start + SERVICE, who, left - 1))
                    booked.append(Booking(job, start, who))
                    break
            current += 1
    return booked


def peak(bookings: Iterable[Booking]) -> int:
    """Maximum waiting count. Equal-time offers precede starts."""
    entries = list(bookings)
    if not entries:
        return 0
    arrivals = sorted(x.job.available for x in entries)
    starts = sorted(x.start for x in entries)
    return max(i - bisect_left(starts, at) for i, at in enumerate(arrivals, 1))
