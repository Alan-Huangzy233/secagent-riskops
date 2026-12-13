"""One hypothetical colleague taking only unclaimed work today.

No actor lookup or assignment. The caller supplies a fully authorized personal
schedule, and the subset it already knows to be claimable. Each person's
subsequence retains its original order. The output uses one-based ranks only.
"""

from __future__ import annotations

from typing import NamedTuple

from ..investigation.review_calendar import Booking, DAY, SERVICE, SLOTS, earliest


class _Prefix(NamedTuple):
    saved: int
    advance: int
    earlier: int
    # Negative ranks let max() choose the first ranks for otherwise exact ties.
    choices: tuple[int, ...]

    def add(self, booking, start, transfer_rank=0):
        due = booking.job.due
        saved = due is not None and start + SERVICE < due <= booking.finish
        return _Prefix(
            self.saved + saved,
            self.advance + (booking.start - start),
            self.earlier + (start < booking.start),
            self.choices + (-transfer_rank,) if transfer_rank else self.choices,
        )


EMPTY = _Prefix(0, 0, 0, ())


def _slack(booking, at, closing):
    """How many seconds can both people defer today's start for this item?"""
    last = closing
    due = booking.job.due
    if due is not None and at + SERVICE < due:
        last = min(last, due - SERVICE - 1)
    return last - at


def _partitions(schedule, claimable, times, closing, now):
    # After i jobs and j transfers, the next two slots depend on i,j alone.
    # Feasibility at the next actionable second is local to each assignment.
    # Reject it *before* comparing prefixes. Otherwise a higher nominal score
    # can hide a still-usable choice with the same number of transfers.
    first = times[0]
    states = {0: EMPTY}
    for i, booking in enumerate(schedule):
        updated = {}
        for j, prefix in states.items():
            # Tomorrow's assignments have independent calendars. For today's
            # work either person can be the one limiting the joint start.
            mine = schedule[i - j].start
            if mine > closing or first + _slack(booking, mine, closing) > now:
                proposal = prefix.add(booking, mine)
                if j not in updated or proposal > updated[j]:
                    updated[j] = proposal
            if j == len(times) or booking.job.key not in claimable:
                continue
            other = times[j]
            if other > booking.start or first + _slack(booking, other, closing) <= now:
                continue
            proposal = prefix.add(booking, other, i + 1)
            if j + 1 not in updated or proposal > updated[j + 1]:
                updated[j + 1] = proposal
        if not updated:
            return
        states = updated
    # Some budgets can be infeasible even when a larger one works.
    for j in range(1, len(times) + 1):
        if j in states:
            yield states[j]


def _scenario(plan, schedule, times, day, now):
    # Revisit only today's items. A later start can consume available slack
    # today but leaves all future mornings and capacities unchanged.
    transfers = {-r: times[j] for j, r in enumerate(plan.choices)}
    mine = len(schedule) - len(transfers)
    closing = day * DAY + SLOTS[-1]
    start_by = closing
    working = [(schedule[r - 1], at) for r, at in transfers.items()]
    original = (booking for r, booking in enumerate(schedule, 1) if r not in transfers)
    for slot in schedule[: min(mine, len(SLOTS))]:
        if slot.start > closing:
            break
        working.append((next(original), slot.start))
    for booking, at in working:
        start_by = min(start_by, times[0] + _slack(booking, at, closing))
    if start_by <= now:
        return None
    end = max(
        max(transfers.values()) + SERVICE, schedule[mine - 1].finish if mine else 0
    )
    return dict(
        extra=len(transfers),
        today=len(working),
        saved=plan.saved,
        earlier=plan.earlier,
        wait_reduction=plan.advance,
        finish=end,
        slots=[dict(rank=r, start=t) for r, t in transfers.items()],
        start_by=start_by,
        usable_seconds=start_by - now,
    )


def compare(schedule: list[Booking], claimable: set[str], as_of: int, now: int):
    """Best strictly earlier plans under each of four possible extra budgets.

    This is a snapshot, not permission to take any of the hypothetical jobs.
    A budget is omitted when a smaller one does just as well. Timing and
    access checks in the caller still apply when visiting a referenced rank.
    """
    if not claimable or not schedule or as_of > now or as_of // DAY != now // DAY:
        return []
    day = as_of // DAY
    first = earliest(as_of)
    times = tuple(
        range(
            first, min(first + len(SLOTS) * SERVICE, day * DAY + SLOTS[-1] + 1), SERVICE
        )
    )
    if not times:
        return []
    rows = []
    best = EMPTY
    closing = day * DAY + SLOTS[-1]
    for plan in _partitions(schedule, claimable, times, closing, now):
        if plan[:3] <= best[:3]:
            continue
        candidate = _scenario(plan, schedule, times, day, now)
        if candidate:
            best = plan
            rows.append(candidate)
    return rows
