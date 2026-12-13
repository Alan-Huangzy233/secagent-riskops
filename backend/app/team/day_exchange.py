"""A same-day what-if for the personal projection. No queue or account access."""

from __future__ import annotations

from itertools import permutations

from ..investigation.review_calendar import Booking, DAY, SERVICE, SLOTS


def _limit(today, order):
    """Latest integer first start preserving both closing time and strict deadlines."""
    last = today[0].start // DAY * DAY + SLOTS[-1]
    latest = last - SERVICE * (len(today) - 1)
    saved = delayed = 0
    for position, original in enumerate(order):
        prior = today[original]
        due = prior.job.due
        # Moving forward is reserved for jobs which will actually be saved.
        # Preserve the exact positions of unknown and unsalvageable work.
        if due is None:
            if position != original:
                return None
            continue
        if prior.finish >= due:
            if position == original:
                continue
            if position > original or today[position].finish >= due:
                return None
            saved += 1
        elif position != original:
            # Existing on-time items can yield exactly one appointment.
            if position != original + 1 or today[position].finish >= due:
                return None
            delayed += 1
        latest = min(latest, due - 1 - SERVICE * (position + 1))
    return saved, delayed, latest


def preview(today: list[Booking], now: int):
    """Try at most 24 orders for one person's existing consecutive appointments.

    Only offer improvements. Both the service slots and the reference list
    are immutable. The client gets local ranks, never a new action token.
    """
    if not 2 <= len(today) <= len(SLOTS):
        return None
    if any(
        row.start != today[0].start + SERVICE * i
        or row.start // DAY != now // DAY
        or row.reviewer != 1
        for i, row in enumerate(today)
    ):
        return None
    choices = []
    for order in permutations(range(len(today))):
        result = _limit(today, order)
        if result:
            saved, delayed, latest = result
            if saved and latest > now and latest >= today[0].start:
                choices.append((-saved, delayed, -latest, order))
    if not choices:
        return None
    negative_saved, delayed, negative_latest, order = min(choices)
    return dict(
        order=[rank + 1 for rank in order],
        saved=-negative_saved,
        delayed=delayed,
        start_by=-negative_latest,
        usable_seconds=-negative_latest - now,
    )
