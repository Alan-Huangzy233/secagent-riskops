"""Read-only personal estimates over the full, already-authorized duty list.

Nothing here claims or completes a review, spends quota or creates a roster.
The user supplies only today's remaining personal capacity. Durations and
eligibility are never taken from the browser.
"""

from __future__ import annotations

from collections import Counter

from pydantic import Field

from ..investigation import review_calendar as cal
from ..investigation.access import digest
from .base import require
from .identity import Command
from .shift_schema import Filter

CURSOR_SECONDS = 300
CATEGORIES = ("expired", "too_late", "at_risk", "in_time", "unknown")
SKIPPED = ("archived", "pending", "not_actionable")


class Estimate(Command):
    filters: Filter = Field(default_factory=Filter)
    day_utc: int = Field(ge=0, le=2932896)
    remaining_today: int = Field(ge=0, le=4)
    cursor: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{43}$")
    limit: int = Field(20, ge=1, le=20)


def _skip(item):
    if item["status"] == "archived":
        return "archived"
    if item["actions"] == ["cancel"]:
        return "pending"
    if not item["actions"]:
        return "not_actionable"
    return None


def _appointments(as_of, remaining):
    """Fixed personal counterfactual under the same declared daily cap."""
    day = as_of // cal.DAY
    while True:
        for offset in cal.SLOTS:
            at = day * cal.DAY + offset
            if at >= as_of and remaining:
                remaining -= 1
                yield at
        day += 1
        remaining = len(cal.SLOTS)


def _category(booking, as_of):
    due = booking.job.due
    if due is None:
        return "unknown"
    # This application treats the *instant* an offer expires as ineligible.
    # Apply that conservative boundary in the desk, even for a case deadline.
    # The separate offline v2/v3 SLA explicitly accepts completion at deadline.
    if as_of >= due:
        return "expired"
    if cal.earliest(as_of) + cal.SERVICE >= due:
        return "too_late"
    if booking.finish >= due:
        return "at_risk"
    return "in_time"


def _position(scope, cmd, nav, now, guided):
    require(cmd.day_utc == now // cal.DAY, "expired", 409)
    key = digest(
        [
            "review-hours-v1",
            scope,
            cmd.day_utc,
            cmd.remaining_today,
            cmd.limit,
            guided,
        ]
    )
    if cmd.cursor is None:
        return key, now, 0, nav.clock() + CURSOR_SECONDS
    (snapshot_time, offset), expires = nav.read_private(cmd.cursor, key)
    require(0 <= now - snapshot_time < CURSOR_SECONDS, "expired", 409)
    return key, snapshot_time, offset, expires


def project(items, counts, scope, cmd, nav, now, *, guided):
    """Keep every authorized row, including the ineligible ones, reachable."""
    key, as_of, offset, expires = _position(scope, cmd, nav, now, guided)
    tasks, blocked = {}, []
    reasons = Counter()
    jobs = []
    for item in items:
        reason = _skip(item)
        if reason:
            reasons[reason] += 1
            blocked.append((item, dict(excluded=reason)))
            continue
        iid = item["incident_id"]
        # 'since' follows the current workflow transition, not the first
        # observation. The server materializes wait_seconds on every read.
        since = now - item["wait_seconds"]
        require(since <= as_of, "expired", 409)
        jobs.append(cal.Job(iid, since, item["due"]))
        tasks[iid] = item
    schedule = cal.flexible(
        jobs, reviewers=1, as_of=as_of, remaining=cmd.remaining_today
    )
    slots = _appointments(as_of, cmd.remaining_today)
    totals = Counter()
    results = []
    today = earlier = saved = 0
    risk = None
    for index, booking in enumerate(schedule):
        fixed = next(slots)
        require(booking.start <= fixed, "unavailable", 503)
        item = tasks[booking.job.key]
        category = _category(booking, as_of)
        totals[category] += 1
        today += booking.start // cal.DAY == cmd.day_utc
        earlier += booking.start < fixed
        saved += category == "in_time" and fixed + cal.SERVICE >= item["due"]
        if risk is None and category == "at_risk":
            risk = index
        results.append(
            (
                item,
                dict(
                    rank=index + 1,
                    category=category,
                    start=booking.start,
                    finish=booking.finish,
                    wait_seconds=booking.wait,
                    fixed_start=fixed,
                ),
            )
        )
    results.extend(blocked)
    require(len(results) == len(items), "unavailable", 503)
    require(offset == 0 or 0 < offset < len(results), "expired", 409)

    def page(position):
        if position is None or position < 0 or position >= len(results):
            return None
        start = position // cmd.limit * cmd.limit
        return nav.save_private(key, (as_of, start), expires)

    end = offset + cmd.limit
    return dict(
        as_of=as_of,
        counts=counts,
        items=[
            dict(row, estimate=projection) for row, projection in results[offset:end]
        ],
        previous=page(offset - cmd.limit),
        next=page(end),
        here=page(offset),
        projection=dict(
            day_utc=cmd.day_utc,
            valid_seconds=max(
                0,
                int(
                    min(
                        expires - nav.clock(),
                        as_of + CURSOR_SECONDS - now,
                        (cmd.day_utc + 1) * cal.DAY - now,
                    )
                ),
            ),
            remaining_today=cmd.remaining_today,
            eligible=len(schedule),
            visible=len(items),
            offset=offset,
            service_seconds=cal.SERVICE,
            today=today,
            earlier=earlier,
            newly_in_time=saved,
            finish=schedule[-1].finish if schedule else None,
            categories={c: totals[c] for c in CATEGORIES},
            excluded={r: reasons[r] for r in SKIPPED},
            first_page=page(0) if offset else None,
            first_at_risk=page(risk),
            first_excluded=page(len(schedule)),
        ),
    )
