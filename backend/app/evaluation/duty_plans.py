"""Seal staffing studies using only observed job identifiers and intake times.

The main contexts use one clock per stream. Only the explicitly named overload
scenario aligns two stream midnights. Its observations never enter the main
comparisons.
"""

from __future__ import annotations

from collections import Counter

from ..investigation import review_calendar as calendar
from ..investigation import review_coverage as cover
from .mixed_intake import require

DAY = calendar.DAY
DAYS = 30
ABSENT = (4, 11, 18, 25)
NORMAL = ("primary", "expanded", "absence")
COMBINED = "combined"


def _series(jobs, roster):
    rows = cover.simulate(jobs, roster)
    require(len(rows) == len(jobs), "duty_volume")
    counts = Counter()
    seats = Counter()
    shifts = Counter()
    previous = -1
    available = {1: 0, 2: 0, 3: 0}
    for item, booking in zip(jobs, rows, strict=True):
        who = booking.reviewer
        date, t = divmod(booking.start, DAY)
        require(
            booking.job == item
            and type(who) is int
            and who in (1, 2, 3)
            and type(booking.start) is int
            and not booking.rescued
            and booking.start >= max(item.available, previous, available[who])
            and booking.finish <= DAY * (date + 1)
            and booking.finish == booking.start + 900,
            "duty_order",
        )
        previous = booking.start
        available[who] = booking.finish
        counts[date] += 1
        seats[date, who] += 1
        absent = date in roster.absent
        budget = (12 if roster.policy == "extra" else 8) - 4 * absent
        require(
            counts[date] <= budget
            and seats[date, who] <= 4
            and not (who == 2 and absent),
            "duty_cap",
        )
        if roster.policy == "fixed":
            require(who in (1, 2) and t in (21600, 36000, 50400, 64800), "duty_fixed")
        elif roster.policy == "split":
            require(
                who in (1, 2) and (who - 1) * 43200 <= t <= who * 43200 - 900,
                "duty_split",
            )
        elif who == 3:
            require(roster.night_limit and (t <= 20700 or t >= 65700), "duty_night")
            overnight = date - int(t < 21600)
            shifts[overnight] += 1
            require(
                max(seats[date, 3], shifts[overnight]) <= roster.night_limit,
                "night_cap",
            )
        else:
            require(21600 <= t <= 64800, "duty_day")
    limit = cover.bounds(jobs, roster)
    high = calendar.peak(rows)
    require(
        sum(r.late for r in rows) >= limit["late_at_least"]
        and high >= limit["peak_at_least"],
        "below_lower_bound",
    )
    return dict(
        starts=[row.start for row in rows],
        reviewers=[row.reviewer for row in rows],
        bounds=limit,
        peak=high,
    )


def _context(kind, streams):
    """Each jobs[i] has exactly one starts[i] and one reviewers[i] in each policy."""
    require(
        kind in (*NORMAL, COMBINED) and len(streams) == (2 if kind == COMBINED else 1),
        "duty_context",
    )
    mode = "primary" if kind == "primary" else "expanded"
    start = streams[0][0]["first"] // DAY * DAY
    missing = (
        frozenset(start // DAY + d - 1 for d in ABSENT)
        if kind == "absence"
        else frozenset()
    )
    sources = []
    records = []
    for spec, name, result in streams:
        origin = spec["first"] // DAY * DAY
        offset = start - origin
        sources.append(dict(name=name, offset=offset))
        items = [
            (name, r["id"], r["at"] + offset)
            for r in result["items"]
            if mode == "expanded" or r["origin"] == "primary"
        ]
        require(
            len(items) == result["gates"][mode]
            and all(start <= r[2] < start + (DAYS + 2) * DAY for r in items),
            "duty_clock",
        )
        records.extend(items)
    records.sort(key=lambda r: (r[2], r[0], r[1]))
    jobs = [
        calendar.Job(name + "." + uid, t, t + cover.DUE) for name, uid, t in records
    ]
    plans = {key: _series(jobs, cover.Roster(key, missing)) for key in cover.POLICIES}
    if kind in ("primary", "expanded"):
        legacy = streams[0][2]["calendar"][mode]["policies"]
        for name, previous in (("fixed", "fifo"), ("flex", "flex")):
            old = legacy[previous]
            require(
                old["peak"] == plans[name]["peak"]
                and len(old["rows"]) == len(jobs)
                and all(
                    [a["id"], a["arrived"], a["start"], a["reviewer"]]
                    == [key, t, at, worker]
                    for a, (_, key, t), at, worker in zip(
                        old["rows"],
                        records,
                        plans[name]["starts"],
                        plans[name]["reviewers"],
                        strict=True,
                    )
                ),
                "coverage_changed_control",
            )
    return dict(
        kind=kind,
        mode=mode,
        percent=streams[0][0]["percent"],
        sources=sources,
        first=start,
        absent=sorted(missing),
        jobs=[list(r) for r in records],
        plans=plans,
    )


def schedule(streams):
    """Align only the two declared streams in the distinct stress scenario."""
    streams = list(streams)
    names = [s[1] for s in streams]
    require(
        len(set(names)) == len(streams) == 6
        and [(s[0]["index"], s[0]["percent"]) for s in streams]
        == [(n, p) for n in range(3) for p in (1, 5)],
        "duty_input_order",
    )
    regular = {
        name: {kind: _context(kind, [s]) for kind in NORMAL}
        for name, s in zip(names, streams, strict=True)
    }
    return dict(
        individual=regular, combined=_context(COMBINED, [streams[1], streams[3]])
    )
