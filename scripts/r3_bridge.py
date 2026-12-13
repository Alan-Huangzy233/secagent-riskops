"""Earlier second-shift starts with a per-item no-delay guarantee.

The existing split plan remains the reservation. Only the arrival and the
current and earlier reservations are needed. No identity or truth is used
to advance a start. This module has no app, filesystem or live queue access.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict

DAY, HALF, UNIT, SLA = 86400, 43200, 900, 28800
MINUTES = (0, 15, 30, 45, 60, 120)
PRIMARY = "30"
MODES = ("primary", "expanded", "absence")


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def advance(arrivals, booked, people, minutes):
    """Return the same workers' earliest FIFO starts within their original days."""
    _need(type(minutes) is int and minutes in MINUTES, "bridge_minutes")
    free = {1: 0, 2: 0}
    reserved = {1: 0, 2: 0}
    previous = previous_arrival = previous_slot = 0
    budget = Counter()
    earlier = []
    for ready, slot, person in zip(arrivals, booked, people, strict=True):
        _need(
            type(person) is int
            and person in (1, 2)
            and type(ready) is int
            and type(slot) is int
            and previous_arrival <= ready <= slot
            and max(previous_slot, reserved[person]) <= slot,
            "bridge_order",
        )
        day, clock = divmod(slot, DAY)
        opening = HALF * (person - 1)
        budget[day, person] += 1
        _need(
            opening <= clock <= opening + HALF - UNIT and budget[day, person] <= 4,
            "bridge_reservation",
        )
        first = day * DAY + opening - (60 * minutes if person == 2 else 0)
        # Each argument is at most slot: the previous actual starts and same
        # person's finish are bounded by their reserved counterparts.
        at = max(ready, first, free[person], previous)
        _need(at <= slot and at // DAY == day, "bridge_delay")
        earlier.append(at)
        reserved[person] = slot + UNIT
        free[person] = at + UNIT
        previous, previous_arrival, previous_slot = at, ready, slot
    return earlier


def _pack(group):
    arrivals = [t for _, _, t in group["jobs"]]
    base = group["plans"]["split"]
    people = base["reviewers"]
    first = group["first"]
    _need(first % DAY == 0 and bool(arrivals) and arrivals[0] >= first, "bridge_period")
    incoming = Counter((t - first) // DAY for t in arrivals)
    output = {}
    for n in MINUTES:
        starts = advance(arrivals, base["starts"], people, n)
        if not n:
            _need(starts == base["starts"], "bridge_reference")
        days = []
        total = max(30, 1 + (starts[-1] - first) // DAY)
        for d in range(total):
            days.append([incoming[d], 0, 0, 0, 0, 0])
        for t, person in zip(starts, people, strict=True):
            day, second = divmod(t - first, DAY)
            _need(not (person == 2 and t // DAY in group["absent"]), "bridge_absent")
            line = days[day]
            line[person] += 1
            if person == 2 and second < HALF:
                line[3] += 1
                line[4] += min(HALF - second, UNIT)
        waiting = 0
        for row in days:
            offered, am, pm, early, seconds, _ = row
            waiting += offered - am - pm
            row[5] = waiting
            _need(
                waiting >= 0 and early <= pm and seconds <= min(early * UNIT, n * 60),
                "bridge_limit",
            )
        _need(not waiting, "bridge_tail")
        output[str(n)] = dict(starts=starts, days=days)
    return output


def build(original):
    return dict(
        individual={
            s: {mode: _pack(c[mode]) for mode in MODES}
            for s, c in original["individual"].items()
        },
        combined=_pack(original["combined"]),
    )


def _change(pairs, key):
    before = key + "_at"
    saved = lost = earlier = later = worst = best = 0
    old_hits = set()
    new_hits = set()
    for row in pairs:
        delta = row["at"] - row[before]
        earlier += delta < 0
        later += delta > 0
        worst = max(worst, delta)
        best = max(best, -delta)
        then = row[before] + UNIT <= row["ready"] + SLA
        now = row["at"] + UNIT <= row["ready"] + SLA
        saved += now and not then
        lost += then and not now
        label = row["match"]
        if label is not None:
            if then:
                old_hits.add(label)
            if now:
                new_hits.add(label)
    return dict(
        earlier=earlier,
        later=later,
        worst_delay=worst,
        best_advance=best,
        newly_timely=saved,
        newly_late=lost,
        strict_gained=len(new_hits - old_hits),
        strict_lost=len(old_hits - new_hits),
    )


def _metrics(contexts, key, notes):
    peak = pending = tail = drain = false_reviews = days = early = seconds = added = (
        late_arrivals
    ) = 0
    earliest = None
    pairs = []
    for group, plans in contexts:
        seq = plans[key]
        starts = seq["starts"]
        original = group["plans"]
        end = group["first"] + 30 * DAY
        rows = seq["days"]
        pending += rows[29][-1]
        days += sum(r[3] > 0 for r in rows)
        early += sum(r[3] for r in rows)
        seconds += sum(r[4] for r in rows)
        added += sum(
            int(key) * 60
            for i in range(len(rows))
            if group["first"] // DAY + i not in group["absent"]
        )
        tail = max(tail, starts[-1] + UNIT - end)
        drain = max(drain, starts[-1] + UNIT - group["jobs"][-1][-1])
        for i, ((name, uid, t), at) in enumerate(
            zip(group["jobs"], starts, strict=True)
        ):
            peak = max(peak, i + 1 - bisect_left(starts, t))
            late_arrivals += t >= end
            if original["split"]["reviewers"][i] == 2 and at % DAY < HALF:
                earliest = at % DAY if earliest is None else min(earliest, at % DAY)
            label = notes[name][group["mode"]][uid]["positive"]
            false_reviews += label is None
            pairs.append(
                dict(
                    ready=t,
                    at=at,
                    match=(name, label) if label is not None else None,
                    split_at=original["split"]["starts"][i],
                    flex_at=original["flex"]["starts"][i],
                )
            )
    waits = sorted(p["at"] - p["ready"] for p in pairs)
    matched = [p for p in pairs if p["match"] is not None]

    def nearest(p):
        return waits[(p * len(waits) - 1) // 100]

    return dict(
        completed=len(pairs),
        service_seconds=UNIT * len(pairs),
        strict_visible=len({p["match"] for p in matched}),
        false_reviews=false_reviews,
        strict_timely=len(
            {p["match"] for p in matched if p["at"] + UNIT <= p["ready"] + SLA}
        ),
        late=sum(w + UNIT > SLA for w in waits),
        p50=nearest(50),
        p95=nearest(95),
        p99=nearest(99),
        longest_wait=waits[-1],
        backlog_seconds=sum(waits),
        peak=peak,
        waiting_at_period_end=pending,
        arrival_after_period=late_arrivals,
        clearance_after_period_seconds=tail,
        drain_seconds=drain,
        early_jobs=early,
        early_days=days,
        early_service_seconds=seconds,
        added_coverage_seconds=added,
        earliest_early_start=earliest,
        versus_flex=_change(pairs, "flex"),
        versus_split=_change(pairs, "split"),
    )


def _summary(contexts, notes, prior):
    table = {str(n): _metrics(contexts, str(n), notes) for n in MINUTES}
    zero = table["0"]
    extra = {
        "early_jobs",
        "early_days",
        "early_service_seconds",
        "added_coverage_seconds",
        "earliest_early_start",
        "versus_flex",
        "versus_split",
    }
    for name in zero.keys() - extra:
        _need(
            name in prior
            and type(prior[name]) is type(zero[name])
            and zero[name] == prior[name],
            "bridge_comparator",
        )
    for val in table.values():
        diff = val["versus_split"]
        _need(
            not any(diff[k] for k in ("later", "newly_late", "strict_lost"))
            and all(
                val[k] == zero[k]
                for k in (
                    "completed",
                    "strict_visible",
                    "false_reviews",
                    "service_seconds",
                )
            )
            and all(
                val[k] <= zero[k]
                for k in (
                    "late",
                    "p95",
                    "peak",
                    "backlog_seconds",
                    "waiting_at_period_end",
                )
            )
            and val["strict_timely"] >= zero["strict_timely"],
            "bridge_regression",
        )
    return table


def summarize(reference, plans, notes, coverage):
    by_stream = {}
    by_rate = defaultdict(dict)
    entries = defaultdict(list)
    for name, groups in reference["individual"].items():
        results = by_stream[name] = {}
        for mode in MODES:
            group = groups[mode]
            paired = (group, plans["individual"][name][mode])
            entries[str(group["percent"]), mode].append(paired)
            results[mode] = _summary(
                [paired], notes, coverage["by_stream"][name][mode]["split"]
            )
    for (rate, mode), group in entries.items():
        _need(len(group) == 3, "bridge_groups")
        by_rate[rate][mode] = _summary(
            group, notes, coverage["by_rate"][rate][mode]["split"]
        )
    both = _summary(
        [(reference["combined"], plans["combined"])],
        notes,
        coverage["combined"]["split"],
    )
    high = by_rate["5"]["expanded"]
    return dict(
        by_rate=dict(by_rate),
        by_stream=by_stream,
        combined=both,
        reference="0",
        primary=PRIMARY,
        all_scenarios=1 + sum(len(x) for x in by_stream.values()),
        fewer_late=high[PRIMARY]["late"] < high["0"]["late"],
    )
