"""Post-seal workload metrics. The predictions and bookings are never changed."""

from __future__ import annotations

from collections import Counter, defaultdict

from . import mixed_metrics as v2
from .mixed_intake import require
from .review_load import MODES, POLICIES


def _annotations(items, groups, truth):
    units, owner = v2.partition(truth)
    outcomes, _, _ = v2.match(items, units, owner)
    width = {key: len(g) for g in groups for key in g}
    metadata = {}
    for outcome in outcomes:
        item = outcome["item"]
        key = item["id"]
        metadata[key] = dict(
            positive=next(iter(outcome["positive"]["strict"]), None),
            attribution=outcome["strict"],
            origin=item["origin"],
            channel=item["channel"],
            sources=item["sources"],
            presentation="grouped" if width[key] > 1 else "individual",
            arrival_date=v2.iso(item["at"])[:10],
            mixed=outcome["mixed"],
            repeated=outcome["repeat"],
        )
    return metadata


def _verify_reference(items, series):
    peak, rows = v2.schedule(items)
    actual = [
        {k: v for k, v in booking.items() if k not in ("reviewer", "rescued")}
        for booking in series["rows"]
    ]
    require(actual == rows and series["peak"] == peak, "changed_v2_reference")


def _paired(scenario, mode):
    label, _, candidate, truth = scenario
    items = [
        r for r in candidate["items"] if mode == "expanded" or r["origin"] == "primary"
    ]
    annotations = _annotations(items, candidate["groups"][mode], truth)
    data = candidate["calendar"][mode]
    baseline = data["policies"]["fifo"]
    _verify_reference(items, baseline)
    keys = set(annotations)
    traces = {}
    for k in POLICIES:
        traces[k] = {b["id"]: b for b in data["policies"][k]["rows"]}
        require(
            keys == traces[k].keys() and len(keys) == len(data["policies"][k]["rows"]),
            "invalid_job_coverage",
        )
    pairs = []
    for key in sorted(keys):
        bookings = {p: a[key] for p, a in traces.items()}
        require(len({b["arrived"] for b in bookings.values()}) == 1, "arrival_changed")
        pairs.append((label, annotations[key], bookings))
    return annotations, pairs, data


def _outcomes(pairs, policy):
    starts, waits = [], []
    visible, now, before = set(), set(), set()
    late = saved = harmed = false = rescued = 0
    for label, meta, bookings in pairs:
        old, new = bookings["fifo"], bookings[policy]
        waits.append(new["wait"])
        starts.append(new["start"] - old["start"])
        late += new["late"]
        saved += old["late"] and not new["late"]
        harmed += new["late"] and not old["late"]
        rescued += new["rescued"]
        if meta["positive"] is None:
            false += 1
        else:
            ident = (label, meta["positive"])
            visible.add(ident)
            if not new["late"]:
                now.add(ident)
            if not old["late"]:
                before.add(ident)
    return dict(
        completed=len(waits),
        late=late,
        late_rate=v2.ratio(late, len(waits)),
        p50=v2.nearest(waits, 0.5),
        p95=v2.nearest(waits),
        p99=v2.nearest(waits, 0.99),
        longest_wait=max(waits, default=None),
        backlog_seconds=sum(waits),
        earlier=sum(t < 0 for t in starts),
        later=sum(t > 0 for t in starts),
        worst_delay=max([0, *starts]),
        newly_timely=saved,
        newly_late=harmed,
        displaced_to_rescue=rescued,
        strict_visible=len(visible),
        strict_timely=len(now),
        strict_gained=len(now - before),
        strict_lost=len(before - now),
        false_reviews=false,
    )


def _utilization(data, policy):
    latest, extra, peaks, time = [], [], [], []
    quotas, drains = Counter(), {}
    for label, one in data:
        series = one["policies"][policy]
        rows = series["rows"]
        peaks.append(series["peak"])
        if rows:
            last = max(r["arrived"] for r in rows)
            finish = max(r["finish"] for r in rows)
            latest.append(finish)
            extra.append(sum(r["start"] > last for r in rows))
            drains[label] = finish - last
        for row in rows:
            quotas[label, row["start"] // 86400, row["reviewer"]] += 1
            time.append(row["finish"] - row["start"])
    days = Counter()
    for (label, day, _), count in quotas.items():
        days[label, day] += count
    return dict(
        peak=max(peaks, default=0),
        after_last_arrival_starts=sum(extra),
        drain_by_stream=drains,
        maximum_drain_seconds=max(drains.values(), default=None),
        last_finish=max(latest, default=None),
        max_person_day=max(quotas.values(), default=0),
        max_team_day=max(days.values(), default=0),
        days_at_capacity=sum(n == 8 for n in days.values()),
        service_seconds=sum(time),
    )


def _breakdown(pairs):
    # Multi-source jobs count once per source. Affected subgroups may overlap.
    hold = defaultdict(list)
    for row in pairs:
        meta = row[1]
        for key in ("origin", "channel", "presentation", "arrival_date"):
            hold[key, meta[key]].append(row)
        for source in meta["sources"]:
            hold["source", source].append(row)
    axes = defaultdict(dict)
    for (axis, name), rows in sorted(hold.items()):
        axes[axis][name] = {tag: _outcomes(rows, tag) for tag in POLICIES}
    return dict(axes)


def _stats(parts, *, breakdown):
    pairs = [row for _, jobs, _ in parts for row in jobs]
    all_data = [(name, data) for name, _, data in parts]
    bound = sum(d["fixed_max_timely"] for _, d in all_data)
    alone = sum(d["impossible_if_alone"] for _, d in all_data)
    report = dict(fixed_max_timely=bound, impossible_if_alone=alone)
    for tag in POLICIES:
        report[tag] = values = dict(
            **_outcomes(pairs, tag), **_utilization(all_data, tag)
        )
        if tag in ("fifo", "rescue"):
            require(len(pairs) - values["late"] <= bound, "invalid_timely_bound")
        if tag != "staggered":
            require(values["late"] >= alone, "invalid_structural_count")
    if breakdown:
        report["breakdown"] = _breakdown(pairs)
    return report


def check_stream(report):
    """Return each predeclared check. Never discard unfavorable outcomes."""
    a, b = report["fifo"], report["flex"]
    return dict(
        same_work=(
            a["completed"] == b["completed"]
            and a["service_seconds"] == b["service_seconds"]
            and a["strict_visible"] == b["strict_visible"]
            and a["false_reviews"] == b["false_reviews"]
        ),
        no_later=b["later"] == 0,
        peak=b["peak"] <= a["peak"],
        wait=(b["p95"] or 0) <= (a["p95"] or 0),
        late=b["late"] <= a["late"],
        strict=b["strict_timely"] >= a["strict_timely"] and b["strict_lost"] == 0,
    )


def _high_rate_test(high):
    if not high or not high["fifo"]["completed"]:
        return None
    a, b = high["fifo"], high["flex"]
    return dict(wait=b["p95"] < a["p95"], late=b["late"] < a["late"])


def summarize(scenarios):
    """Pool actual items across independent streams. Never average percentiles."""
    notes, by_stream, checks = {}, {}, {}
    grouped = defaultdict(list)
    for scenario in scenarios:
        name, percent, _, _ = scenario
        require(name not in by_stream, "duplicate_stream")
        notes[name], by_stream[name] = {}, {}
        for mode in MODES:
            tags, pairs, data = _paired(scenario, mode)
            part = (name, pairs, data)
            grouped[str(percent), mode].append(part)
            by_stream[name][mode] = _stats([part], breakdown=False)
            notes[name][mode] = tags
        checks[name] = check_stream(by_stream[name]["expanded"])
    by_rate = defaultdict(dict)
    for (rate, mode), parts in sorted(grouped.items()):
        by_rate[rate][mode] = _stats(parts, breakdown=True)
    pooled = _high_rate_test(by_rate.get("5", {}).get("expanded"))
    met = None
    if pooled is not None and all(
        len(grouped[str(rate), "expanded"]) == 3 for rate in (1, 5)
    ):
        met = all(pooled.values()) and all(all(v.values()) for v in checks.values())
    return dict(
        by_stream=by_stream,
        by_rate=dict(by_rate),
        expanded_checks=checks,
        expanded_high_rate=pooled,
        met=met,
    ), notes
