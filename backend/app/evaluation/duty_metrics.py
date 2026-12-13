"""Score sealed coverage forecasts without changing job order or demand."""

from __future__ import annotations

from collections import Counter, defaultdict

from ..investigation.review_coverage import POLICIES
from .duty_plans import DAY, DAYS, NORMAL
from .mixed_intake import require
from .mixed_metrics import nearest, ratio

PRIMARY = "night_4"
CONTROL = "flex"


def _outcome(contexts, notes, policy):
    """Pool waiting times and unique (stream, episode) keys across contexts."""
    visible, ontime, prior_ontime = set(), set(), set()
    waits = []
    shift_change = []
    busy_nights = set()
    false = late = saved = harmed = off_hours = relief = 0
    no_window = volume = extra_places = waiting_at_end = not_arrived = 0
    peak = peak_floor = max_day = drain = after_horizon = 0
    for group, c in enumerate(contexts):
        arm = c["plans"][policy]
        base = c["plans"][CONTROL]
        peak = max(peak, arm["peak"])
        limit = arm["bounds"]
        peak_floor = max(peak_floor, limit["peak_at_least"])
        no_window += limit["no_window"]
        volume += limit["additional_daily_limit"]
        horizon = c["first"] + DAYS * DAY
        usage = Counter()
        for (name, uid, t), at, person, reference in zip(
            c["jobs"], arm["starts"], arm["reviewers"], base["starts"], strict=True
        ):
            due = t + 28800
            too_late = at + 900 > due
            prior = reference + 900 > due
            waits.append(at - t)
            shift_change.append(at - reference)
            late += too_late
            saved += prior and not too_late
            harmed += too_late and not prior
            day, second = divmod(at, DAY)
            usage[day] += 1
            off_hours += not 21600 <= second <= 64800
            if person == 3:
                relief += 1
                busy_nights.add((group, day - int(second < 21600)))
            waiting_at_end += t < horizon <= at
            not_arrived += t >= horizon
            label = notes[name][c["mode"]][uid]["positive"]
            if label is None:
                false += 1
            else:
                key = (name, label)
                visible.add(key)
                if not too_late:
                    ontime.add(key)
                if not prior:
                    prior_ontime.add(key)
        max_day = max(max_day, max(usage.values(), default=0))
        extra_places += sum(
            max(0, n - (4 if date in c["absent"] else 8)) for date, n in usage.items()
        )
        if c["jobs"]:
            finish = arm["starts"][-1] + 900
            drain = max(drain, finish - c["jobs"][-1][-1])
            after_horizon = max(after_horizon, finish - horizon)
    return dict(
        completed=len(waits),
        service_seconds=900 * len(waits),
        strict_visible=len(visible),
        false_reviews=false,
        strict_timely=len(ontime),
        strict_gained=len(ontime - prior_ontime),
        strict_lost=len(prior_ontime - ontime),
        late=late,
        late_rate=ratio(late, len(waits)),
        newly_timely=saved,
        newly_late=harmed,
        earlier=sum(n < 0 for n in shift_change),
        later=sum(n > 0 for n in shift_change),
        worst_delay=max([0, *shift_change]),
        p50=nearest(waits, 0.50),
        p95=nearest(waits),
        p99=nearest(waits, 0.99),
        longest_wait=max(waits, default=None),
        peak=peak,
        backlog_seconds=sum(waits),
        drain_seconds=drain,
        waiting_at_period_end=waiting_at_end,
        arrival_after_period=not_arrived,
        clearance_after_period_seconds=after_horizon,
        peak_day_workload=max_day,
        off_hours=off_hours,
        third_person_jobs=relief,
        third_person_shifts=len(busy_nights),
        above_day_budget=extra_places,
        no_window=no_window,
        additional_daily_limit=volume,
        late_at_least=no_window + volume,
        peak_at_least=peak_floor,
    )


def _group(contexts, notes):
    result = {k: _outcome(contexts, notes, k) for k in POLICIES}
    reference = result[CONTROL]
    for key, group in result.items():
        require(
            all(
                group[m] == reference[m]
                for m in (
                    "completed",
                    "service_seconds",
                    "strict_visible",
                    "false_reviews",
                )
            )
            and group["late"] >= group["late_at_least"]
            and group["peak"] >= group["peak_at_least"]
            and (key == "extra" or group["above_day_budget"] == 0),
            "duty_totals",
        )
    return result


def days(c, policy):
    """Return every day of the observation window plus the full drain."""
    plan = c["plans"][policy]
    arrivals = Counter(record[2] // DAY for record in c["jobs"])
    starts = Counter(
        (t // DAY, p) for t, p in zip(plan["starts"], plan["reviewers"], strict=True)
    )
    first = c["first"] // DAY
    after = max(first + DAYS, 1 + max((day for day, _ in starts), default=first))
    outstanding = 0
    rows = []
    for day in range(first, after):
        people = [starts[day, i] for i in (1, 2, 3)]
        incoming = arrivals[day]
        outstanding += incoming - sum(people)
        cap = (12 if policy == "extra" else 8) - 4 * (day in c["absent"])
        require(outstanding >= 0 and sum(people) <= cap, "duty_balance")
        rows.append(
            dict(
                day=day,
                arrivals=incoming,
                people=people,
                cap=cap,
                after_period=day >= first + DAYS,
                waiting_at_close=outstanding,
            )
        )
    require(outstanding == 0, "undrained")
    return rows


def _checks(group):
    a, b = group[CONTROL], group[PRIMARY]
    return dict(
        no_later=b["later"] == b["newly_late"] == b["above_day_budget"] == 0,
        peak=b["peak"] <= a["peak"],
        wait=(b["p95"] or 0) <= (a["p95"] or 0),
        late=b["late"] <= a["late"],
        strict=b["strict_lost"] == 0 and b["strict_timely"] >= a["strict_timely"],
    )


def summarize(schedule, notes, reference):
    stream, checks, daily = {}, {}, {}
    aggregate = defaultdict(list)
    require(
        schedule["individual"].keys() == notes.keys() == reference["by_stream"].keys(),
        "duty_universe",
    )
    for name, parts in schedule["individual"].items():
        stream[name], daily[name] = {}, {}
        for kind in NORMAL:
            c = parts[kind]
            aggregate[str(c["percent"]), kind].append(c)
            report = stream[name][kind] = _group([c], notes)
            daily[name][kind] = {p: days(c, p) for p in POLICIES}
            if kind != "absence":
                for here, then in (("fixed", "fifo"), ("flex", "flex")):
                    old = reference["by_stream"][name][kind][then]
                    require(
                        all(
                            report[here][m] == old[m]
                            for m in (
                                "completed",
                                "late",
                                "p95",
                                "peak",
                                "strict_visible",
                                "strict_timely",
                                "false_reviews",
                                "backlog_seconds",
                            )
                        ),
                        "prior_gate_changed",
                    )
        checks[name] = _checks(stream[name]["expanded"])
    pooled = defaultdict(dict)
    for (rate, kind), contexts in aggregate.items():
        require(len(contexts) == 3, "duty_seeds")
        pooled[rate][kind] = _group(contexts, notes)
    high = pooled["5"]["expanded"]
    a, b = high[CONTROL], high[PRIMARY]
    improvement = dict(
        late=b["late"] < a["late"], wait=a["p95"] is not None and b["p95"] < a["p95"]
    )
    ok = all(improvement.values()) and all(all(k.values()) for k in checks.values())
    both = schedule["combined"]
    extra = _group([both], notes)
    daily["combined"] = {p: days(both, p) for p in POLICIES}
    return dict(
        control=CONTROL,
        primary=PRIMARY,
        expanded_checks=checks,
        expanded_high_rate=improvement,
        met=ok,
        by_stream=stream,
        by_rate=dict(pooled),
        combined=extra,
    ), daily
