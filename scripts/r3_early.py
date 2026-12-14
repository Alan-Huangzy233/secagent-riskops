"""Advance reserved reviews into brief UTC visits, retaining every decision.

All arrivals and appointments are synthetic. No dispatch, account or service
integration. Opening a window at midnight can sharply shorten overnight breaks.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

if not __package__:
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root), str(root / "backend")]

from scripts import r3_appointments_inputs as common
from scripts import r3_capacity as capacity
from scripts import r3_capacity_model as model
from scripts import r3_early_inputs as spec

PIN = "30b188ab2b7700ef151f2776149a7866c8300ad57894aeec0e8e6c2ffd33dd9e"
D = model.DAY
S = model.SERVICE
OPEN, CLOSE = model.calendar.SLOTS[0], model.calendar.SLOTS[-1]
VISITS = {"flex": 0, "pair_1": 1, "pair_2": 2, "pair_3": 3, "pair_4": 4, "relief": 4}
POLICIES = ("fixed", *VISITS)
check = capacity._require


def _sources():
    return {
        **capacity._sources(),
        **{
            "scripts/" + p.name: sha256(p.read_bytes()).hexdigest()
            for p in (Path(__file__), Path(spec.__file__), Path(common.__file__))
        },
    }


def advance(reserved: model.Series, policy: str) -> model.Series:
    """Compress a FIFO prefix. The virtual day plan is never consumed twice.

    All day limits are already reserved on the same calendar date. A day slot
    remains available if the early shift cannot help. Each of release, the
    original worker's availability, the previous start and the day opening
    is no later than the reserved start, by induction over that day's prefix.
    """
    check(type(policy) is str and policy in VISITS, "unknown_early_policy")
    places = VISITS[policy]
    done = [0] * 4
    previous = 0
    starts = []
    workers = []
    for ready, day_start, person in zip(
        reserved.arrivals, reserved.starts, reserved.workers, strict=True
    ):
        origin = (day_start // D) * D
        check(
            person in (1, 2) and origin + OPEN <= day_start <= origin + CLOSE,
            "wrong_day_assignment",
        )
        early = 3 if policy == "relief" else person
        first = max(ready, previous, done[early], origin)
        visit = ((first + S - 1) // S) * S
        if visit < origin + places * S:
            at, person = visit, early
        else:
            at = max(ready, previous, done[person], origin + OPEN)
        check(at <= day_start, "reserved_start_would_slip")
        starts.append(at)
        workers.append(person)
        previous = at
        done[person] = at + S
    return model.Series(reserved.arrivals, tuple(starts), tuple(workers))


def schedules(arrivals):
    check(
        type(arrivals) in (tuple, list)
        and 0 < len(arrivals) <= model.calendar.MAX_JOBS
        and all(type(x) is int and 0 <= x < 35 * D for x in arrivals)
        and list(arrivals) == sorted(arrivals),
        "invalid_early_arrivals",
    )
    times = tuple(arrivals)
    fixed = model._day(times, "fixed")
    control = model._day(times, "flex")
    return {
        "fixed": fixed,
        "flex": control,
        **{policy: advance(control, policy) for policy in tuple(VISITS)[1:]},
    }


def account(row, policy, absent=frozenset()):
    """Count every occupied or unused place including partial and idle days.

    Day records contain offered, reviewer 1/2/3 counts, early starts, unused
    early seats, jobs still waiting, and distinct reviewers at early visits.
    """
    check(policy in POLICIES, "unknown_early_policy")
    places = VISITS.get(policy, 0)
    relief = policy == "relief"
    days = max(spec.DAYS, row.starts[-1] // D + 1)
    check(
        tuple(sorted(row.starts)) == row.starts
        and min(row.starts) >= 0
        and days <= 35 + len(row.starts),
        "early_order",
    )
    offered = Counter(t // D for t in row.arrivals)
    bars = [[offered[i], 0, 0, 0, 0, 0, 0, 0] for i in range(days)]
    last_end = {}
    first_start = {}
    early_people = set()
    breaks = []
    longest = 0
    for ready, at, who in zip(row.arrivals, row.starts, row.workers, strict=True):
        day, offset = divmod(at, D)
        prev = last_end.get(who)
        check(
            who in (1, 2, 3)
            and not (who == 2 and day in absent)
            and at >= ready
            and (prev is None or at >= prev),
            "early_overlap",
        )
        bar = bars[day]
        bar[who] += 1
        check(
            bar[who] <= 4 and sum(bar[1:4]) <= (4 if day in absent else 8),
            "early_quota",
        )
        if offset < OPEN:
            check(
                offset % S == 0 and offset < places * S and (who == 3) == relief,
                "early_time",
            )
            bar[4] += 1
            if (day, who) not in early_people:
                bar[7] += 1
                early_people.add((day, who))
        else:
            check(
                who != 3
                and offset <= CLOSE
                and (policy != "fixed" or offset in model.calendar.SLOTS),
                "day_time",
            )
        if (day, who) not in first_start:
            first_start[day, who] = at
            if prev is not None:
                breaks.append(at - prev)
        last_end[who] = at + S
        longest = max(longest, at + S - first_start[day, who])
    waiting = 0
    for day, bar in enumerate(bars):
        capacity_today = places * (1 if relief or day in absent else 2)
        bar[5] = capacity_today - bar[4]
        waiting += bar[0] - sum(bar[1:4])
        bar[6] = waiting
        check(bar[5] >= 0 and waiting >= 0, "negative_early_balance")
    check(waiting == 0, "unserved_early_demand")
    return bars, breaks, longest


def summarize(items):
    reference = [p["flex"] for p in items]
    table = {}
    for name in POLICIES:
        rows = [p[name] for p in items]
        # Even for the third-person comparison the total limit stays at eight.
        base = model._summary(rows, "flex")
        base["reviewers"] = 3 if name == "relief" else 2
        base["versus_flex"] = model._delta(rows, reference)
        records = [account(row, name) for row in rows]
        bars = [b for days, _, _ in records for b in days]
        breaks = [v for _, spans, _ in records for v in spans]
        early = sum(b[4] for b in bars)
        unused = sum(b[5] for b in bars)
        base.update(
            calendar_days=len(bars),
            early_jobs=early,
            early_days=sum(b[4] > 0 for b in bars),
            early_reviewer_days=sum(b[7] for b in bars),
            unused_early_places=unused,
            extra_coverage_seconds=(early + unused) * S,
            period_coverage_seconds=len(rows)
            * spec.DAYS
            * (1 if name == "relief" else 2)
            * VISITS.get(name, 0)
            * S,
            occupied_early_seconds=early * S,
            between_workdays=len(breaks),
            gaps_below_8h=sum(t < 28800 for t in breaks),
            gaps_below_11h=sum(t < 39600 for t in breaks),
            shortest_gap=min(breaks, default=None),
            longest_daily_span=max(r[-1] for r in records),
            reserved_gap=(D - CLOSE - S)
            + (OPEN if name in ("fixed", "flex", "relief") else 0),
        )
        table[name] = base
        if name not in ("flex", "fixed"):
            check(
                base["versus_flex"]["later"] == base["versus_flex"]["newly_late"] == 0
                and all(
                    base[key] <= table["flex"][key]
                    for key in ("p95", "late", "peak", "backlog_seconds")
                ),
                "early_regression",
            )
    return table


def _registered(split):
    manifest = json.loads(spec.MANIFEST.read_bytes())
    check(
        common.digest(manifest) == PIN
        and manifest["generator_sha256"]
        == sha256(Path(spec.__file__).read_bytes()).hexdigest(),
        "early_protocol_changed",
    )
    check(manifest["duties"] == list(POLICIES), "early_policies_changed")
    streams = list(spec.demands(split))
    expected = {
        n: h for n, h in manifest["streams"].items() if n.startswith(split + "-")
    }
    check(
        len(streams) == len(expected) == 36
        and {n: common.digest(t) for _, n, t in streams} == expected,
        "early_demand_changed",
    )
    return streams


def study(output, split, *, development=None, verify=False):
    check(
        split in spec.SEEDS and (split == "development") == (development is None),
        "early_split_order",
    )
    code = _sources()
    earlier = (
        study(development, "development", verify=True)["seal"]
        if development is not None
        else None
    )
    traces = {}
    groups = defaultdict(list)
    primary = []
    for group, label, times in _registered(split):
        plans = schedules(times)
        groups[group].append(plans)
        traces[label] = dict(
            group=group,
            arrivals=times,
            policies={
                k: dict(starts=v.starts, workers=v.workers, days=account(v, k)[0])
                for k, v in plans.items()
            },
        )
        if group.endswith("-7"):
            primary.append(plans)
    check(len(primary) == 12, "early_primary_missing")
    result = summarize(primary)
    verdict = {k: result["pair_2"][k] < result["flex"][k] for k in ("late", "p95")}
    report = dict(
        groups={k: summarize(v) for k, v in groups.items()},
        primary=result,
        verdict=verdict,
    )
    check(code == _sources(), "early_source_changed")
    seal = dict(
        format="early-v1",
        inputs=PIN,
        split=split,
        code=code,
        development=earlier,
        streams=len(traces),
        jobs=sum(len(g["arrivals"]) for g in traces.values()),
        schedules_sha256=common.digest(traces),
        report_sha256=common.digest(report),
    )
    capacity._write_or_verify(output, (traces, report, seal), verify)
    return dict(
        split=split,
        seal=common.digest(seal),
        jobs=seal["jobs"],
        streams=len(traces),
        verdict=verdict,
        met=all(verdict.values()),
    )


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--split", required=True, choices=spec.SEEDS)
    p.add_argument("--development", type=Path)
    p.add_argument("--verify", action="store_true")
    args = p.parse_args()
    report = study(
        args.output, args.split, development=args.development, verify=args.verify
    )
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
