"""Compare advance notice for a hypothetical third reviewer's midnight visit.

Only built-in anonymous releases. No real calendar, identity lookup, dispatch
or system configuration. The original flexible reservations remain binding.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from typing import NamedTuple

if not __package__:
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root), str(root / "backend")]

from scripts import r3_capacity as storage
from scripts import r3_capacity_model as model
from scripts import r3_early as early
from scripts import r3_notice_inputs as spec

PIN = "93637761331b089b4d0bfc6a5c8be5f6d4320366fc86ed4517b1d7a6c070b370"
D, S = spec.DAY, model.SERVICE
PRIMARY = "hour_3"
OPTIONS = {
    f"{style}_{hours}": (style, hours * 3600)
    for hours in spec.LEADS
    for style in ("hour", "short")
}
CONTROLS = ("fixed", "flex", "relief")
check = storage._require


class Trial(NamedTuple):
    series: model.Series
    days: list[dict[str, int | None]]


def _schedule(reserved, name, known):
    """Consume only a prefix that was ready strictly before the decision.

    A later arrival can use an idle place in an already booked hour. It can
    never open or extend the hour. A short visit consumes exactly one slot
    per known reservation, up to four. The only mutable history consists of
    previous starts, reviewer availability and counts of known reservations.
    """
    style, lead = OPTIONS[name]
    done = [0] * 4
    previous = 0
    starts = []
    workers = []
    for ready, original, person in zip(
        reserved.arrivals, reserved.starts, reserved.workers, strict=True
    ):
        day = original // D
        midnight = day * D
        if ready < midnight - lead:
            known[day] += 1
        slots = 4 if style == "hour" and known[day] else min(4, known[day])
        # The first viable early appointment at or after actual release.
        at = max(ready, previous, done[3], midnight)
        visit = (at + S - 1) // S * S
        if visit < midnight + slots * S:
            at, person = visit, 3
        else:
            at = max(ready, previous, done[person], midnight + early.OPEN)
        check(ready <= at <= original and at // D == day, "notice_missed_commitment")
        starts.append(at)
        workers.append(person)
        previous = at
        done[person] = at + S
    return model.Series(reserved.arrivals, tuple(starts), tuple(workers))


def _account(row, name, known=None, absent=frozenset()):
    bars, breaks, _ = early.account(row, name if name in CONTROLS else "relief", absent)
    check(not breaks or min(breaks) >= 39600, "notice_short_break")
    days = []
    for day, (arrivals, a, b, c, early_jobs, _, waiting, _) in enumerate(bars):
        cutoff = ready = unexpected = None
        places = 4 if name == "relief" else 0
        if name in OPTIONS:
            style, lead = OPTIONS[name]
            cutoff = day * D - lead
            ready = known[day]
            places = min(4, ready)
            if style == "hour" and ready:
                places = 4
            unexpected = max(0, c - ready)
            check(c >= min(ready, 4) and ready <= a + b + c, "notice_wrong_prefix")
        check(early_jobs == c and 0 <= c <= places, "notice_excess")
        days.append(
            dict(
                arrivals=arrivals,
                cutoff=cutoff,
                known=ready,
                places=places,
                first=a,
                second=b,
                relief=c,
                after_cutoff=unexpected,
                waiting=waiting,
            )
        )
    return Trial(row, days)


def reserve(standard, *, absent=frozenset()):
    """Given an immutable daytime FIFO roster, return all support alternatives."""
    result = {"flex": _account(standard, "flex", absent=absent)}
    result["relief"] = _account(
        early.advance(standard, "relief"), "relief", absent=absent
    )
    for name in OPTIONS:
        known = defaultdict(int)
        row = _schedule(standard, name, known)
        result[name] = _account(row, name, known, absent)
    return result


def schedules(arrivals):
    check(
        type(arrivals) in (tuple, list)
        and 0 < len(arrivals) <= model.calendar.MAX_JOBS
        and all(type(v) is int and 0 <= v < 35 * D for v in arrivals)
        and list(arrivals) == sorted(arrivals),
        "invalid_notice_arrivals",
    )
    offered = tuple(arrivals)
    fixed = _account(model._day(offered, "fixed"), "fixed")
    return {"fixed": fixed, **reserve(model._day(offered, "flex"))}


def summarize(scenarios):
    result = {}
    for name in scenarios[0]:
        trials = [item[name] for item in scenarios]
        rows = [item.series for item in trials]
        days = [d for trial in trials for d in trial.days]
        slots = sum(d["places"] for d in days)
        used = sum(d["relief"] for d in days)
        dates = sum(d["places"] > 0 for d in days)
        # The old service bound is still 8. The third person substitutes
        # for a daytime reservation and never adds daily capacity.
        metrics = model._summary(rows, "flex")
        metrics.update(
            reviewers=2 if name in ("flex", "fixed") else 3,
            days=len(days),
            visits=dates,
            places=slots,
            early_jobs=used,
            idle_places=slots - used,
            coverage_seconds=slots * S,
            first_30_coverage_seconds=sum(
                d["places"] * S for trial in trials for d in trial.days[: spec.DAYS]
            ),
            one_hour_minimum_seconds=dates * 3600,
            known=sum(d["known"] for d in days) if name in OPTIONS else None,
            after_cutoff=sum(d["after_cutoff"] for d in days)
            if name in OPTIONS
            else None,
            versus_flex=model._delta(rows, [p["flex"].series for p in scenarios]),
            versus_relief=model._delta(rows, [p["relief"].series for p in scenarios]),
        )
        if name in OPTIONS:
            check(
                metrics["versus_flex"]["later"]
                == metrics["versus_flex"]["newly_late"]
                == 0
                and metrics["versus_relief"]["earlier"] == 0
                and all(
                    metrics[k] <= result["flex"][k]
                    for k in ("late", "peak", "p95", "backlog_seconds")
                ),
                "notice_regression",
            )
        result[name] = metrics
    return result


def _sources():
    return {
        **early._sources(),
        **{
            "scripts/" + p.name: sha256(p.read_bytes()).hexdigest()
            for p in (Path(__file__), Path(spec.__file__))
        },
    }


def _workloads(split):
    manifest = json.loads(spec.MANIFEST.read_bytes())
    check(
        spec.digest(manifest) == PIN
        and manifest["generator_sha256"]
        == sha256(Path(spec.__file__).read_bytes()).hexdigest(),
        "notice_protocol_changed",
    )
    runs = list(spec.demands(split))
    check(
        len(runs) == 36
        and {n: spec.digest(t) for _, n, t in runs}
        == {n: s for n, s in manifest["streams"].items() if n.startswith(split + "-")},
        "notice_stream_changed",
    )
    return runs


def study(output, split, *, development=None, verify=False):
    check(
        type(split) is str
        and split in spec.SEEDS
        and (split == "development") == (development is None),
        "notice_split_order",
    )
    code = _sources()
    previous = (
        study(development, "development", verify=True)["seal"]
        if development is not None
        else None
    )
    series = {}
    groups = defaultdict(list)
    main = []
    for group, key, times in _workloads(split):
        plans = schedules(times)
        groups[group].append(plans)
        if group.endswith("-7"):
            main.append(plans)
        series[key] = dict(
            group=group,
            arrivals=times,
            policies={
                label: dict(
                    starts=trial.series.starts,
                    workers=trial.series.workers,
                    days=trial.days,
                )
                for label, trial in plans.items()
            },
        )
    check(len(main) == 12, "notice_missing_primary")
    primary = summarize(main)
    new, base, every = (primary[k] for k in (PRIMARY, "flex", "relief"))
    verdict = dict(
        late=new["late"] < base["late"],
        total_wait=new["backlog_seconds"] < base["backlog_seconds"],
        p95=new["p95"] <= base["p95"],
        fewer_hours=new["coverage_seconds"] < every["coverage_seconds"],
    )
    report = dict(
        primary=primary,
        groups={k: summarize(v) for k, v in groups.items()},
        verdict=verdict,
    )
    check(code == _sources(), "notice_sources_changed")
    seal = dict(
        format="notice-v1",
        split=split,
        inputs=PIN,
        code=code,
        development=previous,
        jobs=sum(len(row["arrivals"]) for row in series.values()),
        streams=len(series),
        schedules_sha256=spec.digest(series),
        report_sha256=spec.digest(report),
    )
    storage._write_or_verify(output, (series, report, seal), verify)
    return dict(
        split=split,
        seal=spec.digest(seal),
        streams=len(series),
        jobs=seal["jobs"],
        verdict=verdict,
        met=all(verdict.values()),
    )


def demo(shape, daily, hours):
    check(
        type(hours) is int
        and hours in spec.LEADS
        and type(daily) is int
        and daily in spec.RATES
        and type(shape) is str
        and shape in spec.PATTERNS,
        "notice_example",
    )
    label = f"{shape}-{daily}"
    sample = [
        schedules(t) for group, _, t in _workloads("development") if group == label
    ]
    check(len(sample) == 3, "notice_example")
    metrics = summarize(sample)
    return dict(
        synthetic=True,
        group=label,
        streams=3,
        hours=hours,
        policies={
            k: metrics[k] for k in (*CONTROLS, f"hour_{hours}", f"short_{hours}")
        },
    )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    example = modes.add_parser("demo", help="从开发集取三个匿名工作队列比较，含尾期")
    example.add_argument("--shape", choices=spec.PATTERNS, default="evening")
    example.add_argument("--daily", type=int, choices=spec.RATES, default=7)
    example.add_argument("--hours", type=int, choices=spec.LEADS, default=3)
    example.add_argument("--json", action="store_true")
    run = modes.add_parser("study")
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--split", choices=spec.SEEDS, required=True)
    run.add_argument("--development", type=Path)
    run.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.mode == "study":
        result = study(
            args.output, args.split, development=args.development, verify=args.verify
        )
    else:
        result = demo(args.shape, args.daily, args.hours)
        if not args.json:
            print(
                f"合成开发集 · 三条独立流 · {result['group']} · 提前 {args.hours} 小时决定 UTC 零点支援"
            )
            print(
                "方案 | 总件数 | 逾期 | 等待 P95 秒 | 峰值 | 支援天数 | 预留小时 | 每次至少一小时的总小时"
            )
            titles = ["固定", "日间机动", "每夜一小时", "按需一小时", "按需短窗"]
            for label, data in zip(titles, result["policies"].values(), strict=True):
                print(
                    label,
                    data["completed"],
                    data["late"],
                    data["p95"],
                    data["peak"],
                    data["visits"],
                    data["coverage_seconds"] / 3600,
                    data["one_hour_minimum_seconds"] // 3600,
                    sep=" | ",
                )
            print(
                "每人每天至多 4 件，全队每天至多 8 件。只试算，无通知、分派或自动处置。"
            )
            return
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
