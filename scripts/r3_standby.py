"""Offline comparison of reserved one-hour visits to two existing controls.

This assumes qualified people would be reachable at all release times and
available as requested. Reserved hours exclude on-call time, which may be
substantial. No shift, alert, external data, or production connection.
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
from scripts import r3_reserve as booking
from scripts import r3_reserve_inputs as spec

PIN = "cbf72da0e5d35a05781bc45eaa4a0a657a6634d5e86adc265bf91143ea9acfce"
DAY, HOUR = booking.DAY, booking.HOUR
CONTROLS = ("flex", "relief")
PRIMARY = "one_3"
OUTCOMES = ("late", "backlog_seconds", "p95", "waiting_at_period_end")
check = storage._require


class Trial(NamedTuple):
    series: model.Series
    detail: dict
    visits: tuple | None = None
    origin: tuple | None = None

    def export(self):
        return dict(
            starts=self.series.starts,
            workers=self.series.workers,
            visits=self.visits,
            origin=self.origin,
            **self.detail,
        )


def _control(base, name, absent):
    nightly = name == "relief"
    row = early.advance(base, name) if nightly else base
    counts, _, _ = early.account(row, name, absent)
    days = [
        [a, [x, y, h] if nightly else [x, y], waiting, int(nightly)]
        for a, x, y, h, _, _, waiting, _ in counts
    ]
    facts = dict(
        days=days,
        served_by_help=row.workers.count(3),
        prior_date=0,
        reused_daytime=None,
        changed_worker=sum(
            a != b for a, b in zip(row.workers, base.workers, strict=True)
        ),
        beyond_eight=0,
        days_over_eight=0,
        shortest_gap=23 * HOUR if nightly else None,
        late_triggers=None,
        off_hours_calls=None,
    )
    return Trial(row, facts)


def alternatives(base, absent=frozenset()):
    """Keep the original daytime roster even on dates with reviewer two away."""
    booking._validate(base, "keep", 3)
    trials = {name: _control(base, name, absent) for name in CONTROLS}
    for name, (mode, lead) in booking.OPTIONS.items():
        plan = booking.reserve(base, mode, lead)
        detail = booking.inspect(base, plan, mode, lead)
        for date, (_, by_worker, _, _) in enumerate(detail["days"]):
            if date in absent:
                limit = 4 if mode == "keep" else 4 + 4 * booking.STAFF[mode]
                check(by_worker[1] == 0 and sum(by_worker) <= limit, "absent_reviewer")
        trials[name] = Trial(plan.series, detail, plan.visits, plan.origin)
    return trials


def _cost(trials):
    days = [day for x in trials for day in x.detail["days"]]
    first = [day for x in trials for day in x.detail["days"][: spec.DAYS]]
    gaps = [x.detail["shortest_gap"] for x in trials]
    total = sum(day[3] for day in days)
    served = sum(x.detail["served_by_help"] for x in trials)
    used = served * booking.STEP
    check(
        used <= total * HOUR and served == sum(sum(day[1][2:]) for day in days),
        "incorrect_visit_usage",
    )
    cost = dict(
        days=len(days),
        visit_days=sum(day[3] > 0 for day in days),
        visits=total,
        first_30_visits=sum(day[3] for day in first),
        first_30_help=sum(sum(day[1][2:]) for day in first),
        served_by_help=served,
        coverage_seconds=total * HOUR,
        occupied_seconds=used,
        unused_seconds=total * HOUR - used,
        shortest_gap=min((t for t in gaps if t is not None), default=None),
    )
    for key in (
        "beyond_eight",
        "days_over_eight",
        "prior_date",
        "reused_daytime",
        "changed_worker",
        "off_hours_calls",
        "late_triggers",
    ):
        value = [x.detail[key] for x in trials]
        cost[key] = sum(value) if None not in value else None
    return cost


def summarize(scenarios):
    """Aggregate without pooling clients' appointments or averaging quantiles."""
    check(bool(scenarios), "empty_scenarios")
    result = {}
    for name in (*CONTROLS, *booking.OPTIONS):
        trials = [member[name] for member in scenarios]
        rows = [x.series for x in trials]
        mode = booking.OPTIONS[name][0] if name in booking.OPTIONS else None
        # _summary needs only the theoretical daily ceiling for lower bounds.
        # Actual hours, absences and per-worker limits were verified separately.
        staffing = {"one": "2+1", "two": "2+2"}.get(mode, "flex")
        metrics = model._summary(rows, staffing)
        metrics.update(
            **_cost(trials),
            reviewers=2 if name == "flex" else 3 + int(mode == "two"),
            versus_flex=model._delta(rows, [p["flex"].series for p in scenarios]),
            versus_relief=model._delta(rows, [p["relief"].series for p in scenarios]),
        )
        if name != "flex":
            check(
                metrics["versus_flex"]["later"] == 0
                and metrics["versus_flex"]["newly_late"] == 0
                and all(metrics[k] <= result["flex"][k] for k in (*OUTCOMES, "peak")),
                "reservation_regression",
            )
            if mode not in ("one", "two"):
                check(
                    metrics["prior_date"] == metrics["beyond_eight"] == 0
                    and metrics["waiting_at_period_end"]
                    == result["flex"]["waiting_at_period_end"],
                    "additional_capacity",
                )
        result[name] = metrics
    return result


def _sources():
    return {
        **early._sources(),
        **{
            "scripts/" + p.name: sha256(p.read_bytes()).hexdigest()
            for p in (Path(__file__), Path(booking.__file__), Path(spec.__file__))
        },
    }


def _workloads(split):
    manifest = json.loads(spec.PLAN.read_bytes())
    check(
        spec.digest(manifest) == PIN
        and manifest["generator_sha256"]
        == sha256(Path(spec.__file__).read_bytes()).hexdigest(),
        "reservation_protocol_changed",
    )
    rows = list(spec.demands(split))
    check(
        len(rows) == 48
        and sum(len(times) for _, _, times in rows) == 12600
        and {key: spec.digest(t) for _, key, t in rows}
        == {k: v for k, v in manifest["streams"].items() if k.startswith(split + "-")},
        "reservation_demand_changed",
    )
    return rows


def study(output, split, *, development=None, verify=False):
    check(
        type(split) is str
        and split in spec.SEEDS
        and (split == "development") == (development is None)
        and type(verify) is bool,
        "reservation_split_order",
    )
    code = _sources()
    previous = (
        study(development, "development", verify=True)["seal"]
        if development is not None
        else None
    )
    series = {}
    groups = defaultdict(list)
    totals = defaultdict(list)
    for group, key, times in _workloads(split):
        trials = alternatives(model._day(tuple(times), "flex"))
        groups[group].append(trials)
        totals[group.split("-")[-1]].append(trials)
        series[key] = dict(
            group=group,
            arrivals=times,
            policies={label: trial.export() for label, trial in trials.items()},
        )
    check(
        len(totals) == 4
        and all(len(v) == 12 for v in totals.values())
        and len(groups) == 16
        and all(len(v) == 3 for v in groups.values()),
        "missing_scenarios",
    )
    daily = {k: summarize(v) for k, v in totals.items()}
    primary = daily["10"]
    verdict = {k: primary[PRIMARY][k] < primary["flex"][k] for k in OUTCOMES}
    report = dict(
        by_daily=daily,
        groups={k: summarize(v) for k, v in groups.items()},
        verdict=verdict,
    )
    check(code == _sources(), "reservation_sources_changed")
    seal = dict(
        format="reserve-v1",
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


def demo(pattern, daily, lead):
    check(
        type(pattern) is str
        and pattern in spec.PATTERNS
        and type(daily) is int
        and daily in spec.RATES
        and type(lead) is int
        and lead in spec.LEADS,
        "invalid_reservation_demo",
    )
    label = f"{pattern}-{daily}"
    examples = [
        alternatives(model._day(tuple(t), "flex"))
        for group, _, t in _workloads("development")
        if group == label
    ]
    check(len(examples) == 3, "missing_scenarios")
    table = summarize(examples)
    policies = (*CONTROLS, *(f"{mode}_{lead}" for mode in booking.STAFF))
    return dict(
        synthetic=True,
        group=label,
        streams=3,
        lead_hours=lead,
        requires_on_call=True,
        policies={name: table[name] for name in policies},
    )


def _table(out):
    print(
        f"合成开发集 · {out['group']} · 三条独立流合计 · 通知到开工须间隔超过 {out['lead_hours']} 小时"
    )
    print(
        "方案 | 日上限 | 件数 | 超时 | 等待 P95 秒 | 峰值 | 月末等待 | 实际超出每天 8 件的总量 | 支援预约小时 | 空置分钟 | 非日间请求"
    )
    for label, row in zip(
        ("日间机动", "每夜一小时", "按需守 8", "按需加 4", "按需加 8"),
        out["policies"].values(),
        strict=True,
    ):
        print(
            label,
            row["places_per_day"],
            row["completed"],
            row["late"],
            row["p95"],
            row["peak"],
            row["waiting_at_period_end"],
            row["beyond_eight"],
            row["visits"],
            row["unused_seconds"] // 60,
            row["off_hours_calls"] if row["off_hours_calls"] is not None else "—",
            sep=" | ",
        )
    print(
        "按需支援假设随时有人能接到预约且能履约，预约小时含收尾，不含待命。模拟不发通知、不分配人员。"
    )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    example = modes.add_parser("demo", help="试算内置的合成队列")
    example.add_argument("--pattern", choices=spec.PATTERNS, default="wave")
    example.add_argument("--daily", type=int, choices=spec.RATES, default=10)
    example.add_argument("--lead", type=int, choices=spec.LEADS, default=3)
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
        result = demo(args.pattern, args.daily, args.lead)
        if not args.json:
            _table(result)
            return
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
