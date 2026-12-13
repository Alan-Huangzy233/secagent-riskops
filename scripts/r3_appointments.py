"""Compare two-person fixed review times, without a live queue or analyst actions."""

from __future__ import annotations

import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

if not __package__:
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root), str(root / "backend")]

from app.investigation import review_calendar as day
from scripts import r3_appointments_inputs as spec
from scripts import r3_capacity as capacity
from scripts import r3_rotation as calendar

PIN = "169ebb0cdfc9fb6be263801230652f71dab793767d88fecd764f8f731b9f067b"
check = capacity._require


def _code():
    return {
        **capacity._sources(),
        **{
            "scripts/" + p.name: sha256(p.read_bytes()).hexdigest()
            for p in (Path(__file__), Path(spec.__file__), Path(calendar.__file__))
        },
    }


def _registered(split):
    manifest = json.loads(spec.MANIFEST.read_bytes())
    check(spec.digest(manifest) == PIN, "appointment_protocol_changed")
    check(
        manifest["generator_sha256"]
        == sha256(Path(spec.__file__).read_bytes()).hexdigest(),
        "generator_changed",
    )
    records = list(spec.demands(split))
    expected = {
        key: value
        for key, value in manifest["streams"].items()
        if key.startswith(split + "-")
    }
    check(
        len(records) == len(expected) == 36
        and expected == {name: spec.digest(times) for _, name, times in records},
        "appointment_arrivals_changed",
    )
    return [(group, name, times, None) for group, name, times in records]


def _analyze(inputs, phase, study):
    by_name = defaultdict(list)
    traces = {}
    primary = []
    for group, name, times, prior in inputs:
        check(name not in traces, "repeated_appointment_stream")
        plans = calendar.appointments(times, phase)
        if prior is not None:
            capacity._unchanged(plans, prior)
        by_name[group].append(plans)
        traces[name] = dict(group=group, **calendar.timeline(plans, phase))
        if group.endswith("-7"):
            primary.append(plans)
    pooled = None
    result = None
    if study:
        check(len(primary) == 12, "appointment_primary_missing")
        pooled = calendar.summarize(primary)
        result = calendar.verdict(pooled)
    return traces, dict(
        groups={k: calendar.summarize(v) for k, v in by_name.items()},
        primary=pooled,
        verdict=result,
    )


def _output(folder, split, inputs, source, ref, earlier, code, *, verify):
    if earlier is None:
        check(
            split == "development" and source == "appointments", "development_required"
        )
        phase, scores = calendar.fit()
    else:
        phase, scores = earlier["phase"], None
    series, report = _analyze(inputs, phase, source == "appointments")
    report.update(fit=scores, phase=phase)
    check(code == _code(), "appointment_source_changed")
    seal = dict(
        format="fixed-appointments-v1",
        source=source,
        inputs=ref,
        split=split,
        code=code,
        development=earlier["seal"] if earlier else None,
        streams=len(series),
        jobs=sum(len(row["arrivals"]) for row in series.values()),
        schedules_sha256=spec.digest(series),
        report_sha256=spec.digest(report),
    )
    capacity._write_or_verify(folder, (series, report, seal), verify)
    return dict(
        seal=spec.digest(seal),
        split=split,
        source=source,
        phase=phase,
        jobs=seal["jobs"],
        streams=seal["streams"],
        verdict=report["verdict"],
    )


def study(output, split, *, development=None, verify=False):
    check(
        split in spec.SEEDS and (split == "development") == (development is None),
        "appointment_split_order",
    )
    code = _code()
    earlier = (
        study(development, "development", verify=True)
        if development is not None
        else None
    )
    return _output(
        output,
        split,
        _registered(split),
        "appointments",
        PIN,
        earlier,
        code,
        verify=verify,
    )


def diagnose(output, forecast, *, development, verify=False):
    """The already disclosed v4 results are retrospective, never a phase selector."""
    code = _code()
    earlier = study(development, "development", verify=True)
    split, ref, inputs = capacity._v4(forecast)
    return _output(output, split, inputs, "v4", ref, earlier, code, verify=verify)


def _clock(t):
    hour, second = divmod(t, 3600)
    return f"{hour:02}:{second // 60:02}"


def demo(shape, daily):
    check(
        shape in spec.SHAPES and type(daily) is int and daily in spec.LOADS,
        "unknown_demo",
    )
    table = _registered("development")
    phase, _ = calendar.fit()
    subset = [
        calendar.appointments(t, phase)
        for k, _, t, _ in table
        if k == f"{shape}-{daily}"
    ]
    return dict(
        phase=phase,
        fixed=[_clock(t) for t in day.SLOTS],
        even=[_clock(t) for t in calendar.offsets(calendar.EVEN)],
        fitted=[_clock(t) for t in calendar.offsets(phase)],
        paired=[_clock(t) for t in calendar.PAIRED],
        forecasts=calendar.summarize(subset),
    )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    one = modes.add_parser("demo", help="compare three anonymous development streams")
    one.add_argument("--shape", choices=spec.SHAPES, default="steady")
    one.add_argument("--daily", type=int, choices=spec.LOADS, default=7)
    one.add_argument("--json", action="store_true")
    for name in ("study", "diagnose"):
        stage = modes.add_parser(name)
        stage.add_argument("--output", required=True, type=Path)
        stage.add_argument("--development", required=name == "diagnose", type=Path)
        stage.add_argument("--verify", action="store_true")
        if name == "study":
            stage.add_argument("--split", required=True, choices=spec.SEEDS)
        else:
            stage.add_argument("--forecast", required=True, type=Path)
    args = parser.parse_args()
    if args.mode == "demo":
        result = demo(args.shape, args.daily)
        if not args.json:
            print(
                "两人每天各 4 个名额，每件 15 分钟。以下为 3 组独立合成队列的开发样本。"
            )
            print("UTC 固定到场时间。原班每个时点两人，其他方案按半日分班。")
            for key in ("fixed", "even", "paired", "fitted"):
                print(f"{key:<7}", "  ".join(result[key]))
            print("flex 可在日间机动，1+1 需要上、下半日分别有人随时开工。")
            print("方案       总量   逾期   峰值   等待P95秒  新增逾期  窗外开工")
            for name, r in result["forecasts"].items():
                print(
                    f"{name:<8}{r['completed']:>6}{r['late']:>7}{r['peak']:>7}{r['p95']:>11}"
                    f"{r['versus_fixed']['newly_late']:>10}{r['off_hours']:>10}"
                )
            print(
                "新增逾期以原固定班为对照。窗外指 UTC 06:00 至 18:00 以外开工。未改动任何班表。"
            )
            return
    elif args.mode == "study":
        result = study(
            args.output, args.split, development=args.development, verify=args.verify
        )
    else:
        result = diagnose(
            args.output, args.forecast, development=args.development, verify=args.verify
        )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
