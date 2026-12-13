"""Offline staffing estimates. Only built-in synthetic arrivals are accepted.

Run with "demo" for one example, "study" for the preregistered arrivals or
"backcheck" for one of the two known v4 forecast files. Evidence is written
only in a new directory under a private parent. --verify recomputes all rows.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys

if not __package__:
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root), str(root / "backend")]

from scripts import r3_capacity_inputs as inputs, r3_capacity_model as model
from scripts.r2_inputs import private_new

ROOT = Path(__file__).resolve().parents[1]

PIN = "7bcbd9a668bcceabc9d46d8c04e8285f460059570b6fd9670a7db1fee279b1f0"
FORECASTS = {
    "329a93766ab38d43d7daaa5a1d2b054fa1a47517199b7737101831f7cb100d67": "development",
    "0a11524ff1cf51f0bc89067b7024d939fb268f1f37dd6526249c39a92d8f59dc": "holdout",
}
FILES = ("series.json.gz", "report.json", "seal.json")
LIMIT = 64 * 1024**2


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _wire(item):
    return json.dumps(
        item, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def _sources():
    return {
        p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
        for p in (
            Path(__file__).resolve(),
            Path(inputs.__file__).resolve(),
            Path(model.__file__).resolve(),
            Path(model.calendar.__file__).resolve(),
            ROOT / "scripts/r2_inputs.py",
        )
    }


def _private(folder):
    _require(
        folder.is_absolute()
        and folder.resolve(strict=True) == folder
        and folder.is_dir()
        and folder.stat().st_uid == os.geteuid()
        and not folder.stat().st_mode & 0o077,
        "private_capacity_directory_required",
    )


def _read(file):
    _private(file.parent)
    before = file.lstat()
    _require(
        stat.S_ISREG(before.st_mode)
        and before.st_uid == os.geteuid()
        and before.st_nlink == 1
        and not before.st_mode & 0o077
        and before.st_size <= LIMIT,
        "invalid_capacity_file",
    )
    with os.fdopen(
        os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as reader:
        opened = os.fstat(reader.fileno())
        _require(os.path.samestat(opened, before), "capacity_file_replaced")
        if file.suffix == ".gz":
            with gzip.GzipFile(fileobj=reader) as stream:
                data = stream.read(LIMIT + 1)
        else:
            data = reader.read(LIMIT + 1)
        after = file.lstat()
        _require(
            len(data) <= LIMIT
            and os.path.samestat(after, before)
            and after.st_ctime_ns == before.st_ctime_ns,
            "capacity_file_changed",
        )
    return data


def _write_or_verify(folder, records, verify):
    if not verify:
        private_new(folder)
    _private(folder)
    for filename, item in zip(FILES, records, strict=True):
        path = folder / filename
        raw = _wire(item)
        _require(len(raw) <= LIMIT, "capacity_file_too_large")
        if not verify:
            with path.open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(
                    gzip.compress(raw, compresslevel=6, mtime=0)
                    if path.suffix == ".gz"
                    else raw
                )
                file.flush()
                os.fsync(file.fileno())
        _require(_read(path) == raw, "capacity_record_changed")
    _require(
        sorted(p.name for p in folder.iterdir()) == sorted(FILES),
        "unexpected_capacity_file",
    )


def _study(split):
    manifest = json.loads(inputs.PLAN.read_bytes())
    _require(inputs.digest(manifest) == PIN, "capacity_manifest_changed")
    rows = [r for r in manifest["streams"] if r["split"] == split]
    demand = list(inputs.streams(split))
    check = dict(**inputs.header(), streams=[spec for spec, _ in demand])
    header = dict(manifest, streams=rows)
    _require(inputs.digest(check) == inputs.digest(header), "capacity_input_changed")
    for spec, times in demand:
        group = f"{spec['profile']}-{spec['daily']}"
        yield group, f"{group}-{spec['seed']}", times, None


def _v4(file):
    # Check the byte seal *before* parsing. No truth, arbitrary case export
    # or caller-supplied roster can enter this retrospective comparison.
    raw = _read(file)
    fingerprint = sha256(raw).hexdigest()
    _require(fingerprint in FORECASTS, "unrecognized_synthetic_forecast")
    data = json.loads(raw)
    rows = []
    for name, item in sorted(data["individual"].items()):
        for mode in ("primary", "expanded"):
            group = item[mode]
            key = f"{mode}-{group['percent']}"
            rows.append((key, f"{key}-{name}", group))
    rows.append(("combined", "combined", data["combined"]))
    return (
        FORECASTS[fingerprint],
        fingerprint,
        [
            (key, label, [t - g["first"] for _, _, t in g["jobs"]], g)
            for key, label, g in rows
        ],
    )


def _unchanged(options, context):
    for name, ref in (("fixed", "fixed"), ("flex", "flex"), ("1+1", "split")):
        old = context["plans"][ref]
        new = options[name]
        _require(
            [at + context["first"] for at in new.starts] == old["starts"]
            and list(new.workers) == old["reviewers"],
            "v4_comparator_changed",
        )


def _primary(results):
    checks = {}
    for profile in inputs.PROFILES:
        policies = results[profile + "-14"]["policies"]
        old, new = policies["1+1"], policies["2+2"]
        checks[profile] = dict(
            no_delay=new["versus_pair"]["later"] == 0,
            reduced_late=new["late"] < old["late"],
            reduced_p95=new["p95"] < old["p95"],
        )
    return dict(by_profile=checks, met=all(all(r.values()) for r in checks.values()))


def _analyze(rows, *, split, source, reference, development=None):
    code = _sources()
    series = {}
    groups = defaultdict(list)
    for name, label, times, previous in rows:
        _require(label not in series, "duplicate_capacity_stream")
        choices = model.schedules(times)
        if previous is not None:
            _unchanged(choices, previous)
        series[label] = dict(group=name, **model.timeline(choices))
        groups[name].append(choices)
    _require(groups, "empty_capacity_study")
    summaries = {name: model.report(plans) for name, plans in groups.items()}
    report = dict(
        groups=summaries,
        primary=_primary(summaries) if source == "study" else None,
    )
    _require(_sources() == code, "capacity_source_changed")
    seal = dict(
        format=1,
        split=split,
        source=source,
        inputs=reference,
        code=code,
        development=development,
        streams=len(series),
        jobs=sum(len(s["arrivals"]) for s in series.values()),
        policies=len(model.POLICIES),
        schedules_sha256=inputs.digest(series),
        report_sha256=inputs.digest(report),
    )
    return series, report, seal


def _record(folder, rows, verify, **context):
    series, report, seal = _analyze(rows, **context)
    _write_or_verify(folder, (series, report, seal), verify)
    return dict(
        seal=inputs.digest(seal),
        source=seal["source"],
        split=seal["split"],
        streams=seal["streams"],
        jobs=seal["jobs"],
        primary=report["primary"],
    )


def study(output, split, *, development=None, verify=False):
    _require(
        split in inputs.SEEDS and (split == "development") == (development is None),
        "capacity_partition_order",
    )
    code = _sources()
    earlier = None
    if development is not None:
        earlier = study(development, "development", verify=True)["seal"]
        _require(_sources() == code, "capacity_source_changed")
    return _record(
        output,
        _study(split),
        verify,
        split=split,
        source="study",
        reference=PIN,
        development=earlier,
    )


def backcheck(output, file, *, verify=False):
    split, digest, rows = _v4(file)
    return _record(output, rows, verify, split=split, source="v4", reference=digest)


def demo(profile, daily, morning, afternoon):
    sample = inputs.demand(
        "development", inputs.SEEDS["development"][0], daily, profile
    )
    key = f"{morning}+{afternoon}"
    _require(key in model.ROSTERS, "invalid_capacity_staffing")
    summary = model.report([model.schedules(sample)])
    return dict(
        profile=profile,
        daily=daily,
        selected=key,
        explanation="合成到达，固定每天每人最多 4 件，每件 15 分钟。只回看既有需求，不分配人员。",
        **summary,
    )


def _print_demo(result):
    print(result["explanation"])
    print("UTC 上午、下午各一班。人数和可用时段均为假设。")
    print(
        "排班       人数   日上限   完成   逾期   排队峰值   等待P95(秒)   比日内机动更晚"
    )
    for name in dict.fromkeys(["fixed", "flex", "1+1", result["selected"]]):
        row = result["policies"][name]
        print(
            f"{name:<9} {row['reviewers']:>4} {row['places_per_day']:>7} {row['completed']:>6} {row['late']:>6} {row['peak']:>7} {row['p95']:>12} {row['versus_flex']['later']:>13}"
        )
    print("fixed 为原定时排班，flex 为原班内机动，a+b 为上午 a 人、下午 b 人。")
    for k, title in (
        ("least_staff", "全部按时"),
        ("least_staff_preserving_start", "全部按时且无一件比机动更晚"),
    ):
        print(title + "的最少人数方案为 " + ("、".join(result[k]) or "枚举范围内无解"))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    action = p.add_subparsers(dest="action", required=True)
    sample = action.add_parser("demo", help="one anonymous 30-day development example")
    sample.add_argument("--profile", choices=inputs.PROFILES, default="uniform")
    sample.add_argument("--daily", type=int, choices=inputs.RATES, default=14)
    sample.add_argument("--morning", type=int, choices=model.SIZES, default=2)
    sample.add_argument("--afternoon", type=int, choices=model.SIZES, default=2)
    sample.add_argument("--json", action="store_true")
    run = action.add_parser("study", help="frozen arrivals without labels")
    run.add_argument("--split", required=True, choices=inputs.SEEDS)
    run.add_argument("--development", type=Path)
    check = action.add_parser(
        "backcheck", help="diagnostics on a known synthetic v4 file"
    )
    check.add_argument("--forecasts", type=Path, required=True)
    for cmd in (run, check):
        cmd.add_argument("--output", type=Path, required=True)
        cmd.add_argument("--verify", action="store_true")
    args = p.parse_args()
    if args.action == "demo":
        result = demo(args.profile, args.daily, args.morning, args.afternoon)
        if not args.json:
            _print_demo(result)
            return
    elif args.action == "study":
        result = study(
            args.output, args.split, development=args.development, verify=args.verify
        )
    else:
        result = backcheck(args.output, args.forecasts, verify=args.verify)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
