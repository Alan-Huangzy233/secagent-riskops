"""Verify live, unprobed write windows against the frozen R2 input oracle."""

from __future__ import annotations

from fractions import Fraction
from itertools import permutations
import random
from pathlib import Path

if __package__:
    from . import r2_writes_plan as plan, r2_writes_report as r2
else:
    import r2_writes_plan as plan
    import r2_writes_report as r2


require = plan.require
ARMS = ("default", "batch", "window")
SEEDS = (326773, 986213)
PROFILES = ("continuous", "burst", "single")
BASE = "bd26fc665de6a4cebcd3806cf4e93eb5b44fc44a"
BASE_APP = "490b1f36df00b1019e25918a1d810782f9465346560ca40883d64d8a6952e21f"
BASE_TREE = "10ca58bc35ca120b88d0f91208293c3f140b0cab5862b9c63053033b666bcabc"
SETTINGS = dict(
    journal_mode="wal",
    synchronous=2,
    busy_timeout=30000,
    wal_autocheckpoint=1000,
    page_size=4096,
    foreign_keys=1,
)


def _same(x, y):
    return plan.encode(x) == plan.encode(y)


def source(root: Path, *, baseline=False):
    info = plan.identity(root)
    if baseline:
        entries = {
            path.relative_to(root).as_posix(): [
                int(bool(path.stat().st_mode & 0o111)),
                plan.sha_file(path, 16 * 1024**2),
            ]
            for path in plan._tree(root)
        }
        require(
            info["app_sha256"] == BASE_APP
            and len(entries) == 753
            and plan.digest(entries) == BASE_TREE,
            "wrong_base",
        )
    return info


def harness():
    return {
        **plan.harness_identity(),
        **{
            name: plan.sha_file(plan.ROOT / "scripts" / name)
            for name in ("r3_stream.py", "r3_stream_worker.py", "r3_stream_report.py")
        },
    }


def design(mode, profile, seed):
    require(profile in PROFILES and seed in SEEDS, "unknown_stream")
    common = plan.design(mode)
    pairs = common["pairs"]["new20"]
    return dict(
        mode=mode,
        profile=profile,
        seed=seed,
        arms=list(ARMS),
        trials=common["trials"],
        pairs=pairs,
        burst=dict(continuous=pairs, burst=8, single=1)[profile],
        preload=common["preload"],
        sources=list(plan.SOURCES),
        case="new20",
        capacity=20,
        stamp=plan.STAMP,
        targets=plan.TARGETS,
        probes=False,
        order="balanced_permutations_v1",
        accounting="open_and_close_at_boundaries_v1",
    )


def orders(spec, trial):
    rng = random.Random(spec["seed"] + 100 * trial)
    for _ in range(spec["pairs"] // 6):
        choices = list(permutations(ARMS))
        rng.shuffle(choices)
        yield from choices
    if spec["pairs"] % 6:
        require(spec["pairs"] % 6 == 3, "order_balance")
        row = rng.sample(ARMS, 3)
        choices = [row[i:] + row[:i] for i in range(3)]
        rng.shuffle(choices)
        yield from choices


def boundaries(spec, index):
    width = spec["burst"]
    return (index - 1) % width == 0, index == spec["pairs"] or index % width == 0


def _manifest(data, oracle):
    spec = data["design"]
    require(
        data["format"] == "r3-stream-1"
        and data["clock"] == "perf_counter_ns"
        and _same(spec, design(spec["mode"], spec["profile"], spec["seed"])),
        "design_changed",
    )
    sources = data["sources"]
    require(
        sources["base_commit"] == BASE
        and sources["base_tree"] == BASE_TREE
        and sources["base"]["app_sha256"] == BASE_APP
        and sources["candidate"]["store_sha256"] != sources["base"]["store_sha256"]
        and set(sources["harness"]) == set(harness())
        and all(plan.is_digest(v) for v in sources["harness"].values()),
        "provenance",
    )
    for label in ("base", "candidate"):
        ident = sources[label]
        require(
            type(ident["app_files"]) is int
            and ident["app_files"] > 0
            and all(
                plan.is_digest(ident[k])
                for k in (
                    "app_sha256",
                    "project_sha256",
                    "store_sha256",
                    "totals_sha256",
                )
            ),
            "app_identity",
        )
    workers = data["workers"]
    require(set(workers) == set(ARMS), "worker_set")
    pids = set()
    for arm, w in workers.items():
        pid = w["pid"]
        require(
            w["arm"] == arm
            and type(pid) is int
            and pid > 0
            and pid not in pids
            and _same(w["source"], sources["candidate" if arm == "window" else "base"])
            and w["python"] == data["python"]
            and w["sqlite"] == data["sqlite"]
            and _same(w["harness"], sources["harness"]),
            "worker_identity",
        )
        pids.add(pid)
    seed = data["seed"]
    require(
        plan.is_digest(seed["sha256"])
        and type(seed["bytes"]) is int
        and type(seed["mismatches"]) is int,
        "seed",
    )
    r2.check_scan(seed, oracle.snapshot(), "rc", SETTINGS)


def measure(sample, spec, body, before, after):
    require(
        sample["input_sha256"] == plan.digest(body)
        and _same(sample["receipt"], plan.expected_receipt("new20", body))
        and any(_same(sample["read"], v) for v in (before, after)),
        "sample_content",
    )
    t = sample["offsets_ns"]
    extra = {"read_start", "read_end", "begin", "prepared", "draining", "end"}
    require(
        set(t) == {v for _, v in r2.PHASES.values()} | extra
        and all(type(n) is int for n in t.values()),
        "time_fields",
    )
    start, stop = boundaries(spec, sample["pair"])
    require(
        t["begin"] <= t["prepared"] <= min(0, t["read_start"])
        and t["end"] >= t["draining"] >= max(t["read_end"], t["returned"])
        and (t["prepared"] > t["begin"]) is start
        and (t["end"] > t["draining"]) is stop,
        "window_accounting",
    )
    values = {k: t[b] - (t[a] if a else 0) for k, (a, b) in r2.PHASES.items()}
    cost = t["prepared"] - t["begin"] + t["end"] - t["draining"]
    overlap = min(t["read_end"], t["returned"]) - max(0, t["read_start"])
    values.update(
        open=t["prepared"] - t["begin"],
        drain=t["end"] - t["draining"],
        total=t["returned"],
        read=t["read_end"] - t["read_start"],
        overlap=max(0, overlap),
        charged=t["returned"] + cost,
        span=t["end"] - t["begin"],
    )
    require(
        all(n >= 0 for n in values.values())
        and min(values[k] for k in ("execute", "commit", "read", "total")) > 0,
        "timer_order",
    )
    if t["read_end"] < t["commit_start"]:
        require(_same(sample["read"], before), "future_read")
    if t["read_start"] > t["committed"]:
        require(_same(sample["read"], after), "stale_read")
    wal = sample["wal_bytes"]
    require(
        set(wal) == {"before", "at_close", "after_calls", "after_drain"}
        and all(type(n) is int and 0 <= n <= plan.MAX_FILE for n in wal.values())
        and wal["at_close"] > 0
        and (not start or wal["before"] == 0)
        and (not stop or wal["after_drain"] == 0)
        and (stop or wal["after_calls"] == wal["after_drain"])
        and ((wal["after_calls"] > 0) is (sample["arm"] == "window")),
        "wal_lifecycle",
    )
    return values


def changes(rows, base, metric):
    rates = {}
    for label, (key, p, sign) in r2.KEYS.items():
        if key == "total":
            key = metric
        old, new = (
            Fraction(r2.percentile([v[key] for _, v in rows[arm]], p))
            for arm in (base, "window")
        )
        rates[label] = sign * 100 * (new - old) / old
    return rates


def _profile(rows):
    ids = [s["sequence"] for s, _ in rows]
    return dict(
        ms={key: r2._profile([v[key] for _, v in rows], ids) for key in rows[0][1]},
        aggregate_ms={
            key: sum(v[key] for _, v in rows) / 1e6
            for key in ("open", "drain", "total", "charged", "span")
        },
        wal_peak_bytes=max(max(s["wal_bytes"].values()) for s, _ in rows),
        overlap_count=sum(v["overlap"] > 0 for _, v in rows),
        restart_count=sum(v["open"] > 0 for _, v in rows),
    )


def summarize(data, entries, checks):
    spec = data["design"]
    oracle = plan.Oracle.preload(plan.design(spec["mode"]))
    _manifest(data, oracle)
    require(
        len(entries) == spec["trials"] * spec["pairs"] * len(ARMS)
        and len(checks) == spec["trials"],
        "sample_count",
    )
    head = plan.digest(data)
    previous = sequence = 0
    history = {
        (base, metric): []
        for base in ARMS[:2]
        for metric in ("total", "charged", "span")
    }
    results = []
    for trial, check in enumerate(checks, 1):
        require(type(check["trial"]) is int and check["trial"] == trial, "trial_order")
        rows = {arm: [] for arm in ARMS}
        truth = oracle.fork()
        for index, order in enumerate(orders(spec, trial), 1):
            body = plan.batch("new20", index)
            before, after = truth.advance("new20", body)
            for pos, arm in enumerate(order, 1):
                item = entries[sequence]
                sequence += 1
                label = dict(
                    sequence=sequence,
                    previous=head,
                    trial=trial,
                    pair=index,
                    position=pos,
                    arm=arm,
                )
                require(_same({k: item[k] for k in label}, label), "sample_order")
                actual = measure(item, spec, body, before, after)
                started = item["started_ns"]
                t = item["offsets_ns"]
                require(
                    type(started) is int and started + t["begin"] >= previous,
                    "sample_overlap",
                )
                previous = started + t["end"]
                if rows[arm]:
                    require(
                        rows[arm][-1][0]["wal_bytes"]["after_drain"]
                        == item["wal_bytes"]["before"],
                        "wal_gap",
                    )
                rows[arm].append((item, actual))
                head = plan.digest(item)
        require(
            check["sample_head"] == head
            and set(check["terminal"]) == set(ARMS)
            and type(check["end_ns"]) is int
            and check["end_ns"] >= previous,
            "trial_check",
        )
        previous = check["end_ns"]
        for arm, target in check["terminal"].items():
            require(
                target["seed_sha256"] == data["seed"]["sha256"]
                and target["batch_writes"] is (arm != "default")
                and plan.is_digest(target["file_sha256"])
                and type(target["bytes"]) is int
                and type(target["mismatches"]) is int
                and type(target["rss_bytes"]) is int
                and target["rss_bytes"] > 0,
                "trial_source",
            )
            r2.check_scan(target, truth.snapshot(), "rc", SETTINGS)
        for (base, metric), values in history.items():
            values.append(changes(rows, base, metric))
        results.append(
            dict(
                trial=trial,
                metrics={arm: _profile(samples) for arm, samples in rows.items()},
                same_batch_file=check["terminal"]["window"]["file_sha256"]
                == check["terminal"]["batch"]["file_sha256"],
                deltas={
                    f"{base}_{metric}": r2._rounded(v[-1])
                    for (base, metric), v in history.items()
                },
            )
        )
        head = plan.digest(check)
    return dict(
        mode=spec["mode"],
        profile=spec["profile"],
        seed=spec["seed"],
        samples=sequence,
        groups=results,
        receipt_sha256=head,
        decisions={
            f"{base}_{metric}": r2.decision(spec["mode"], trials)
            for (base, metric), trials in history.items()
        },
    )
