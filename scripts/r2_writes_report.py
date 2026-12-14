"""Recompute the full experiment from the plan, raw samples and terminal checks."""

from __future__ import annotations

from fractions import Fraction
import statistics

if __package__:
    from . import r2_writes_plan as plan
else:
    import r2_writes_plan as plan

require = plan.require
PHASES = {
    "normalize": (None, "connect_start"),
    "connect": ("connect_start", "connected"),
    "setup": ("connected", "lock_start"),
    "write_lock": ("lock_start", "acquired"),
    "execute": ("acquired", "commit_start"),
    "commit": ("commit_start", "committed"),
    "after_commit": ("committed", "probe_start"),
    "wal_probe": ("probe_start", "close_start"),
    "close": ("close_start", "closed"),
    "return": ("closed", "returned"),
}
WAL = ("before", "at_close", "after_writer", "after_calls", "after_checkpoint")
KEYS = dict(
    execute_p50_improvement=("execute", 50, -1),
    total_p95_regression=("total", 95, 1),
    read_p50_regression=("read", 50, 1),
)


def _same(left, right):
    # Python would otherwise accept True as 1 or an omitted boolean as zero.
    return plan.encode(left) == plan.encode(right)


def _check_storage(observation, arm, settings):
    require(_same(observation["settings"], settings), "persistence_drift")
    expected = [] if arm == "no_triggers" else list(plan.TRIGGERS)
    require(observation["triggers"] == expected, "triggers_changed")


def check_begin(initial, arm, seed):
    _check_storage(initial, arm, seed["settings"])
    require(
        initial["batch_writes"] is (arm == "candidate")
        and initial["seed_sha256"] == seed["seed_sha256"]
        and _same(initial["source_counts"], seed["snapshot"]["sources"]),
        "initial_state",
    )


def check_scan(actual, expected, arm, settings):
    _check_storage(actual, arm, settings)
    active = arm != "no_triggers"
    require(_same(actual["snapshot"], expected), "receipt_reconciliation")
    require(
        _same(
            actual["totals"], dict(ready=active, differing_groups=0 if active else None)
        )
        and actual["mismatches"] == 0
        and 0 < actual["bytes"] <= plan.MAX_FILE,
        "source_reconciliation",
    )


def check_manifest(manifest, oracle):
    design = manifest["design"]
    require(
        manifest["format"] == 1
        and _same(design, plan.design(design["mode"]))
        and (
            manifest["clock"] == "perf_counter_ns"
            or (manifest["clock"] == "virtual" and design["mode"] == "smoke")
        ),
        "design_changed",
    )
    sources = manifest["sources"]
    require(
        sources["baseline_sha256"] == plan.RC_SHA256
        and sources["rc"]["app_sha256"] == plan.RC_APP_SHA256
        and sources["candidate"]["store_sha256"] != sources["rc"]["store_sha256"]
        and set(sources["harness"]) == set(plan.harness_identity())
        and all(plan.is_digest(v) for v in sources["harness"].values()),
        "provenance",
    )
    for identity in (sources["rc"], sources["candidate"]):
        require(
            identity["app_files"] > 0
            and all(
                plan.is_digest(identity[k])
                for k in (
                    "app_sha256",
                    "store_sha256",
                    "totals_sha256",
                    "project_sha256",
                )
            ),
            "identity",
        )
    workers = manifest["workers"]
    require(
        set(workers) == set(plan.ARMS)
        and len({item["pid"] for item in workers.values()}) == 3,
        "worker_isolation",
    )
    for arm, item in workers.items():
        identity = sources["candidate" if arm == "candidate" else "rc"]
        require(
            item["arm"] == arm
            and item["pid"] > 0
            and item["loaded_store_sha256"] == identity["store_sha256"]
            and item["loaded_totals_sha256"] == identity["totals_sha256"]
            and item["harness"] == sources["harness"]
            and item["python"] == manifest["python"]
            and item["sqlite"] == manifest["sqlite"],
            "worker_identity",
        )
    seed = manifest["seed"]
    settings = seed["settings"]
    require(
        plan.is_digest(seed["seed_sha256"])
        and settings["journal_mode"] == "wal"
        and settings["synchronous"] == 2
        and settings["wal_autocheckpoint"] > 0
        and settings["busy_timeout"] == 30_000
        and settings["foreign_keys"] == 1
        and settings["page_size"] > 0,
        "persistence",
    )
    check_scan(seed, oracle.snapshot(), "rc", settings)


def phases(sample):
    t = sample["offsets_ns"]
    require(
        set(t)
        == {end for _, end in PHASES.values()}
        | {
            "read_start",
            "read_end",
            "checkpoint_start",
            "checkpoint_end",
            "checkpoint_sql_start",
            "checkpoint_sql_end",
        }
        and all(type(v) is int for v in t.values()),
        "timer_fields",
    )
    values = {
        key: t[end] - (t[begin] if begin else 0) for key, (begin, end) in PHASES.items()
    }
    values.update(
        total=t["returned"],
        read=t["read_end"] - t["read_start"],
        read_overlap=max(
            0, min(t["read_end"], t["returned"]) - max(t["read_start"], 0)
        ),
        read_execute_overlap=max(
            0,
            min(t["read_end"], t["commit_start"]) - max(t["read_start"], t["acquired"]),
        ),
        checkpoint=t["checkpoint_sql_end"] - t["checkpoint_sql_start"],
        checkpoint_probe=t["checkpoint_end"] - t["checkpoint_start"],
    )
    require(
        all(v >= 0 for v in values.values())
        and min(values[k] for k in ("execute", "read", "commit", "total")) > 0
        and t["checkpoint_start"] >= max(t["returned"], t["read_end"])
        and t["checkpoint_start"]
        <= t["checkpoint_sql_start"]
        <= t["checkpoint_sql_end"]
        <= t["checkpoint_end"],
        "phase_order",
    )
    return values


def check_sample(sample, body, case, before, after):
    require(
        sample["input_sha256"] == plan.digest(body)
        and _same(sample["receipt"], plan.expected_receipt(case, body))
        and any(_same(sample["read"], expected) for expected in (before, after)),
        "write_or_read_drift",
    )
    sizes = sample["wal_bytes"]
    checkpoint = sample["checkpoint"]
    require(
        set(sizes) == set(WAL)
        and all(type(v) is int and 0 <= v <= plan.MAX_FILE for v in sizes.values())
        and sizes["at_close"] > 0
        and len(checkpoint) == 3
        and all(type(v) is int for v in checkpoint)
        and checkpoint[0] == 0
        and checkpoint[1] == checkpoint[2] >= 0,
        "wal_state",
    )
    measured = phases(sample)
    times = sample["offsets_ns"]
    # A read entirely before the commit cannot see the newly written counts.
    # A read starting after commit cannot return the old snapshot.
    if times["read_end"] < times["commit_start"]:
        require(_same(sample["read"], before), "future_read")
    if times["read_start"] > times["committed"]:
        require(_same(sample["read"], after), "stale_read")
    return measured


def percentile(values, percent):
    """Median and nearest-rank tails, matching the earlier write experiment."""
    if percent == 50:
        return statistics.median(values)
    return sorted(values)[(percent * len(values) + 99) // 100 - 1]


def _percent(new, old):
    return round(100 * (new - old) / old, 4) if old else None


def _profile(values, ids, *, units=1_000_000):
    def scaled(value):
        return round(value / units, 6)

    p25, p50, p75, p95, p99 = (percentile(values, p) for p in (25, 50, 75, 95, 99))
    limit = p75 + 1.5 * (p75 - p25)
    third = max(1, len(values) // 3)
    early, late = statistics.median(values[:third]), statistics.median(values[-third:])
    return dict(
        n=len(values),
        p50=scaled(p50),
        p95=scaled(p95),
        p99=scaled(p99),
        maximum=scaled(max(values)),
        early_p50=scaled(early),
        late_p50=scaled(late),
        drift_percent=_percent(late, early),
        high_fence=scaled(limit),
        high_outlier_sequences=[i for i, v in zip(ids, values) if v > limit],
    )


def _profile_arm(samples):
    ids = [row["sequence"] for row in samples]
    timings = [phases(row) for row in samples]
    metrics = {key: _profile([t[key] for t in timings], ids) for key in timings[0]}
    by_position = {}
    for position in range(1, 4):
        selected = [
            t for row, t in zip(samples, timings) if row["position"] == position
        ]
        by_position[str(position)] = dict(
            n=len(selected),
            **{
                k: round(statistics.median(t[k] for t in selected) / 1_000_000, 6)
                for k in ("total", "execute", "read")
            },
        )
    return dict(
        ms=metrics,
        position_p50_ms=by_position,
        read_overlap_samples=sum(t["read_overlap"] > 0 for t in timings),
        read_execute_overlap_samples=sum(
            t["read_execute_overlap"] > 0 for t in timings
        ),
        wal_bytes={
            key: _profile([row["wal_bytes"][key] for row in samples], ids, units=1)
            for key in WAL
        },
        wal_gone_after_writer=sum(
            row["wal_bytes"]["after_writer"] == 0 for row in samples
        ),
        reader_finished_last=sum(
            row["offsets_ns"]["read_end"] > row["offsets_ns"]["returned"]
            for row in samples
        ),
        wal_gone_after_calls=sum(
            row["wal_bytes"]["after_calls"] == 0 for row in samples
        ),
        passive_log_frames=sum(row["checkpoint"][1] for row in samples),
        passive_backfilled_frames=sum(row["checkpoint"][2] for row in samples),
    )


def changes(by_arm, arm):
    """Use unrounded nanoseconds, with the unmodified reference as denominator."""
    ref, tested = ([phases(row) for row in by_arm[name]] for name in ("rc", arm))
    ratios = {}
    for name, (key, p, sign) in KEYS.items():
        base = Fraction(percentile([t[key] for t in ref], p))
        current = Fraction(percentile([t[key] for t in tested], p))
        ratios[name] = sign * 100 * (current - base) / base
    return ratios


def _rounded(ratios):
    return {k: round(float(v), 6) for k, v in ratios.items()}


def _met(ratios):
    return {
        k: (
            v >= plan.TARGETS[k]
            if k == "execute_p50_improvement"
            else v <= plan.TARGETS[k]
        )
        for k, v in ratios.items()
    }


def _tail(by_arm):
    """Locate slow candidate samples and compare their actual matched phases."""
    pairs = [
        (r, c, phases(r), phases(c)) for r, c in zip(by_arm["rc"], by_arm["candidate"])
    ]
    cutoff = percentile([c["total"] for _, _, _, c in pairs], 95)
    tail = [v for v in pairs if v[3]["total"] >= cutoff]
    delta = {
        k: round(statistics.median(c[k] - r[k] for _, _, r, c in tail) / 1e6, 6)
        for k in (*PHASES, "total", "read", "checkpoint")
    }
    return dict(
        candidate_sequences=[c["sequence"] for _, c, _, _ in tail],
        matched_rc_sequences=[r["sequence"] for r, _, _, _ in tail],
        paired_median_delta_ms=delta,
        maximum_sequence=max(pairs, key=lambda x: x[3]["total"])[1]["sequence"],
        faster_pairs={
            k: sum(c[k] < r[k] for _, _, r, c in pairs)
            for k in ("execute", "total", "read")
        },
    )


def decision(mode, trials):
    """Keep the numerical targets separate from sensitivity to a single trial."""
    if mode == "smoke":
        return dict(status="smoke_only", confirmed=False)
    require(len(trials) == 3, "formal_trials")

    def medians(rows):
        return {k: statistics.median(r[k] for r in rows) for k in KEYS}

    middle = medians(trials)
    results = _met(middle)
    leave_out = [medians(trials[:i] + trials[i + 1 :]) for i in range(3)]
    sensitive = [k for k in KEYS if any(_met(v)[k] != results[k] for v in leave_out)]
    passed = all(results.values())
    return dict(
        status="unconfirmed" if sensitive else ("met" if passed else "missed"),
        confirmed=passed and not sensitive,
        numeric_targets_met=passed,
        targets_percent=plan.TARGETS,
        median_percent=_rounded(middle),
        per_target=results,
        range_percent={
            k: [round(float(fn(v[k] for v in trials)), 6) for fn in (min, max)]
            for k in KEYS
        },
        sensitive_metrics=sensitive,
        leave_one_out_percent=[_rounded(v) for v in leave_out],
    )


def summarize(manifest, samples, checks):
    """Verify all rows, including labels, grouping, interleaving and clock order."""
    mode = manifest["design"]["mode"]
    design = plan.design(mode)
    oracle = plan.Oracle.preload(design)
    check_manifest(manifest, oracle)
    seed = manifest["seed"]
    require(
        len(samples)
        == design["trials"] * sum(design["pairs"].values()) * len(plan.ARMS)
        and len(checks) == design["trials"] * len(plan.WIDTHS),
        "sample_count",
    )
    head = plan.digest(manifest)
    results, trials = [], []
    sequence, previous_end = 0, 0
    for trial in range(1, 1 + design["trials"]):
        for case in plan.WIDTHS:
            check = checks[len(results)]
            require(
                check["trial"] == trial
                and check["case"] == case
                and set(check["initial"]) == set(check["terminal"]) == set(plan.ARMS),
                "group_identity",
            )
            for arm in plan.ARMS:
                check_begin(check["initial"][arm], arm, seed)
            current = oracle.fork()
            by_arm = {arm: [] for arm in plan.ARMS}
            for index, order in enumerate(plan.orders(design, trial, case), 1):
                body = plan.batch(case, index)
                before, after = current.advance(case, body)
                for position, arm in enumerate(order, 1):
                    row = samples[sequence]
                    sequence += 1
                    require(
                        row["previous"] == head
                        and row["sequence"] == sequence
                        and row["trial"] == trial
                        and row["case"] == case
                        and row["pair"] == index
                        and row["position"] == position
                        and row["arm"] == arm,
                        "sample_order",
                    )
                    check_sample(row, body, case, before, after)
                    offset = row["started_ns"]
                    times = row["offsets_ns"]
                    require(
                        type(offset) is int
                        and offset + min(times["read_start"], 0) >= previous_end,
                        "arm_overlap",
                    )
                    previous_end = offset + times["checkpoint_end"]
                    by_arm[arm].append(row)
                    head = plan.digest(row)
            require(check["sample_head"] == head, "group_head")
            require(
                type(check["end_ns"]) is int and check["end_ns"] >= previous_end,
                "group_clock",
            )
            previous_end = check["end_ns"]
            for arm in plan.ARMS:
                check_scan(
                    check["terminal"][arm], current.snapshot(), arm, seed["settings"]
                )
            if mode == "formal" and case == "new20":
                require(
                    all(
                        any(phases(row)["read_overlap"] for row in rows)
                        for rows in by_arm.values()
                    ),
                    "no_concurrent_reads",
                )
            head = plan.digest(check)
            ratios = changes(by_arm, "candidate")
            if case == "new20":
                trials.append(ratios)
            results.append(
                dict(
                    trial=trial,
                    case=case,
                    pairs=design["pairs"][case],
                    input_sha256=current.snapshot()["input_sha256"],
                    metrics={arm: _profile_arm(rows) for arm, rows in by_arm.items()},
                    candidate_vs_rc_percent=_rounded(ratios),
                    no_triggers_vs_rc_percent=_rounded(changes(by_arm, "no_triggers")),
                    missed_metrics=[k for k, v in _met(ratios).items() if not v]
                    if case == "new20" and mode == "formal"
                    else [],
                    total_p95_tail=_tail(by_arm),
                )
            )
    return dict(
        format=1,
        mode=mode,
        clock=manifest["clock"],
        series_elapsed_ns=previous_end,
        samples=sequence,
        groups=results,
        decision=decision(mode, trials),
        peak_worker_rss_bytes=max(
            s["rss_bytes"] for group in checks for s in group["terminal"].values()
        ),
        peak_database_bytes=max(
            s["bytes"] for group in checks for s in group["terminal"].values()
        ),
        verified_sources=manifest["sources"],
        receipt_sha256=head,
    )
