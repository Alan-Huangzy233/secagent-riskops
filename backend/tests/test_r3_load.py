"""Bounded shifts, work conservation and fair comparison of receipt clocks."""

from copy import deepcopy
from itertools import combinations_with_replacement
import random

import pytest

from app.evaluation import review_load as load, review_metrics as metrics
from app.investigation.review_calendar import Job

HOUR = 3600


def work(times):
    return [Job(str(i), t, t + 28800) for i, t in enumerate(times)]


def optimum(jobs):
    # Tiny exhaustive assignment oracle. Each bit is an original appointment.
    shifts = [
        day * 86400 + h * HOUR
        for day in range(2)
        for h in (6, 10, 14, 18)
        for _ in range(2)
    ]
    masks = {0}
    for job in jobs:
        masks.update(
            {
                mask | (1 << i)
                for mask in masks
                for i, start in enumerate(shifts)
                if job.available <= start and start + 900 <= job.due
            }
        )
    return max(n.bit_count() for n in masks)


def test_fixed_bound_agrees_with_exhaustive_assignments():
    times = [0, 8100, 8101, 21600, 21601, 50400, 64801, 86399]
    for arrivals in combinations_with_replacement(times, 5):
        jobs = work(arrivals)
        assert load.fixed_timely_bound(jobs) == optimum(jobs)


@pytest.mark.parametrize(
    "jobs", [work([2, 1]), [Job("a", 1, None)], [Job("a", 1, 28802)]]
)
def test_bound_rejects_invalid_intervals(jobs):
    with pytest.raises(ValueError, match="invalid_bound"):
        load.fixed_timely_bound(jobs)


def test_exploratory_coverage_has_no_compensating_work_or_transfer():
    data = load.allocate(work([0] * 12))
    seq = data["policies"]["staggered"]["rows"]
    assert [r["start"] for r in seq] == [n * 10800 for n in range(12)]
    assert [r["reviewer"] for r in seq] == [1] * 4 + [2] * 4 + [1] * 4
    assert sum(not b["late"] for b in seq) == 3
    assert data["fixed_max_timely"] == 2
    assert data["impossible_if_alone"] == 0
    rows = load.allocate(work([64801, 75600, 86400]))["policies"]["staggered"]["rows"]
    assert [r["start"] for r in rows] == [21 * HOUR, 24 * HOUR, 27 * HOUR]
    assert [r["reviewer"] for r in rows] == [2, 1, 1]


@pytest.mark.parametrize("seed", [2179, 3201, 6007])
def test_all_policies_have_same_jobs_and_fixed_ceiling(seed):
    rng = random.Random(seed)
    inputs = [rng.randrange(86400 * 50) for _ in range(537)]
    jobs = work(inputs)
    data = load.allocate(jobs)
    plans = data["policies"]
    assert set(plans) == set(load.POLICIES)
    assert all(
        sum(not b["late"] for b in plans[k]["rows"]) <= data["fixed_max_timely"]
        for k in ["fifo", "rescue"]
    )
    for k in plans:
        rows = plans[k]["rows"]
        assert len(rows) == len(inputs) == len({r["id"] for r in rows})
        assert sorted(r["arrived"] for r in rows) == sorted(inputs)
        assert sum(r["finish"] - r["start"] for r in rows) == 900 * len(rows)
    rng.shuffle(jobs)
    assert load.allocate(jobs) == data
    for now in (0, 6 * HOUR, 31 * HOUR, 103 * HOUR):
        earlier = load.allocate(j for j in jobs if j.available <= now)
        for k in plans:
            assert [r for r in plans[k]["rows"] if r["start"] <= now] == [
                r for r in earlier["policies"][k]["rows"] if r["start"] <= now
            ]


def item(key, at, primary=True):
    return dict(
        id=key,
        at=at,
        channel="linux",
        sources=["linux/lab"],
        refs=[key],
        origin="primary" if primary else "signal",
    )


def sample(name="one", percent=5):
    items = [
        item("one", 0),
        item("extra", 0, False),
        item("two", 0),
        item("end", 18 * HOUR + 1),
        item("other", 6 * HOUR + 1, False),
    ]
    truth = [
        dict(
            id=r["id"],
            positive=(r["id"] != "one"),
            refs=list(r["refs"]),
            entity=r["id"],
        )
        for r in items
    ]
    groups = dict(
        primary=[["one", "two"], ["end"]],
        expanded=[["one", "two"], ["extra"], ["end"], ["other"]],
    )
    report = dict(items=items, groups=groups, calendar=load.plan(items))
    return name, percent, report, truth


def test_pooled_wait_not_mean_of_percentiles_and_visible_jobs_preserved():
    name, pct, report, truth = sample()
    first = (name, pct, report, truth)
    items = [item("tiny", 0)]
    other = dict(
        items=items,
        groups={k: [["tiny"]] for k in load.MODES},
        calendar=load.plan(items),
    )
    small = (
        "two",
        pct,
        other,
        [dict(id="tiny", positive=True, entity="e", refs=["tiny"])],
    )
    base = metrics.summarize([first, small])[0]
    union = base["by_rate"]["5"]["expanded"]
    assert union["fifo"]["p95"] == 43199
    assert (
        union["fifo"]["p95"]
        != sum(
            section["expanded"]["fifo"]["p95"] for section in base["by_stream"].values()
        )
        / 2
    )
    assert union["fifo"]["strict_visible"] == 5
    assert union["fifo"]["false_reviews"] == 1
    assert union["flex"]["strict_gained"] >= 1
    assert union["flex"]["newly_late"] == union["flex"]["later"] == 0
    assert union["flex"]["backlog_seconds"] < union["fifo"]["backlog_seconds"]
    assert union["fifo"]["peak"] == 3
    assert union["breakdown"]["presentation"]["grouped"]["flex"]["completed"] == 2
    assert union["breakdown"]["source"]["linux/lab"]["fifo"]["completed"] == 6
    assert base["met"] is None


def test_true_units_are_deduplicated_and_labels_do_not_reorder_predictions():
    name, pct, report, truth = sample()
    old = deepcopy(report)
    truth[1]["refs"].append("two")
    del truth[2]
    results, annotations = metrics.summarize([(name, pct, report, truth)])
    expanded = results["by_stream"][name]["expanded"]
    # The two single-reference items no longer support a two-record episode.
    assert expanded["flex"]["strict_visible"] == 2
    assert annotations[name]["expanded"]["two"]["positive"] is None
    assert old == report
    flipped = [dict(r, positive=not r["positive"]) for r in truth]
    changed, _ = metrics.summarize([(name, pct, report, flipped)])
    assert changed["by_stream"][name]["expanded"]["flex"]["strict_visible"] == 1
    assert old == report


def test_incomplete_or_empty_denominators_never_imply_success():
    rows = load.plan([])
    assert all(rows[k]["policies"]["flex"] == {"peak": 0, "rows": []} for k in rows)
    empty = dict(items=[], groups={k: [] for k in load.MODES}, calendar=rows)
    scenarios = [(str(i), (1, 5)[i % 2], empty, []) for i in range(6)]
    summary, _ = metrics.summarize(scenarios)
    assert summary["met"] is None and summary["expanded_high_rate"] is None
    assert summary["by_rate"]["1"]["expanded"]["fifo"]["p95"] is None


def test_strict_gate_cannot_be_rescued_by_a_different_policy():
    cases = [sample(str(i), (1, 5)[i % 2]) for i in range(6)]
    summary, _ = metrics.summarize(cases)
    assert summary["met"] is False
    axes = summary["by_rate"]["5"]["expanded"]
    assert not summary["expanded_high_rate"]["wait"]
    assert axes["staggered"]["p95"] < axes["fifo"]["p95"]
    style = deepcopy(axes)
    style["flex"]["later"] = 1
    assert not metrics.check_stream(style)["no_later"]


def test_invalid_booking_and_repeated_stream_rejected():
    scenario = sample()
    with pytest.raises(ValueError, match="duplicate_stream"):
        metrics.summarize([scenario, scenario])
    scenario[2]["calendar"]["expanded"]["policies"]["fifo"]["rows"][0]["finish"] += 1
    with pytest.raises(ValueError, match="changed_v2_reference"):
        metrics.summarize([scenario])


def test_multiple_reviews_for_one_positive_remain_visible_but_count_one_hit():
    rows = [item("a", 0), dict(item("b", 100), refs=["a"])]
    truth = [dict(id="unit", entity="e", positive=True, refs=["a"])]
    candidate = dict(
        items=rows,
        groups={k: [["a", "b"]] for k in load.MODES},
        calendar=load.plan(rows),
    )
    summary, tags = metrics.summarize([("set", 1, candidate, truth)])
    assert tags["set"]["primary"]["b"]["repeated"]
    for policy in load.POLICIES:
        report = summary["by_stream"]["set"]["primary"][policy]
        assert report["strict_visible"] == report["strict_timely"] == 1
        assert report["completed"] == 2 and report["false_reviews"] == 0
