"""Independent service, eligibility, gap and replay checks for a short extra visit."""

from collections import Counter
from dataclasses import replace
from itertools import combinations_with_replacement
import json
import random

import pytest

from scripts import r3_early as lab

D = 86400
S = 900


def visit_oracle(day, policy):
    # Try every appointment in sequence. Exact seconds are valid by day.
    first = {"pair_1": 1, "pair_2": 2, "pair_3": 3, "pair_4": 4, "relief": 4}.get(
        policy, 0
    )
    answer = []
    staff = []
    busy = {}
    for ready, bound, who in zip(day.arrivals, day.starts, day.workers, strict=True):
        base = bound // D * D
        helper = 3 if policy == "relief" else who
        options = [(base + k * S, helper) for k in range(first)]
        floor = max([ready, base + 21600, busy.get(who, 0)] + answer[-1:])
        options.append((floor, who))
        at, actor = next(
            (when, raw)
            for when, raw in options
            if when >= ready
            and when >= busy.get(raw, 0)
            and (not answer or when >= answer[-1])
        )
        assert at <= bound
        busy[actor] = at + 900
        answer.append(at)
        staff.append(actor)
    return tuple(answer), tuple(staff)


def assert_equivalent(arrivals):
    plans = lab.schedules(arrivals)
    ref = plans["flex"]
    for name, plan in plans.items():
        assert plan.arrivals == tuple(arrivals)
        if name == "fixed":
            continue
        assert (plan.starts, plan.workers) == visit_oracle(ref, name)
        assert [x // D for x in ref.starts] == [x // D for x in plan.starts]
        if name != "relief":
            assert plan.workers == ref.workers
        else:
            assert all(
                (w == 3 if t % D < 21600 else w == old)
                for w, old, t in zip(
                    plan.workers, ref.workers, plan.starts, strict=True
                )
            )
        assert (
            max(
                Counter(
                    zip((t // D for t in plan.starts), plan.workers, strict=True)
                ).values()
            )
            <= 4
        )
        assert max(Counter(t // D for t in plan.starts).values()) <= 8
        days, _, _ = lab.account(plan, name)
        assert days[-1][6] == 0
        assert all(sum(r[1:4]) <= 8 and r[6] >= 0 for r in days)


def test_empty_visits_expire_and_equal_releases_are_never_split_by_date():
    for t in combinations_with_replacement(
        (0, 1, 899, 900, 901, 2700, 2701, 64799, 64801, D + 1), 4
    ):
        assert_equivalent(t)


def test_held_slots_saturated_bursts_and_disjoint_days():
    rand = random.Random(321733)
    for _ in range(18):
        group = sorted(
            [rand.randint(0, 7 * D) for _ in range(75)]
            + [4 * D] * rand.randint(1, 55)
            + [34 * D + S - 1]
        )
        assert_equivalent(group)
    assert_equivalent(160 * [D + 1])


def test_no_decision_uses_future_arrival():
    stream = [0] * 3 + [
        901,
        2701,
        21700,
        64800,
        64800,
        64801,
        D + 1,
        D + 899,
        D + 900,
        D + 901,
        2 * D + S,
    ]
    entire = lab.schedules(stream)
    for i in range(1, len(stream) + 1):
        partial = lab.schedules(stream[:i])
        for key, row in partial.items():
            assert row.starts == entire[key].starts[:i]
            assert row.workers == entire[key].workers[:i]


def test_midnight_visits_use_a_day_place_and_preserve_full_decision_time():
    all_rows = lab.schedules([0] * 9)
    a = all_rows["pair_2"]
    assert a.starts == (0, 0, S, S, 21600, 21600, 22500, 22500, D)
    assert a.workers == all_rows["flex"].workers
    b = all_rows["relief"]
    assert b.starts == (0, S, 2 * S, 3 * S, 21600, 21600, 22500, 22500, D)
    assert b.workers == (3, 3, 3, 3, 1, 2, 1, 2, 3)
    rows = lab.summarize([all_rows])
    assert rows["relief"]["reviewers"] == 3
    for key in ("relief", "pair_2"):
        x = rows[key]
        assert x["places_per_day"] == 8 and x["service_seconds"] == 9 * S
        assert x["early_jobs"] == 5 and x["early_days"] == 2
        assert x["extra_coverage_seconds"] == 30 * 3600 == x["period_coverage_seconds"]
        assert x["unused_early_places"] == 115


def test_midnight_and_prior_work_can_leave_only_five_hours_and_forty_five_minutes():
    summary = lab.summarize([lab.schedules([64800, D])])
    assert (
        summary["pair_2"]["shortest_gap"] == 20700 == summary["pair_2"]["reserved_gap"]
    )
    assert (
        summary["pair_2"]["gaps_below_8h"] == summary["pair_2"]["gaps_below_11h"] == 1
    )
    assert summary["flex"]["shortest_gap"] == 42300
    assert summary["relief"]["shortest_gap"] is None
    assert summary["relief"]["reserved_gap"] == 42300
    assert summary["relief"]["gaps_below_11h"] == 0


def test_no_measured_rest_period_is_not_reported_as_zero():
    summary = lab.summarize([lab.schedules([D - 1] * 2)])
    for row in summary.values():
        assert row["shortest_gap"] is None
        assert row["between_workdays"] == 0


def test_sla_boundary_and_arrivals_after_period():
    # 16:15 UTC + 8 h, exactly the completion of a next-day midnight visit.
    a, b = 29 * D + 58500, 30 * D
    for t, late in ((a - 1, 1), (a, 0), (a + 1, 0)):
        # Release overnight from day 29 after consuming eight early places.
        stream = [29 * D] * 8 + [t, b]
        row = lab.summarize([lab.schedules(stream)])["pair_2"]
        assert row["late"] == late
        assert row["waiting_at_period_end"] == row["arrival_after_period"] == 1
        assert row["clearance_after_period_seconds"] == S


def test_absent_cannot_be_counted_as_relief():
    plans = lab.schedules([0, 0])
    with pytest.raises(ValueError, match="early_overlap"):
        lab.account(plans["pair_2"], "pair_2", frozenset([0]))
    x = plans["pair_2"]
    with pytest.raises(ValueError, match="early_overlap"):
        lab.account(replace(x, workers=(1, 1)), "pair_2")
    with pytest.raises(ValueError, match="early_time"):
        lab.account(replace(x, starts=(0, 1)), "pair_2")


@pytest.mark.parametrize(
    "value", [None, [], [True], [0.0], [D * 35], [-1], [1, 0], [1] * 20001]
)
def test_refuse_malformed_arrival_grids(value):
    with pytest.raises(ValueError, match="invalid_early_arrivals"):
        lab.schedules(value)


@pytest.mark.parametrize("policy", ["fixed", "pair_0", "pair_5", False, []])
def test_no_custom_roster(policy):
    with pytest.raises(ValueError, match="unknown_early_policy"):
        lab.advance(lab.schedules([0])["flex"], policy)


def test_registered_inputs_and_output_reverification(tmp_path):
    before = tmp_path / "dev"
    with pytest.raises(ValueError, match="early_split_order"):
        lab.study(tmp_path / "other", "holdout")
    first = lab.study(before, "development")
    assert first == lab.study(before, "development", verify=True)
    assert first["jobs"] == 7560 and first["streams"] == 36
    manifest = json.loads((before / "seal.json").read_bytes())
    assert manifest["development"] is None
    (before / "report.json").write_text("{}")
    with pytest.raises(ValueError, match="capacity_record_changed"):
        lab.study(before, "development", verify=True)
    with pytest.raises(ValueError, match="capacity_record_changed"):
        lab.study(tmp_path / "other", "holdout", development=before)
    assert not (tmp_path / "other").exists()
