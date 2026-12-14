"""Causal checks for advance notice, charging and individual reservations."""

from collections import Counter
from contextlib import redirect_stdout
import io
import json
import random
import sys

import pytest

from scripts import r3_notice as lab

D = 86400
S = 900
CUT = 21 * 3600


@pytest.mark.parametrize("offset,activated", [(-1, True), (0, False), (1, False)])
def test_decisions_exclude_exactly_on_time_arrivals(offset, activated):
    plans = lab.schedules([CUT + offset])
    for label, whole in [("hour_3", True), ("short_3", False)]:
        trial = plans[label]
        one = trial.days[1]
        assert one["known"] == int(activated)
        assert one["cutoff"] == CUT
        assert one["places"] == ((4 if whole else 1) if activated else 0)
        assert trial.series.starts == (D + (0 if activated else 21600),)
        assert trial.days[0]["places"] == 0
        assert all(x["places"] == 0 for x in trial.days[2:])


def test_reserved_hour_can_take_unannounced_arrivals_but_not_backdate():
    times = [CUT - 2, CUT, D + S + 1, D + 2 * S + 1, D + 3 * S + 1]
    plans = lab.schedules(times)
    full, short = (plans[k] for k in ("hour_3", "short_3"))
    assert full.series.starts[:4] == (D, D + S, D + 2 * S, D + 3 * S)
    assert full.series.starts[4] == D + 21600
    assert full.days[1]["known"] == 1
    assert full.days[1]["after_cutoff"] == 3
    assert short.days[1]["relief"] == 1
    assert short.days[1]["after_cutoff"] == 0
    costs = lab.summarize([plans])
    assert [costs[k]["coverage_seconds"] for k in ("hour_3", "short_3")] == [3600, 900]
    assert {costs[k]["one_hour_minimum_seconds"] for k in ("hour_3", "short_3")} == {
        3600
    }
    assert costs["relief"]["coverage_seconds"] == 30 * 3600


def test_one_second_after_an_unused_place_does_not_recover_it():
    trial = lab.schedules([CUT - 5, D + 2 * S + 1, D + 3 * S + 1])["hour_3"]
    assert trial.series.starts[:2] == (D, D + 3 * S)
    assert trial.series.workers[:2] == (3, 3)
    assert trial.days[1]["places"] == 4
    assert trial.days[1]["relief"] == 2
    assert trial.days[1]["after_cutoff"] == 1


def test_older_assignments_cannot_trigger_a_later_callout():
    # Even a full previous shift is irrelevant when all eight had a place.
    plan = lab.schedules([0] * 8 + [CUT])["hour_3"]
    assert plan.days[0]["first"] == plan.days[0]["second"] == 4
    assert plan.days[1]["known"] == plan.days[1]["places"] == 0
    # Nine at once reserve a place the next day; it is known at 21:00.
    second = lab.schedules([0] * 9)
    assert second["hour_3"].days[1]["known"] == 1
    assert second["hour_3"].series.starts[-1] == D
    assert second["hour_24"].days[1]["known"] == 0


def test_overload_cannot_borrow_capacity_from_the_third_person():
    times = [D - 1] * 257
    plans = lab.schedules(times)
    for case in plans.values():
        row = case.series
        assert row.arrivals == tuple(times)
        assert len(row.starts) == 257 and row.starts == tuple(sorted(row.starts))
        assert max(Counter(t // D for t in row.starts).values()) <= 8
        assert (
            max(
                Counter(
                    (t // D, who)
                    for t, who in zip(row.starts, row.workers, strict=True)
                ).values()
            )
            <= 4
        )
        assert case.days[-1]["waiting"] == 0
    metrics = lab.summarize([plans])
    assert metrics["hour_3"]["waiting_at_period_end"] == 25
    assert (
        metrics["hour_3"]["coverage_seconds"]
        > metrics["hour_3"]["first_30_coverage_seconds"]
    )
    assert metrics["hour_3"]["late"] >= metrics["hour_3"]["late_at_least"]
    assert metrics["flex"]["places_per_day"] == metrics["hour_3"]["places_per_day"] == 8


def test_known_prefix_forecasts_are_insensitive_to_future_bursts():
    rand = random.Random(441205)
    for lead in lab.spec.LEADS:
        for n in (1, 7, 31, 57):
            deadline = 3 * D - lead * 3600
            known = sorted(rand.randrange(0, deadline) for _ in range(n))
            a = lab.schedules(known)
            b = lab.schedules(known + [deadline] * 27 + [deadline + 1, 4 * D])
            for name in ("hour_" + str(lead), "short_" + str(lead)):
                before, after = a[name], b[name]
                assert before.series.starts == after.series.starts[:n]
                assert before.series.workers == after.series.workers[:n]
                assert before.days[3]["cutoff"] == deadline
                for field in ("known", "places"):
                    assert before.days[3][field] == after.days[3][field]


def test_prefix_against_explicit_independent_visit_calendar():
    rng = random.Random(332719)
    for _ in range(12):
        times = sorted(
            [rng.randrange(0, 8 * D) for _ in range(55)]
            + [CUT - 1, CUT, 2 * D - 1, 2 * D, 8 * D + 1]
        )
        plans = lab.schedules(times)
        base = plans["flex"].series
        for hours in (0, 1, 3, 6, 12, 24):
            standard = plans[f"hour_{hours}"]
            short = plans[f"short_{hours}"]
            for trial, label in [(standard, "hour"), (short, "short")]:
                assignments = trial.series
                slots = {}
                for d in range(len(trial.days)):
                    cutoff = d * D - hours * 3600
                    reserved = [
                        t
                        for t, u in zip(times, base.starts, strict=True)
                        if t < cutoff and u // D == d
                    ]
                    k = 4 if reserved and label == "hour" else min(len(reserved), 4)
                    slots[d] = [d * D + j * 900 for j in range(k)]
                    assert trial.days[d]["known"] == len(reserved)
                    assert trial.days[d]["places"] == k
                free = {1: 0, 2: 0, 3: 0}
                waiting = 0
                for i, (t, at, who) in enumerate(
                    zip(times, base.starts, base.workers, strict=True)
                ):
                    day = at // D
                    available = [
                        (m, 3) for m in slots[day] if m >= max(free[3], t, waiting)
                    ]
                    available.append((max(day * D + 21600, t, free[who], waiting), who))
                    chosen, member = min(available)
                    assert assignments.starts[i] == chosen <= at
                    assert assignments.workers[i] == member
                    assert chosen // D == day
                    free[member] = chosen + 900
                    waiting = chosen
                if label == "short":
                    assert all(d["relief"] == d["places"] for d in trial.days)
            assert all(
                a <= b
                for a, b in zip(
                    standard.series.starts, short.series.starts, strict=True
                )
            )


@pytest.mark.parametrize(
    "times", [[], [-1], [False], [1.2], [1, 0], [35 * D], [0] * 20001, "0", None]
)
def test_reject_invalid_or_excess_input(times):
    with pytest.raises(ValueError, match="invalid_notice_arrivals"):
        lab.schedules(times)


def test_cli_accepts_only_fixed_scenarios_and_records_no_notification(monkeypatch):
    for label in ("evening", "boundary"):
        output = io.StringIO()
        with redirect_stdout(output):
            monkeypatch.setattr(
                sys,
                "argv",
                ["notice", "demo", "--shape", label, "--hours", "3", "--json"],
            )
            lab.main()
        result = json.loads(output.getvalue())
        assert result["synthetic"] is True
        assert result["policies"]["hour_3"]["completed"] == 630
        assert set(result["policies"]) == {
            "hour_3",
            "short_3",
            "fixed",
            "flex",
            "relief",
        }
    monkeypatch.setattr(sys, "argv", ["notice", "demo", "--daily", "18"])
    with pytest.raises(SystemExit):
        lab.main()


def test_rebuild_and_detect_changed_calendar(tmp_path):
    folder = tmp_path / "development"
    result = lab.study(folder, "development")
    assert result["jobs"] == 7560 and result["streams"] == 36
    assert lab.study(folder, "development", verify=True) == result
    report = folder / "report.json"
    changed = json.loads(report.read_bytes())
    changed["primary"]["hour_3"]["visits"] += 1
    report.write_text(json.dumps(changed))
    with pytest.raises(ValueError, match="capacity_record_changed"):
        lab.study(folder, "development", verify=True)
    with pytest.raises(ValueError, match="capacity_record_changed"):
        lab.study(tmp_path / "holdout", "holdout", development=folder)
    assert not (tmp_path / "holdout").exists()


def test_confirmation_requires_verified_development(tmp_path):
    for split, development in [
        ("unknown", None),
        ("holdout", None),
        ("development", tmp_path / "no"),
    ]:
        with pytest.raises(ValueError, match="notice_split_order"):
            lab.study(tmp_path / "none", split, development=development)
    assert not (tmp_path / "none").exists()


def test_modified_protocol_cannot_enable_runs(monkeypatch, tmp_path):
    path = tmp_path / "manifest.json"
    original = json.loads(lab.spec.MANIFEST.read_bytes())
    original["team_limit"] = 9
    path.write_text(json.dumps(original))
    monkeypatch.setattr(lab.spec, "MANIFEST", path)
    with pytest.raises(ValueError, match="notice_protocol_changed"):
        lab.study(tmp_path / "wrong", "development")
    assert not (tmp_path / "wrong").exists()


@pytest.mark.parametrize(
    "args",
    [("evening", 7, False), ("other", 4, 3), ("steady", "7", 1), ("buffered", 10, 5)],
)
def test_reject_ambiguous_example(args):
    with pytest.raises(ValueError, match="notice_example"):
        lab.demo(*args)
