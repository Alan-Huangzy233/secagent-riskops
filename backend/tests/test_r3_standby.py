"""Counterfactual scheduling, service accounting, and reproducible evidence."""

import gzip
import json
import sys

import pytest

from scripts import r3_standby as lab

H = 3600
D = 86400
S = 900


def compare(stamps):
    return lab.summarize([lab.alternatives(lab.model._day(tuple(stamps), "flex"))])


def test_early_job_on_time_has_no_support_cost_and_an_idle_night_control():
    result = compare([6 * H])
    assert result["relief"]["coverage_seconds"] == 30 * H
    assert result["relief"]["unused_seconds"] == 30 * H
    for name, row in result.items():
        assert row["completed"] == 1
        assert row["p95"] == row["served_by_help"] == row["late"] == 0
        if name != "relief":
            assert row["visits"] == row["coverage_seconds"] == 0
            assert row["shortest_gap"] is None


def test_overflow_cost_and_same_day_pool_are_kept_separate():
    table = compare([29 * D + 6 * H] * 12)
    standard, retained, more = (table[k] for k in ("flex", "keep_3", "one_3"))
    assert standard["waiting_at_period_end"] == retained["waiting_at_period_end"] == 4
    assert retained["reviewers"] == more["reviewers"] == 3
    assert retained["places_per_day"] == 8
    assert retained["visits"] == 1 and retained["first_30_visits"] == 0
    assert more["places_per_day"] == 12
    assert more["late"] == more["waiting_at_period_end"] == 0
    assert more["off_hours_calls"] == more["unused_seconds"] == 0
    assert more["occupied_seconds"] == more["coverage_seconds"] == H
    assert more["prior_date"] == more["beyond_eight"] == more["first_30_help"] == 4
    assert more["versus_flex"]["newly_timely"] == 4


def test_one_reservation_for_three_jobs_charges_the_idle_quarter_hour():
    table = compare([18 * H + 1] * 3)
    data = table["one_3"]
    assert data["off_hours_calls"] == data["visits"] == 1
    assert data["unused_seconds"] == S
    assert data["served_by_help"] == 3
    assert data["late_triggers"] == 0
    assert data["changed_worker"] == 3
    assert table["flex"]["off_hours_calls"] is None


def test_unavoidable_late_also_counts_and_is_never_dropped():
    data = compare([19 * H] * 100)["one_3"]
    assert data["completed"] == 100
    assert data["late_triggers"] > 0 and data["late"] > 0
    assert data["visits"] > 1
    assert data["shortest_gap"] >= 11 * H
    assert data["versus_flex"]["later"] == 0
    assert data["versus_flex"]["earlier"] > 0


def test_boundary_deliveries_charge_waiting_only_after_actual_arrival():
    rows = compare([30 * D - 1, 30 * D, 30 * D + 1, 34 * D + 23 * H])
    for record in rows.values():
        assert record["completed"] == 4
        assert record["waiting_at_period_end"] == 1
        assert record["arrival_after_period"] == 3
        assert record["days"] >= 35


def test_same_day_control_does_not_borrow_from_missing_reviewer():
    times = (6 * H,) * 10
    series = lab.model.Series(
        times,
        tuple(d * D + 6 * H + S * i for d in range(2) for i in range(4))
        + (2 * D + 6 * H,) * 2,
        (1,) * 8 + (1, 2),
    )
    samples = lab.alternatives(series, absent={0, 1})
    for name, x in samples.items():
        for _, counts, _, _ in x.detail["days"][:2]:
            assert counts[1] == 0
            cap = {"one": 8, "two": 12}.get(name.split("_")[0], 4)
            assert sum(counts) <= cap
    with pytest.raises(ValueError, match="early_overlap"):
        lab.alternatives(series, absent={2})


def test_aggregate_by_observations_not_mean_of_p95s():
    sparse = lab.alternatives(lab.model._day((18 * H + 1,), "flex"))
    large = lab.alternatives(lab.model._day((6 * H,) * 120, "flex"))
    aggregate = lab.summarize([sparse, large])
    for name, metrics in aggregate.items():
        delay = sorted(
            t - r
            for source in (sparse, large)
            for r, t in zip(
                source[name].series.arrivals, source[name].series.starts, strict=True
            )
        )
        assert metrics["p95"] == delay[114] and len(delay) == 121
        assert metrics["backlog_seconds"] == sum(delay)


@pytest.mark.parametrize(
    "args",
    [
        (None, 4, 3),
        ("wave", 7, True),
        ("wave", 4.0, 1),
        ("boundary", 6, 3),
        ("other", 14, 6),
        ("uniform", 10, 2),
    ],
)
def test_only_known_examples(args):
    with pytest.raises(ValueError, match="invalid_reservation_demo"):
        lab.demo(*args)


@pytest.mark.parametrize(
    "split,dev,verify",
    [
        ("holdout", None, False),
        ("development", "another", True),
        ("both", None, False),
        (False, None, False),
        ("development", None, "yes"),
    ],
)
def test_no_ambiguous_split_or_flag(tmp_path, split, dev, verify):
    with pytest.raises(ValueError, match="reservation_split_order"):
        lab.study(tmp_path / "unused", split, development=dev, verify=verify)
    assert not (tmp_path / "unused").exists()


def test_wrong_registration_cannot_start_a_run(tmp_path, monkeypatch):
    path = tmp_path / "plan.json"
    original = json.loads(lab.spec.PLAN.read_bytes())
    original["primary"]["lower_than_flex"].remove("p95")
    path.write_text(json.dumps(original))
    monkeypatch.setattr(lab.spec, "PLAN", path)
    with pytest.raises(ValueError, match="reservation_protocol_changed"):
        lab.study(tmp_path / "output", "development")
    assert not (tmp_path / "output").exists()


def test_every_arrival_digest_is_checked(tmp_path, monkeypatch):
    before = list(lab.spec.demands("development"))
    before[0][2][0] += 1
    monkeypatch.setattr(lab.spec, "demands", lambda name: before)
    with pytest.raises(ValueError, match="reservation_demand_changed"):
        lab.study(tmp_path / "output", "development")
    assert not (tmp_path / "output").exists()


def test_cli_works_without_an_input_file(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["standby", "demo", "--json"])
    lab.main()
    data = json.loads(capsys.readouterr().out)
    assert data["synthetic"] and data["requires_on_call"]
    assert data["streams"] == 3
    assert set(data["policies"]) == {"one_3", "two_3", "keep_3", "flex", "relief"}
    assert data["policies"]["flex"]["completed"] == 900
    monkeypatch.setattr(sys, "argv", ["standby", "demo", "--lead", "1"])
    lab.main()
    text = capsys.readouterr().out
    assert "不含待命" in text and "按需守 8" in text


def test_reconstruct_development_before_opening_new_folder(tmp_path):
    directory = tmp_path / "development"
    result = lab.study(directory, "development")
    assert result["jobs"] == 12600 and result["streams"] == 48
    assert lab.study(directory, "development", verify=True) == result
    path = directory / "series.json.gz"
    records = json.loads(gzip.decompress(path.read_bytes()))
    with_visit = next(
        row["policies"]["one_3"]
        for row in records.values()
        if row["policies"]["one_3"]["visits"]
    )
    with_visit["visits"][0][2] += S
    path.write_bytes(gzip.compress(json.dumps(records).encode(), mtime=0))
    with pytest.raises(ValueError, match="capacity_record_changed"):
        lab.study(tmp_path / "holdout", "holdout", development=directory)
    assert not (tmp_path / "holdout").exists()
