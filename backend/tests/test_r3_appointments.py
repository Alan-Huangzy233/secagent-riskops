"""Fixed visits must retain the whole queue and freeze development choices."""

from dataclasses import replace
from itertools import product
import json
from pathlib import Path
import random
import subprocess
import sys

import pytest

from scripts import r3_appointments as lab, r3_rotation as rota

DAY = 86400


def walk(times, agenda):
    """Visit the appointments, consuming exactly one already arrived item."""
    waiting = iter(times)
    at = next(waiting)
    result = []
    for date in range(40):
        for slot in agenda:
            moment = date * DAY + slot
            if at <= moment:
                result.append(moment)
                at = next(waiting, None)
                if at is None:
                    return result
    raise AssertionError("test horizon")


@pytest.mark.parametrize(
    "phase",
    [None, [True, 0], [15.0, 0], ["0", 0], (), [1, 2], (0, 180), (0, -15), [0, 0, 0]],
)
def test_phase_cannot_escape_shift_or_change_grid(phase):
    with pytest.raises(ValueError, match="invalid_appointment_phase"):
        rota.offsets(phase)


def test_each_calendar_is_fifo_with_boundary_and_tie_behavior():
    rng = random.Random(12241)
    times = sorted(
        [0, 0, 0, 0, 0, 5400, 5400, 5401, 86400, 172800, 30 * DAY + 1]
        + [rng.randrange(30 * DAY) for _ in range(131)]
    )
    for first, last in product(range(0, 180, 15), repeat=2):
        windows = [i * 10800 + 60 * (first if i < 4 else last) for i in range(8)]
        assert list(rota.offsets((first, last))) == windows
        assert windows[-1] + 900 <= 86400
        a = rota.appointments(times, (first, last))
        for case, slots in (
            ("fitted", windows),
            ("paired", rota.PAIRED),
            ("even", range(5400, 86400, 10800)),
        ):
            assert list(a[case].starts) == walk(times, slots)
            assert (
                tuple(1 + int(t % DAY >= DAY // 2) for t in a[case].starts)
                == a[case].workers
            )
        earlier = rota.appointments(times[:8], (first, last))
        for name, row in a.items():
            assert row.starts[:8] == earlier[name].starts
    assert rota.PAIRED == (9900, 10800, 31500, 32400, 53100, 54000, 74700, 75600)


def test_more_than_a_month_of_simultaneous_demand_is_not_truncated():
    plans = rota.appointments([0] * 257, [0, 165])
    data = rota.timeline(plans, [0, 165])
    for row in data["rosters"].values():
        assert row["days"][29][2] == 17
        assert row["days"][-1][2] == 0
        assert len(row["days"]) == 33
        assert max(max(day[1]) for day in row["days"]) == 4
    aggregate = rota.summarize([plans])
    for name, metrics in aggregate.items():
        assert metrics["completed"] == 257
        assert metrics["peak"] == 257
        assert metrics["waiting_at_period_end"] == 17
        assert metrics["p95"] == plans[name].starts[244]
    # On day one the fixed shift completes two jobs before 08:00.
    # Even visits complete three. The 245th visit is half an hour earlier.
    assert aggregate["fixed"]["late"] == 255
    assert aggregate["even"]["late"] == 254
    assert aggregate["fixed"]["p95"] == 30 * DAY + 14 * 3600
    assert aggregate["even"]["p95"] == 30 * DAY + 13 * 3600 + 1800
    assert rota.verdict(aggregate)["met"] is True


def test_no_improvement_if_the_first_fixed_appointment_already_clears_both():
    sample = rota.summarize([rota.appointments([21600, 21600], rota.EVEN)])
    assert sample["fixed"]["p95"] == 0 and sample["even"]["p95"] == 16200
    assert sample["fixed"]["late"] == sample["even"]["late"] == 0
    assert rota.verdict(sample)["met"] is False


def test_expires_after_8_hours_not_at_8_hours():
    even = rota.appointments([0] * 3, rota.EVEN)
    assert even["even"].starts[-1] == 27000
    ontime = rota.appointments([0] * 4, (105, 0))
    out = rota.summarize([ontime])["fitted"]
    assert ontime["fitted"].starts[2] + 900 == 28800
    assert out["late"] == 1
    missed = rota.summarize([rota.appointments([0] * 4, (120, 0))])["fitted"]
    assert missed["late"] == 2


def test_wrong_worker_crossing_and_changed_input_fail_closed():
    plans = rota.appointments([1, 2, 3], rota.EVEN)
    with pytest.raises(ValueError, match="incomplete"):
        rota.timeline({"fixed": plans["fixed"]}, rota.EVEN)
    for rows, code in (
        (replace(plans["even"], arrivals=(1, 2, 5)), "demand"),
        (replace(plans["even"], workers=(1, 1, 2)), "appointment_changed"),
        (replace(plans["even"], starts=(1, 2, 3)), "appointment_changed"),
    ):
        with pytest.raises(ValueError, match=code):
            rota.timeline({**plans, "even": rows}, rota.EVEN)
    with pytest.raises(ValueError, match="empty"):
        rota.summarize([])


def test_fit_is_development_only_and_keeps_all_144_scores(monkeypatch):
    original = lab.spec.demands
    splits = []

    def watch(name):
        splits.append(name)
        assert name == "development"
        yield from original(name)

    monkeypatch.setattr(lab.spec, "demands", watch)
    phase, scores = rota.fit()
    assert splits == ["development"]
    assert {row["phase"] for row in scores} == set(product(range(0, 180, 15), repeat=2))
    assert len(scores) == 144
    assert min(s["objective"] for s in scores)[-2:] == list(phase)


def test_no_unsealed_demand_or_missing_reference(tmp_path, monkeypatch):
    out = tmp_path / "evidence"
    with pytest.raises(ValueError, match="appointment_split_order"):
        lab.study(out, "holdout")
    with pytest.raises(ValueError, match="appointment_split_order"):
        lab.study(out, "development", development=out)
    monkeypatch.setattr(lab.spec, "demands", lambda split: [])
    with pytest.raises(ValueError, match="arrivals_changed"):
        lab.study(out, "development")
    assert not out.exists()


def test_reproduce_development_and_block_changed_artifact(tmp_path):
    out = tmp_path / "dev"
    initial = lab.study(out, "development")
    assert initial == lab.study(out, "development", verify=True)
    assert initial["jobs"] == 7560 and initial["streams"] == 36
    report = json.loads((out / "report.json").read_bytes())
    assert len(report["groups"]) == 12
    assert len(report["fit"]) == 144
    assert report["primary"]["fixed"]["completed"] == 2520
    assert report["primary"]["even"]["reviewers"] == 2
    assert (
        report["verdict"]["newly_late"]
        == report["primary"]["even"]["versus_fixed"]["newly_late"]
    )
    raw = (out / "report.json").read_bytes()
    with pytest.raises((FileExistsError, ValueError)):
        lab.study(out, "development")
    assert raw == (out / "report.json").read_bytes()
    (out / "report.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="capacity_record_changed"):
        lab.study(tmp_path / "held", "holdout", development=out)
    assert not (tmp_path / "held").exists()


def test_demo_runs_without_network_site_packages_or_other_directories(tmp_path):
    result = subprocess.run(
        [sys.executable, "-ISB", str(Path(lab.__file__).resolve()), "demo", "--json"],
        capture_output=True,
        cwd=tmp_path,
        check=True,
        timeout=60,
    )
    data = json.loads(result.stdout)
    assert data["fixed"] == ["06:00", "10:00", "14:00", "18:00"]
    assert data["even"][0] == "01:30" and data["even"][-1] == "22:30"
    assert {v["completed"] for v in data["forecasts"].values()} == {630}
    assert not list(tmp_path.iterdir())
