"""Supplemental scheduling must not relabel candidates, shift clocks or repair damaged seals."""

from copy import deepcopy
from hashlib import sha256
import json
import shutil

import pytest

from app.evaluation import duty_corpus, duty_metrics, duty_plans, mixed_corpus as wire
from app.investigation import review_calendar as cal
from app.investigation.review_coverage import POLICIES, Roster
from scripts import (
    r2_inputs as io,
    r2_mixed as base,
    r3_duty as runner,
    r3_queue as queue,
)


def _hashes(folder):
    return {
        p.name: sha256(p.read_bytes()).hexdigest()
        for p in folder.iterdir()
        if p.is_file()
    }


@pytest.fixture(scope="module")
def tiny(tmp_path_factory):
    """Six separate one-day development workloads. Never open an evaluation label."""
    root = tmp_path_factory.mktemp("coverage")
    frozen = io.private_new(root / "frozen")
    for name in ("inputs", "truth"):
        io.private_new(frozen / name)
    profile = dict(duty_corpus.protocol(), days=1)
    specs = []
    results = {}
    for spec in duty_corpus.streams("development"):
        obs, labels = duty_corpus._materialize(spec, profile)
        desc = dict(
            **spec,
            first=obs["registry"]["first"],
            units=len(labels),
            positives=sum(u["positive"] for u in labels),
            deliveries=len(obs["deliveries"]),
            unique_records=sum(len(u["refs"]) for u in labels),
            sources=sorted({d["source"] for d in obs["deliveries"]}),
            observation_sha256=wire.digest(obs),
            truth_sha256=wire.digest(labels),
        )
        desc["redeliveries"] = desc["deliveries"] - desc["unique_records"]
        for name, value in (("inputs", obs), ("truth", labels)):
            base.publish(frozen / name / (io.stream_name(desc) + ".json.gz"), value)
        specs.append(desc)
        results[desc["observation_sha256"]] = queue.predict(
            obs, root / io.stream_name(desc)
        )
    return frozen, specs, results


@pytest.fixture
def setup(tiny, tmp_path, monkeypatch):
    frozen, specs, results = tiny

    def retrieve(obs, folder):
        return deepcopy(results[wire.digest(obs)])

    code = queue.fingerprint()
    monkeypatch.setattr(queue, "fingerprint", lambda: code)
    monkeypatch.setattr(queue, "predict", retrieve)
    monkeypatch.setattr(runner, "_specs", lambda f, s: specs)
    return frozen, tmp_path / "out", "development"


@pytest.fixture(scope="module")
def scored(tiny):
    frozen, specs, results = tiny
    output = frozen.parent / "score"

    def retrieve(obs, folder):
        return deepcopy(results[wire.digest(obs)])

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(queue, "predict", retrieve)
        mp.setattr(runner, "_specs", lambda f, s: specs)
        runner.run(frozen, output, "development", "predict")
        runner.run(frozen, output, "development", "score")
    return output


def test_six_independent_streams_complete_without_changing_earlier_contracts(
    setup, monkeypatch
):
    _, out, _ = setup
    first = base.part

    def only_observations(root, desc, truth=False):
        assert not truth
        return first(root, desc)

    with monkeypatch.context() as mp:
        mp.setattr(base, "part", only_observations)
        first_result = runner.run(*setup, "predict")
        before = _hashes(out)
        assert runner.run(*setup, "predict", resume=True) == first_result
        assert before == _hashes(out)
    assert first_result["truth_reads"] == 0
    assert not (out / "coverage.json").exists()
    result = runner.run(*setup, "score")
    after = _hashes(out)
    assert result["verified"] and first_result["predicted"] == result["predicted"]
    assert runner.run(*setup, "verify") == runner.run(*setup, "score") == result
    assert after == _hashes(out)
    assert all(after[k] == v for k, v in before.items())
    coverage = base.load(out / "coverage.json")
    seal = base.load(out / "predicted.json")
    schedule = io.read(out / runner.PLAN, seal["forecasts"])
    assert len(coverage["by_stream"]) == 6
    for rate, data in coverage["by_rate"].items():
        for mode in ("expanded", "primary", "absence"):
            cells = data[mode]
            assert set(cells) == set(POLICIES)
            for role in (
                "completed",
                "strict_visible",
                "false_reviews",
                "service_seconds",
            ):
                assert len({x[role] for x in cells.values()}) == 1
            assert cells["night_4"]["later"] == 0
            assert cells["night_4"]["newly_late"] == 0
            assert cells["night_4"]["strict_lost"] == 0
            assert cells["night_4"]["p95"] <= cells["flex"]["p95"]
            assert cells["night_4"]["peak"] <= cells["flex"]["peak"]
            assert cells["night_4"]["above_day_budget"] == 0
        assert (
            data["absence"]["flex"]["completed"]
            == data["expanded"]["flex"]["completed"]
        )
    both = schedule["combined"]
    aligned = []
    for origin in both["sources"]:
        ordinary = schedule["individual"][origin["name"]]["expanded"]
        aligned.extend([s, key, t + origin["offset"]] for s, key, t in ordinary["jobs"])
    assert sorted(aligned) == sorted(both["jobs"])
    assert both["sources"][0]["offset"] == 0 > both["sources"][1]["offset"]
    for row in coverage["combined"].values():
        assert row["completed"] == len(both["jobs"])


@pytest.mark.parametrize(
    "file",
    ["predicted.json", runner.PLAN, "verification.json", *runner.ARTIFACTS, "run.json"],
)
def test_unavailable_or_replaced_artifact_never_rebuilt_on_verify(setup, scored, file):
    out = setup[1]
    shutil.copytree(scored, out)
    path = out / file
    path.write_bytes(b"{}")
    before = _hashes(out)
    with pytest.raises((KeyError, OSError, ValueError)):
        runner.run(*setup, "verify")
    assert before == _hashes(out)


@pytest.mark.parametrize(
    "point", ["predicted.json", "forecasts.json.gz", ".receipt.json"]
)
def test_preseal_process_stop_and_resume(setup, monkeypatch, point):
    out = setup[1]
    publish = base.publish

    def stop(path, value):
        if path.name.endswith(point):
            raise InterruptedError
        publish(path, value)

    with monkeypatch.context() as mp:
        mp.setattr(base, "publish", stop)
        with pytest.raises(InterruptedError):
            runner.run(*setup, "predict")
    hashes = _hashes(out)
    with pytest.raises(ValueError):
        runner.run(*setup, "score")
    assert not (out / "summary.json").exists()
    recovered = runner.run(*setup, "predict", resume=True)
    assert recovered["truth_reads"] == 0
    now = _hashes(out)
    assert all(now[k] == v for k, v in hashes.items())


def test_cannot_fill_hole_in_sealed_forecast(setup, scored):
    out = setup[1]
    shutil.copytree(scored, out)
    next(out.glob("*.receipt.json")).rename(out / "absent")
    before = _hashes(out)
    with pytest.raises(ValueError, match="missing_sealed"):
        runner.run(*setup, "predict", resume=True)
    assert _hashes(out) == before


def test_changed_forecast_start_and_resealed_hash_fail_against_original_inputs(
    setup, scored
):
    out = setup[1]
    shutil.copytree(scored, out)
    seal = base.load(out / "predicted.json")
    plan = io.read(out / runner.PLAN, seal["forecasts"])
    plan["combined"]["plans"]["night_4"]["starts"][0] += 1
    (out / runner.PLAN).rename(out / "old")
    io.save(out / runner.PLAN, plan)
    seal["forecasts"] = wire.digest(plan)
    (out / "predicted.json").write_text(json.dumps(seal))
    with pytest.raises(ValueError, match="input_digest"):
        runner.run(*setup, "score")


def test_exclusive_and_scored_development_required(setup, scored, tmp_path):
    frozen, out, _ = setup
    shutil.copytree(scored, out)
    with queue.exclusive(out):
        with pytest.raises(BlockingIOError):
            runner.run(*setup, "verify")
    with pytest.raises(ValueError, match="development_required"):
        runner.run(frozen, tmp_path / "unavailable", "holdout", "predict")
    with pytest.raises(ValueError, match="unexpected_development"):
        runner.run(*setup, "verify", development=out)
    approved = runner._header(frozen, "holdout", out)
    assert approved["development"] == wire.digest(base.load(out / "verification.json"))
    (out / "balance.json.gz").rename(out / "original")
    with pytest.raises(ValueError, match="candidate_artifact"):
        runner._header(frozen, "holdout", out)
    with pytest.raises(ValueError, match="action"):
        runner.run(*setup, "verify", resume=True)


def test_real_contract_loader_and_registered_files(tmp_path):
    frozen = io.private_new(tmp_path / "check")
    manifest = runner.inputs.MANIFEST
    shutil.copyfile(wire.DIRECTORY / manifest, frozen / manifest)
    assert (
        len(runner._specs(frozen, "development"))
        == len(runner._specs(frozen, "holdout"))
        == 6
    )
    (frozen / manifest).write_bytes(b"{}")
    with pytest.raises(ValueError, match="wrong_duty_contract"):
        runner._specs(frozen, "development")
    files = runner._sources()
    assert set(files["workflow"]) == {"scripts/r3_duty.py", "scripts/r3_duty_inputs.py"}
    for source in ("duty_plans", "duty_metrics", "duty_corpus"):
        assert "backend/app/evaluation/" + source + ".py" in files["code"]
    assert "backend/app/investigation/review_coverage.py" in files["code"]


def test_after_period_count_is_separate_from_tail_arrivals():
    cutoff = 30 * 86400
    context = dict(
        jobs=[["demo", "a", cutoff - 1], ["demo", "b", cutoff]],
        first=0,
        absent=[3],
        plans={
            "flex": dict(
                starts=[cutoff + 21600] * 2,
                reviewers=[1, 2],
                peak=2,
                bounds=dict(no_window=0, additional_daily_limit=0, peak_at_least=1),
            )
        },
        mode="expanded",
    )
    notes = {
        "demo": {
            "expanded": {"a": {"positive": "episode"}, "b": {"positive": "episode"}}
        }
    }
    outcomes = duty_metrics._outcome([context], notes, "flex")
    assert (
        outcomes["waiting_at_period_end"] == 1 and outcomes["arrival_after_period"] == 1
    )
    assert outcomes["strict_visible"] == outcomes["strict_timely"] == 1
    assert outcomes["clearance_after_period_seconds"] == 22500
    days = duty_metrics.days(context, "flex")
    assert [d["cap"] for d in days[:4]] == [8, 8, 8, 4]
    assert days[-2]["waiting_at_close"] == 1 and not days[-2]["after_period"]
    assert days[-1]["waiting_at_close"] == 0 and days[-1]["after_period"]


def test_report_rejects_a_shift_that_violates_the_day_and_an_empty_study(monkeypatch):
    job = cal.Job("job", 0, 28800)
    monkeypatch.setattr(
        duty_plans.cover, "simulate", lambda *_: [cal.Booking(job, 0, 3)]
    )
    with pytest.raises(ValueError, match="night"):
        duty_plans._series([job], Roster("flex"))
    with pytest.raises(ValueError, match="input_order"):
        duty_plans.schedule([])
