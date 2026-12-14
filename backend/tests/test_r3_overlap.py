"""Seals, immutable controls and partition order on fresh private inputs."""

import json
import os
import pytest

from app.evaluation import mixed_corpus as wire
from scripts import r2_mixed as replay, r3_overlap as study, r3_overlap_inputs as inputs


@pytest.fixture
def frozen(tmp_path):
    root = tmp_path / "frozen"
    root.mkdir(mode=0o700)
    manifest = inputs.MANIFEST
    (root / manifest).write_bytes((wire.DIRECTORY / manifest).read_bytes())
    return root


def test_protocol_is_frozen_and_settings_are_the_registered_ones(frozen):
    contract = inputs.protocol()
    assert tuple(contract["opportunities_minutes"]) == study.bridge.MINUTES
    assert str(contract["primary_minutes"]) == study.bridge.PRIMARY
    assert contract["deadline_seconds"] == study.bridge.SLA
    current = study._identity()
    assert current["code"] == study.queue.fingerprint()
    assert set(current["workflow"]) == {
        f"scripts/r3_{s}.py"
        for s in ("duty_inputs", "duty", "overlap", "overlap_inputs", "bridge")
    }
    for group in ("development", "holdout"):
        expected = list(inputs.specs(group))
        rows = study._specs(frozen, group)
        assert len(expected) == len(rows) == 6
        for spec, entry in zip(expected, rows, strict=True):
            assert all(spec[k] == entry[k] for k in spec)


@pytest.mark.parametrize(
    "change", ["generator_sha256", "protocol_sha256", "subset", "order", "reuse"]
)
def test_spec_mutation_stops_before_prediction(frozen, tmp_path, change):
    path = frozen / inputs.MANIFEST
    value = json.loads(path.read_bytes())
    if change == "subset":
        value["streams"].pop()
    elif change == "order":
        value["streams"].reverse()
    elif change == "reuse":
        value["streams"][0] = value["streams"][-1]
    else:
        value[change] = "0" * 64
    path.write_text(json.dumps(value))
    out = tmp_path / "results"
    with pytest.raises(ValueError, match="overlap_manifest"):
        study.run(frozen, out, "development", "predict")
    assert not out.exists()


def test_no_unverified_holdout(frozen, tmp_path):
    out = tmp_path / "other"
    with pytest.raises(ValueError, match="first_verify_development"):
        study.run(frozen, out, "holdout", "predict")
    with pytest.raises(ValueError, match="unexpected_earlier_run"):
        study.run(frozen, out, "development", "predict", development=frozen)
    stale = tmp_path / "prior"
    stale.mkdir(mode=0o700)
    (stale / "run.json").write_text("{}")
    with pytest.raises(ValueError, match="run_mismatch"):
        study.run(frozen, out, "holdout", "predict", development=stale)
    assert not out.exists()


@pytest.mark.parametrize(
    ("mode", "resume"),
    [("score", True), ("verify", True), ("other", False), ("predict", 1)],
)
def test_invalid_operation(frozen, tmp_path, mode, resume):
    with pytest.raises(ValueError, match="overlap_action"):
        study.run(frozen, tmp_path / "out", "development", mode, resume=resume)


@pytest.mark.parametrize(
    "name",
    [
        "forecasts.json.gz",
        "handoff.json.gz",
        "handoff.json",
        "predicted.json",
        "verification.json",
    ],
)
def test_immutable_schedule_and_score_files(frozen, name):
    record = {"day": 0, "marks": [True, False]}
    target = frozen / name
    expected = study._record(target, record, True)
    identity = os.stat(target)
    assert study._record(target, record, False) == expected
    assert study._record(target, record, True) == expected
    wrong = {"day": False, "marks": [True, False]}
    with pytest.raises(ValueError):
        study._record(target, wrong, True)
    assert os.path.samestat(identity, os.stat(target))
    assert study._record(target, record, False) == expected


def test_refuse_symbolic_carrier(frozen):
    record = {"same": True}
    replay.publish(frozen / "earlier", record)
    target = frozen / "later"
    target.symlink_to(frozen / "earlier")
    with pytest.raises(ValueError, match="candidate_artifact"):
        study._record(target, record, True)
