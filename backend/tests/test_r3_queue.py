"""Sealed workload replay, recovery and rejection of stale or altered inputs."""

from copy import deepcopy
import json
from pathlib import Path

import pytest

from app.evaluation import mixed_corpus as wire, shift_corpus
from scripts import r2_mixed as base, r3_queue as cli


@pytest.fixture(scope="module")
def replayed(tmp_path_factory):
    spec = list(shift_corpus.streams("development"))[1]
    obs, truth = shift_corpus.generate(spec, days=2)
    count = sum(len(x["refs"]) for x in truth)
    desc = dict(
        **spec,
        deliveries=len(obs["deliveries"]),
        unique_records=count,
        redeliveries=len(obs["deliveries"]) - count,
        sources=sorted({row["source"] for row in obs["deliveries"]}),
        observation_sha256=wire.digest(obs),
        truth_sha256=wire.digest(truth),
        units=len(truth),
        positives=sum(v["positive"] for v in truth),
    )
    result = cli.predict(obs, tmp_path_factory.mktemp("trace") / "db")
    result["calendar"] = cli.review_load.plan(result["items"])
    return desc, obs, truth, result


def test_every_job_starts_from_latest_first_durable_receipt(replayed):
    desc, obs, truth, results = replayed
    cli.reconcile(obs, results, desc)
    arrived = {}
    for d in obs["deliveries"]:
        key = wire.reference(d["source"], d["event"], d["service"])
        arrived.setdefault(key, d["arrival"])
    assert len(arrived) == desc["unique_records"] < desc["deliveries"]
    assert len(truth) == 200 and results["items"]
    assert results["gates"]["automatic_actions"] == results["gates"]["models"] == 0
    for item in results["items"]:
        t = max(arrived[k] for k in item["refs"])
        assert item["at"] - 1 == t + (-t) % 7200
        assert set(item["sources"]) <= set(desc["sources"])
    for group in results["calendar"].values():
        assert all(
            word not in wire.encoded(group)
            for word in [b'"refs"', b'"score"', b'"positive"', b'"sources"', b'"rules"']
        )


@pytest.mark.parametrize(
    "damage",
    [
        "time",
        "repeat",
        "finish",
        "hide",
        "authority",
        "model",
        "arrival",
        "wave",
        "rescued",
        "bool",
    ],
)
def test_read_after_write_requires_exact_candidate_receipts(replayed, damage):
    desc, obs, _, saved = replayed
    obj = deepcopy(saved)
    row = obj["calendar"]["expanded"]["policies"]["flex"]["rows"][0]
    if damage == "time":
        obj["items"][0]["at"] -= 1
    elif damage == "repeat":
        obj["groups"]["expanded"].extend(obj["groups"]["expanded"][:1])
    elif damage == "finish":
        row["finish"] += 1
    elif damage == "hide":
        obj["calendar"]["primary"]["policies"]["fifo"]["rows"].pop()
    elif damage == "authority":
        obj["items"][0]["sources"].append("ssh/not_enrolled")
    elif damage == "model":
        obj["gates"]["models"] = 1
    elif damage == "arrival":
        row["arrived"] += 1
    elif damage == "wave":
        obj["items"][0]["at"] += 7200
        obj["calendar"] = cli.review_load.plan(obj["items"])
    elif damage == "rescued":
        row["rescued"] = True
    else:
        row["rescued"] = 0
    with pytest.raises(ValueError):
        cli.reconcile(obs, obj, desc)


@pytest.fixture
def rehearsal(replayed, tmp_path, monkeypatch):
    desc, obs, truth, result = replayed
    name = cli.stream_name(desc)
    frozen = cli.private_new(tmp_path / "inputs")
    out = tmp_path / "report"
    monkeypatch.setattr(cli, "specs", lambda *_: [desc])
    for folder, obj in [("truth", truth), ("inputs", obs)]:
        path = cli.private_new(frozen / folder)
        base.publish(path / (name + ".json.gz"), obj)

    def same(source, path):
        assert source == obs
        return {k: deepcopy(v) for k, v in result.items() if k != "calendar"}

    monkeypatch.setattr(cli, "predict", same)
    return frozen, out, "development"


@pytest.mark.parametrize("where", [".receipt.json", "predicted.json"])
def test_restart_between_documents_keeps_only_sealed_work(
    rehearsal, monkeypatch, where
):
    frozen, out, _ = rehearsal
    original = base.publish
    actual = base.part

    def interrupted(path, obj):
        if path.name.endswith(where):
            raise InterruptedError
        original(path, obj)

    def no_labels(root, desc, truth=False):
        assert not truth
        return actual(root, desc)

    with monkeypatch.context() as m:
        m.setattr(base, "publish", interrupted)
        m.setattr(base, "part", no_labels)
        with pytest.raises(InterruptedError):
            cli.run_predictions(*rehearsal)
        assert not (out / "summary.json").exists()
        with pytest.raises(ValueError, match="candidate_artifact"):
            cli.score(*rehearsal)
    if where == "predicted.json":
        monkeypatch.setattr(
            cli, "predict", lambda *_: pytest.fail("recomputed sealed work")
        )
    with monkeypatch.context() as m:
        m.setattr(base, "part", no_labels)
        result = cli.run_predictions(*rehearsal, resume=True)
        assert result["truth_reads"] == 0
        assert cli.run_predictions(*rehearsal, resume=True) == result
    scored = cli.score(*rehearsal)
    assert scored["expanded_flex_met"] is None
    assert cli.score(*rehearsal, verify=True) == scored
    assert cli.score(*rehearsal) == scored
    assert cli.score(*rehearsal, verify=True) == scored
    with pytest.raises(FileExistsError):
        cli.run_predictions(*rehearsal)
    with pytest.raises(ValueError, match="development_required"):
        cli.score(frozen, out, "holdout", verify=True)


@pytest.mark.parametrize(
    "artifact",
    [
        "summary.json",
        "annotations.json.gz",
        "details.json.gz",
        "workload.json",
        "predicted.json",
        "verification.json",
        "run.json",
    ],
)
def test_changed_evidence_refused_without_rewriting(rehearsal, artifact):
    out = rehearsal[1]
    cli.run_predictions(*rehearsal)
    cli.score(*rehearsal)
    path = out / artifact
    path.write_bytes(b"{}")
    with pytest.raises((ValueError, OSError, KeyError)):
        cli.score(*rehearsal, verify=True)
    assert path.read_bytes() == b"{}"


def test_missing_sealed_receipt_cannot_be_replaced_and_exclusive_lock_works(rehearsal):
    out = rehearsal[1]
    cli.run_predictions(*rehearsal)
    with cli.exclusive(out):
        with pytest.raises(BlockingIOError):
            cli.score(*rehearsal)
    receipt = next(out.glob("*.receipt.json"))
    receipt.rename(out / "elsewhere")
    with pytest.raises(ValueError, match="missing_sealed_prediction"):
        cli.run_predictions(*rehearsal, resume=True)
    assert not receipt.exists()


def test_wrong_development_or_manifest_is_rejected_before_holdout(tmp_path):
    fixture = cli.private_new(tmp_path / "frozen")
    dev = cli.private_new(tmp_path / "dev")
    manifest = cli.r3_inputs.MANIFEST
    base.publish(fixture / manifest, base.load(wire.DIRECTORY / manifest))
    assert len(cli.specs(fixture, "holdout")) == 6
    paths = dev / "run.json", dev / "verification.json", dev / "predicted.json"
    for path in paths:
        base.publish(path, {})
    with pytest.raises(ValueError, match="development_mismatch"):
        cli.run_predictions(fixture, tmp_path / "second", "holdout", dev=dev)
    assert not (tmp_path / "second").exists()
    with pytest.raises(ValueError, match="wrong_split"):
        cli._run("development", dev)
    (fixture / manifest).write_text(json.dumps({"streams": []}))
    with pytest.raises(ValueError, match="wrong_calendar_contract"):
        cli.specs(fixture, "development")
    with pytest.raises(ValueError, match="private_directory_required"):
        cli.specs(Path("relative"), "development")


def test_receipts_and_lock_are_local_and_network_free(tmp_path):
    path = tmp_path / "truth" / "row.gz"
    with pytest.raises(PermissionError, match="label_access_in_prediction"):
        base.no_truth("open", (str(path),))
    for name in (
        "socket.connect",
        "socket.bind",
        "socket.sendto",
        "socket.getaddrinfo",
    ):
        with pytest.raises(PermissionError, match="offline_only"):
            base.offline(name, ())
    assert "backend/app/investigation/review_calendar.py" in cli.fingerprint()
    assert "backend/app/evaluation/review_metrics.py" in cli.fingerprint()
    assert "scripts/r3_queue.py" in cli.fingerprint()
