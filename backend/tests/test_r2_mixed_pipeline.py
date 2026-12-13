"""One small development stream through the same stores used in the sealed runs."""

from collections import Counter
from copy import deepcopy
from pathlib import Path
import json

import pytest

from app.evaluation import mixed_corpus as corpus, mixed_samples
from app.evaluation.mixed_replay import predict
from scripts import r2_mixed as cli


@pytest.fixture(scope="module")
def micro(tmp_path_factory):
    root = tmp_path_factory.mktemp("mixed-flow")
    fragment = list(corpus.streams("development"))[1]
    obs, labels = corpus.generate(fragment, days=2)
    desc = dict(
        **fragment,
        deliveries=len(obs["deliveries"]),
        unique_records=sum(len(u["refs"]) for u in labels),
        units=len(labels),
        positives=sum(u["positive"] for u in labels),
        sources=sorted({d["source"] for d in obs["deliveries"]}),
        truth_sha256=corpus.digest(labels),
        observation_sha256=corpus.digest(obs),
    )
    desc["redeliveries"] = desc["deliveries"] - desc["unique_records"]
    results = predict(obs, root / "state")
    return desc, obs, labels, results


def test_durable_records_evidence_and_unmodified_primary(micro):
    desc, obs, labels, results = micro
    keys = cli.reconcile(obs, results, desc)
    assert {ref for u in labels for ref in u["refs"]} == set(keys)
    assert desc["redeliveries"] > 0
    assert results["gates"]["primary"] > 0
    assert results["gates"]["expanded"] >= results["gates"]["primary"]
    assert results["counts"]["linux"]["storage"] == "offline_adapter"
    for channel in ("ssh", "http", "network"):
        total = results["counts"][channel]
        assert total["storage"] == "sqlite" and total["replayed_batches"] >= 1
        if channel != "ssh":
            assert total["caught_up"] is True
        flow = results["flow"][channel]
        assert flow.get("aggregated", 0) == flow.get("scored", 0)
    assert results["reference_gaps"]
    assert set(results["groups"]) == {"primary", "expanded"}
    assert not any(
        key in json.dumps(results)
        for key in ('"truth"', '"family"', '"positive"', '"template"', '"entity"')
    )
    counts = Counter(i for g in results["groups"]["expanded"] for i in g)
    assert all(counts[k] == 1 for g in results["groups"]["primary"] for k in g)


@pytest.mark.parametrize(
    "damage",
    ("missing", "queue", "scope", "source", "gate", "event", "time", "duplicate"),
)
def test_candidate_reconciliation_fails_closed(micro, damage):
    desc, obs, _, candidate = micro
    result = deepcopy(candidate)
    item = result["items"][0]
    if damage == "missing":
        result["counts"]["ssh"]["accepted"] -= 1
    elif damage == "queue":
        result["groups"]["expanded"].pop()
    elif damage == "source":
        item["sources"] = ["ssh/unregistered"]
    elif damage == "scope":
        item["channel"] = "linux" if item["channel"] != "linux" else "http"
    elif damage == "time":
        item["first"] += 1
    elif damage == "event":
        item["refs"] = ["0" * 64]
    elif damage == "gate":
        result["gates"]["automatic_actions"] = 1
    else:
        result["items"].append(item)
    with pytest.raises(ValueError):
        cli.reconcile(obs, result, desc)


def test_truth_is_separate_and_has_no_role_in_blind_selection(micro, tmp_path):
    desc, obs, labels, results = micro
    with pytest.raises(ValueError, match="unexpected_label"):
        predict(dict(obs, truth=labels), tmp_path / "state")
    assert not (tmp_path / "state").exists()
    with pytest.raises(PermissionError, match="label_access_in_prediction"):
        cli.no_truth("open", (b"/practice/truth/data.json.gz",))
    cli.no_truth("open", (Path("inputs/case.json.gz").as_posix(),))
    cli.no_truth("open", (42,))
    with pytest.raises(PermissionError):
        cli.offline("socket.connect", ())
    a = mixed_samples.create(obs, results, labels, number=5)
    flipped = [dict(u, positive=not u["positive"]) for u in labels]
    b = mixed_samples.create(obs, results, flipped, number=5)
    assert any(x["truth"] != y["truth"] for x, y in zip(a, b, strict=True))
    assert [dict(x, truth=None) for x in a] == [dict(y, truth=None) for y in b]
    assert len(a) == len({x["key"] for x in a}) == 5
    with pytest.raises(ValueError, match="not_enough_blind_samples"):
        mixed_samples.select(results["items"], len(results["items"]) + 1)


def test_interrupted_stream_resume_then_verify_no_duplicate_prediction(
    micro, tmp_path, monkeypatch
):
    desc, obs, truth, candidate = micro
    name = cli.stream_name(desc)
    frozen = cli.private_new(tmp_path / "fixture")
    target = tmp_path / "output"
    # A two-day fragment for file state tests only. No substitution of the
    # fingerprint or the actual precomputed evidence, receipts and matchers.
    monkeypatch.setattr(cli, "specs", lambda *_: [desc])
    for group, doc in (("truth", truth), ("inputs", obs)):
        path = cli.private_new(frozen / group)
        cli.publish(path / (name + ".json.gz"), doc)
    count = []

    def previous(wire, path):
        assert wire == obs
        count.append(1)
        return candidate

    monkeypatch.setattr(cli, "predict", previous)

    def unexpected(*_):
        pytest.fail("duplicate prediction")

    real_publish = cli.publish

    def stop(path, obj):
        if path.name == "predicted.json":
            raise InterruptedError
        real_publish(path, obj)

    monkeypatch.setattr(cli, "publish", stop)
    args = (frozen, target, "development")
    with pytest.raises(InterruptedError):
        cli.run_predictions(*args)
    assert len(count) == 1 and not (target / "summary.json").exists()
    original_read = cli.part

    def guarded(root, item, truth=False):
        assert not truth, "label read before all receipts"
        return original_read(root, item)

    with monkeypatch.context() as change:
        change.setattr(cli, "part", guarded)
        with pytest.raises(ValueError, match="candidate_artifact"):
            cli.score(*args)
    monkeypatch.setattr(cli, "publish", real_publish)
    monkeypatch.setattr(cli, "predict", unexpected)
    resumed = cli.run_predictions(*args, resume=True)
    assert resumed["streams"] == 1
    assert cli.run_predictions(*args, resume=True) == resumed
    scored = cli.score(*args)
    assert cli.score(*args, verify=True) == scored and scored["same_prediction_code"]
    with pytest.raises(ValueError, match="wrong_split"):
        cli.score(frozen, target, "holdout", verify=True)
    with pytest.raises(FileExistsError):
        cli.run_predictions(*args)
    (target / "summary.json").write_text("{}")
    with pytest.raises(ValueError, match="report_changed"):
        cli.score(*args, verify=True)
    run = cli.load(target / "run.json")
    run["code"] = {}
    (target / "run.json").write_text(json.dumps(run))
    with pytest.raises(ValueError, match="source_changed"):
        cli.run_predictions(*args, resume=True)


def test_undeclared_input_symlink_and_bad_digests(tmp_path):
    manifest = cli.load(corpus.DIRECTORY / "manifest-v2.json")
    cli.publish(tmp_path / "manifest-v2.json", manifest)
    assert len(cli.specs(tmp_path, "development")) == 6
    with pytest.raises(ValueError, match="wrong_contract"):
        cli.specs(tmp_path, "another")
    (tmp_path / "manifest-v2.json").write_text("{}")
    with pytest.raises(ValueError, match="wrong_contract"):
        cli.specs(tmp_path, "development")
    link = tmp_path / "alias"
    link.symlink_to(tmp_path / "manifest-v2.json")
    with pytest.raises(ValueError, match="candidate_artifact"):
        cli.load(link)
    with pytest.raises(ValueError, match="private_directory_required"):
        cli.private(Path("relative"))
