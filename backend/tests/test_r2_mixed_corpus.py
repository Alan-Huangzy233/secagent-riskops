"""Check the split, the preregistered units and the label-free wire format."""

from collections import Counter
import hashlib
import json
from pathlib import Path

import pytest

from app.evaluation import mixed_corpus as corpus
from scripts import r2_inputs


@pytest.fixture(scope="module")
def stream():
    spec = next(corpus.streams("development"))
    observations, truth = corpus.generate(spec)
    return spec, observations, truth


def test_declared_geometry_and_no_overlap():
    frozen = json.loads((corpus.DIRECTORY / "manifest-v2.json").read_bytes())
    assert frozen["protocol_sha256"] == corpus.digest(corpus.protocol())
    assert (
        frozen["generator_sha256"]
        == hashlib.sha256(Path(corpus.__file__).read_bytes()).hexdigest()
    )
    earlier = set()
    for split in ("development", "holdout"):
        parts = [s for s in frozen["streams"] if s["split"] == split]
        assert Counter(p["percent"] for p in parts) == {1: 3, 5: 3}
        assert len({p["seed"] for p in parts}) == 3
        assert all(
            p["units"] == 3000 and p["positives"] == 30 * p["percent"] for p in parts
        )
        assert all(len(p["sources"]) == 6 and p["redeliveries"] > 0 for p in parts)
        sources = {s for p in parts for s in p["sources"]}
        assert earlier.isdisjoint(sources)
        earlier |= sources
    dates = sorted((p["first"], p["last"]) for p in frozen["streams"])
    assert all(a[1] < b[0] for a, b in zip(dates, dates[1:]))


def test_stream_uses_separate_unit_ids_and_preserves_shared_entities(stream):
    spec, observations, truth = stream
    manifest = json.loads((corpus.DIRECTORY / "manifest-v2.json").read_bytes())
    assert corpus.describe(spec, observations, truth) == manifest["streams"][0]
    ids = r2_inputs.check_split(observations, truth)
    assert len(ids["unit"]) == 3000 and len(ids["entity"]) == 2970
    assert Counter(u["day"] for u in truth if u["positive"]) == dict.fromkeys(
        range(1, 31), 1
    )
    assert any(e["arrival"] - e["at"] >= 3600 for e in observations["deliveries"])
    assert len({tuple(v["nodes"]) for v in observations["registry"]["realms"]}) == 3
    owners = Counter(r for u in truth for r in u["refs"])
    assert list(set(owners.values())) == [1]
    assert all(e["event"] not in ids["unit"] for e in observations["deliveries"])


@pytest.mark.parametrize("invalid", ["label", "content", "timestamp"])
def test_catches_annotated_or_corrupted_observations(stream, invalid):
    spec, observations, truth = stream
    deliveries = list(observations["deliveries"])
    event = deliveries[-1].copy()
    if invalid == "label":
        event["positive"] = True
    elif invalid == "content":
        event["raw"] = dict(positive=True)
    else:
        event["arrival"] = event["at"] - 1
    with pytest.raises(ValueError):
        r2_inputs.check_split(
            dict(observations, deliveries=deliveries + [event]), truth
        )


def test_truth_corruption_is_detected_even_if_positive_count_is_unchanged(stream):
    spec, obs, truth = stream
    modified = [{**truth[0], "refs": truth[1]["refs"]}, *truth[1:]]
    with pytest.raises(ValueError, match="bad_unit_partition"):
        corpus.describe(spec, obs, modified)


def test_reread_respects_frozen_digests_and_refuses_existing_paths(tmp_path):
    p = r2_inputs.private_new(tmp_path / "sealed")
    data = dict(two=[1, 2])
    r2_inputs.save(p / "row.gz", data)
    assert r2_inputs.read(p / "row.gz", corpus.digest(data)) == data
    with pytest.raises(ValueError, match="input_digest"):
        r2_inputs.read(p / "row.gz", corpus.digest(dict(two=[2, 1])))
    with pytest.raises(FileExistsError):
        r2_inputs.private_new(p)
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError, match="private_parent_required"):
        r2_inputs.private_new(tmp_path / "other")
