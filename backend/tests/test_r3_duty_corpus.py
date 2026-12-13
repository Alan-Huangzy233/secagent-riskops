"""The coverage sensitivity set must not draw labels or reuse older subjects."""

from collections import Counter
from copy import deepcopy
import json

import pytest

from app.evaluation import duty_corpus as duty, mixed_corpus as wire
from scripts import r2_inputs as baseline, r3_duty_inputs as author

PIN = "1285baaec28b07a0c57ac4040b8f153951dd9b521e5255dff0afdf8f00374ed5"


def manifest():
    return json.loads((wire.DIRECTORY / author.MANIFEST).read_bytes())


def test_coverage_geometry_with_unchanged_prior_contracts():
    d = manifest()
    assert wire.digest(d) == PIN
    rows = d.pop("streams")
    assert d == author.header()
    assert len(rows) == 12 and len(set(m["seed"] for m in rows)) == 6
    assert Counter((m["split"], m["percent"]) for m in rows) == {
        (part, p): 3 for part in ("development", "holdout") for p in (1, 5)
    }
    assert all(m["units"] == 3000 and m["positives"] == 30 * m["percent"] for m in rows)
    assert sum(m["deliveries"] for m in rows) == 100066
    assert sum(m["redeliveries"] for m in rows) == 9267
    assert sum(m["unique_records"] for m in rows) == 90799
    author.verify_disjoint({"development": {}, "holdout": {}}, rows)


@pytest.mark.parametrize("bad", ["seed", "first", "sources"])
def test_disallow_use_of_a_previous_stream_or_week(bad):
    rows = deepcopy(manifest()["streams"])
    old = json.loads((wire.DIRECTORY / "manifest-v3.json").read_bytes())["streams"][0]
    rows[0][bad] = old[bad]
    if bad == "first":
        rows[0]["last"] = old["last"]
    with pytest.raises(
        ValueError, match="reused_seed|overlapping_period|reused_source"
    ):
        author.verify_disjoint({"development": {}, "holdout": {}}, rows)


def test_study_domains_are_checked_separately():
    with pytest.raises(ValueError, match="overlapping_split_entity"):
        author.verify_disjoint(
            {k: {"entity": {"u"}} for k in ("development", "holdout")},
            manifest()["streams"],
        )


def test_first_duty_day_and_every_week_are_accounted_for():
    spec = next(duty.streams("development"))
    obs, labels = duty.generate(spec)
    assert wire.describe(spec, obs, labels) == manifest()["streams"][0]
    inventory = baseline.check_split(obs, labels)
    assert len(inventory["unit"]) == 3000 and len(inventory["node"]) == 6
    assert len(inventory["entity"]) == 2970 and len(inventory["template"]) == 19
    first = obs["registry"]["first"]
    dates = Counter(row["date"] for row in labels)
    assert dates == {wire.iso(first + d * 86400)[:10]: 100 for d in range(30)}
    assert all(
        row["date"] == wire.iso(first + (row["day"] - 1) * 86400)[:10] for row in labels
    )
    assert set(
        Counter(row["family"] for row in labels if row["positive"]).values()
    ) == {3}
    delays = Counter()
    deliveries = {}
    for event in obs["deliveries"]:
        source = event["source"]
        key = source, event["event"]
        if key in deliveries:
            earlier = deliveries[key]
            assert earlier["arrival"] < event["arrival"]
            assert dict(event, arrival=earlier["arrival"]) == earlier
        else:
            deliveries[key] = event
        if event["arrival"] - event["at"] >= 7200:
            delays[event["at"] // 86400] += 1
    assert len(delays) >= 30
    assert all(delays[first // 86400 + d] > 0 for d in range(30))


@pytest.mark.parametrize(
    "value",
    [
        None,
        {},
        dict(split="unknown"),
        dict(index=True),
        dict(percent=True),
        dict(index=0.0),
        dict(seed="412103"),
        dict(truth=True),
        dict(split="holdout"),
    ],
)
def test_strict_duty_spec(value):
    spec = next(duty.streams("development"))
    with pytest.raises(ValueError, match="duty"):
        duty.generate(dict(spec, **value) if value else value)
