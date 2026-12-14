"""Independent checks on the mixed workload registered for earlier shift handoff."""

from collections import Counter
import json

import pytest

from app.evaluation import duty_corpus, mixed_corpus as wire
from scripts import r3_overlap_inputs as inputs, r2_inputs as base

PIN = "849a415ba377fcd7297176585a567be44fd8169d586411d852e57ef4510787d5"


def contract():
    return json.loads((wire.DIRECTORY / inputs.MANIFEST).read_bytes())


def test_v5_fixed_geometry_and_hypothesis():
    review = contract()
    assert wire.digest(review) == PIN
    records = review.pop("streams")
    assert inputs.header() == review
    assert Counter((r["split"], r["percent"]) for r in records) == {
        (s, p): 3 for s in ("development", "holdout") for p in (1, 5)
    }
    assert all(
        r["units"] == 3000 and r["positives"] == r["percent"] * 30 for r in records
    )
    assert [
        sum(r[f] for r in records)
        for f in ("deliveries", "redeliveries", "unique_records")
    ] == [99786, 9633, 90153]
    p = inputs.protocol()
    assert (p["reference"], p["primary_minutes"]) == ("split", 30)
    assert p["opportunities_minutes"] == [0, 15, 30, 45, 60, 120]
    assert (p["deadline_seconds"], p["service_seconds"], p["limit_per_utc_day"]) == (
        28800,
        900,
        4,
    )
    assert p["source_types"] == {"ssh": 3, "http": 1, "network": 1, "linux": 1}


def test_all_prior_periods_and_sources_are_disjoint():
    profiles = []
    all_records = []
    for generation in range(2, 6):
        file = wire.DIRECTORY / f"protocol-v{generation}.json"
        profiles.extend(json.loads(file.read_bytes())["splits"].values())
        all_records.extend(
            json.loads((wire.DIRECTORY / f"manifest-v{generation}.json").read_bytes())[
                "streams"
            ]
        )
    assert len(all_records) == 48
    nodes = [n for r in all_records for n in r["sources"]]
    assert len(set(nodes)) == len(nodes) == 6 * 48
    periods = sorted((r["first"], r["last"]) for r in all_records)
    assert all(a[1] < b[0] for a, b in zip(periods, periods[1:]))
    for k in ("users", "service", "site", "start"):
        assert len({profile[k] for profile in profiles}) == len(profiles)
    current = {
        label
        for x in profiles[-2:]
        for label in x["positive_templates"] + x["controls"]
    }
    previous = {
        label
        for x in profiles[:-2]
        for label in x["positive_templates"] + x["controls"]
    }
    assert len(current) == 38 and not current & previous


@pytest.mark.parametrize("part", ("development", "holdout"))
def test_source_delays_do_not_change_records_or_labels(part):
    spec = next(inputs.specs(part))
    plan = inputs.protocol()
    previous, truth = duty_corpus._materialize(spec, plan)
    observed, labels = inputs.generate(spec)
    assert labels == truth
    ids = base.check_split(observed, labels)
    assert len(ids["node"]) == 6 and len(ids["unit"]) == 3000
    assert base.stream_name(spec) in {
        base.stream_name(r) for r in contract()["streams"]
    }
    events = observed["deliveries"]
    assert events == sorted(
        events, key=lambda e: (e["arrival"], e["source"], e["event"])
    )

    def bodies(seq):
        return Counter(
            wire.digest({k: v for k, v in e.items() if k != "arrival"}) for e in seq
        )

    assert bodies(events) == bodies(previous["deliveries"])
    limit = plan["splits"][part]["transit_limit_seconds"]
    adjusted = []
    for e in previous["deliveries"]:
        shift = int(
            wire.digest(
                ["transit-v5", spec["seed"], e["source"], e["arrival"] // 1800]
            )[:16],
            16,
        ) % (limit + 1)
        adjusted.append((e["event"], e["arrival"] + shift))
    assert Counter(adjusted) == Counter((e["event"], e["arrival"]) for e in events)


@pytest.mark.parametrize(
    "bad",
    [
        {},
        None,
        "v5",
        42,
        {"percent": 0},
        {"seed": True},
        {"split": "unknown", "percent": 1, "index": 0, "seed": 501017},
    ],
)
def test_no_arbitrary_transit_profile(bad):
    with pytest.raises(ValueError):
        inputs.generate(bad)


@pytest.mark.parametrize("bad", ["development ", None, [], True])
def test_no_fallback_partition(bad):
    with pytest.raises(ValueError):
        list(inputs.specs(bad))
