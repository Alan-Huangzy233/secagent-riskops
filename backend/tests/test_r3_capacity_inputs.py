"""Freeze the demand set separately from the service policy."""

from collections import Counter
import json

import pytest

from scripts import r3_capacity_inputs as demand

PIN = "7bcbd9a668bcceabc9d46d8c04e8285f460059570b6fd9670a7db1fee279b1f0"


def test_all_registered_observations_are_reproducible():
    manifest = json.loads(demand.PLAN.read_bytes())
    assert demand.digest(manifest) == PIN
    assert demand.manifest() == manifest
    rows = manifest["streams"]
    assert len(rows) == len({row["sha256"] for row in rows}) == 72
    assert sum(row["jobs"] for row in rows) == 25_920
    assert Counter((r["split"], r["daily"], r["profile"]) for r in rows) == {
        (split, daily, profile): 3
        for split in ("development", "holdout")
        for daily in (3, 7, 14, 24)
        for profile in ("uniform", "handover", "buffered")
    }
    assert len(set().union(*demand.SEEDS.values())) == 6


@pytest.mark.parametrize("split", ["development", "holdout"])
def test_arrivals_retain_same_second_bursts_and_month_end(split):
    for spec, arrivals in demand.streams(split):
        assert len(arrivals) == spec["jobs"] == 30 * spec["daily"]
        assert arrivals == sorted(arrivals)
        assert 0 <= arrivals[0] <= arrivals[-1] < 30 * 86400
        assert all(type(t) is int for t in arrivals)
        offsets = {t % 86400 for t in arrivals}
        if spec["profile"] == "handover":
            assert all(min(t % 43200, -t % 43200) <= 900 for t in offsets)
        elif spec["profile"] == "buffered":
            assert offsets <= {900, 21600, 64800, 86399}
            assert max(Counter(arrivals).values()) > 1
        else:
            assert len(offsets) > 60


@pytest.mark.parametrize(
    "change",
    [
        {"seed": 973021},
        {"seed": 972041.0},
        {"daily": True},
        {"daily": 7.0},
        {"daily": -1},
        {"profile": "custom"},
        {"split": "all"},
        {"split": []},
    ],
)
def test_only_precommitted_projections(change):
    spec = dict(seed=972041, split="development", daily=7, profile="uniform")
    with pytest.raises(ValueError, match="unregistered"):
        demand.demand(**(spec | change))


def test_partition_is_required():
    with pytest.raises(ValueError, match="partition"):
        next(demand.streams(None))
