"""Registration precedes reservation decisions and carries no labels."""

from collections import Counter
import json

import pytest

from scripts import r3_reserve_inputs as spec

PIN = "cbf72da0e5d35a05781bc45eaa4a0a657a6634d5e86adc265bf91143ea9acfce"


def test_input_and_thresholds_are_predeclared():
    declared = json.loads(spec.PLAN.read_bytes())
    assert spec.digest(declared) == spec.digest(spec.registration()) == PIN
    assert declared["primary"] == dict(
        daily=10,
        policy="one_3",
        lower_than_flex=["late", "backlog_seconds", "p95", "waiting_at_period_end"],
    )
    assert len(declared["streams"]) == len(set(declared["streams"].values())) == 96
    assert len(set(spec.SEEDS["development"] + spec.SEEDS["holdout"])) == 6


@pytest.mark.parametrize("split", ["development", "holdout"])
def test_release_ticks_and_boundary_days(split):
    groups = Counter()
    ticks = set()
    beyond = False
    count = 0
    for label, name, arrivals in spec.demands(split):
        groups[label] += 1
        assert name.startswith(split + "-" + label + "-")
        assert arrivals == sorted(arrivals)
        assert all(type(t) is int and 0 <= t < 35 * spec.DAY for t in arrivals)
        assert len(arrivals) == int(label.split("-")[-1]) * 30
        if label.startswith("boundary-"):
            ticks.update(t % spec.DAY for t in arrivals)
        beyond |= arrivals[-1] >= 30 * spec.DAY
        count += len(arrivals)
    assert count == 12600 and len(groups) == 16 and set(groups.values()) == {3}
    assert {0, 1, spec.DAY - 1} <= ticks and beyond


@pytest.mark.parametrize("value", [None, 0, False, "all", "", ["development"]])
def test_only_registered_partitions(value):
    with pytest.raises(ValueError, match="unknown_reserve_split"):
        list(spec.demands(value))
