"""Check the frozen two-person experiment without importing the scheduler."""

from collections import Counter
import json

import pytest

from scripts import r3_early_inputs as inputs
from scripts.r3_appointments_inputs import digest


def test_protocol_and_all_streams_are_sealed():
    protocol = json.loads(inputs.MANIFEST.read_bytes())
    assert (
        digest(protocol)
        == "30b188ab2b7700ef151f2776149a7866c8300ad57894aeec0e8e6c2ffd33dd9e"
    )
    assert digest(inputs.registration()) == digest(protocol)
    assert len(protocol["streams"]) == len(set(protocol["streams"].values())) == 72
    assert protocol["primary"] == ["flex", "pair_2", 7]
    assert protocol["day_cap"] == 8
    assert protocol["reviewer_limit"] == 4
    old = json.loads(inputs.MANIFEST.with_name("appointments-v1.json").read_bytes())
    assert {k for seeds in old["seeds"].values() for k in seeds}.isdisjoint(
        {k for seeds in inputs.SEEDS.values() for k in seeds}
    )


@pytest.mark.parametrize("split,tail", [("development", 34), ("holdout", 41)])
def test_evidence_available_after_period_is_counted(split, tail):
    streams = list(inputs.demands(split))
    assert len(streams) == len({name for _, name, _ in streams}) == 36
    assert set(Counter(k for k, _, _ in streams).values()) == {3}
    times = [t for _, _, seq in streams for t in seq]
    assert len(times) == 7560 and all(
        type(t) is int and 0 <= t < 35 * inputs.DAY for t in times
    )
    assert sum(t >= 30 * inputs.DAY for t in times) == tail
    for key, name, seq in streams:
        assert seq == sorted(seq) and len(seq) == 30 * int(key.split("-")[1])
        assert name.startswith(split + "-" + key + "-")
        if key.startswith("weekend"):
            assert max(Counter(seq).values()) >= 2


@pytest.mark.parametrize("split", [0, "held", "development2", [], None])
def test_invalid_input_partition(split):
    with pytest.raises(ValueError, match="unknown_early_split"):
        list(inputs.demands(split))
