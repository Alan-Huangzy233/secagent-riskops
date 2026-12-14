"""Fixed demand data are distinct from the personnel times to be evaluated."""

from collections import Counter
import json

import pytest

from scripts import r3_appointments_inputs as samples


def test_generator_and_complete_stream_set_match_the_registered_bytes():
    stored = json.loads(samples.MANIFEST.read_bytes())
    assert (
        samples.digest(stored)
        == "169ebb0cdfc9fb6be263801230652f71dab793767d88fecd764f8f731b9f067b"
    )
    assert samples.digest(samples.registration()) == samples.digest(stored)
    assert len(stored["streams"]) == len(set(stored["streams"].values())) == 72
    assert stored["primary"] == ["fixed", "even", 7]
    assert set(stored["seeds"]["development"]).isdisjoint(stored["seeds"]["holdout"])
    earlier = json.loads(samples.MANIFEST.with_name("capacity-v1.json").read_bytes())
    used = {s["seed"] for s in earlier["streams"]}
    assert not any(
        seed in used for values in stored["seeds"].values() for seed in values
    )


@pytest.mark.parametrize("split", ["development", "holdout"])
def test_public_inputs_are_only_release_times_and_retention_tail_is_kept(split):
    groups = Counter()
    rows = 0
    crossed = False
    for cohort, name, times in samples.demands(split):
        shape, volume = cohort.split("-")
        assert name.startswith(f"{split}-{cohort}-")
        groups[cohort] += 1
        assert len(times) == int(volume) * 30
        assert times == sorted(times)
        assert all(type(v) is int and 0 <= v < 31 * 86400 for v in times)
        if shape == "buffered":
            assert max(Counter(times).values()) > 1
            crossed |= times[-1] >= 30 * 86400
        rows += len(times)
    assert set(groups.values()) == {3} and len(groups) == 12
    assert rows == 7560 and crossed


@pytest.mark.parametrize(
    "split", ["", "sealed", "unknown", False, 1, b"development", None, []]
)
def test_no_arbitrary_inputs_or_partitions(split):
    with pytest.raises(ValueError, match="unknown_appointment_split"):
        list(samples.demands(split))
