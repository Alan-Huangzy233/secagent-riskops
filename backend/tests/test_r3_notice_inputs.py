"""Check the sealed arrival-only design before importing any new scheduler."""

from collections import Counter
import json

import pytest

from scripts import r3_notice_inputs as demand


def test_registered_cost_and_arrival_rules():
    saved = json.loads(demand.MANIFEST.read_bytes())
    assert (
        demand.digest(saved)
        == "93637761331b089b4d0bfc6a5c8be5f6d4320366fc86ed4517b1d7a6c070b370"
    )
    assert demand.digest(demand.registration()) == demand.digest(saved)
    assert saved["primary"]["policy"] == "hour_3" and saved["primary"]["daily"] == 7
    assert saved["team_limit"] == 8 and saved["person_limit"] == 4
    assert (saved["service"], saved["seconds_to_finish_inclusive"]) == (900, 28800)
    assert len(saved["streams"]) == len(set(saved["streams"].values())) == 72
    earlier = json.loads(demand.MANIFEST.with_name("early-v1.json").read_bytes())
    new_seeds = [s for values in saved["seeds"].values() for s in values]
    assert len(new_seeds) == len(set(new_seeds)) == 6
    assert set(new_seeds).isdisjoint(
        s for values in earlier["seeds"].values() for s in values
    )


@pytest.mark.parametrize("part,tail", [("development", 55), ("holdout", 42)])
def test_fresh_complete_arrivals_at_cutoffs(part, tail):
    populations = list(demand.demands(part))
    assert len(populations) == 36
    assert set(Counter(group for group, _, _ in populations).values()) == {3}
    assert sum(len(row) for _, _, row in populations) == 7560
    assert sum(at >= 30 * 86400 for _, _, row in populations for at in row) == tail
    for group, key, times in populations:
        assert key.startswith(part + "-" + group + "-")
        assert len(times) == 30 * int(group.split("-")[1])
        assert times == sorted(times) and all(
            type(t) is int and 0 <= t < 35 * 86400 for t in times
        )
        if group.startswith("boundary"):
            seconds = {t % 86400 for t in times}
            assert {75599, 75600, 75601, 86399, 0, 1} <= seconds
            assert max(Counter(times).values()) >= 2


@pytest.mark.parametrize("invalid", [False, 7, [], "v5", "dev", "test", None])
def test_other_inputs_are_not_available(invalid):
    with pytest.raises(ValueError, match="unknown_notice_split"):
        list(demand.demands(invalid))
