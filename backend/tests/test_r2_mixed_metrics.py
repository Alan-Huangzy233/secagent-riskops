"""Hand-computed examples. Do not use the unseen stream to pick thresholds."""

from copy import deepcopy

import pytest

from app.evaluation import mixed_metrics as m


def _truth(name, positive, keys, day=1, source="ssh/east"):
    return dict(
        id=name,
        family="group-" + name,
        entity="entity-" + name,
        date="2025-04-0" + str(day),
        day=day,
        positive=positive,
        refs=list(keys),
        sources=[source],
    )


def _item(key, refs, at=1, source="ssh/east", origin="primary"):
    return dict(
        id=key,
        refs=list(refs),
        at=at,
        origin=origin,
        sources=[source],
        channel=source.split("/")[0],
        gaps=[],
    )


@pytest.fixture
def samples():
    units = [
        _truth("first", True, "abcd"),
        _truth("other", True, "efgh", 2),
        _truth("ordinary", False, "xy"),
        _truth("role", True, "z", source="linux/os"),
    ]
    queue = [
        _item("a", "a"),
        _item("b", "bc"),
        _item("c", "aexy"),
        _item("d", "xy"),
        _item("e", "z", source="linux/os", origin="signal"),
        _item("f", "bc", origin="signal"),
        _item("g", "f", origin="signal"),
    ]
    return dict(
        items=queue,
        primary_aggregated=list("abcxy"),
        reference_gaps={"f": ["missing_identity"]},
        groups=dict(
            primary=[["a"], ["b", "c"], ["d"]],
            expanded=[["a"], ["b", "c"], ["d"], ["e"], ["f"], ["g"]],
        ),
    ), units


def test_no_matching_across_fragments_and_no_credit_for_a_tie(samples):
    report = m.score(*samples)
    primary = report["primary"]["metrics"]
    assert primary["tau_zero"]["hits"] == 2
    assert primary["tau_half"]["hits"] == primary["strict"]["hits"] == 1
    assert primary["tau_zero"]["matched_items"] == 3
    assert (
        primary["tau_half"]["matched_items"] == primary["strict"]["matched_items"] == 1
    )
    extended = report["expanded"]
    assert extended["metrics"]["strict"]["hits"] == 2
    assert extended["metrics"]["strict"]["misses"] == 1
    assert extended["metrics"]["strict"]["matched_items"] == 3
    assert extended["metrics"]["strict"]["false_reviews"] == 4
    assert extended["metrics"]["tau_zero"]["hits"] == 3
    assert extended["metrics"]["tau_half"]["hits"] == 2
    assert extended["repeat"] == extended["duplicate_evidence"] == 1
    assert extended["mixed"] == extended["mixed_entities"] == 1
    assert extended["insufficient_units"] == 1
    assert extended["negative_units_attributed"] == 1
    assert extended["unattributed"] == 3
    assert extended["miss_stage"] == dict(ambiguous_or_fragmented=1)
    assert extended["workload"]["individual_decisions"] == 7


def test_per_family_preserves_the_original_denominator(samples):
    report, details = m.summarize([("first", 1, *samples), ("second", 1, *samples)])
    block = report["by_rate"]["1"]["expanded"]
    assert block["items"] == 14 and block["units"] == 8 and block["repeat"] == 2
    assert block["metrics"]["strict"]["recall"] == 0.666667
    assert block["metrics"]["strict"]["precision"] == 0.428571
    assert block["capacity"]["peak"] == 7
    assert block["strict_seed_range"]["recall"] == [0.666667, 0.666667]
    family = block["breakdown"]["family"]["group-ordinary"]
    assert family["metrics"]["strict"]["recall"] is None
    assert family["metrics"]["strict"]["recall_wilson95"] is None
    assert family["metrics"]["strict"]["false_reviews"] == 4
    assert len(details["1"]["expanded"]["missed"]) == 2
    assert len(details["1"]["expanded"]["false_reviews"]) == 8
    assert len(details["1"]["expanded"]["schedule"]) == 14


def test_distinct_mixed_and_same_entity_are_not_synonyms(samples):
    results, units = samples
    for u in units:
        u["entity"] = "one"
    info = m.score(results, units)["expanded"]
    assert info["mixed"] == 1 and info["mixed_entities"] == 0


def test_capacity_uses_unused_slots_as_lost_and_drains_the_last_day():
    queue = [_item(letter, letter, 18 * 3600) for letter in "cba"]
    queue.append(_item("d", "d", 18 * 3600 + 1))
    peak, events = m.schedule(queue)
    assert peak == 3
    assert [e["id"] for e in events] == list("abcd")
    assert [e["wait"] for e in events] == [0, 0, 43200, 43199]
    assert [e["late"] for e in events] == [False, False, True, True]
    assert m.nearest([v["wait"] for v in events]) == 43200
    assert m.nearest(range(20)) == 18
    assert m.schedule([]) == (0, []) and m.nearest([]) is None


def test_finish_exactly_at_the_deadline_is_on_time():
    policy = dict(
        slot_hours_utc=[8, 20], parallel=2, work_seconds=900, due_seconds=3600
    )
    t = 8 * 3600 - 2700
    peak, events = m.schedule([_item("a", "a", t), _item("b", "b", t - 1)], policy)
    assert peak == 2 and [v["late"] for v in events] == [True, False]


def test_zero_samples_is_unevaluated():
    empty = m.Bucket().summary()
    for record in empty["metrics"].values():
        assert record["precision"] is record["recall"] is None
    assert empty["repeat_rate"] is empty["insufficient_rate"] is None


@pytest.mark.parametrize(
    "fault",
    ["duplicate", "invalid_ref", "item_id", "omitted", "multigroup", "multi_owner"],
)
def test_inconsistent_metrics_fail_closed(samples, fault):
    data, truth = deepcopy(samples)
    if fault == "duplicate":
        data["items"][0]["refs"] *= 2
    elif fault == "invalid_ref":
        data["items"][0]["refs"] = ["missing"]
    elif fault == "item_id":
        data["items"][0]["id"] = "b"
    elif fault == "omitted":
        data["groups"]["expanded"].pop()
    elif fault == "multigroup":
        data["groups"]["primary"][0].append("d")
    else:
        truth[0]["refs"].append("x")
    with pytest.raises(ValueError, match="invalid_mixed_results"):
        m.score(data, truth)


def test_distinguish_group_membership_from_a_merged_decision(samples):
    results, truth = deepcopy(samples)
    info = m.score(results, truth)["primary"]
    assert info["workload"]["reading_groups"] == 1
    assert info["workload"]["reading_groups_with_multiple_entities"] == 1
    assert info["workload"]["grouped_items"] == 2
    assert info["workload"]["individual_decisions"] == 4
    for unit in truth:
        unit["entity"] = "one"
    shared = m.score(results, truth)["primary"]
    assert shared["workload"]["reading_groups_with_multiple_entities"] == 0
    assert info["metrics"] == shared["metrics"]
