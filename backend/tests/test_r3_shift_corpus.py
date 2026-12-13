"""v3 workload geometry and isolation, with the original v2 protocol intact."""

from collections import Counter
import json

import pytest

from app.evaluation import mixed_corpus as wire, shift_corpus
from scripts import r2_inputs, r3_inputs


def manifest():
    return json.loads((wire.DIRECTORY / r3_inputs.MANIFEST).read_bytes())


def test_precommitted_inputs_are_canonical_and_disjoint():
    plan = shift_corpus.protocol()
    reference = manifest()
    assert wire.digest(reference) == (
        "3f5a61b5fa75c7913322b08230793cbd24c894f192c43f33b83ccda253c0b9fe"
    )
    rows = reference.pop("streams")
    assert reference == r3_inputs.header()
    assert plan["unchanged_v2_sections"] == [
        "matching",
        "capacity",
        "acceptance",
        "record_identity",
        "unit",
        "systems",
    ]
    assert len(rows) == 12 and len({s["seed"] for s in rows}) == 6
    assert len({s for r in rows for s in r["sources"]}) == 72
    profiles = list(plan["splits"].values())
    for key in ("site", "service", "users", "subnet", "start"):
        assert profiles[0][key] != profiles[1][key]
    for key in ("controls", "positive_templates", "seeds"):
        items = [v for p in profiles for v in p[key]]
        assert len(set(items)) == len(items)
    for split in ("development", "holdout"):
        parts = [p for p in rows if p["split"] == split]
        assert Counter(p["percent"] for p in parts) == {1: 3, 5: 3}
        assert all(
            p["deliveries"] > p["unique_records"] > p["units"] == 3000
            and p["positives"] == p["percent"] * 30
            and len(p["sources"]) == 6
            for p in parts
        )
    r3_inputs._disjoint({"development": {}, "holdout": {}}, rows)


def test_reproducible_development_stream_and_separated_delivery_clocks():
    spec = next(shift_corpus.streams("development"))
    obs, truth = shift_corpus.generate(spec)
    row = wire.describe(spec, obs, truth)
    assert row == manifest()["streams"][0]
    ids = r2_inputs.check_split(obs, truth)
    r3_inputs._features(row, obs, truth)
    assert len(ids["entity"]) == 2970
    assert len(ids["template"]) == 19
    assert all(
        v == 3 for v in Counter(u["family"] for u in truth if u["positive"]).values()
    )
    first = obs["registry"]["first"]
    assert all(
        wire.iso(first + 86400 * (u["day"] - 1))[:10] == u["date"] for u in truth
    )
    keys = [d["event"] for d in obs["deliveries"]]
    assert len(keys) - len(set(keys)) == row["redeliveries"]
    assert not set(keys) & ids["unit"]
    assert any(d["arrival"] - d["at"] > 7200 for d in obs["deliveries"])
    assert all(k not in wire.encoded(obs) for k in (b'"template"', b'"positive"'))


@pytest.mark.parametrize("days", [True, 2.5, -1, 0, 31])
def test_no_out_of_range_or_non_integral_durations(days):
    with pytest.raises(ValueError, match="day_limit"):
        shift_corpus.generate(next(shift_corpus.streams("development")), days=days)


@pytest.mark.parametrize(
    "key,bad",
    [
        ("split", "unregistered"),
        ("seed", 15),
        ("percent", 3),
        ("percent", True),
        ("index", False),
        ("seed", 330137.0),
        ("index", 4),
    ],
)
def test_unknown_stream_refused(key, bad):
    spec = next(shift_corpus.streams("development"))
    with pytest.raises(ValueError, match="invalid_shift_stream"):
        shift_corpus.generate(dict(spec, **{key: bad}), days=1)


@pytest.mark.parametrize("damage", ["overlap", "period", "seed"])
def test_overlap_rejected_even_if_all_stream_counts_match(damage):
    rows = manifest()["streams"]
    groups = {"development": {"entity": {"earlier"}}, "holdout": {"entity": {"later"}}}
    if damage == "overlap":
        groups["holdout"]["entity"].add("earlier")
    elif damage == "period":
        rows[1]["first"] = rows[0]["last"]
    else:
        rows[2]["seed"] = rows[0]["seed"]
    with pytest.raises(ValueError, match="overlap|reused"):
        r3_inputs._disjoint(groups, rows)
