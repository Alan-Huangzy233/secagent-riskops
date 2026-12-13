"""Checks of online reservations and a small exhaustive search for each next slot."""

from collections import Counter
from dataclasses import replace
from random import Random

import pytest

from scripts import r3_reserve as r

D = 86400
H = 3600
S = 900


def appointments(stamps, mode="one", lead=3):
    base = r.model._day(tuple(stamps), "flex")
    run = r.reserve(base, mode, lead)
    details = r.inspect(base, run, mode, lead)
    return base, run, details


@pytest.mark.parametrize(
    ("release", "expected"),
    [
        (18 * H, 18 * H),
        (18 * H + 1, 21 * H + S),
        (20 * H - 1, 23 * H),
        (20 * H, D),
        (21 * H - 1, D),
        (21 * H, D + S),
        (21 * H + 1, D + S),
        (22 * H + S - 1, D + 5 * S),
        (22 * H + S, D + 6 * H),
        (22 * H + S + 1, D + 6 * H),
    ],
)
def test_one_second_cutoffs_and_exactly_eight_hours(release, expected):
    base, plan, stats = appointments([release])
    assert plan.series.starts == (expected,)
    if expected < base.starts[0]:
        assert plan.visits == (r.Visit(0, 3, expected, base.starts[0]),)
        assert expected > release + 3 * H
        assert plan.origin == (-1,) and stats["served_by_help"] == 1
    else:
        assert not plan.visits and plan.origin == (0,)


def test_keep_mode_never_spends_an_additional_day_place():
    stamps = [6 * H] * 12
    base, fixed, counts = appointments(stamps, "keep")
    _, added, more = appointments(stamps)
    assert fixed.series.starts[:8] == added.series.starts[:8] == base.starts[:8]
    assert fixed.series.starts[8:] == tuple(D + i * S for i in range(4))
    assert added.series.starts[8:] == tuple(9 * H + S + i * S for i in range(4))
    assert counts["prior_date"] == counts["beyond_eight"] == 0
    assert more["prior_date"] == more["beyond_eight"] == 4
    assert counts["days"][0] == [12, [4, 4, 0], 4, 0]
    assert more["days"][0] == [12, [4, 4, 4], 0, 1]


def test_handoff_releases_the_original_slot_once():
    base, plan, stats = appointments([18 * H + 1] * 9)
    assert plan.origin == (-1, -1, -1, -1, 0, 1, 2, 3, 4)
    assert plan.series.starts[4:] == base.starts[:5]
    assert stats["reused_daytime"] == 5
    assert stats["days"][0][2] == 5
    assert stats["days"][1][2] == 0
    assert stats["served_by_help"] == 4


def test_one_person_cannot_be_recalled_before_the_rest_interval():
    _, plan, stats = appointments([18 * H + 1] * 33)
    assert len(plan.visits) > 1
    assert all(
        b.at - a.at >= 12 * H and b.at // D > a.at // D
        for a, b in zip(plan.visits, plan.visits[1:])
    )
    assert stats["shortest_gap"] >= 11 * H


def test_unused_slot_does_not_move_to_the_next_release():
    base, plan, stats = appointments([18 * H + 1, 23 * H + 1])
    assert len(plan.visits) == 1
    assert plan.origin == (-1, 0)
    assert plan.series.starts[1] == base.starts[0]
    assert stats["served_by_help"] == 1


def test_day_slot_wins_a_tie_after_a_previous_visit():
    # The first visit ends at 18:45. The second can start at 05:45.
    # At 06:00 the unused first daytime slot and second helper slot tie.
    raw = (14 * H + 3 * S - 1, 19 * H, 19 * H)
    before = r.model.Series(raw, (D + 6 * H, D + 6 * H, D + 6 * H + S), (1, 2, 1))
    plan = r.reserve(before, "one", 3)
    assert plan.series.starts == (17 * H + 3 * S, D + 6 * H - S, D + 6 * H)
    assert plan.origin == (-1, -2, 0)
    assert len(plan.visits) == 2
    r.inspect(before, plan, "one", 3)


@pytest.mark.parametrize(
    ("mode", "lead"),
    [
        ("keep", True),
        ("one", 0),
        ("two", 3.0),
        ("one", 4),
        ("more", 3),
        (None, 1),
        (["one"], 3),
    ],
)
def test_policy_domain_is_closed(mode, lead):
    with pytest.raises(ValueError, match="relief_settings"):
        appointments([0], mode, lead)


@pytest.mark.parametrize(
    ("arrivals", "starts", "workers"),
    [
        ((), (), ()),
        ((1, 0), (21600, 21600), (1, 2)),
        ((True,), (21600,), (1,)),
        ((0,), (21600,), ()),
        ((0,), (35 * D + 2 * D,), (1,)),
        ((0,), (21600,), (3,)),
        ((0, 0), (21600, 21600), (1, 1)),
        ((0,), (False,), (1,)),
        ((0,), (64801,), (1,)),
    ],
)
def test_cannot_build_on_an_unusable_day_roster(arrivals, starts, workers):
    with pytest.raises(ValueError):
        r.reserve(r.model.Series(arrivals, starts, workers), "one", 3)


@pytest.mark.parametrize(
    "fault",
    [
        "same_slot",
        "wrong_worker",
        "removed",
        "late",
        "rank",
        "grid",
        "short_notice",
        "origin",
        "early_trigger",
    ],
)
def test_reconciliation_rejects_broken_records(fault):
    base, plan, _ = appointments([18 * H + 1] * 9)
    visit = plan.visits[0]
    original = plan.series
    starts = original.starts
    if fault == "same_slot":
        plan = replace(plan, origin=plan.origin[:5] + (0,) + plan.origin[6:])
    elif fault == "wrong_worker":
        plan = replace(
            plan, series=replace(original, workers=(2,) + original.workers[1:])
        )
    elif fault == "removed":
        plan = replace(plan, visits=())
    elif fault == "late":
        plan = replace(
            plan, series=replace(original, starts=starts[:-1] + (base.starts[-1] + 1,))
        )
    elif fault == "rank":
        plan = replace(plan, visits=(visit._replace(index=-1),))
    elif fault == "grid":
        plan = replace(plan, visits=(visit._replace(at=visit.at + 1),))
    elif fault == "short_notice":
        plan = replace(plan, visits=(visit._replace(at=visit.at - S),))
    elif fault == "origin":
        plan = replace(plan, origin=plan.origin[:-1])
    else:
        plan = replace(plan, visits=(visit._replace(alternative=visit.at + 1),))
    with pytest.raises(ValueError):
        r.inspect(base, plan, "one", 3)


def exhaustive(before, mode, lead):
    """List all preceding unused positions and search legal times by the grid."""
    seen = set()
    booked = []
    assigned = []
    for i, t in enumerate(before.arrivals):
        floor = max(t, assigned[-1][0] if i else 0)
        if mode == "keep":
            floor = max(floor, before.starts[i] // D * D)
        choices = []
        for j in range(i + 1):
            choices.append((before.starts[j], 0, j, before.workers[j]))
        for j, (_, whom, first, _) in enumerate(booked):
            choices.extend((first + n * S, 1, -j - 1, whom) for n in range(4))
        choices = [
            item
            for item in choices
            if item[0] >= floor and (item[0], item[3]) not in seen
        ]
        choice = min(choices, key=lambda x: (x[0], x[1], x[3] if x[1] else x[2]))
        if choice[0] + S - t > 8 * H:
            for at in range((floor // S) * S, choice[0], S):
                if at < floor or at <= t + lead * H or at % D > 23 * H:
                    continue
                available = [
                    worker
                    for worker in range(3, 5 if mode == "two" else 4)
                    if all(
                        w != worker or (at // D > stamp // D and at - stamp >= 12 * H)
                        for _, w, stamp, _ in booked
                    )
                ]
                if available:
                    booked.append((i, available[0], at, choice[0]))
                    choice = (at, 1, -len(booked), available[0])
                    break
        seen.add((choice[0], choice[3]))
        assigned.append(choice)
    return tuple(booked), tuple((at, w, ix) for at, _, ix, w in assigned)


@pytest.mark.parametrize("mode", ["keep", "one", "two"])
@pytest.mark.parametrize("lead", [1, 3, 6])
def test_search_each_original_slot_in_the_prefix_and_every_quarter_hour(mode, lead):
    for seed in range(12):
        random = Random(seed)
        spike = random.randrange(45 * H)
        times = sorted(
            random.choice([spike, random.randrange(75 * H), random.randrange(250) * S])
            for _ in range(6 + 4 * seed)
        )
        base, plan, _ = appointments(times, mode, lead)
        booked, assigned = exhaustive(base, mode, lead)
        assert plan.visits == booked
        assert (
            tuple(
                zip(plan.series.starts, plan.series.workers, plan.origin, strict=True)
            )
            == assigned
        )
        end = random.randint(1, len(times) - 1)
        _, short, _ = appointments(times[:end], mode, lead)
        assert short.series.starts == plan.series.starts[:end]
        assert short.origin == plan.origin[:end]
        assert short.visits == tuple(v for v in plan.visits if v.index < end)


def test_maximum_size_pulse_has_no_loss_or_hidden_capacity():
    n = 20_000
    _, plan, stats = appointments([18 * H + 1] * n, "two")
    assert len(plan.series.starts) == n
    assert stats["days"][-1][2] == 0
    assert stats["beyond_eight"] > 9000
    filled = Counter(
        (t // D, w)
        for t, w in zip(plan.series.starts, plan.series.workers, strict=True)
    )
    assert max(filled.values()) <= 4
    assert sum(filled.values()) == n
