"""The second shift can start early without stealing a seat from a later task."""

from collections import Counter
from copy import deepcopy
import random

import pytest

from app.investigation import review_calendar as cal, review_coverage as coverage
from scripts import r3_bridge as bridge

DAY = 86400
SIX = 21600
NOON = 43200


def reservations(times, absent=()):
    roster = coverage.Roster("split", frozenset(absent))
    jobs = [cal.Job(f"j{i:04}", t, t + 28800) for i, t in enumerate(times)]
    old = coverage.simulate(jobs, roster)
    return [row.start for row in old], [row.reviewer for row in old]


@pytest.mark.parametrize("minutes", bridge.MINUTES)
def test_no_delays_per_person_even_with_absence_and_synchronized_arrivals(minutes):
    rng = random.Random(721923)
    for trial in range(150):
        closed = {day for day in range(4) if rng.getrandbits(1)}
        arrivals = sorted(
            rng.randrange(4) * DAY
            + rng.choice(
                (0, 900, 14399, 41401, 42300, 43201, 85501, rng.randrange(DAY))
            )
            for _ in range(rng.randrange(1, 82))
        )
        slots, people = reservations(arrivals, closed)
        starts = bridge.advance(arrivals, slots, people, minutes)
        assert starts == sorted(starts)
        if minutes == 0:
            assert starts == slots
        cut = rng.randrange(len(starts) + 1)
        early, staff = reservations(arrivals[:cut], closed)
        assert starts[:cut] == bridge.advance(arrivals[:cut], early, staff, minutes)
        busy = Counter()
        free = [0, 0, 0]
        for i, (begin, who) in enumerate(zip(starts, people, strict=True)):
            d, t = divmod(begin, DAY)
            assert d == slots[i] // DAY
            assert who == 1 or d not in closed
            assert arrivals[i] <= begin <= slots[i]
            assert abs(begin - slots[i]) <= 60 * minutes
            if who == 1:
                assert begin == slots[i]
            else:
                assert t >= NOON - 60 * minutes
            assert free[who] <= begin
            free[who] = begin + 900
            assert free[who] <= (d + 1) * DAY
            busy[d, who] += 1
            assert busy[d, who] <= 4


@pytest.mark.parametrize(("minutes", "late"), [(0, 2), (15, 1), (30, 0), (60, 0)])
def test_two_extra_early_starts_fit_the_deadline_inclusively(minutes, late):
    t = [0] * 4 + [14400, 14400]
    a, w = reservations(t)
    seq = bridge.advance(t, a, w, minutes)
    assert w == [1] * 4 + [2] * 2
    assert sum(x + 900 > y + 28800 for x, y in zip(seq, t, strict=True)) == late
    assert seq[-1] == NOON - 60 * minutes + 900


def test_overlap_cannot_start_out_of_order_or_occupy_a_missing_person():
    t = [42300] * 6
    a, w = reservations(t)
    seq = bridge.advance(t, a, w, 120)
    assert seq == [42300, 42300, 43200, 44100, 45000, 86400]
    assert w == [1, 2, 2, 2, 2, 1]
    a, w = reservations(t, {0})
    # The colleague is absent on day zero only. The last job still has
    # its reservation with this person on day one.
    assert w == [1, 1, 1, 1, 1, 2]
    assert bridge.advance(t, a, w, 120) == a[:-1] + [DAY + 36000]
    assert a[-1] == DAY + NOON
    a, w = reservations(t, {0, 1})
    assert w == [1] * 6
    assert bridge.advance(t, a, w, 120) == a


@pytest.mark.parametrize("minutes", [1, -1, 180, True, False, 30.0, None, "30"])
def test_no_arbitrary_hours(minutes):
    with pytest.raises(ValueError, match="bridge_minutes"):
        bridge.advance([0], [0], [1], minutes)


@pytest.mark.parametrize(
    ("arrivals", "reserved", "workers"),
    [
        ([0], [0], []),
        ([0], [1], [True]),
        ([0], [-1], [1]),
        ([0], [1.5], [1]),
        ([0], [0], [3]),
        ([1], [0], [1]),
        ([0], [0], [2]),
        ([0], [43200], [1]),
        ([0], [86399], [2]),
        ([0, 10], [0, 899], [1, 1]),
        ([3, 1], [3, 1000], [1, 1]),
        ([1, 2], [43200, 21600], [2, 1]),
        ([0] * 5, [i * 900 for i in range(5)], [1] * 5),
    ],
)
def test_invalid_reservations_fail_closed(arrivals, reserved, workers):
    with pytest.raises(ValueError):
        bridge.advance(arrivals, reserved, workers, 30)


def example():
    t = [0] * 4 + [14400] * 2 + [43199, 86399]
    at, who = reservations(t)
    return dict(
        first=0,
        mode="expanded",
        absent=[],
        jobs=[["stream", str(i), x] for i, x in enumerate(t)],
        plans={"split": dict(starts=at, reviewers=who), "flex": dict(starts=at)},
    )


def test_full_timelines_preserve_existing_records_including_the_tail():
    previous = example()
    untouched = deepcopy(previous)
    outcome = bridge._pack(previous)
    assert previous == untouched
    agenda = outcome["30"]
    assert len(agenda["days"]) == 30
    assert agenda["days"][0] == [8, 4, 3, 2, 1800, 1]
    assert agenda["days"][1] == [0, 1, 0, 0, 0, 0]
    assert sum(row[0] for row in agenda["days"]) == 8
    assert list(outcome) == ["0", "15", "30", "45", "60", "120"]
    assert outcome["0"]["starts"] == previous["plans"]["split"]["starts"]


def test_late_arrivals_and_only_one_second_of_extra_coverage():
    v = example()
    t = [43199]
    v["jobs"] = [["stream", "a", t[0]]]
    v["plans"]["split"] = dict(starts=[43200], reviewers=[2])
    plan = bridge._pack(v)
    assert plan["30"]["days"][0] == [1, 0, 1, 1, 1, 0]
    assert plan["0"]["days"][0] == [1, 0, 1, 0, 0, 0]


def test_unavailable_second_person_must_not_consume_an_added_slot():
    v = example()
    v["absent"] = [0]
    with pytest.raises(ValueError, match="bridge_absent"):
        bridge._pack(v)


def test_duplicate_hit_is_distinct_from_a_timely_job_and_a_false_review():
    c = example()
    data = [(c, bridge._pack(c))]
    notes = {
        "stream": {
            "expanded": {
                str(i): {"positive": p}
                for i, p in enumerate(
                    (None, None, None, None, "same", "same", "old", None)
                )
            }
        }
    }
    prior = bridge._metrics(data, "0", notes)
    later = bridge._metrics(data, "30", notes)
    assert prior["strict_visible"] == later["strict_visible"] == 2
    assert later["false_reviews"] == 5
    assert later["versus_split"]["newly_timely"] == 2
    assert later["versus_split"]["strict_gained"] == 1
    assert later["strict_timely"] == 2
    assert later["early_days"] == 1 and later["early_service_seconds"] == 1800
    assert later["added_coverage_seconds"] == 30 * 1800
    assert later["completed"] == 8 and later["peak"] == 4
    assert bridge._summary(data, notes, prior)["30"] == later
    with pytest.raises(ValueError, match="bridge_comparator"):
        bridge._summary(data, notes, dict(prior, peak=True))
    with pytest.raises(ValueError, match="bridge_comparator"):
        bridge._summary(data, notes, {})
