"""Optimistic capacity limits must never delete work or imply authority."""

from copy import deepcopy
from itertools import combinations_with_replacement, permutations
import json

import pytest

from app.investigation.access import Navigation, Rejected
from app.team import shift_planning
from test_r3_planning import compute, item

DAY = 86400
NOW = 8 * DAY + 6 * 3600


def gap(result):
    return result["projection"]["shortfall"]


def test_no_demand_and_no_possible_deadline_are_explicit():
    jobs = [
        item(1, 30, None),
        item(2, 20, NOW - 1),
        item(3, 10, NOW + 900),
        item(4, 10, NOW + 901, "cancel", "pending"),
        item(5, 10, NOW + 9000, None, "archived"),
        item(6, 10, NOW + 901, None, "working"),
    ]
    for rows in ([], jobs):
        data = compute(rows, NOW)
        assert gap(data) == dict(
            considered=0,
            missing=0,
            first=None,
            peak=None,
            target_rank=None,
            target_page=None,
        )
        assert len(data["items"]) == len(rows)
    assert data["projection"]["eligible"] == 3


def test_actual_fifo_risk_does_not_prove_a_capacity_shortage():
    cases = [item(1, 30, None), item(2, 20, NOW + 20000), item(3, 10, NOW + 901)]
    seen = compute(cases, NOW)
    assert seen["projection"]["categories"]["at_risk"] == 1
    assert gap(seen)["considered"] == 2 and gap(seen)["missing"] == 0
    assert gap(seen)["target_page"] is None
    assert [r["incident_id"] for r in seen["items"]] == [
        r["incident_id"] for r in cases
    ]


def test_first_deficit_and_worst_deficit_are_not_additive():
    due = [NOW + d for d in [2000, 1000, 1800, 1801, 1000, 3800, 3610, 3600, 1801]]
    jobs = [item(i, 100 - i, end) for i, end in enumerate(due)]
    before = deepcopy(jobs)
    result = compute(jobs, NOW)
    g = gap(result)
    assert g["considered"] == 9 and g["missing"] == 5
    assert g["first"] == dict(due=NOW + 1000, required=2, available=1)
    assert g["peak"] == dict(due=NOW + 3800, required=9, available=4)
    assert g["target_page"] == result["here"] and g["target_rank"] == 2
    assert before == jobs
    assert [r["incident_id"] for r in result["items"]] == [
        row["incident_id"] for row in jobs
    ]


@pytest.mark.parametrize("today", [0, 1, 2, 3, 4])
def test_all_small_matchings_agree_for_optimistic_order_with_partial_and_absent_days(
    today,
):
    # Enumerate bijections including unused jobs at the tail. No greedy or
    # deadline-prefix calculation participates in this independent check.
    ends = [NOW + 900 * (n + 1) for n in range(today)]
    ends.extend(NOW + DAY + 900 * (n + 1) for n in range(4))
    clock = Navigation(b"k" * 32, clock=lambda: NOW)
    for offsets in combinations_with_replacement(
        (899, 901, 1800, 2701, DAY + 900, DAY + 901, DAY + 3900), 4
    ):
        deadlines = [NOW + delta for delta in offsets if delta > 900]
        best = max(
            sum(f < d for f, d in zip(ends, order)) for order in permutations(deadlines)
        )
        work = [
            item(i, 12 - i, NOW + offset) for i, offset in enumerate(reversed(offsets))
        ]
        result = compute(work, NOW, today, nav=clock)
        g = gap(result)
        assert g["considered"] == len(deadlines)
        assert g["missing"] == len(deadlines) - best
        assert g["missing"] <= result["projection"]["categories"]["at_risk"]
        if g["missing"]:
            assert g["peak"]["required"] - g["peak"]["available"] == g["missing"]
            assert g["first"]["due"] <= g["peak"]["due"]
            target = result["items"][g["target_rank"] - 1]
            assert target["estimate"]["category"] == "at_risk"
            assert target["due"] <= g["first"]["due"]
        else:
            assert (
                g["target_rank"] is g["target_page"] is g["first"] is g["peak"] is None
            )


@pytest.mark.parametrize(
    "now,limit,remaining,expected",
    [
        (6 * 3600, 900, 0, (0, 0)),
        (6 * 3600, 901, 0, (1, 1)),
        (18 * 3600, 900, 1, (0, 0)),
        (18 * 3600, 901, 1, (1, 0)),
        (18 * 3600 + 1, 12 * 3600 + 899, 4, (0, 0)),
        (18 * 3600 + 1, 12 * 3600 + 900, 0, (1, 0)),
        (DAY - 1, 6 * 3600 + 901, 4, (0, 0)),
        (DAY - 1, 6 * 3600 + 902, 0, (1, 0)),
    ],
)
def test_instant_of_expiry_and_no_borrowing_from_tomorrow(
    now, limit, remaining, expected
):
    out = gap(compute([item(20, 0, now + limit)], now, remaining))
    assert (out["considered"], out["missing"]) == expected


def test_pressure_on_a_later_page_is_redacted_and_navigable_only_in_same_view():
    # Five days of other work are in front of the urgent cases in this FIFO.
    t = [NOW]
    nav = Navigation(b"x" * 32, clock=lambda: t[0])
    jobs = [item(i, 100 - i, None) for i in range(25)]
    jobs.extend(item(i, 100 - i, NOW + 901) for i in range(25, 29))
    before = compute(jobs, NOW, limit=5, nav=nav)
    target = gap(before)
    assert target["missing"] == 3 and target["target_rank"] == 26
    assert jobs[25]["incident_id"] not in json.dumps(before)
    token = target["target_page"]
    assert token and token not in {before["here"], before["next"]}
    t[0] += 2
    unchanged = [dict(x, wait_seconds=x["wait_seconds"] + 2) for x in jobs]
    detail = compute(unchanged, NOW + 2, nav=nav, cursor=token, limit=5)
    assert gap(detail)["missing"] == 3
    assert detail["items"][0]["incident_id"] == jobs[25]["incident_id"]
    assert detail["items"][0]["estimate"]["category"] == "at_risk"
    for overrides in ({"capacity": 2}, {"limit": 20}, {"nav": Navigation(b"y" * 32)}):
        args = dict(nav=nav, limit=5, cursor=token) | overrides
        with pytest.raises(Rejected):
            compute(unchanged, NOW + 2, **args)
    t[0] = NOW + 300
    with pytest.raises(Rejected):
        compute(unchanged, NOW + 300, nav=nav, cursor=token, limit=5)


def test_same_destinations_reuse_a_single_short_lived_position_per_response():
    nav = Navigation(b"a" * 32, clock=lambda: NOW)
    result = compute([item(i, 1, NOW + 901) for i in range(20)], NOW, nav=nav)
    p = result["projection"]
    assert p["first_at_risk"] == p["shortfall"]["target_page"] == result["here"]
    assert len(nav._private) == 1


def test_large_existing_queue_reports_all_missing_appointments():
    jobs = [item(i, 10, NOW + 3601) for i in range(20000)]
    data = compute(jobs, NOW)
    g = gap(data)
    assert g["considered"] == 20000 and g["missing"] == 19996
    assert g["target_rank"] == 5
    assert len(data["items"]) == 20 and data["next"]


def test_client_cannot_supply_an_existing_plan_or_future_capacity():
    for key in (
        "shortfall",
        "target_page",
        "extra",
        "until",
        "priority",
        "next_day",
        "staff",
    ):
        with pytest.raises(ValueError):
            shift_planning.Estimate(day_utc=8, remaining_today=4, **{key: 1})
