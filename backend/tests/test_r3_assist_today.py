"""Independent splits, budget boundaries and least-privilege access to shared estimates."""

from copy import deepcopy
from itertools import combinations
import json
import random

import pytest

from app.investigation.access import Navigation, Rejected
from app.investigation.review_calendar import flexible, Job
from app.team import assist_today
from scripts.r2_fixture import shift_policy, shift_team
from team_support import account, send, session
from test_r2_shifts import action
from test_r3_planning import compute, enable, estimate, item

DAY = 86400
AT = 5 * DAY + 9 * 3600


def enumerate_options(due, claimable, remaining, as_of, now):
    """Explicit subsets followed by two independent calendar scans."""
    date = as_of // DAY

    def service(n, limit, once):
        moments = []
        d = date
        while len(moments) < n:
            first = max(as_of, d * DAY + 21600)
            for j in range(limit if d == date else 4):
                t = first + 900 * j
                if t <= d * DAY + 64800:
                    moments.append(t)
            if once:
                break
            d += 1
        return moments[:n]

    original = service(len(due), remaining, False)
    trials = []
    best = (0, 0, 0)
    for k in range(1, 5):
        options = []
        for indices in combinations(sorted(claimable), k):
            if len(indices) > len(due):
                continue
            auxiliary = service(k, k, True)
            if len(auxiliary) < k:
                continue
            other = iter(auxiliary)
            mine = iter(service(len(due) - k, remaining, False))
            starts = [next(other if i in indices else mine) for i in range(len(due))]
            if any(a > b for a, b in zip(starts, original, strict=True)):
                continue
            gain = sum(
                b + 900 >= d > a + 900
                for a, b, d in zip(starts, original, due, strict=True)
                if d is not None
            )
            score = (
                gain,
                sum(original) - sum(starts),
                sum(a < b for a, b in zip(starts, original, strict=True)),
            )
            options.append((score, indices, starts))
        if not options:
            continue
        # combinations() is lexicographic, max with a key retains the first tie.
        score, indices, times = max(options, key=lambda trial: trial[0])
        if score <= best:
            continue
        best = score
        today = [i for i, t in enumerate(times) if t // DAY == date]
        spare = [date * DAY + 64800 - times[i] for i in today]
        spare.extend(
            due[i] - 1 - times[i] - 900
            for i in today
            if due[i] is not None and times[i] + 900 < due[i]
        )
        last = max(as_of, date * DAY + 21600) + min(spare)
        if last <= now:
            continue
        trials.append(
            dict(
                extra=k,
                today=len(today),
                saved=score[0],
                wait_reduction=score[1],
                earlier=score[2],
                finish=max(times) + 900,
                slots=[dict(rank=i + 1, start=times[i]) for i in indices],
                start_by=last,
                usable_seconds=last - now,
            )
        )
    return trials


def simulate(due, allowed, remaining=2, start=AT, delay=0):
    jobs = [Job(f"id-{n:04}", max(0, start - 30), d) for n, d in enumerate(due)]
    original = flexible(jobs, reviewers=1, as_of=start, remaining=remaining)
    requests = original.copy()
    result = assist_today.compare(
        requests, {jobs[n].key for n in allowed}, start, start + delay
    )
    assert requests == original
    return result


def test_independent_oracle_over_every_possible_split():
    rng = random.Random(884161)
    shown = 0
    for _ in range(3000):
        n = rng.randrange(10)
        start = 7 * DAY + rng.choice(
            [0, 21599, 21600, 32742, 62100, 62600, 63900, 64799, 64800, 64801, 86000]
        )
        delay = rng.choice([0, 1, 37, 299])
        remaining = rng.randrange(5)
        allowed = {i for i in range(n) if rng.randrange(3)}
        due = [
            rng.choice(
                [
                    None,
                    start - 1,
                    start + 901,
                    start + 902,
                    start + 1800,
                    start + 2701,
                    start + 3602,
                    start + DAY + 2000,
                    start + 2 * DAY,
                ]
            )
            for _ in range(n)
        ]
        actual = simulate(due, allowed, remaining, start, delay)
        assert actual == enumerate_options(
            due, allowed, remaining, start, start + delay
        )
        shown += bool(actual)
    assert shown > 500


def test_two_distinct_people_can_start_at_the_same_second():
    # The first task can move to a colleague without a delay. The second,
    # already owned, can then start at the same instant and meet its deadline.
    original = [item(0, 10, AT + 5000), item(1, 5, AT + 1200, "submit", "working")]
    data = compute(original, AT, 1)
    (result,) = data["projection"]["help_today"]
    assert result["extra"] == 1
    assert result["saved"] == 1
    assert result["today"] == 2 and data["projection"]["today"] == 1
    assert result["start_by"] == AT + 299
    assert result["slots"] == [dict(rank=1, start=AT, page=data["here"])]
    assert [row["estimate"]["rank"] for row in data["items"]] == [1, 2]


def test_urgent_later_page_beats_easy_early_task_without_reading_names():
    rows = [item(i, 100 - i, None) for i in range(50)]
    rows[39]["due"] = AT + 1000
    original = deepcopy(rows)
    nav = Navigation(b"q" * 32, clock=lambda: AT)
    data = compute(rows, AT, 0, nav=nav, limit=10)
    first = data["projection"]["help_today"][0]
    assert first["saved"] == 1 and first["extra"] == 1
    assert first["slots"][0]["rank"] == 40
    token = first["slots"][0]["page"]
    target = compute(rows, AT, 0, nav=nav, limit=10, cursor=token)
    assert target["projection"]["offset"] == 30
    assert target["projection"]["help_today"] == []
    assert target["items"][9]["incident_id"] == rows[39]["incident_id"]
    assert not any(
        x in json.dumps(first)
        for x in ("test-", "incident_id", "user", "source", "claim", "action")
    )
    assert rows == original
    for budget, limit in [(4, 10), (0, 9)]:
        with pytest.raises(Rejected, match="expired"):
            compute(rows, AT, budget, nav=nav, limit=limit, cursor=token)


def test_every_slot_must_be_earlier_or_equal_and_timely_is_strict():
    data = simulate(
        [AT + 900, AT + 1800, AT + 2700, AT + 3600], set(range(4)), remaining=0
    )
    assert data[0]["saved"] == 1 and data[0]["slots"][0]["rank"] == 2
    assert data[-1]["saved"] == 3 and data[-1]["extra"] == 3
    assert simulate([AT + 901], {0}, 0) == []
    assert simulate([AT + 902], {0}, 0)[0]["usable_seconds"] == 1
    assert simulate([AT + 902], {0}, 0, delay=1) == []
    assert simulate([None], {0}, 4) == []
    assert simulate([AT + 1200], set(), 0) == []


@pytest.mark.parametrize(
    ("action_name", "status"),
    [
        ("reassign", "unclaimed"),
        ("claim", "pending"),
        ("archive", "independent"),
        ("offer", "working"),
        ("submit", "recheck"),
        ("accept", "pending"),
        ("cancel", "pending"),
        (None, "archived"),
    ],
)
def test_other_actions_cannot_be_offered(action_name, status):
    desk = compute([item(0, 15, AT + 1300, action_name, status)], AT, 0)
    assert desk["projection"]["help_today"] == []


def test_clock_and_shift_boundaries():
    assert simulate([None], {0}, 0, start=64801) == []
    assert simulate([None], {0}, 0, start=64800) == []
    last = simulate([None, None], {0, 1}, 0, start=64799)
    assert len(last) == 1 and last[0]["usable_seconds"] == 1
    assert simulate([None, None], {0, 1}, 0, start=64799, delay=1) == []
    assert simulate([None], {0}, 0, start=0)[0]["slots"][0]["start"] == 21600
    assert simulate([None], {0}, 0, start=0, delay=86400) == []
    assert assist_today.compare([], set(), AT, AT - 1) == []


def test_limit_is_per_person_and_only_today():
    n = 20000
    result = simulate([None] * n, set(range(n)), remaining=4)
    assert [x["extra"] for x in result] == [1, 2, 3, 4]
    assert [x["today"] for x in result] == [5, 6, 7, 8]
    assert [x["saved"] for x in result] == [0] * 4
    assert all(len(x["slots"]) == x["extra"] for x in result)
    assert all(x["finish"] <= AT + (n // 4) * DAY for x in result)
    assert all(x["earlier"] < n for x in result)


def test_claimed_and_revoked_cases_invalidate_all_suggestions(tmp_path):
    t = enable(shift_team(tmp_path, policy=shift_policy(case_seconds=7200)))
    a, b, manager = [session(t, k) for k in ("alice", "bob", "manager")]
    baseline = send(a, "shifts/list")
    first = estimate(a, t, 0, limit=1)
    choices = first["projection"]["help_today"]
    assert choices and choices[-1]["extra"] == 2
    token = choices[-1]["slots"][1]["page"]
    assert token == first["next"]
    assert estimate(a, t, 0, limit=1, cursor=token)["items"][0]["estimate"]["rank"] == 2
    assert send(a, "shifts/list") == baseline
    estimate(b, t, 0, limit=1, cursor=token, status=409)
    estimate(
        a, t, 0, limit=1, cursor=token, filters=dict(source="ssh/east"), status=409
    )
    action(b, t.east, "claim")
    estimate(a, t, 0, limit=1, cursor=token, status=409)
    changed = estimate(a, t, 0, limit=1)
    assert changed["projection"]["help_today"][-1]["extra"] == 1
    token = changed["projection"]["help_today"][0]["slots"][0]["page"]
    account(manager, "alice", sources=["ssh/east"])
    estimate(a, t, 0, limit=1, cursor=token, status=401)
    renewed = session(t, "alice")
    estimate(renewed, t, 0, limit=1, cursor=token, status=409)
    reduced = estimate(renewed, t, 0)
    assert reduced["projection"]["help_today"] == []
    assert t.west not in json.dumps(reduced)
