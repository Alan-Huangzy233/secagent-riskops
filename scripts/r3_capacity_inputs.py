"""Reproducible service demand after intake. No detector, labels or subject IDs.

One sorted integer per independent review. Equal integers are distinct jobs in
their original order. Day zero is a synthetic UTC midnight. A seed generates a
fixed count over the entire horizon, not a quota of requests on each date.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path

DAY = 86400
DAYS = 30
SEEDS = {
    "development": (972041, 972073, 972101),
    "holdout": (973021, 973031, 973067),
}
RATES = (3, 7, 14, 24)
PROFILES = ("uniform", "handover", "buffered")
PLAN = (
    Path(__file__).resolve().parents[1] / "examples/defensive-quality/capacity-v1.json"
)


def digest(value):
    return sha256(
        json.dumps(
            value, separators=(",", ":"), sort_keys=True, allow_nan=False
        ).encode()
    ).hexdigest()


def _arrival(index, seed, volume, profile):
    raw = sha256(
        f"review-v1/{seed}/{volume}/{profile}/{index}".encode("ascii")
    ).digest()
    a, b, c, d = (int.from_bytes(raw[i : i + 8], "big") for i in range(0, 32, 8))
    day = a % DAYS
    if profile == "uniform":
        second = b % DAY
    elif profile == "handover":
        # Both ends of the day and the noon change. Keep the assigned date.
        second = ((b % 2) * (DAY // 2) + c % 1801 - 900) % DAY
    else:
        # Four delivery windows. One quarter are held until the final
        # release of their week (including an incomplete final week).
        if d % 4 == 0:
            day = min(DAYS - 1, day + 6 - day % 7)
            second = DAY - 1
        else:
            second = (900, 21600, 64800, DAY - 1)[b % 4]
    return day * DAY + second


def demand(split, seed, daily, profile):
    if (
        type(split) is not str
        or type(seed) is not int
        or seed not in SEEDS.get(split, ())
        or type(daily) is not int
        or daily not in RATES
        or type(profile) is not str
        or profile not in PROFILES
    ):
        raise ValueError("unregistered_demand")
    return sorted(_arrival(i, seed, daily, profile) for i in range(DAYS * daily))


def streams(split):
    if type(split) is not str or split not in SEEDS:
        raise ValueError("unknown_capacity_partition")
    for profile in PROFILES:
        for daily in RATES:
            for seed in SEEDS[split]:
                spec = dict(split=split, seed=seed, daily=daily, profile=profile)
                arrivals = demand(**spec)
                yield (
                    dict(**spec, jobs=len(arrivals), sha256=digest(arrivals)),
                    arrivals,
                )


def header():
    return dict(
        format="review-capacity-v1",
        days=DAYS,
        unit="independent_review",
        clock="UTC",
        service_seconds=900,
        due_seconds=28800,
        per_reviewer=4,
        staff_per_half_day=[1, 2, 3, 4],
        primary=dict(daily=14, before=[1, 1], after=[2, 2]),
        generator_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
    )


def manifest():
    return dict(**header(), streams=[spec for s in SEEDS for spec, _ in streams(s)])


if __name__ == "__main__":
    print(json.dumps(manifest(), indent=2, sort_keys=True))
