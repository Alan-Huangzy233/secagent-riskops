"""Registration of synthetic arrivals for the capacity reservation study."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from struct import unpack

from scripts.r3_appointments_inputs import DAY, DAYS, digest

SEEDS = {
    "development": (804017, 804073, 804143),
    "holdout": (805019, 805099, 805169),
}
PATTERNS = ("uniform", "evening", "boundary", "wave")
RATES = (4, 7, 10, 14)
LEADS = (1, 3, 6)
PLAN = (
    Path(__file__).resolve().parents[1] / "examples/defensive-quality/reserve-v1.json"
)


def _release(split, seed, pattern, rate, index):
    material = f"reserve/v1/{split}/{seed}/{pattern}/{rate}/{index}".encode("ascii")
    select, shape, value, tick = unpack(">4Q", sha256(material).digest())
    day = select % DAYS
    stamp = day * DAY + tick % DAY
    development = split == "development"
    if pattern == "evening" and shape % 4:
        after = 16 if development else 18
        return day * DAY + 3600 * after + tick % ((24 - after) * 3600)
    if pattern == "boundary" and shape % 5:
        # Straddle notification cutoffs and the latest possible one-hour shift.
        hour = (3, 15, 20, 21, 24) if development else (5, 17, 20, 23, 24)
        return day * DAY + 3600 * hour[value % len(hour)] + tick % 3 - 1
    if pattern == "wave" and shape % (2 if development else 3):
        # Deferred evidence remains in the cohort after the month ends.
        period, hour = (4, 18) if development else (7, 22)
        release = (day // period * period + period - 1) * DAY + hour * 3600
        return max(stamp, release + (value % 3) * 900)
    return stamp


def demands(split):
    if type(split) is not str or split not in SEEDS:
        raise ValueError("unknown_reserve_split")
    for pattern in PATTERNS:
        for rate in RATES:
            group = f"{pattern}-{rate}"
            for seed in SEEDS[split]:
                stamps = sorted(
                    _release(split, seed, pattern, rate, i) for i in range(DAYS * rate)
                )
                yield group, f"{split}-{group}-{seed}", stamps


def registration():
    return dict(
        format="reserve-v1",
        days=DAYS,
        seeds=SEEDS,
        patterns=PATTERNS,
        daily=RATES,
        lead_hours=LEADS,
        service_seconds=900,
        completion_deadline_inclusive=28800,
        priority="stable_fifo",
        daytime="original_flexible_slots_in_input_order",
        trigger="first_available_reserved_start_would_be_late",
        booking="earliest_strictly_after_release_plus_lead",
        book_only_if="strictly_earlier_than_existing_slot",
        tie_order=["daytime", "reserve_worker_number"],
        extra_shift=dict(
            count_per_day=1,
            duration_seconds=3600,
            start_grid_seconds=900,
            off_between_shifts=39600,
        ),
        controls=["flex", "relief"],
        policies=dict(
            keep=dict(additional_workers=1, daily_limit=8, same_day=True),
            one=dict(additional_workers=1, daily_limit=12, same_day=False),
            two=dict(additional_workers=2, daily_limit=16, same_day=False),
        ),
        primary=dict(
            daily=10,
            policy="one_3",
            lower_than_flex=["late", "backlog_seconds", "p95", "waiting_at_period_end"],
        ),
        streams={
            name: digest(times) for split in SEEDS for _, name, times in demands(split)
        },
        generator_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
    )
