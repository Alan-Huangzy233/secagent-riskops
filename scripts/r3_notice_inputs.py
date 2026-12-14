"""Predeclare anonymous workloads for scheduling relief with advance notice."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path

from scripts.r3_appointments_inputs import DAY, DAYS, digest

SEEDS = {
    "development": (914621, 914639, 914657),
    "holdout": (918211, 918233, 918259),
}
PATTERNS = ("steady", "evening", "boundary", "buffered")
RATES = (4, 7, 10)
LEADS = (0, 1, 3, 6, 12, 24)
MANIFEST = (
    Path(__file__).resolve().parents[1] / "examples/defensive-quality/notice-v1.json"
)


def _when(split, seed, pattern, rate, number):
    key = f"notice/v1/{split}/{seed}/{pattern}/{rate}/{number}".encode("ascii")
    raw = sha256(key).digest()
    date, choice, second, spread = (
        int.from_bytes(raw[i : i + 8], "big") for i in range(0, 32, 8)
    )
    day = date % DAYS
    start = day * DAY
    ordinary = start + second % DAY
    dev = split == "development"
    if pattern == "evening" and choice % 5:
        hour = 17 if dev else 19
        return start + hour * 3600 + second % ((24 - hour) * 3600)
    if pattern == "boundary" and choice % (4 if dev else 6):
        # Many ties. Cross the decision cutoff by just one second on either
        # side, including admissions at midnight on the following day.
        slot = (18, 21, 23, 24)[spread % 4] if dev else (21, 21, 23, 24)[spread % 4]
        return start + slot * 3600 + second % 3 - 1
    if pattern == "buffered" and choice % 3 == 0:
        release = (day // 7 * 7 + 6) * DAY + (20 if dev else 22) * 3600
        return max(ordinary, release)
    return ordinary


def demands(split):
    if type(split) is not str or split not in SEEDS:
        raise ValueError("unknown_notice_split")
    for pattern in PATTERNS:
        for rate in RATES:
            group = f"{pattern}-{rate}"
            for seed in SEEDS[split]:
                times = sorted(
                    _when(split, seed, pattern, rate, i) for i in range(rate * DAYS)
                )
                yield group, f"{split}-{group}-{seed}", times


def registration():
    return dict(
        format="notice-v1",
        days=DAYS,
        seeds=SEEDS,
        patterns=PATTERNS,
        daily=RATES,
        lead_hours=LEADS,
        cutoff="ready_strictly_before_midnight_minus_lead",
        appointment="00:00 UTC then consecutive 15 minute starts",
        styles=["whole_hour_if_known", "one_slot_per_known_up_to_four"],
        controls=["fixed", "flex", "relief"],
        service=900,
        seconds_to_finish_inclusive=28800,
        team_limit=8,
        person_limit=4,
        primary=dict(
            daily=7,
            policy="hour_3",
            fewer_late_than="flex",
            lower_total_wait_than="flex",
            p95_no_larger_than="flex",
            lower_coverage_than="relief",
        ),
        streams={
            name: digest(times) for split in SEEDS for _, name, times in demands(split)
        },
        generator_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
    )
