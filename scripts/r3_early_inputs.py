"""Predeclared anonymous arrivals to compare fixed appointments before a day shift."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path

DAYS = 30
DAY = 86_400
LOADS = (4, 7, 10)
SHAPES = ("steady", "evening", "handover", "weekend")
SEEDS = {
    "development": (722023, 722077, 722123),
    "holdout": (735031, 735053, 735103),
}
MANIFEST = (
    Path(__file__).resolve().parents[1] / "examples/defensive-quality/early-v1.json"
)


def _arrival(split, seed, shape, rate, index):
    # No clock from a live collector and no analyst or evidence identifiers.
    raw = sha256(
        f"early/v1/{split}/{seed}/{shape}/{rate}/{index}".encode("ascii")
    ).digest()
    date, band, fine, chance = (
        int.from_bytes(raw[j : j + 8], "little") for j in range(0, 32, 8)
    )
    date %= DAYS
    t = fine % DAY
    dev = split == "development"
    if shape == "evening" and chance % 5:
        begin = (17 if dev else 19) * 3600
        t = begin + fine % (DAY - begin)
    if shape == "handover" and chance % 4:
        center = ((6 if dev else 5) + 12 * (band % 2)) * 3600
        width = 3300 if dev else 4200
        t = center - width + fine % (2 * width + 1)
    if shape == "weekend" and chance % 3 == 0:
        # Every seventh day. Delay, never backdate or drop a late arrival.
        when = (7 * (date // 7) + 6) * DAY + (21 if dev else 23) * 3600
        return max(when, date * DAY + t)
    return date * DAY + t


def demands(split):
    if type(split) is not str or split not in SEEDS:
        raise ValueError("unknown_early_split")
    for shape in SHAPES:
        for daily in LOADS:
            for seed in SEEDS[split]:
                yield (
                    f"{shape}-{daily}",
                    f"{split}-{shape}-{daily}-{seed}",
                    sorted(
                        _arrival(split, seed, shape, daily, i)
                        for i in range(daily * DAYS)
                    ),
                )


def registration():
    from scripts.r3_appointments_inputs import digest

    return dict(
        format="early-v1",
        days=DAYS,
        seeds=SEEDS,
        shapes=SHAPES,
        daily=LOADS,
        threshold=8 * 3600,
        service=900,
        day_cap=8,
        reviewer_limit=4,
        day_opens=21600,
        day_last_start=64800,
        early_slots=[0, 900, 1800, 2700],
        primary=["flex", "pair_2", 7],
        relief="one_additional_reviewer_four_places_same_team_limit",
        duties=["fixed", "flex", "pair_1", "pair_2", "pair_3", "pair_4", "relief"],
        day_and_fifo_reserved=True,
        streams={
            key: digest(arrivals) for s in SEEDS for _, key, arrivals in demands(s)
        },
        generator_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
    )
