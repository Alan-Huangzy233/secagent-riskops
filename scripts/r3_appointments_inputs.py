"""Anonymous arrival times for a two-person, eight-appointment comparison.

Only built-in scenarios are accepted. A position represents an independent
decision. All arrival times use UTC seconds since the first midnight.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

DAY = 86400
DAYS = 30
LOADS = (4, 7, 10)
SHAPES = ("steady", "commute", "evening", "buffered")
SEEDS = {
    "development": (993013, 993073, 993227),
    "holdout": (994039, 994081, 994183),
}
MANIFEST = (
    Path(__file__).resolve().parents[1]
    / "examples/defensive-quality/appointments-v1.json"
)


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def _at(split, seed, shape, daily, index):
    raw = hashlib.sha256(
        f"slots/v1/{split}/{seed}/{shape}/{daily}/{index}".encode("ascii")
    ).digest()
    date, period, phase, offset = (
        int.from_bytes(raw[i : i + 8], "big") for i in range(0, 32, 8)
    )
    date %= DAYS
    released = phase % DAY
    dev = split == "development"
    if shape == "commute" and offset % 4 != 0:
        center = (6 if dev else 7) + 12 * (period % 2)
        released = center * 3600 + phase % 5401 - 2700
    elif shape == "evening" and offset % 5 != 0:
        opened = (17 if dev else 18) * 3600
        released = opened + phase % (DAY - opened)
    elif shape == "buffered":
        # Some observations are delayed over a whole delivery interval.
        # Allow their actual release date to cross the 30-day boundary.
        width = (2 if dev else 3) * 3600
        shift = 0 if dev else 1800
        end = (released - shift) // width + 1 + int(offset % 4 == 0)
        released = shift + end * width + 1
    return date * DAY + released


def demands(split):
    if type(split) is not str or split not in SEEDS:
        raise ValueError("unknown_appointment_split")
    for shape in SHAPES:
        for daily in LOADS:
            for seed in SEEDS[split]:
                yield (
                    f"{shape}-{daily}",
                    f"{split}-{shape}-{daily}-{seed}",
                    sorted(
                        _at(split, seed, shape, daily, i) for i in range(daily * DAYS)
                    ),
                )


def registration():
    return dict(
        format="fixed-appointments-v1",
        days=DAYS,
        seeds=SEEDS,
        shapes=SHAPES,
        daily=LOADS,
        unit="separate_review",
        threshold=8 * 3600,
        service=900,
        reviewer_limit=4,
        reviewers=2,
        choice_minutes=list(range(0, 180, 15)),
        primary=["fixed", "even", 7],
        streams={name: digest(t) for part in SEEDS for _, name, t in demands(part)},
        generator_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    )
