"""Render separate v3 workloads with the existing offline observation dialects.

This module authors inputs and truth. It imports no classifier, scheduler or
matching code. The registered sources and ordered deliveries form the complete
input. The two splits share a wire format, not subjects or simulated sites.
"""

from __future__ import annotations

import json
import random

from . import mixed_corpus as wire

DAY = wire.DAY


def protocol():
    return json.loads((wire.DIRECTORY / "protocol-v3.json").read_bytes())


def streams(split):
    plan = protocol()
    for index, seed in enumerate(plan["splits"][split]["seeds"]):
        for rate in plan["positive_percent"]:
            yield dict(split=split, seed=seed, index=index, percent=rate)


class _Workday(wire._Activity):
    """Weekly schedule, different intra-episode cadence and buffered delivery."""

    def __init__(self, ctx, profile, rng, dev, midnight, day, sequence):
        super().__init__(ctx, profile, rng, dev, midnight, day, sequence)
        self.base += profile["hours_by_day"][day % 7] * 3600
        self.buffer = profile["minutes_per_delivery"] * 60
        # The delivery pattern is independent of the truth label and channel.
        self.outage = (sequence + 3 * day) % (31 if dev else 17) == 0
        self.scale = (9 + rng.randrange(3)) if dev else (11 + rng.randrange(4))
        if sequence % (5 if dev else 4) == 0:
            self.epoch = (
                self.base + profile["rush_hour_utc"] * 3600 + rng.randrange(900)
            )

    def add(self, channel, node, at, raw, *, delayed=0):
        # Keep event clocks intact. Model a buffer on the way to the existing
        # two-hour collector, including occasional late, cross-shift delivery.
        ready = at + delayed + (3600 * (2 if self.dev else 5) if self.outage else 0)
        delay = ready + (-ready) % self.buffer - at
        super().add(channel, node, at, raw, delayed=delay)

    def ssh(self, offset, **options):
        super().ssh(offset * self.scale // 10, **options)

    def http(self, offset, code, path, **options):
        super().http(offset * self.scale // 10, code, path, **options)

    def network(self, offset, peer, port, **options):
        super().network(offset * self.scale // 10, peer, port, **options)


def _choices(rng, positives, total, day):
    # Keep every control family present on every day. Vary relative channel
    # volumes on a weekly cycle. Exactly two episodes share one principal.
    counts = [34, 6, 1, 8, 14, 10, 9, 2, 2]
    shift = 2 if day % 7 in (0, 4) else -1
    counts[0] -= shift
    counts[4] += shift
    controls = [i for i, n in enumerate(counts) for _ in range(n)]
    controls.extend(
        rng.choices(
            (0, 1, 4, 5, 6),
            weights=(43, 10, 23, 16, 8),
            k=total - len(positives) - len(controls),
        )
    )
    choices = [(True, k) for k in positives] + [(False, k) for k in controls]
    rng.shuffle(choices)
    return choices


def _paired_control(current, earlier):
    if earlier is None:
        current.epoch = (
            current.base
            + (8 if current.dev else 16) * 3600
            + current.rng.randrange(120)
        )
        return current
    current.epoch = earlier.epoch + 3 * 3600
    current.user, current.peer = earlier.user, earlier.peer
    current.node, current.entity = earlier.node, earlier.entity
    return earlier


def generate(spec, *, days=None):
    plan = protocol()
    if (
        type(spec) is not dict
        or type(spec.get("split")) is not str
        or spec["split"] not in plan["splits"]
        or any(type(spec.get(key)) is not int for key in ("seed", "percent", "index"))
        or spec not in list(streams(spec["split"]))
    ):
        raise ValueError("invalid_shift_stream")
    split, rate = spec["split"], spec["percent"]
    total = plan["days"] if days is None else days
    if type(total) is not int or not 1 <= total <= plan["days"]:
        raise ValueError("day_limit")
    profile = plan["splits"][split]
    ctx = wire._registry(spec, plan)
    rng = random.Random(spec["seed"] * 1024 + rate)
    deliveries, truth, rotation = [], [], []
    kinds = list(range(len(profile["positive_templates"])))
    for day in range(total):
        if len(rotation) < rate:
            rng.shuffle(kinds)
            rotation.extend(kinds)
        choices = _choices(rng, rotation[:rate], plan["units_per_day"], day)
        del rotation[:rate]
        midnight = ctx["first"] + day * DAY
        paired = None
        for seq, (positive, kind) in enumerate(choices):
            activity = _Workday(
                ctx, profile, rng, split == "development", midnight, day, seq
            )
            if positive:
                activity.positive(kind)
            else:
                if kind == 8:
                    paired = _paired_control(activity, paired)
                activity.control(kind)
            if not midnight <= activity.epoch < midnight + DAY:
                raise ValueError("activity_outside_day")
            records = activity.records
            for row in records:
                deliveries.append(row)
                if rng.randrange(17 if activity.dev else 13) == 0:
                    deliveries.append(
                        dict(row, arrival=row["arrival"] + rng.randrange(900, 10800))
                    )
            truth.append(
                dict(
                    id=activity.unit,
                    positive=positive,
                    family=profile["positive_templates" if positive else "controls"][
                        kind
                    ],
                    entity=activity.entity,
                    day=day + 1,
                    date=wire.iso(activity.epoch)[:10],
                    sources=sorted({row["source"] for row in records}),
                    refs=sorted(
                        wire.reference(row["source"], row["event"], row["service"])
                        for row in records
                    ),
                )
            )
    deliveries.sort(key=lambda r: (r["arrival"], r["source"], r["event"]))
    truth.sort(key=lambda u: u["id"])
    ctx["approvals"].sort(key=lambda a: (a["valid_from"], a["change_id"]))
    return dict(registry=ctx, deliveries=deliveries), truth
