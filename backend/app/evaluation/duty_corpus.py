"""Supplementary v4 observations for coverage planning. No scheduler or detector imports."""

from __future__ import annotations

from collections import deque
import json
import random

from . import mixed_corpus as wire
from .shift_corpus import _choices, _paired_control


def protocol():
    return json.loads((wire.DIRECTORY / "protocol-v4.json").read_bytes())


def streams(split):
    plan = protocol()
    if split not in ("development", "holdout"):
        raise ValueError("unknown_duty_split")
    for index, seed in enumerate(plan["splits"][split]["seeds"]):
        for rate in plan["positive_percent"]:
            yield dict(split=split, seed=seed, index=index, percent=rate)


class _Duty(wire._Activity):
    def __init__(self, context, profile, rng, dev, midnight, day, sequence):
        super().__init__(context, profile, rng, dev, midnight, day, sequence)
        # Each week contains both busy mornings and busy evenings. Include a
        # buffered partial interruption independent of the episode type.
        hour = profile["busy_hours"][day % 7]
        if sequence % 3 == day % 3:
            self.epoch = midnight + hour * 3600 + rng.randrange(1200)
        self.buffer = 60 * profile["buffer_minutes"]
        affected = sequence % 8 == day % 8 or (day % 7 == 2 and sequence % 2 == 0)
        self.transfer = 60 * profile["transfer_minutes"] if affected else 0

    def add(self, channel, node, at, raw, *, delayed=0):
        ready = at + delayed + self.transfer
        buffered = ((ready + self.buffer - 1) // self.buffer) * self.buffer
        super().add(channel, node, at, raw, delayed=buffered - at)


def _materialize(spec, plan):
    """Build separate ledgers. A retry never adds an episode to the truth set."""
    ctx = wire._registry(spec, plan)
    profile = plan["splits"][spec["split"]]
    rng = random.Random(spec["seed"] * 65536 + spec["percent"])
    rotation = deque()
    labels = list(range(len(profile["positive_templates"])))
    obs, truth = [], []
    for day in range(plan["days"]):
        if not rotation:
            rng.shuffle(labels)
            rotation.extend(labels)
        positives = [rotation.popleft() for _ in range(spec["percent"])]
        tasks = _choices(rng, positives, plan["units_per_day"], day)
        midnight = ctx["first"] + wire.DAY * day
        previous = None
        for sequence, (positive, kind) in enumerate(tasks):
            item = _Duty(
                ctx,
                profile,
                rng,
                spec["split"] == "development",
                midnight,
                day,
                sequence,
            )
            if positive:
                item.positive(kind)
            else:
                if kind == 8:
                    previous = _paired_control(item, previous)
                item.control(kind)
            if not midnight <= item.epoch < midnight + wire.DAY:
                raise ValueError("duty_day_mismatch")
            refs = set()
            nodes = set()
            for row in item.records:
                obs.append(row)
                refs.add(wire.reference(row["source"], row["event"], row["service"]))
                nodes.add(row["source"])
                if not rng.randrange(profile["retry_denominator"]):
                    obs.append(
                        dict(row, arrival=row["arrival"] + rng.randrange(720, 4 * 3600))
                    )
            if not refs or len(refs) != len(item.records):
                raise ValueError("duty_record_reused")
            truth.append(
                dict(
                    id=item.unit,
                    positive=positive,
                    family=profile["positive_templates" if positive else "controls"][
                        kind
                    ],
                    entity=item.entity,
                    day=day + 1,
                    date=wire.iso(item.epoch)[:10],
                    sources=sorted(nodes),
                    refs=sorted(refs),
                )
            )
    obs.sort(key=lambda r: (r["arrival"], r["source"], r["event"]))
    truth.sort(key=lambda r: r["id"])
    ctx["approvals"].sort(key=lambda r: (r["valid_from"], r["change_id"]))
    return dict(registry=ctx, deliveries=obs), truth


def generate(spec):
    if (
        type(spec) is not dict
        or type(spec.get("split")) is not str
        or any(type(spec.get(k)) is not int for k in ("seed", "percent", "index"))
        or spec not in streams(spec["split"])
    ):
        raise ValueError("invalid_duty_stream")
    return _materialize(spec, protocol())
