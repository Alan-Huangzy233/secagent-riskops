"""Regenerate sealed offline v3 inputs without making observations available to rules."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

if not __package__:
    source_dir = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(source_dir), str(source_dir / "backend")]

from app.evaluation import mixed_corpus as wire, shift_corpus as corpus
from scripts.r2_inputs import check_split, private_new, read, save, stream_name

SPLITS = ("development", "holdout")
MANIFEST = "manifest-v3.json"


def header():
    plan, old = corpus.protocol(), wire.protocol()
    for key in ("positive_percent", "days", "source_types", "units_per_day"):
        if plan[key] != old[key]:
            raise ValueError("incompatible_v2_inputs")
    return dict(
        format=3,
        protocol_sha256=wire.digest(plan),
        v2_protocol_sha256=wire.digest(old),
        generator_sha256=sha256(Path(corpus.__file__).read_bytes()).hexdigest(),
        renderer_sha256=sha256(Path(wire.__file__).read_bytes()).hexdigest(),
    )


def _disjoint(inventories, descriptions):
    for key in inventories["development"]:
        if inventories["development"][key] & inventories["holdout"][key]:
            raise ValueError("overlapping_split_" + key)
    previous = json.loads((wire.DIRECTORY / "manifest-v2.json").read_bytes())
    all_streams = previous["streams"] + descriptions
    if len({(s["seed"], s["percent"]) for s in all_streams}) != len(all_streams):
        raise ValueError("reused_seed")
    periods = sorted((s["first"], s["last"]) for s in all_streams)
    if any(a[1] >= b[0] for a, b in zip(periods, periods[1:])):
        raise ValueError("overlapping_period")


def _features(descriptor, observations, truth):
    arrivals = observations["deliveries"]
    dates = Counter(unit["date"] for unit in truth)
    plan = corpus.protocol()
    if len(dates) != plan["days"] or set(dates.values()) != {plan["units_per_day"]}:
        raise ValueError("unexpected_activity_dates")
    if not descriptor["redeliveries"] or not any(
        row["arrival"] - row["at"] >= 7200 for row in arrivals
    ):
        raise ValueError("missing_delay_or_retry")
    if max(Counter(u["entity"] for u in truth).values()) < 2:
        raise ValueError("missing_independent_repeat")


def create(root, *, draft=False):
    result = dict(**header(), streams=[])
    root = private_new(root)
    for name in ("inputs", "truth"):
        (root / name).mkdir(mode=0o700)
    inventory = {}
    for split in SPLITS:
        identities = inventory[split] = {}
        for spec in corpus.streams(split):
            observations, truth = corpus.generate(spec)
            desc = wire.describe(spec, observations, truth)
            _features(desc, observations, truth)
            for key, values in check_split(observations, truth).items():
                identities.setdefault(key, set()).update(values)
            result["streams"].append(desc)
            for folder, payload, key in (
                ("inputs", observations, "observation_sha256"),
                ("truth", truth, "truth_sha256"),
            ):
                path = root / folder / (stream_name(spec) + ".json.gz")
                save(path, payload)
                if read(path, desc[key]) != payload:
                    raise ValueError("input_roundtrip")
    _disjoint(inventory, result["streams"])
    if not draft and result != json.loads((wire.DIRECTORY / MANIFEST).read_bytes()):
        raise ValueError("frozen_input_changed")
    with (root / MANIFEST).open("x") as f:
        f.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return dict(
        verified=not draft,
        manifest=wire.digest(result),
        streams=len(result["streams"]),
        disjoint=sorted(inventory["holdout"]),
        units=sum(row["units"] for row in result["streams"]),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(create(args.output), sort_keys=True))


if __name__ == "__main__":
    main()
