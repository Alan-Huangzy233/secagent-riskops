"""Freeze v5 synthetic observations and separate truth for the second-shift study."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

if not __package__:
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root), str(root / "backend")]

from app.evaluation import duty_corpus, mixed_corpus as wire
from scripts import r2_inputs as io, r3_inputs, r3_duty_inputs as duty

MANIFEST = "manifest-v5.json"


def protocol():
    return json.loads((wire.DIRECTORY / "protocol-v5.json").read_bytes())


def header():
    plan = protocol()
    prior = duty_corpus.protocol()
    if any(
        plan[k] != prior[k]
        for k in ("days", "units_per_day", "positive_percent", "source_types")
    ):
        raise ValueError("overlap_geometry")
    return dict(
        format=5,
        protocol_sha256=wire.digest(plan),
        v4=duty.header(),
        generator_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
    )


def specs(split):
    plan = protocol()
    if type(split) is not str or split not in r3_inputs.SPLITS:
        raise ValueError("invalid_overlap_split")
    for index, seed in enumerate(plan["splits"][split]["seeds"]):
        for percent in plan["positive_percent"]:
            yield dict(index=index, seed=seed, percent=percent, split=split)


def generate(spec):
    if (
        type(spec) is not dict
        or any(type(spec.get(k)) is not int for k in ("index", "seed", "percent"))
        or spec not in specs(spec.get("split"))
    ):
        raise ValueError("invalid_overlap_stream")
    plan = protocol()
    observations, labels = duty_corpus._materialize(spec, plan)
    bound = plan["splits"][spec["split"]]["transit_limit_seconds"]
    deliveries = observations["deliveries"]
    for row in deliveries:
        token = ["transit-v5", spec["seed"], row["source"], row["arrival"] // 1800]
        row["arrival"] += int(wire.digest(token)[:16], 16) % (bound + 1)
    deliveries.sort(key=lambda row: (row["arrival"], row["source"], row["event"]))
    return observations, labels


def create(output, *, draft=False):
    manifest = dict(**header(), streams=[])
    root = io.private_new(output)
    for part in ("inputs", "truth"):
        (root / part).mkdir(mode=0o700)
    inventory = {}
    for split in r3_inputs.SPLITS:
        ids = inventory[split] = {}
        for spec in specs(split):
            observations, truth = generate(spec)
            meta = wire.describe(spec, observations, truth)
            r3_inputs._features(meta, observations, truth)
            for field, entries in io.check_split(observations, truth).items():
                prior = ids.setdefault(field, set())
                if field in ("entity", "event", "node", "unit") and prior.intersection(
                    entries
                ):
                    raise ValueError("reused_overlap_id")
                prior.update(entries)
            manifest["streams"].append(meta)
            name = io.stream_name(spec) + ".json.gz"
            for part, body, tag in (
                ("inputs", observations, "observation_sha256"),
                ("truth", truth, "truth_sha256"),
            ):
                path = root / part / name
                io.save(path, body)
                io.read(path, meta[tag])
    old = json.loads((wire.DIRECTORY / duty.MANIFEST).read_bytes())
    duty.verify_disjoint(inventory, old["streams"] + manifest["streams"])
    pairs = Counter((s["split"], s["percent"]) for s in manifest["streams"])
    if len(pairs) != 4 or set(pairs.values()) != {3}:
        raise ValueError("overlap_size")
    if not draft and wire.digest(manifest) != wire.digest(
        json.loads((wire.DIRECTORY / MANIFEST).read_bytes())
    ):
        raise ValueError("overlap_contract_changed")
    with (root / MANIFEST).open("x") as out:
        print(json.dumps(manifest, sort_keys=True, indent=2), file=out)
    return dict(
        verified=not draft,
        manifest=wire.digest(manifest),
        streams=len(manifest["streams"]),
        disjoint=sorted(inventory["development"]),
        **{
            k: sum(s[k] for s in manifest["streams"])
            for k in (
                "units",
                "positives",
                "unique_records",
                "redeliveries",
                "deliveries",
            )
        },
    )


if __name__ == "__main__":
    os.umask(0o077)
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--output", type=Path, required=True)
    print(json.dumps(create(args.parse_args().output), sort_keys=True))
