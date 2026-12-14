"""Regenerate and check the 12 supplemental coverage workloads offline."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

if not __package__:
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root), str(root / "backend")]

from app.evaluation import duty_corpus as duty, mixed_corpus as wire, shift_corpus
from scripts import r2_inputs as original, r3_inputs as reference

MANIFEST = "manifest-v4.json"


def header():
    profile = duty.protocol()
    for protocol in (wire.protocol(), shift_corpus.protocol()):
        for k in ("days", "units_per_day", "positive_percent", "source_types"):
            if profile[k] != protocol[k]:
                raise ValueError("duty_geometry")
    return dict(
        format=4,
        protocol_sha256=wire.digest(profile),
        v3=reference.header(),
        generator_sha256=sha256(Path(duty.__file__).read_bytes()).hexdigest(),
    )


def verify_disjoint(inventory, descriptors):
    prior = json.loads((wire.DIRECTORY / reference.MANIFEST).read_bytes())["streams"]
    reference._disjoint(inventory, prior + descriptors)
    all_rows = (
        prior
        + descriptors
        + json.loads((wire.DIRECTORY / "manifest-v2.json").read_bytes())["streams"]
    )
    nodes = [n for r in all_rows for n in r["sources"]]
    if len(set(nodes)) != len(nodes):
        raise ValueError("reused_source")


def create(output, *, draft=False):
    data = dict(**header(), streams=[])
    base = original.private_new(output)
    names = set()
    for child in ("inputs", "truth"):
        (base / child).mkdir(mode=0o700)
    inventory = {}
    for split in reference.SPLITS:
        ids = inventory[split] = {}
        for spec in duty.streams(split):
            obs, labels = duty.generate(spec)
            meta = wire.describe(spec, obs, labels)
            reference._features(meta, obs, labels)
            sets = original.check_split(obs, labels)
            for key, values in sets.items():
                bucket = ids.setdefault(key, set())
                if key in ("entity", "event", "node", "unit") and bucket.intersection(
                    values
                ):
                    raise ValueError("reused_input_identity")
                bucket.update(values)
            data["streams"].append(meta)
            name = original.stream_name(spec)
            if name in names:
                raise ValueError("duty_name")
            names.add(name)
            for child, rows, key in (
                ("inputs", obs, "observation_sha256"),
                ("truth", labels, "truth_sha256"),
            ):
                f = base / child / (name + ".json.gz")
                original.save(f, rows)
                original.read(f, meta[key])
    verify_disjoint(inventory, data["streams"])
    if not draft and wire.digest(data) != wire.digest(
        json.loads((wire.DIRECTORY / MANIFEST).read_bytes())
    ):
        raise ValueError("duty_contract_changed")
    with (base / MANIFEST).open("x") as fp:
        print(json.dumps(data, sort_keys=True, indent=2), file=fp)
    return dict(
        verified=not draft,
        manifest=wire.digest(data),
        streams=len(names),
        disjoint=sorted(inventory["development"]),
        **{
            k: sum(s[k] for s in data["streams"])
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    os.umask(0o077)
    print(json.dumps(create(parser.parse_args().output), sort_keys=True))
