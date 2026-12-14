"""Create or verify the deterministic mixed corpus without running any rules.

Uses source-tree examples. The CLI only writes new, private, local directories.
The paired files never contain a detector-produced judgment.
"""

from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import json
import os
from pathlib import Path
import sys

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.evaluation import mixed_corpus as corpus


def private_new(path):
    path = Path(path)
    parent = path.parent
    if (
        not path.is_absolute()
        or parent.resolve(strict=True) != parent
        or path.name in ("", "..")
        or parent.stat().st_uid != os.geteuid()
        or parent.stat().st_mode & 0o077
    ):
        raise ValueError("private_parent_required")
    path.mkdir(mode=0o700)
    return path


def stream_name(spec):
    return f"{spec['split']}-{spec['seed']}-{spec['percent']}"


def save(path, value):
    with path.open("xb") as file:
        file.write(gzip.compress(corpus.encoded(value), compresslevel=6, mtime=0))


def read(path, expected):
    with gzip.open(path, "rb") as file:
        data = file.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("oversized_input")
    value = json.loads(data)
    if corpus.digest(value) != expected:
        raise ValueError("input_digest")
    return value


def check_split(observations, truth):
    plan = corpus.protocol()
    registry, deliveries = observations["registry"], observations["deliveries"]
    channels = Counter(s.split("/")[0] for s in {row["source"] for row in deliveries})
    if channels != plan["source_types"]:
        raise ValueError("missing_source")
    if len(registry["realms"]) < 2 or not registry["approvals"]:
        raise ValueError("missing_registry")
    by_key = {}
    previous = -1
    for item in deliveries:
        if (
            set(item) != {"source", "event", "service", "at", "arrival", "raw"}
            or not previous <= item["arrival"]
            or item["arrival"] < item["at"]
        ):
            raise ValueError("invalid_observation_envelope")
        previous = item["arrival"]
        key = corpus.reference(item["source"], item["event"], item["service"])
        if by_key.setdefault(key, item["raw"]) != item["raw"]:
            raise ValueError("conflicting_redelivery")
    wire = corpus.encoded(observations)
    if any(
        term in wire
        for term in (b'"positive"', b'"family"', b'"entity"', b'"truth"', b'"template"')
    ):
        raise ValueError("annotation_in_observation")
    if any(('"' + k + '"').encode() in wire for k in {row["family"] for row in truth}):
        raise ValueError("template_in_observation")
    return dict(
        entity={row["entity"] for row in truth},
        template={row["family"] for row in truth},
        event={row["event"] for row in deliveries},
        node={row["source"] for row in deliveries},
        unit={row["id"] for row in truth},
        service={registry["service"]},
        names=set(registry["service_accounts"])
        | {r["actor"] for r in registry["approvals"]},
    )


def create(root, *, seal=False):
    """The initial authoring step writes only the external draft manifest."""
    root = private_new(root)
    for group in ("inputs", "truth"):
        (root / group).mkdir(mode=0o700)
    result = dict(
        format=2,
        protocol_sha256=corpus.digest(corpus.protocol()),
        generator_sha256=hashlib.sha256(
            Path(corpus.__file__).read_bytes()
        ).hexdigest(),
        streams=[],
    )
    inventories = {}
    for split in ("development", "holdout"):
        data = inventories[split] = {}
        for spec in corpus.streams(split):
            obs, truth = corpus.generate(spec)
            details = corpus.describe(spec, obs, truth)
            for key, items in check_split(obs, truth).items():
                data.setdefault(key, set()).update(items)
            result["streams"].append(details)
            for group, value, key in (
                ("inputs", obs, "observation_sha256"),
                ("truth", truth, "truth_sha256"),
            ):
                dest = root / group / (stream_name(spec) + ".json.gz")
                save(dest, value)
                if read(dest, details[key]) != value:
                    raise ValueError("input_roundtrip")
    for key in inventories["development"]:
        if inventories["development"][key] & inventories["holdout"][key]:
            raise ValueError("overlapping_split_" + key)
    ranges = sorted((s["first"], s["last"]) for s in result["streams"])
    if any(b <= a for (_, a), (b, _) in zip(ranges, ranges[1:])):
        raise ValueError("overlapping_period")
    if not seal and result != json.loads(
        (corpus.DIRECTORY / "manifest-v2.json").read_bytes()
    ):
        raise ValueError("frozen_input_changed")
    (root / "manifest-v2.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n"
    )
    return dict(
        verified=not seal,
        streams=len(result["streams"]),
        manifest=corpus.digest(result),
        disjoint=sorted(inventories["holdout"]),
        units=sum(s["units"] for s in result["streams"]),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(create(args.output), sort_keys=True))


if __name__ == "__main__":
    main()
