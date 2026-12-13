"""Run the frozen v5 shift-handoff comparison over synthetic activity only."""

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

from app.evaluation import duty_plans, mixed_corpus as wire
from app.evaluation.mixed_intake import require
from scripts import r2_inputs as io, r2_mixed as replay
from scripts import (
    r3_bridge as bridge,
    r3_duty as duty,
    r3_overlap_inputs as inputs,
    r3_queue as queue,
)

CONTRACT = "849a415ba377fcd7297176585a567be44fd8169d586411d852e57ef4510787d5"
RESULTS = (*duty.ARTIFACTS, "handoff.json")
ADDITIONAL = "handoff.json.gz"


def _identity():
    files = (
        Path(__file__),
        Path(inputs.__file__),
        Path(inputs.duty.__file__),
        Path(duty.__file__),
        Path(bridge.__file__),
    )
    return dict(
        code=queue.fingerprint(),
        workflow={
            path.resolve().relative_to(replay.ROOT).as_posix(): sha256(
                path.read_bytes()
            ).hexdigest()
            for path in files
        },
    )


def _specs(frozen, part):
    spec = replay.load(replay.private(frozen) / inputs.MANIFEST)
    require(wire.digest(spec) == CONTRACT, "overlap_manifest")
    streams = spec.pop("streams")
    duty._equal(spec, inputs.header(), "overlap_code")
    rows = [r for r in streams if r["split"] == part]
    require(
        [io.stream_name(r) for r in rows]
        == [io.stream_name(r) for r in inputs.specs(part)],
        "overlap_subset",
    )
    return rows


def _record(path, obj, add):
    if add and not os.path.lexists(path):
        replay.publish(path, obj)
    proof = wire.digest(obj)
    duty._check_file(path, proof)
    return proof


def _predict(frozen, path, manifest, *, permit):
    duty._equal(replay.load(path / "run.json"), manifest, "run_mismatch")
    target = path / "predicted.json"
    can_add = permit and not os.path.lexists(target)
    predictions = []
    receipts = []
    for row in _specs(frozen, manifest["split"]):
        name = io.stream_name(row)
        observations = replay.part(frozen, row)
        require(
            observations["registry"]["first"]
            == row["first"] // bridge.DAY * bridge.DAY,
            "wrong_clock",
        )
        if not os.path.lexists(path / (name + ".receipt.json")):
            require(can_add, "missing_receipt")
            print(name, "predict", flush=True)
            queue._new_prediction(path, row, observations, manifest["code"])
        stamp, obj = replay._get(path, row)
        queue.reconcile(observations, obj, row)
        predictions.append((row, obj))
        receipts.append(stamp)
    fixed = duty_plans.schedule((r, io.stream_name(r), obj) for r, obj in predictions)
    schedules = bridge.build(fixed)
    record = dict(
        run=wire.digest(manifest),
        receipts=receipts,
        forecasts=_record(path / duty.PLAN, fixed, can_add),
        handoff=_record(path / ADDITIONAL, schedules, can_add),
    )
    duty._equal(
        _identity(), {k: manifest[k] for k in ("code", "workflow")}, "code_changed"
    )
    seal = _record(target, record, can_add)
    return seal, predictions, fixed, schedules


def _header(frozen, split, development):
    expected = dict(format=5, split=split, contract=CONTRACT, **_identity())
    if split == "development":
        require(development is None, "unexpected_earlier_run")
        return expected
    require(split == "holdout" and development is not None, "first_verify_development")
    folder = replay.private(development)
    with queue.exclusive(folder):
        earlier = dict(expected, split="development")
        seal, *_ = _predict(frozen, folder, earlier, permit=False)
        previous = replay.load(folder / "verification.json")
        digests = previous["digests"]
        require(set(digests) == set(RESULTS), "incomplete_development")
        duty._equal(
            previous,
            dict(
                format=5,
                contract=CONTRACT,
                split="development",
                predicted=seal,
                digests=digests,
            ),
            "development_seal",
        )
        for name in RESULTS:
            duty._check_file(folder / name, digests[name])
    return dict(**expected, development=wire.digest(previous))


def _score(frozen, path, root, seal, predictions, fixed, schedules, *, verify):
    # Both calendars have already been published and checked. These metrics
    # consume the set of review decisions without changing their membership.
    from app.evaluation import duty_metrics, mixed_metrics, review_metrics

    inputs_with_truth = list(replay.with_labels(frozen, predictions))
    summary, details = mixed_metrics.summarize(inputs_with_truth)
    workload, notes = review_metrics.summarize(inputs_with_truth)
    queue._compare(summary, workload)
    coverage, balance = duty_metrics.summarize(fixed, notes, workload)
    handoff = bridge.summarize(fixed, schedules, notes, coverage)
    outputs = (summary, workload, details, notes, coverage, balance, handoff)
    target = path / "verification.json"
    add = not verify and not os.path.lexists(target)
    digests = {
        name: _record(path / name, obj, add)
        for name, obj in zip(RESULTS, outputs, strict=True)
    }
    verification = dict(
        format=5,
        contract=CONTRACT,
        split=root["split"],
        predicted=seal,
        digests=digests,
    )
    duty._equal(replay.load(path / "run.json"), root, "run_changed")
    duty._equal(
        _identity(), {k: root[k] for k in ("code", "workflow")}, "changed_while_scoring"
    )
    return dict(
        verification=_record(target, verification, add),
        checked=True,
        expanded_flex_met=workload["met"],
        coverage_met=coverage["met"],
        fewer_late=handoff["fewer_late"],
    )


def run(frozen, output, split, operation, *, development=None, resume=False):
    require(
        operation in ("predict", "score", "verify")
        and type(resume) is bool
        and (not resume or operation == "predict"),
        "overlap_action",
    )
    _specs(frozen, split)
    root = _header(frozen, split, development)
    fresh = operation == "predict" and not resume
    if fresh:
        io.private_new(output)
    with queue.exclusive(output):
        if fresh:
            replay.publish(output / "run.json", root)
        seal, observations, original, plans = _predict(
            frozen, output, root, permit=operation == "predict"
        )
        response = dict(split=split, streams=len(observations), predicted=seal)
        if operation == "predict":
            return dict(response, truth_reads=0)
        return dict(
            response,
            **_score(
                frozen,
                output,
                root,
                seal,
                observations,
                original,
                plans,
                verify=operation == "verify",
            ),
        )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("output", "frozen", "development"):
        parser.add_argument("--" + key, type=Path, required=key != "development")
    parser.add_argument("--split", choices=("development", "holdout"), required=True)
    operations = parser.add_mutually_exclusive_group(required=True)
    for step in ("predict", "score", "verify"):
        operations.add_argument(
            "--" + step, action="store_const", const=step, dest="operation"
        )
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    sys.addaudithook(replay.offline)
    if args.operation == "predict":
        sys.addaudithook(replay.no_truth)
    print(json.dumps(run(**vars(args)), sort_keys=True))


if __name__ == "__main__":
    main()
