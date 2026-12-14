"""Offline coverage studies. Reuse the frozen v3 candidate path and v2 scorer.

Run --predict before --score, then --verify with the identical input. During
prediction truth access is forbidden. Incomplete per-stream receipts may be
resumed but an existing plan, receipt or score cannot be replaced.
"""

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

from app.evaluation import duty_corpus, duty_plans, mixed_corpus as wire
from app.evaluation.mixed_intake import require
from scripts import (
    r2_inputs as io,
    r2_mixed as replay,
    r3_duty_inputs as inputs,
    r3_queue as queue,
)

CONTRACT = "1285baaec28b07a0c57ac4040b8f153951dd9b521e5255dff0afdf8f00374ed5"
ARTIFACTS = (
    "summary.json",
    "workload.json",
    "details.json.gz",
    "annotations.json.gz",
    "coverage.json",
    "balance.json.gz",
)
PLAN = "forecasts.json.gz"


def _sources():
    return dict(
        code=queue.fingerprint(),
        workflow={
            p.relative_to(replay.ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in (Path(inputs.__file__).resolve(), Path(__file__).resolve())
        },
    )


def _equal(left, right, reason):
    require(wire.digest(left) == wire.digest(right), reason)


def _specs(frozen, split):
    record = replay.load(replay.private(frozen) / inputs.MANIFEST)
    require(wire.digest(record) == CONTRACT, "wrong_duty_contract")
    _equal(
        {k: v for k, v in record.items() if k != "streams"},
        inputs.header(),
        "duty_source",
    )
    group = [s for s in record["streams"] if s["split"] == split]
    _equal(
        [io.stream_name(s) for s in group],
        [io.stream_name(s) for s in duty_corpus.streams(split)],
        "incomplete_duty_split",
    )
    return group


def _check_file(file, fingerprint):
    if file.suffix == ".gz":
        io.read(replay.checked_file(file), fingerprint)
    else:
        require(wire.digest(replay.load(file)) == fingerprint, "duty_artifact_changed")


def _header(frozen, split, development):
    tag = dict(format=4, contract=CONTRACT, split=split, **_sources())
    if split == "development":
        require(development is None, "unexpected_development")
        return tag
    require(split == "holdout" and development is not None, "development_required")
    earlier = replay.private(development)
    header = dict(tag, split="development")
    with queue.exclusive(earlier):
        # This stage uses the frozen development seal, never its truth file.
        _, _, seal = _forecasts(frozen, earlier, header)
        mark = replay.load(earlier / "verification.json")
        _equal(
            {k: v for k, v in mark.items() if k != "digests"},
            dict(format=4, split="development", contract=CONTRACT, predicted=seal),
            "stale_development",
        )
        require(set(mark["digests"]) == set(ARTIFACTS), "incomplete_development")
        for name in ARTIFACTS:
            _check_file(earlier / name, mark["digests"][name])
    tag["development"] = wire.digest(mark)
    return tag


def _forecasts(frozen, folder, header, *, build=False):
    """Rebuild the entire staffing matrix using only immutable arrivals."""
    _equal(replay.load(folder / "run.json"), header, "duty_run_changed")
    results = []
    receipts = []
    sealed = folder / "predicted.json"
    can_add = build and not os.path.lexists(sealed)
    for desc in _specs(frozen, header["split"]):
        name = io.stream_name(desc)
        obs = replay.part(frozen, desc)
        require(
            obs["registry"]["first"] == desc["first"] // 86400 * 86400, "duty_midnight"
        )
        if not os.path.lexists(folder / (name + ".receipt.json")):
            require(can_add, "duty_missing_sealed_receipt")
            print(name, "predict", flush=True)
            queue._new_prediction(folder, desc, obs, header["code"])
        receipt, obj = replay._get(folder, desc)
        queue.reconcile(obs, obj, desc)
        results.append((desc, obj))
        receipts.append(receipt)
    schedule = duty_plans.schedule((s, io.stream_name(s), obj) for s, obj in results)
    forecast = wire.digest(schedule)
    document = dict(run=wire.digest(header), receipts=receipts, forecasts=forecast)
    _equal(
        _sources(), {k: header[k] for k in ("code", "workflow")}, "duty_source_changed"
    )
    if can_add and not os.path.lexists(folder / PLAN):
        replay.publish(folder / PLAN, schedule)
    _check_file(folder / PLAN, forecast)
    if can_add:
        replay.publish(sealed, document)
    _equal(replay.load(sealed), document, "duty_seal")
    return results, schedule, wire.digest(document)


def _score(frozen, path, header, predictions, schedule, seal, *, verify):
    from app.evaluation import duty_metrics, mixed_metrics, review_metrics

    cases = list(replay.with_labels(frozen, predictions))
    summary, details = mixed_metrics.summarize(cases)
    workload, notes = review_metrics.summarize(cases)
    queue._compare(summary, workload)
    coverage, balance = duty_metrics.summarize(schedule, notes, workload)
    payload = {
        "summary.json": summary,
        "workload.json": workload,
        "details.json.gz": details,
        "annotations.json.gz": notes,
        "coverage.json": coverage,
        "balance.json.gz": balance,
    }
    require(tuple(payload) == ARTIFACTS, "duty_artifacts")
    proof = dict(
        format=4,
        split=header["split"],
        contract=CONTRACT,
        predicted=seal,
        digests={k: wire.digest(v) for k, v in payload.items()},
    )
    receipt = path / "verification.json"
    add = not verify and not os.path.lexists(receipt)
    for name, obj in payload.items():
        if add and not os.path.lexists(path / name):
            replay.publish(path / name, obj)
        _check_file(path / name, proof["digests"][name])
    _equal(replay.load(path / "run.json"), header, "duty_run_changed")
    _equal(
        _sources(), {k: header[k] for k in ("code", "workflow")}, "duty_source_changed"
    )
    if add:
        replay.publish(receipt, proof)
    _equal(replay.load(receipt), proof, "duty_verification")
    return dict(
        verified=True,
        verification=wire.digest(proof),
        expanded_flex_met=workload["met"],
        night_4_met=coverage["met"],
    )


def run(frozen, output, split, operation, *, development=None, resume=False):
    require(
        operation in ("predict", "score", "verify")
        and type(resume) is bool
        and (not resume or operation == "predict"),
        "duty_action",
    )
    _specs(frozen, split)
    header = _header(frozen, split, development)
    create = operation == "predict" and not resume
    if create:
        io.private_new(output)
    with queue.exclusive(output):
        if create:
            replay.publish(output / "run.json", header)
        results, schedule, seal = _forecasts(
            frozen, output, header, build=operation == "predict"
        )
        info = dict(split=split, streams=len(results), predicted=seal)
        if operation == "predict":
            return dict(**info, truth_reads=0)
        score = _score(
            frozen,
            output,
            header,
            results,
            schedule,
            seal,
            verify=operation == "verify",
        )
        return dict(**info, **score)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("frozen", "output", "development"):
        parser.add_argument("--" + flag, type=Path, required=flag != "development")
    parser.add_argument("--split", choices=("development", "holdout"), required=True)
    op = parser.add_mutually_exclusive_group(required=True)
    for action in ("predict", "score", "verify"):
        op.add_argument(
            "--" + action, dest="operation", action="store_const", const=action
        )
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    sys.addaudithook(replay.offline)
    if args.operation == "predict":
        sys.addaudithook(replay.no_truth)
    print(json.dumps(run(**vars(args)), sort_keys=True))


if __name__ == "__main__":
    main()
