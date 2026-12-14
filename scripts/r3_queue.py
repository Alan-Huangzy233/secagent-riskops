"""Seal predictions and schedules, then score in a separate offline process."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns

if not __package__:
    source_dir = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(source_dir), str(source_dir / "backend")]

from app.evaluation import mixed_corpus as wire, review_load, shift_corpus
from app.evaluation.mixed_intake import PERIOD, require
from app.evaluation.mixed_replay import predict
from scripts import r2_mixed as replay, r3_inputs
from scripts.r2_inputs import private_new, read, stream_name

CONTRACT = "3f5a61b5fa75c7913322b08230793cbd24c894f192c43f33b83ccda253c0b9fe"


def specs(root, split):
    manifest = replay.load(replay.private(root) / r3_inputs.MANIFEST)
    require(
        split in r3_inputs.SPLITS
        and wire.digest(manifest) == CONTRACT
        and wire.digest({k: v for k, v in manifest.items() if k != "streams"})
        == wire.digest(r3_inputs.header()),
        "wrong_calendar_contract",
    )
    rows = [r for r in manifest["streams"] if r["split"] == split]
    require(
        [stream_name(r) for r in rows]
        == [stream_name(s) for s in shift_corpus.streams(split)],
        "incomplete_split",
    )
    return rows


def fingerprint():
    files = replay.fingerprint()
    for path in [
        Path(__file__).resolve(),
        Path(r3_inputs.__file__).resolve(),
        *sorted((replay.ROOT / "backend/app/evaluation").rglob("*.py")),
    ]:
        files[path.relative_to(replay.ROOT).as_posix()] = sha256(
            path.read_bytes()
        ).hexdigest()
    return files


@contextmanager
def exclusive(out):
    fd = os.open(replay.private(out), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _run(split, dev):
    record = dict(format=3, contract=CONTRACT, code=fingerprint(), split=split)
    if split == "holdout":
        require(dev is not None, "development_required")
        dev = replay.private(dev)
        header = replay.load(dev / "run.json")
        summary = replay.load(dev / "verification.json")
        predictions = replay.load(dev / "predicted.json")
        require(
            header == dict(record, split="development")
            and summary["split"] == "development"
            and summary["contract"] == CONTRACT
            and predictions["run"] == wire.digest(header)
            and [r["name"] for r in predictions["receipts"]]
            == [stream_name(s) for s in shift_corpus.streams("development")]
            and summary["predicted"] == wire.digest(predictions),
            "development_mismatch",
        )
        record["development"] = wire.digest(summary)
    else:
        require(split == "development" and dev is None, "wrong_split")
    return record


def reconcile(observations, result, desc):
    """Cross-check observable times and rederive every booking before scoring."""
    rows = replay.reconcile(observations, result, desc)
    for r in result["items"]:
        latest = max(rows[key]["arrival"] for key in r["refs"])
        require(
            type(r["at"]) is int
            and r["at"] == (latest + PERIOD - 1) // PERIOD * PERIOD + 1,
            "changed_availability",
        )
    require(
        wire.digest(result["calendar"])
        == wire.digest(review_load.plan(result["items"])),
        "schedule_changed",
    )


def _new_prediction(out, desc, obs, code):
    started = monotonic_ns()
    with TemporaryDirectory(prefix="offline-queue-") as tmp:
        obj = predict(obs, Path(tmp) / "state")
    obj["calendar"] = review_load.plan(obj["items"])
    reconcile(obs, obj, desc)
    require(fingerprint() == code, "source_changed")
    name = stream_name(desc)
    receipt = dict(
        name=name,
        observation=desc["observation_sha256"],
        candidate=wire.digest(obj),
        elapsed_ms=(monotonic_ns() - started) // 1_000_000,
    )
    dest = out / (name + ".json.gz")
    if dest.exists():
        # A previous process may have stopped between the data and receipt.
        read(replay.checked_file(dest), receipt["candidate"])
    else:
        replay.publish(dest, obj)
    replay.publish(out / (name + ".receipt.json"), receipt)


def run_predictions(frozen, out, split, *, dev=None, resume=False):
    group, header = specs(frozen, split), _run(split, dev)
    if not resume:
        private_new(out)
    with exclusive(out):
        if resume:
            require(replay.load(out / "run.json") == header, "source_changed")
        else:
            replay.publish(out / "run.json", header)
        receipts = []
        sealed = os.path.lexists(out / "predicted.json")
        for desc in group:
            name = stream_name(desc)
            print(name, "observations", flush=True)
            obs = replay.part(frozen, desc)
            if not os.path.lexists(out / (name + ".receipt.json")):
                require(not sealed, "missing_sealed_prediction")
                _new_prediction(out, desc, obs, header["code"])
            receipt, obj = replay._get(out, desc)
            reconcile(obs, obj, desc)
            receipts.append(receipt)
            print(name, json.dumps(obj["gates"], sort_keys=True), flush=True)
        require(fingerprint() == header["code"], "source_changed")
        predicted = dict(run=wire.digest(header), receipts=receipts)
        replay._write_once(out / "predicted.json", predicted)
    return dict(
        split=split, streams=len(receipts), seal=wire.digest(predicted), truth_reads=0
    )


def checked_predictions(frozen, out, split, dev):
    header = _run(split, dev)
    require(replay.load(out / "run.json") == header, "source_changed")
    records, items = [], []
    for desc in specs(frozen, split):
        receipt, obj = replay._get(out, desc)
        reconcile(replay.part(frozen, desc), obj, desc)
        records.append(receipt)
        items.append((desc, obj))
    expected = dict(run=wire.digest(header), receipts=records)
    require(
        wire.digest(replay.load(out / "predicted.json")) == wire.digest(expected),
        "prediction_seal_mismatch",
    )
    return items, wire.digest(expected)


def _compare(summary, workload):
    for percent, groups in summary["by_rate"].items():
        for mode, metrics in groups.items():
            ref = workload["by_rate"][percent][mode]["fifo"]
            strict = metrics["metrics"]["strict"]
            require(
                all(ref[k] == v for k, v in metrics["capacity"].items())
                and ref["strict_visible"] == strict["hits"]
                and ref["false_reviews"] == strict["false_reviews"],
                "v2_scoring_changed",
            )


def score(frozen, out, split, *, dev=None, verify=False):
    with exclusive(out):
        predictions, seal = checked_predictions(frozen, out, split, dev)
        from app.evaluation import mixed_metrics, review_metrics

        scenarios = list(replay.with_labels(frozen, predictions))
        summary, details = mixed_metrics.summarize(scenarios)
        workload, annotations = review_metrics.summarize(scenarios)
        _compare(summary, workload)
        payload = {
            "summary.json": summary,
            "workload.json": workload,
            "details.json.gz": details,
            "annotations.json.gz": annotations,
        }
        report = dict(
            format=3,
            split=split,
            contract=CONTRACT,
            predicted=seal,
            digests={k: wire.digest(v) for k, v in payload.items()},
        )
        for name, obj in payload.items():
            path = out / name
            if not verify and not path.exists():
                replay.publish(path, obj)
            digest = report["digests"][name]
            if path.suffix == ".gz":
                read(replay.checked_file(path), digest)
            else:
                require(wire.digest(replay.load(path)) == digest, "changed_report")
        require(replay.load(out / "run.json") == _run(split, dev), "source_changed")
        path = out / "verification.json"
        if not verify:
            replay._write_once(path, report)
        require(report == replay.load(path), "verification_changed")
        return dict(
            verified=True,
            split=split,
            verification=wire.digest(report),
            expanded_flex_met=workload["met"],
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--split", choices=r3_inputs.SPLITS, required=True)
    parser.add_argument(
        "--development", type=Path, help="sealed, scored development run"
    )
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ("predict", "score", "verify"):
        action.add_argument("--" + name, action="store_true")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if args.resume and not args.predict:
        parser.error("resume requires --predict")
    os.umask(0o077)
    sys.addaudithook(replay.offline)
    args_common = (args.frozen, args.output, args.split)
    if args.predict:
        sys.addaudithook(replay.no_truth)
        result = run_predictions(*args_common, dev=args.development, resume=args.resume)
    else:
        result = score(*args_common, dev=args.development, verify=args.verify)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
