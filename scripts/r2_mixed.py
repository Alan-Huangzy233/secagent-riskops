"""Two-pass, offline v2 mixed-workload replay. Never predicts and scores in one invocation."""

from __future__ import annotations

import argparse
from collections import Counter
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

from app.evaluation import mixed_corpus as corpus
from app.evaluation.mixed_intake import require
from app.evaluation.mixed_replay import predict
from scripts.r2_inputs import private_new, read, save, stream_name

ROOT = Path(__file__).resolve().parents[1]

# Canonical digest of all twelve authored descriptions, frozen before any predictions.
CONTRACT = "816b8e3d320091f5967f1837b8aa24c9621854ff976875936ba1109b032852b8"
SPLITS = ("development", "holdout")


def offline(event, args):
    if event in {
        "socket.connect",
        "socket.bind",
        "socket.getaddrinfo",
        "socket.sendto",
    }:
        raise PermissionError("offline_only")


def no_truth(event, args):
    if event == "open" and isinstance(args[0], (str, bytes)):
        if "truth" in Path(os.fsdecode(args[0])).parts:
            raise PermissionError("label_access_in_prediction")


def private(path):
    require(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and path.is_dir()
        and path.stat().st_uid == os.geteuid()
        and not path.stat().st_mode & 0o077,
        "private_directory_required",
    )
    return path


def checked_file(path):
    require(
        path.is_file()
        and path.resolve(strict=True) == path
        and path.stat().st_size <= 64 * 1024 * 1024,
        "candidate_artifact",
    )
    return path


def load(path):
    return json.loads(checked_file(path).read_bytes())


def publish(path, value):
    # Private sibling temporary directory, link without replacing a prior receipt.
    with TemporaryDirectory(dir=path.parent) as tmp:
        written = Path(tmp) / "record"
        if path.suffix == ".gz":
            save(written, value)
        else:
            written.write_bytes(corpus.encoded(value) + b"\n")
        written.chmod(0o600)
        with written.open("rb") as f:
            os.fsync(f)
        os.link(written, path)


def fingerprint():
    files = {
        Path(__file__).resolve(),
        ROOT / "scripts/r2_inputs.py",
        ROOT / "scripts/r2_blind.py",
        ROOT / "backend/app/evaluation/blind.py",
    }
    package = ROOT / "backend/app"
    for prefix in ("telemetry", "investigation"):
        files.update((package / prefix).rglob("*.py"))
    files.update(package.glob("*.py"))
    files.update((package / "evaluation").glob("mixed_*.py"))
    return {
        path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest()
        for path in sorted(files)
    }


def specs(frozen, split):
    manifest = load(private(frozen) / "manifest-v2.json")
    require(
        split in SPLITS
        and corpus.digest(manifest) == CONTRACT
        and manifest["protocol_sha256"] == corpus.digest(corpus.protocol())
        and manifest["generator_sha256"]
        == sha256(Path(corpus.__file__).read_bytes()).hexdigest(),
        "wrong_contract",
    )
    group = [s for s in manifest["streams"] if s["split"] == split]
    require(
        [stream_name(s) for s in group]
        == [stream_name(s) for s in corpus.streams(split)],
        "incomplete_split",
    )
    return group


def part(frozen, row, truth=False):
    label = "truth" if truth else "inputs"
    path = private(frozen / label) / (stream_name(row) + ".json.gz")
    return read(
        checked_file(path), row["truth_sha256" if truth else "observation_sha256"]
    )


def inventory(obs):
    records = {}
    for event in obs["deliveries"]:
        key = corpus.reference(event["source"], event["event"], event["service"])
        first = records.setdefault(key, event)
        require(
            dict(event, arrival=first["arrival"]) == first
            and first["arrival"] <= event["arrival"],
            "redelivery_changed",
        )
    return records


def reconcile(obs, obj, desc):
    rows = inventory(obs)
    require(
        len(rows) == desc["unique_records"]
        and len(obs["deliveries"]) == desc["deliveries"]
        and sorted({r["source"] for r in rows.values()}) == desc["sources"],
        "inventory",
    )
    totals = obj["counts"].values()
    require(
        sum(t["accepted"] for t in totals) == len(rows)
        and sum(t["deliveries"] for t in totals) == len(obs["deliveries"])
        and sum(t["duplicates"] for t in totals) == desc["redeliveries"],
        "receipts",
    )
    items = obj["items"]
    require(
        set(obj["reference_gaps"]) <= rows.keys()
        and set(obj["primary_aggregated"]) <= rows.keys(),
        "unknown_reference",
    )
    all_ids = set()
    for r in items:
        require(
            r["id"] not in all_ids and r["origin"] in ("primary", "signal"),
            "item_collision",
        )
        all_ids.add(r["id"])
        refs = r["refs"]
        require(
            refs and refs == sorted(set(refs)) and set(refs) <= rows.keys(),
            "unknown_reference",
        )
        sources = sorted({rows[k]["source"] for k in refs})
        require(
            sources == r["sources"]
            and all(s.startswith(r["channel"] + "/") for s in sources),
            "source_out_of_scope",
        )
        require(
            (r["first"], r["last"])
            == (min(rows[k]["at"] for k in refs), max(rows[k]["at"] for k in refs)),
            "wrong_clock",
        )
    for mode in ("primary", "expanded"):
        visible = [
            r["id"] for r in items if mode == "expanded" or r["origin"] == "primary"
        ]
        require(
            Counter(visible) == Counter(k for g in obj["groups"][mode] for k in g)
            and len(visible) == obj["gates"][mode],
            "lost_queue_item",
        )
    gates = obj["gates"]
    require(
        gates["complete_evidence"] is True
        and gates["unchanged_primary"] is True
        and gates["models"] == gates["automatic_actions"] == 0,
        "gate_failed",
    )
    return rows


def _get(out, desc):
    name = stream_name(desc)
    receipt = load(out / (name + ".receipt.json"))
    require(
        receipt["observation"] == desc["observation_sha256"]
        and receipt["name"] == name
        and type(receipt["elapsed_ms"]) is int
        and receipt["elapsed_ms"] >= 0,
        "receipt_mismatch",
    )
    return receipt, read(checked_file(out / (name + ".json.gz")), receipt["candidate"])


def _write_once(path, obj):
    if path.exists():
        require(corpus.digest(load(path)) == corpus.digest(obj), "inconsistent_record")
    else:
        publish(path, obj)


def run_predictions(frozen, out, split, *, resume=False):
    group = specs(frozen, split)
    if resume:
        private(out)
    else:
        private_new(out)
    with (
        (out / "run.lock").open("xb")
        if not resume
        else checked_file(out / "run.lock").open("rb") as lock
    ):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        files = fingerprint()
        start = dict(contract=CONTRACT, split=split, code=files, format=2)
        if resume:
            require(load(out / "run.json") == start, "source_changed")
        else:
            publish(out / "run.json", start)
        receipts = []
        for desc in group:
            name = stream_name(desc)
            print(name, "reading observations", flush=True)
            before = monotonic_ns()
            observations = part(frozen, desc)
            path = out / (name + ".json.gz")
            receipt_path = out / (name + ".receipt.json")
            if not receipt_path.exists():
                with TemporaryDirectory(prefix="mixed-") as tmp:
                    candidate = predict(observations, Path(tmp) / "new")
                require(fingerprint() == files, "source_changed")
                reconcile(observations, candidate, desc)
                record = dict(
                    name=name,
                    observation=desc["observation_sha256"],
                    candidate=corpus.digest(candidate),
                    elapsed_ms=(monotonic_ns() - before) // 1000000,
                )
                if path.exists():
                    read(checked_file(path), record["candidate"])
                else:
                    publish(path, candidate)
                publish(receipt_path, record)
            record, candidate = _get(out, desc)
            reconcile(observations, candidate, desc)
            receipts.append(record)
            print(name, json.dumps(candidate["gates"], sort_keys=True), flush=True)
        require(fingerprint() == files, "source_changed")
        _write_once(
            out / "predicted.json", dict(run=corpus.digest(start), receipts=receipts)
        )
    return dict(
        split=split,
        streams=len(receipts),
        receipts=corpus.digest(receipts),
        truth_reads=0,
    )


def checked_predictions(frozen, out, split, *, current):
    """Validate every sealed prediction before permitting the first truth read."""
    private(out)
    start = load(out / "run.json")
    require(
        start["split"] == split
        and start["contract"] == CONTRACT
        and start["format"] == 2,
        "wrong_split",
    )
    if current:
        require(start["code"] == fingerprint(), "source_changed")
    receipts = []
    data = []
    for description in specs(frozen, split):
        receipt, predicted = _get(out, description)
        observations = part(frozen, description)
        reconcile(observations, predicted, description)
        receipts.append(receipt)
        data.append((description, predicted))
    expected = dict(run=corpus.digest(start), receipts=receipts)
    require(load(out / "predicted.json") == expected, "prediction_receipts_changed")
    return data, corpus.digest(expected)


def with_labels(frozen, predictions):
    from app.evaluation.mixed_metrics import partition

    for desc, results in predictions:
        units = part(frozen, desc, True)
        _, owner = partition(units)
        anchors = inventory(part(frozen, desc))
        require(
            owner.keys() == anchors.keys()
            and len(units) == desc["units"]
            and sum(u["positive"] for u in units) == desc["positives"],
            "non_partition",
        )
        for unit in units:
            require(
                sorted({anchors[r]["source"] for r in unit["refs"]}) == unit["sources"],
                "unauthorized_source",
            )
        yield stream_name(desc), desc["percent"], results, units


def score(frozen, out, split, *, verify=False):
    from app.evaluation.mixed_metrics import summarize

    predictions, receipt = checked_predictions(frozen, out, split, current=not verify)
    summary, details = summarize(with_labels(frozen, predictions))
    report = dict(
        format=2,
        split=split,
        contract=CONTRACT,
        predicted=receipt,
        summary=corpus.digest(summary),
        details=corpus.digest(details),
    )
    if not verify:
        _write_once(out / "summary.json", summary)
        if not (out / "details.json.gz").exists():
            publish(out / "details.json.gz", details)
        _write_once(out / "verification.json", report)
    require(
        corpus.digest(load(out / "summary.json")) == report["summary"]
        and load(out / "verification.json") == report,
        "report_changed",
    )
    read(checked_file(out / "details.json.gz"), report["details"])
    checked = 0
    if verify and (
        os.path.lexists(out / "blind") or os.path.lexists(out / "post-review.json")
    ):
        from app.evaluation.mixed_samples import verify_links
        from scripts.r2_blind import FILES, verify as check_study

        root = private(out / "blind")
        check_study(root)
        study = {key: load(root / (key + ".json")) for key in FILES}
        post = load(out / "post-review.json")
        require(
            post["format"] == 1
            and post["split"] == split
            and post["study"] == corpus.digest(study)
            and post["evidence"] == corpus.digest(report),
            "study_receipt",
        )
        checked = verify_links(review_items(frozen, predictions), study, post["links"])
    return dict(
        **report,
        verified=True,
        verified_blind_links=checked,
        same_prediction_code=load(out / "run.json")["code"] == fingerprint(),
    )


def review_items(frozen, predictions):
    from app.evaluation.mixed_samples import create

    records = []
    for (desc, _), (name, _, results, truth) in zip(
        predictions, with_labels(frozen, predictions), strict=True
    ):
        records.extend(create(part(frozen, desc), results, truth, number=5))
    require(len(records) == corpus.protocol()["blind"]["count"], "blind_sample_count")
    require(
        len({r["key"] for r in records}) == len(records), "blind_candidate_collision"
    )
    return records


def review_material(frozen, out, split):
    from app.evaluation.mixed_samples import verify_links
    from scripts.r2_blind import simulate, write

    require(
        not os.path.lexists(out / "blind")
        and not os.path.lexists(out / "post-review.json"),
        "already_reviewed",
    )
    score(frozen, out, split, verify=True)
    predictions, _ = checked_predictions(frozen, out, split, current=True)
    records = review_items(frozen, predictions)
    links = []
    study = simulate(records, completed=links.extend)
    verify_links(records, study, links)
    totals = write(study, out / "blind")
    publish(
        out / "post-review.json",
        dict(
            format=1,
            split=split,
            links=links,
            study=corpus.digest(study),
            evidence=corpus.digest(load(out / "verification.json")),
        ),
    )
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for action in ("predict", "resume", "score", "verify", "samples"):
        mode.add_argument(
            "--" + action, action="store_const", dest="action", const=action
        )
    parser.add_argument("--split", choices=SPLITS, required=True)
    parser.add_argument("--frozen", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.addaudithook(offline)
    entry = (args.frozen, args.output, args.split)
    if args.action in ("predict", "resume"):
        sys.addaudithook(no_truth)
        answer = run_predictions(*entry, resume=args.action == "resume")
    elif args.action == "samples":
        answer = review_material(*entry)
    else:
        answer = score(*entry, verify=args.action == "verify")
    print(json.dumps(answer, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
