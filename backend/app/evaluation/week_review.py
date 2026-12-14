"""Attribute losses on the published week; never use truth to form a finding."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from .. import reduction
from ..agents.model_triage import RecordedTriage, dossier
from ..reduction.score import known_sources
from ..telemetry.evidence_review import validate_advice
from ..telemetry.review_signals import ReviewPolicy, detect
from . import alerts, metrics
from .quality_corpus import DIRECTORY, protocol

ROOT = DIRECTORY.parents[1]
REFERENCE = ROOT / "docs" / "eval"
STAGES = ("collected", "parsed", "rules", "aggregated", "scored", "surfaced", "recorded")


def _check_inputs(directory):
    frozen = json.loads((ROOT / "examples/synthetic-sshd/manifest-7d.json").read_text())
    if (directory / "records.jsonl").exists():
        raise ValueError("unexpected normalized override")
    for name, expected in frozen["sha256"].items():
        if hashlib.sha256((directory / name).read_bytes()).hexdigest() != expected:
            raise ValueError("week fingerprint mismatch")
    return frozen


def _truth(labels, refs):
    return Counter(labels[ref].split(":", 1)[1] for ref in refs if labels[ref] != "benign")


def _funnel(record_labels, records, episode_rows, owner, incidents, calls, added):
    picked = {name: set() for name in STAGES}
    picked["collected"] = set(_truth(record_labels, record_labels))
    picked["parsed"] = set(_truth(record_labels, (r["event_id"] for r in records)))
    picked["rules"] = set(owner.values()) - {"benign"}
    for item in incidents:
        labels = {owner[a] for a in item.alert_ids} - {"benign"}
        picked["aggregated"].update(labels)
        if isinstance(item.score, int):
            picked["scored"].update(labels)
        if item.surfaced:
            picked["surfaced"].update(labels)
        if item.incident_id in calls:
            picked["recorded"].update(labels)
    stages = {key: len(value) for key, value in picked.items()}
    missed, by_scenario = [], {}
    hits = picked["surfaced"] | added
    for row in episode_rows:
        key = row["episode_id"]
        counts = by_scenario.setdefault(row["scenario"], Counter())
        counts["episodes"] += 1
        for stage in STAGES:
            counts[stage] += key in picked[stage]
        counts["experimental"] += key in hits
        if key not in picked["surfaced"]:
            missed.append(dict(episode=key, family=row["scenario"],
                               lost_at=next(stage for stage in STAGES if key not in picked[stage]),
                               recovered=key in added))
    return dict(stages=stages, by_scenario=by_scenario, baseline_misses=missed,
                retained_episodes=len(hits), additional_episodes=len(hits-picked["surfaced"]))


def _recorded(candidates, records, owner):
    lookup = {r["event_id"]: r for r in records}
    baseline = known_sources(records)
    tape = RecordedTriage(REFERENCE / "triage-tape-synthetic-7d.jsonl")
    result, covered = Counter(), set()
    for incident in candidates:
        case = dossier(incident, [lookup[e] for e in incident.evidence], baseline)
        call = tape.lookup(case)
        if not call or call.incident_id != incident.incident_id:
            result["missing_recording"] += 1
            continue
        covered.add(call.incident_id)
        refs = {row["event_id"] for key in ("record_sample", "successful_logins") for row in case[key]}
        positive = any(owner[a] != "benign" for a in incident.alert_ids)
        # A reference check does not verify arbitrary natural-language rationale.
        proposal = {"version": call.prompt_sha256, "verdict": call.verdict,
                    "claims": [dict(fact="observed", reference=e) for e in call.evidence_ids]}
        checked = validate_advice(proposal, evidence_version=call.prompt_sha256,
                                  facts={"observed": refs}, references=refs)
        result["replayed"] += 1
        result["raw_" + call.verdict] += 1
        result["raw_false_dismissals"] += positive and call.verdict == "dismiss"
        result["raw_false_escalations"] += not positive and call.verdict == "escalate"
        result["checked_" + checked["verdict"]] += 1
        result["checked_false_dismissals"] += positive and checked["verdict"] == "dismiss"
        result["unsupported_or_missing_reference"] += checked["reason"] == "unsupported"
    return result, covered


def _supplement(signals, labels):
    # Frozen, stronger attribution test for supplemental signals. Mixed evidence
    # is visible even for a strict-majority match. No credit for IP-only overlap.
    added, outcomes = set(), []
    for signal in signals:
        records = {event for _source, event in signal.references}
        owned = _truth(labels, sorted(records))
        identity, size = owned.most_common(1)[0] if owned else (None, 0)
        credit = identity if size >= 2 and 2*size > len(records) else None
        if credit:
            added.add(credit)
        outcomes.append(dict(rule=signal.rule_id, sha256=signal.evidence_version, rows=len(records),
                             matching_rows=size, episode=credit, episodes_in_window=len(owned),
                             other_rows=len(records)-size))
    return added, outcomes


def evaluate(directory):
    frozen = _check_inputs(directory)
    records = alerts.load_records(directory)
    raised = alerts.scheduled_alerts(records)
    findings = reduction.reduce_alerts(raised, records)
    surfaced = [i for i in findings if i.surfaced]
    policy = ReviewPolicy(frozenset(("ssh_realm", "ssh_persistence")), (tuple(frozen["hosts"]),))
    signals = detect("ssh", records, policy=policy)
    # Labels and episodes are consulted only after every prediction is sealed.
    with (directory / "labels.jsonl").open() as handle:
        labels = {r["event_id"]: r["label"] for r in map(json.loads, handle)}
    episodes = json.loads((directory / "episodes.json").read_text())
    owner = metrics.alert_labels(raised, labels)
    replay, calls = _recorded(surfaced, records, owner)
    added, extra = _supplement(signals, labels)
    result = _funnel(labels, records, episodes, owner, findings, calls, added)
    fp = sum(all(owner[a] == "benign" for a in i.alert_ids) for i in surfaced)
    old, days, n = result["stages"]["surfaced"], frozen["days"], len(episodes)
    reviews = len(surfaced) + len(extra)
    new_fp = fp + sum(i["episode"] is None for i in extra)
    gate = protocol()["gate"]
    if (len(raised), len(surfaced), old, fp, result["stages"]["rules"]) != (32458, 50, 41, 7, 42):
        raise ValueError("published reference drift")
    return dict(result, version="week-review-v1", days=days, samples=n,
                normalized_records=len(records), collected_records=frozen["events"], alerts=len(raised),
                baseline=dict(reviews=len(surfaced), false_positives=fp, recall=old/n,
                              precision=1-fp/len(surfaced), false_per_day=fp/days,
                              reviews_per_day=len(surfaced)/days),
                experimental=dict(reviews=reviews, false_positives=new_fp, recall=result["retained_episodes"]/n,
                                  precision=1-new_fp/reviews, false_per_day=new_fp/days, reviews_per_day=reviews/days,
                                  mixed=sum(i["episodes_in_window"] > 1 for i in extra),
                                  repeats_or_already_seen=len(extra)-(new_fp-fp)-result["additional_episodes"]),
                checks=dict(gain=result["additional_episodes"]/n >= gate["minimum_original_week_recall_gain"],
                            false_per_day=new_fp/days <= gate["maximum_original_week_mean_false_positives_per_day"],
                            reviews_per_day=reviews/days <= gate["maximum_original_week_mean_reviews_per_day"]),
                supplemental=extra, recorded_replay=replay, live_calls=0, paid_usd=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.data), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
