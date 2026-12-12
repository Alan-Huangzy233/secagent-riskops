"""Frozen family-level holdout evaluation. Local parsing and mock decisions only."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
import math
from pathlib import Path
from statistics import median

from .. import reduction
from ..telemetry import http_incidents, network_incidents
from ..telemetry.evidence_review import validate_advice
from ..telemetry.host_behavior import parse_group_change
from ..telemetry.http_parse import normalize_http
from ..telemetry.network_detection import detect_network
from ..telemetry.network_parse import SourceProfile, parse_ufw
from ..telemetry.review_signals import RULES, ReviewPolicy, detect
from ..telemetry.sshd_parse import parse_sshd
from ..telemetry.web_detection import detect_web
from . import alerts
from .quality_corpus import digest, load, protocol

STAGES = ("collected", "parsed", "rules", "aggregated", "scored", "surfaced")


def _parse(channel, row):
    raw = row["raw"]
    identity = dict(source_id=row["source_id"], event_id=row["event_id"])
    if channel == "ssh":
        parsed = parse_sshd(raw["message"])
        if not parsed["peer_ip"] or parsed["event_kind"] not in alerts.RELEVANT_KINDS:
            raise ValueError("no_ssh_observation")
        at = datetime.fromisoformat(raw["timestamp"])
        if at.tzinfo is None:
            raise ValueError("invalid_ssh_time")
        return dict(identity, event_ts=at.timestamp(), src_ip=parsed["peer_ip"],
                    ssh_user=parsed["username"], event_type=parsed["event_kind"])
    if channel == "http":
        return normalize_http(raw, service_id=row["service"], **identity)
    if channel == "network":
        context = SourceProfile(source_id=row["source_id"], ruleset_sha256="a"*64,
            log_labels=("[UFW BLOCK]",), rejection_labels=("[UFW BLOCK]",),
            local_input_labels=("[UFW BLOCK]",), local_input_interfaces=("eth0",))
        return parse_ufw(raw, profile=context)
    if channel == "linux":
        return parse_group_change(raw, **identity)
    raise ValueError("invalid_channel")


def _normalize(channel, context, observations):
    normalized, loss = {}, Counter()
    for observation in observations:
        if observation["source_id"] not in context["sources"]:
            loss["wrong_source"] += 1
            continue
        try:
            row = _parse(channel, observation)
        except (ValueError, KeyError, TypeError, OverflowError):
            loss["unparsed"] += 1
            continue
        identity = (row["source_id"], row["event_id"]) if channel == "ssh" else row.key
        if identity in normalized:
            if normalized[identity] != row:
                raise ValueError("conflicting_observation")
            loss["duplicates"] += 1
        normalized[identity] = row
    return list(normalized.values()), dict(loss)


def _primary(channel, rows):
    candidates = []
    issues = []
    if channel == "ssh":
        # Reduction uses event_id for attribution, so namespace local IDs.
        records = sorted((dict(r, event_id=digest([r["source_id"], r["event_id"]])) for r in rows),
                         key=lambda r: (r["event_ts"], r["source_id"], r["event_id"]))
        raised = alerts.scheduled_alerts(records)
        for item in reduction.reduce_alerts(raised, records):
            candidates.append((item.rules, item.evidence, item.score, item.surfaced))
    elif channel == "http":
        raised = detect_web(rows)
        groups = defaultdict(list)
        for item in raised:
            groups[item.source_id, item.service_id, item.client_ip, item.first_seen[:13]].append(item)
        for group in groups.values():
            rules = {item.rule_id for item in group}
            refs = {ref for item in group for ref in item.evidence_ids}
            score = http_incidents.assessment(rules, refs)
            candidates.append((sorted(rules), sorted(refs), score["score"], score["surfaced"]))
    elif channel == "network":
        report = detect_network(rows)
        raised = report.findings
        if "journal_clock_discontinuity" in report.coverage:
            issues.append("clock_discontinuity")
        if "tcp_flags_unavailable" in report.coverage:
            issues.append("tcp_flags_unavailable")
        for item in raised:
            score = network_incidents.assessment(True, len(item.evidence_ids))
            candidates.append(([item.rule_id], item.evidence_ids, score["score"], score["surfaced"]))
    else:
        raised = []
        issues.append("no_primary_linux_detector")
    return len(raised), candidates, issues


def predict(channel, observations, context, *, enabled=frozenset()):
    """No label, case name, split, actor decision or model input is available here."""
    rows, loss = _normalize(channel, context, observations)
    raised, candidates, issues = _primary(channel, rows)
    policy = ReviewPolicy(enabled, (tuple(context["realm_sources"]),), frozenset(context["service_accounts"]))
    extra = detect(channel, rows, policy=policy, approvals=context["approved_changes"])
    for signal in extra:
        refs = [digest(key) for key in signal.references]
        candidates.append(([signal.rule_id], refs, signal.points, True))
    scores, supported = [], defaultdict(set)
    for rules, refs, score, surfaced in candidates:
        if isinstance(score, int):
            scores.append(score)
        if surfaced:
            for rule in rules:
                supported[rule].update(refs)
    stages = dict(collected=bool(observations), parsed=bool(rows), rules=bool(raised or extra),
                  aggregated=bool(candidates), scored=bool(scores), surfaced=bool(supported))
    if loss.get("unparsed") or loss.get("wrong_source"):
        issues.append("missing_input")
    facts = {k: sorted(refs) for k, refs in sorted(supported.items())}
    return dict(stages=stages, facts=facts, scores=sorted(scores), issues=issues, rows=len(rows), losses=loss,
                candidate_count=len(candidates), review_count=sum(int(c[3]) for c in candidates),
                version=digest([channel, observations, facts]))


def mock_advice(prediction):
    """Authored fault injection, not a prediction of any model's behavior."""
    facts = prediction["facts"]
    rule = next(iter(facts))
    version = prediction["version"]
    choice = int(version[:8], 16) % 10
    item = {"fact": rule, "reference": facts[rule][0]}
    verdict = "escalate"
    if choice == 0:
        verdict = "abstain"
    elif choice == 1:
        verdict = "dismiss"
    elif choice == 2:
        item["fact"] = "unverified_outcome"
    elif choice == 3:
        item["reference"] = "not-in-evidence"
    elif choice == 4:
        version = "superseded"
    return dict(version=version, verdict=verdict, claims=[item]), 10 + choice * 4


def advice(prediction):
    proposal, latency = mock_advice(prediction)
    facts = prediction["facts"]
    decision = validate_advice(proposal, evidence_version=prediction["version"], facts=facts,
        references={e for values in facts.values() for e in values},
        incomplete=bool({"missing_input", "tcp_flags_unavailable"}.intersection(prediction["issues"])),
        conflicting="clock_discontinuity" in prediction["issues"])
    return dict(raw=proposal["verdict"], checked=decision["verdict"], reason=decision["reason"],
                automatic_action=decision["action_authorized"], mock_latency_ms=latency)


def _rate(a, b):
    return round(a/b, 6) if b else None


def wilson(successes, n):
    if not n:
        return None
    p, z = successes/n, 1.95996398454
    center = (p+z*z/(2*n))/(1+z*z/n)
    margin = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/(1+z*z/n)
    return [round(max(0, center-margin), 6), round(min(1, center+margin), 6)]


def _metrics(items, days):
    tp = sum(label["positive"] and p["stages"]["surfaced"] for label, p in items)
    fp = sum(not label["positive"] and p["stages"]["surfaced"] for label, p in items)
    positives = sum(label["positive"] for label, _ in items)
    stage_counts, missing = Counter(), Counter()
    losses = []
    per_day = Counter()
    for label, prediction in items:
        if label["positive"]:
            for stage in STAGES:
                stage_counts[stage] += prediction["stages"][stage]
            if not prediction["stages"]["surfaced"]:
                stage = next(k for k in STAGES if not prediction["stages"][k])
                missing[stage] += 1
                losses.append(dict(id=label["id"], family=label["family"], kind="miss", lost_at=stage,
                                   issues=prediction["issues"]))
        elif prediction["stages"]["surfaced"]:
            losses.append(dict(id=label["id"], family=label["family"], kind="false_positive",
                               rules=sorted(prediction["facts"])))
        if prediction["stages"]["surfaced"]:
            per_day[label["day"]] += 1
    result = dict(samples=len(items), positives=positives, true_positives=tp, false_positives=fp,
                  missed=positives-tp, recall=_rate(tp, positives), recall_ci95=wilson(tp, positives),
                  precision=_rate(tp, tp+fp), precision_ci95=wilson(tp, tp+fp),
                  false_per_day=_rate(fp, days), reviews=tp+fp, reviews_per_day=_rate(tp+fp, days),
                  peak_daily_reviews=max(per_day.values(), default=0), positive_funnel=dict(stage_counts),
                  missed_at=dict(missing), uncollapsed_reviews=sum(p["review_count"] for _, p in items))
    return result, losses


def _ai(items):
    decisions, raw, checked, reasons = Counter(), Counter(), Counter(), Counter()
    latencies, overrides = [], []
    for label, prediction in items:
        if not prediction["stages"]["surfaced"]:
            continue
        result = prediction["advice"]
        latency, truth = result["mock_latency_ms"], label["reference_decision"]
        raw[result["raw"]] += 1
        checked[result["checked"]] += 1
        reasons[result["reason"]] += 1
        latencies.append(latency)
        decisions["wrong_rule_escalations"] += truth != "escalate"
        decisions["raw_errors_dismiss"] += truth == "escalate" and result["raw"] == "dismiss"
        decisions["raw_errors_escalate"] += truth == "dismiss" and result["raw"] == "escalate"
        decisions["raw_needs_operator_override"] += result["raw"] not in ("abstain", truth)
        decisions["evidence_insufficient"] += bool({"missing_input", "tcp_flags_unavailable"}.intersection(
            prediction["issues"]))
        decisions["referred_positive"] += truth == "escalate"
        decisions["validated_escalated_positive"] += truth == "escalate" and result["checked"] == "escalate"
        decisions["manual_review_retained_positive"] += truth == "escalate" and result["checked"] == "review"
        decisions["checked_errors_dismiss"] += truth == "escalate" and result["checked"] == "dismiss"
        decisions["checked_errors_escalate"] += truth == "dismiss" and result["checked"] == "escalate"
        decisions["auto_actions"] += result["automatic_action"]
        decisions["mock_operator_overrides"] += result["checked"] not in ("review", truth)
        decisions["mock_operator_resolves_abstention"] += result["checked"] == "review"
        reopened = label["previous_decision"] == "dismiss" and truth == "escalate"
        decisions["mock_operator_reopens"] += reopened
        if reopened or result["raw"] != truth or result["checked"] != truth:
            overrides.append(dict(id=label["id"], reference=truth, simulated_reopen=reopened, **result))
    return dict(items=len(latencies), raw=raw, validated=checked, checks=reasons, **decisions,
                mock_latency_ms_p50=median(latencies) if latencies else None,
                mock_latency_ms_p95=sorted(latencies)[math.ceil(.95*len(latencies))-1] if latencies else None,
                exceptions=overrides, real_model_calls=0, real_operator_decisions=0, charged_usd=0)


def evaluate(split):
    plan = protocol()
    cases, truth = load(split)
    results = {}
    for system, enabled in (("baseline", frozenset()), ("experimental", RULES)):
        items = []
        for case in cases:
            prediction = predict(case["channel"], case["observations"], case["context"], enabled=enabled)
            if prediction["stages"]["surfaced"]:
                prediction["advice"] = advice(prediction)
            items.append((truth[case["id"]], prediction))
        days = plan["days"][split]
        totals, failures = _metrics(items, days)
        family = {key: _metrics([(c, p) for c, p in items if c["family"] == key], days)[0]
                  for key in sorted({c["family"] for c, _ in items})}
        results[system] = dict(totals=totals, by_family=family, failures=failures, ai=_ai(items),
                               rows=sum(p["rows"] for _, p in items),
                               row_loss=dict(sum((Counter(p["losses"]) for _, p in items), Counter())))
    if split == "holdout":
        gate = plan["gate"]
        experiment = results["experimental"]
        m, ai = experiment["totals"], experiment["ai"]
        results["checks"] = dict(
            recall=m["recall"] >= gate["minimum_holdout_recall"],
            precision=(m["precision"] or 0) >= gate["minimum_precision"],
            gain=m["recall"] - results["baseline"]["totals"]["recall"] >= gate["minimum_recall_gain"],
            false_per_day=m["false_per_day"] <= gate["maximum_mean_false_positives_per_day"],
            reviews_per_day=m["reviews_per_day"] <= gate["maximum_mean_reviews_per_day"],
            blindspots=all(experiment["by_family"][k]["recall"] >= gate["minimum_blindspot_family_recall"]
                           for k in ("mapped_realm", "shift_boundary")),
            no_action=ai["auto_actions"] <= gate["maximum_auto_actions"],
            downgrades=ai["checked_errors_dismiss"] <= gate["maximum_validated_error_downgrades"])
    return dict(split=split, version=plan["version"], days=days, **results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", required=True, choices=("development", "holdout"))
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = evaluate(args.split)
    if args.check:
        if json.loads(args.check.read_text()) != result:
            raise SystemExit("quality report drift")
        print("unchanged")
    else:
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
