"""The traffic-review provider boundary uses synthetic local data only."""
from collections import Counter
from copy import deepcopy
import json
import time

import pytest

from app.telemetry import traffic_review as tr, traffic_map
from app.telemetry.ai_summary import Aliases, canonical
from test_traffic_map import network, ssh, state  # noqa: F401

aliases = Aliases(b"synthetic-alias-key-for-tests-only!")


def sample(*observations, omitted=0, warnings=()):
    counts = Counter()
    sources = {}
    for node, protocol, count in observations:
        counts[protocol] += count
        sources[node] = dict(id=node, ssh={"status": "current"}, network={"status": "current"})
    if not sources:
        sources["node-a"] = dict(id="node-a", ssh={"status": "current"}, network=None)
    if omitted:
        counts["TCP"] += omitted
    return dict(minutes=60, from_us=1_750_000_000_000_000, to_us=1_750_003_600_000_000,
                protocol="all", source_id="all", sources=list(sources.values()),
                total=sum(counts.values()), omitted=omitted, scanned=sum(counts.values()), excluded=0,
                partial=bool(warnings), truncated=bool(warnings), warnings=list(warnings),
                protocols=[dict(id=p, count=n) for p, n in counts.items()],
                flows=[dict(source_id=node, protocol=protocol, count=count,
                            channel="ssh" if protocol == "SSH" else "network",
                            city="hidden-city", last_us=1_750_003_599_000_000)
                       for node, protocol, count in observations])


def proposal(case, **changes):
    result = dict(revision=case["revision"], verdict="escalate", confidence="medium",
                  focus="protocol_mix", rationale="unverified model text",
                  evidence_ids=[e["event_id"] for e in case["evidence"] if e["protocol"] == "TCP"])
    result.update(changes)
    return canonical(result)


def test_actual_map_projection_preserves_filters_and_revisions_without_raw_fields(state):  # noqa: F811
    now = time.time_ns() // 1000
    ssh(state, now, ["8.8.8.8", "10.1.2.3"])
    network(state, now, dict(src_ip="8.8.8.8", dst_port=22), dict(src_ip="1.1.1.1", protocol="17"))

    def summarize(stamp=now, **kw):
        return tr.build_summary(traffic_map.build_map(state, now_us=stamp, **kw), aliases)

    case = summarize()
    assert case["evidence_status"] == "complete"
    assert case["total"] == 4 and case["channels"] == {"ssh": 2, "network": 2}
    assert {r["protocol"] for r in case["evidence"]} == {"SSH", "TCP", "UDP"}
    assert len({r["node"] for r in case["evidence"]}) == 1
    for value in ("auth-a", "fixture", "sensor-a", "alice", "8.8.8.8", "1.1.1.1", "10.1.2.3",
                  "测试城市", "德国", str(now), "2026-10", "latitude"):
        assert value not in canonical(case)
    assert summarize() == case
    later = summarize(now + 100)
    assert later["incident_id"] == case["incident_id"] and later["revision"] != case["revision"]
    filtered = summarize(source_id="auth-a", protocol="TCP", minutes=15)
    assert filtered["channels"] == {"ssh": 0, "network": 1} and filtered["total"] == 1
    assert filtered["scope"] == "single" and filtered["signals"] == ["filtered_scope"]
    assert filtered["incident_id"] != case["incident_id"] and filtered["minutes"] == 15
    assert "UDP" not in canonical(filtered) and "SSH" not in canonical(filtered)


def test_regroup_stable_fact_references_and_bounded_summary():
    m = sample(("node-a", "SSH", 4), ("node-a", "SSH", 3), ("node-a", "TCP", 2))
    case = tr.build_summary(m, aliases)
    assert [r["count"] for r in case["evidence"]] == [7, 2]
    m["flows"].reverse()
    m["flows"][0]["city"] = "hidden city"
    assert case == tr.build_summary(m, aliases)
    full = sample(*((f"N{i}", "SSH", 1) for i in range(120)), omitted=1, warnings=["group_limit"])
    case = tr.build_summary(full, aliases)
    assert len(canonical(case).encode()) <= tr.MAX_DOSSIER_BYTES
    assert len(case["evidence"]) == tr.MAX_GROUPS and case["omitted"] == 121 - tr.MAX_GROUPS
    assert case["warnings"] == ["group_limit", "summary_limit"]
    assert case["evidence_status"] == "partial" and case["channels"]["network"] == 1
    full["flows"].reverse()
    assert tr.build_summary(full, aliases) == case


def test_closed_vocabulary_for_errors_and_independent_coverage_check():
    m = sample(("node-a", "TCP", 22), warnings=["unexpected-sensitive-text"])
    m["sources"][0]["network"].update(status="stale", recent_gap=True, reason="private")
    m["truncated"] = m["partial"] = False
    case = tr.build_summary(m, aliases)
    assert case["warnings"] == ["collection_degraded", "coverage_gap", "incomplete_map"]
    assert case["signals"] == ["incomplete_coverage"]
    assert "private" not in canonical(case) and "sensitive" not in canonical(case)


@pytest.mark.parametrize("change", [
    lambda m: m.update(protocol="private"),
    lambda m: m.update(total=True),
    lambda m: m.update(omitted=1),
    lambda m: m.update(minutes=90),
    lambda m: m["flows"][0].update(count=0),
    lambda m: m["flows"][0].update(channel="network"),
    lambda m: m["flows"][0].update(protocol="private"),
    lambda m: m["flows"][0].update(source_id="unregistered"),
    lambda m: m["protocols"][0].update(count=2),
    lambda m: m["protocols"][0].update(id="sensitive"),
])
def test_invalid_projection_rejected(change):
    m = sample(("node-a", "SSH", 1))
    change(m)
    with pytest.raises(ValueError, match="invalid_traffic_review"):
        tr.build_summary(m, aliases)


@pytest.mark.parametrize("change", [
    lambda c: c.update(raw_ip="forbidden"),
    lambda c: c.update(revision="forbidden"),
    lambda c: c.update(warnings=["forbidden"]),
    lambda c: c.update(signals=["forbidden"]),
    lambda c: c.update(total=False),
    lambda c: c["channels"].update(network=123),
    lambda c: c["evidence"][0].update(protocol="forbidden"),
    lambda c: c["evidence"][0].update(node="forbidden"),
    lambda c: c["evidence"][0].update(last_us=123),
    lambda c: c["evidence"][0].update(count=2),
    lambda c: c["evidence"].append(deepcopy(c["evidence"][0])),
])
def test_recheck_minimized_dossier_before_delivery(change):
    case = tr.build_summary(sample(("node-a", "SSH", 1)), aliases)
    change(case)
    with pytest.raises(ValueError, match="invalid_traffic_review"):
        tr.validate_case(case)


def test_model_must_cite_exact_support_and_verdict_never_inherits_free_text():
    case = tr.build_summary(sample(("node-a", "TCP", 10), ("node-b", "TCP", 6),
                                   ("node-a", "UDP", 4), ("node-a", "SSH", 21)), aliases)
    assert case["signals"] == ["concentrated_protocol"]
    text = proposal(case)
    verdict, details = tr.validate(text, case)
    assert details["status"] == "valid" and details["free_text_requires_review"]
    assert details["proposal"]["rationale"] == "unverified model text"
    assert "unverified" not in canonical(verdict)
    assert verdict["verdict"] == "escalate" and verdict["attack_techniques"] == []
    assert len(verdict["evidence_ids"]) == 2
    for ids in ([], verdict["evidence_ids"][:1], [case["evidence"][0]["event_id"]],
                verdict["evidence_ids"] * 2, ["invented"]):
        result, details = tr.validate(proposal(case, evidence_ids=ids), case)
        assert result["verdict"] == "abstain" and result["evidence_ids"] == []
        assert details["status"] == "requires_review"


def test_unknown_protocol_review_uses_correct_groups_only():
    case = tr.build_summary(sample(("node-a", "unknown", 1), ("node-a", "SSH", 2)), aliases)
    assert case["signals"] == ["unclassified_protocol"]
    text = proposal(case, focus="unclassified", evidence_ids=[case["evidence"][1]["event_id"]])
    assert tr.validate(text, case)[0]["verdict"] == "escalate"
    text = proposal(case, focus="unclassified", evidence_ids=[r["event_id"] for r in case["evidence"]])
    assert tr.validate(text, case)[0]["verdict"] == "abstain"


@pytest.mark.parametrize("warning", ["coverage_gap", "sample_limit", "database_unavailable", "query_timeout"])
def test_missing_evidence_cannot_authorize_disposition_or_escalation(warning):
    case = tr.build_summary(sample(("node-a", "unknown", 1), warnings=[warning]), aliases)
    text = proposal(case, focus="unclassified", evidence_ids=[case["evidence"][0]["event_id"]])
    verdict, details = tr.validate(text, case)
    assert verdict["verdict"] == "abstain"
    assert {"code": "incomplete_evidence"} in details["reasons"]
    text = proposal(case, focus="collection", verdict="abstain")
    assert tr.validate(text, case)[1]["status"] == "valid"


def test_empty_map_and_invalid_responses_fail_safe():
    empty = tr.build_summary(sample(), aliases)
    assert empty["signals"] == ["no_observations"] and empty["evidence_status"] == "empty"
    assert tr.validate(proposal(empty), empty)[0]["verdict"] == "abstain"
    case = tr.build_summary(sample(("node-a", "TCP", 35)), aliases)
    text = proposal(case)
    for response in [None, "", '["escalate"]', text[:-1] + ',"confidence":"high"}',
                     proposal(case, verdict="dismiss"), proposal(case, confidence="low"),
                     proposal(case, action="close"), proposal(case, revision=empty["revision"]),
                     proposal(case, rationale=" " * 300), proposal(case, rationale="x" * tr.MAX_RESPONSE_BYTES)]:
        verdict, details = tr.validate(response, case)
        assert verdict["verdict"] == "abstain" and verdict["confidence"] == "low"
        assert details["reasons"]
    assert set(tr.SCHEMA["properties"]) == set(tr.SCHEMA["required"]) == set(json.loads(text))
    assert tr.SCHEMA["additionalProperties"] is False
