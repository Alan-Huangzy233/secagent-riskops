"""Isolated counterexamples use typed evidence. No collectors or model clients."""
from dataclasses import replace
import json

import pytest

from app.evaluation import quality, quality_corpus
from app.telemetry import review_signals as signals
from app.telemetry.evidence_review import joint_review, validate_advice
from app.telemetry.host_behavior import parse_group_change, unconfirmed_privilege_change
from app.telemetry.http_parse import normalize_http
from app.telemetry.network_detection import detect_network
from app.telemetry.review_signals import ReviewPolicy, RULES, detect
from test_dashboard_control import run_dashboard
from test_joint_dashboard import FIXTURE
from test_joint_evidence import BASE, mapping, network, project, ssh, correlate
from test_network_detection import event


ALL = ReviewPolicy(RULES, (("one", "two"),))
CHANGED = dict(version=1, actor="user-a", actor_uid=1001, target="member", action="group_member_added",
               group="wheel", result="success", change_id="ticket", event_ts=100)


def test_corpus_is_frozen_and_separated_by_family_source_and_case():
    data = quality_corpus.manifest()
    assert data == json.loads((quality_corpus.DIRECTORY / "manifest-v1.json").read_text())
    a, ta = quality_corpus.load("development")
    b, tb = quality_corpus.load("holdout")
    assert set(ta).isdisjoint(tb)
    assert {k["family"] for k in ta.values()}.isdisjoint(k["family"] for k in tb.values())
    assert {r["source_id"] for c in a for r in c["observations"]}.isdisjoint(
        r["source_id"] for c in b for r in c["observations"])
    assert all(set(c) == {"id", "observations", "context", "channel"} for c in a+b)


@pytest.mark.parametrize("split", ["development", "holdout"])
def test_reference_and_experiment_are_reproducible_offline(split, monkeypatch):
    def denied(*_a, **_kw):
        pytest.fail("unexpected external operation")
    monkeypatch.setattr("socket.socket.connect", denied)
    monkeypatch.setattr("subprocess.run", denied)
    result = quality.evaluate(split)
    expected = json.loads((quality_corpus.DIRECTORY / (split + "-v1.json")).read_text())
    assert result == expected
    if split == "holdout":
        assert all(result["checks"].values())
        assert result["experimental"]["totals"]["missed_at"] == {"parsed": 2, "rules": 4}
        assert result["experimental"]["ai"]["real_model_calls"] == 0


def failure(i, **changes):
    return dict(event_ts=10_000 + i*1800, source_id="one", event_id=f"e-{i}",
                event_type="auth_failure", src_ip="192.0.2.1", ssh_user="member") | changes


def test_disabled_never_consumes_or_enqueues():
    def forbidden():
        raise AssertionError
        yield
    for channel in ("ssh", "http", "network", "linux"):
        assert detect(channel, forbidden()) == ()
    with pytest.raises(ValueError):
        ReviewPolicy(RULES, (("one", "two"), ("one",)))
    with pytest.raises(ValueError):
        ReviewPolicy(frozenset({"other"}))


def test_persistent_authentication_is_distinct_from_retries_and_preauth():
    rows = [failure(i) for i in range(12)]
    signal, = detect("ssh", rows, policy=ALL)
    assert signal.points == 27 and signal.rule_id == "ssh_persistence"
    assert len(signal.references) == 12
    assert detect("ssh", reversed(rows + rows), policy=ALL) == (signal,)
    assert not detect("ssh", rows[:6] * 5, policy=ALL)
    assert not detect("ssh", rows, policy=replace(ALL, service_accounts=frozenset({"member"})))
    for kind in ("invalid_user", "preauth_abort", "auth_success"):
        assert not detect("ssh", [dict(item, event_type=kind) for item in rows], policy=ALL)
    assert not detect("ssh", [failure(i, event_ts=i*60) for i in range(350)], policy=ALL)
    with pytest.raises(ValueError, match="conflicting"):
        detect("ssh", [*rows, failure(0, ssh_user="other")], policy=ALL)


def test_mapped_realm_requires_overlapping_accounts_and_isolates_unmapped_sources():
    rows = [failure(i, source_id=("one", "two")[i%2], event_ts=100+i*20,
                    src_ip=f"2001:db8::{i+1}", ssh_user=f"member-{i%4}") for i in range(16)]
    result, = detect("ssh", rows, policy=ALL)
    assert result.rule_id == "ssh_realm" and result.points == 46
    assert detect("ssh", rows, policy=ReviewPolicy(RULES)) == ()
    assert detect("ssh", rows, policy=ReviewPolicy(RULES, (("one",), ("two",)))) == ()
    assert not detect("ssh", [dict(r, ssh_user=r["event_id"]) for r in rows], policy=ALL)
    assert not detect("ssh", [dict(r, src_ip="2001:db8::1") for r in rows], policy=ALL)
    markers = [dict(r, event_id="a"+r["event_id"], event_ts=r["event_ts"]-1,
                    event_type="invalid_user") for r in rows]
    assert not detect("ssh", markers + rows, policy=ALL)
    assert not detect("ssh", [*rows, *[dict(r, event_type="auth_success") for r in markers]], policy=ALL)


def test_http_shared_proxy_services_and_short_bursts_never_pooled():
    def http(i, service="svc", pace=15):
        return normalize_http(dict(timestamp=f"2026-10-10T00:{i*pace//60:02}:{i*pace%60:02}Z",
                              method="GET", client_ip="192.0.2.2", status=401, path="/members"),
                              source_id="one", service_id=service, event_id=str(i))
    rows = [http(i) for i in range(14)]
    signal, = detect("http", rows, policy=ALL)
    assert signal.rule_id == "http_denial_series"
    assert detect("http", rows+rows, policy=ALL) == (signal,)
    assert detect("http", [http(i, str(i%2)) for i in range(14)], policy=ALL) == ()
    assert not detect("http", [http(i, pace=1) for i in range(25)], policy=ALL)


def test_network_replay_rejects_ambiguous_clock_or_boot_and_respects_flags():
    rows = [event(i, src_ip=f"198.51.100.{i+1}", dst_port=443) for i in range(12)]
    signal, = detect("network", rows, policy=ALL)
    assert signal.rule_id == "network_convergence"
    assert detect("network", rows[::-1] + rows, policy=ALL) == (signal,)
    for variation in ({"realtime_offset_us": 100_000_000}, {"boot_id": "b"*32}, {"flags": "ACK"}):
        last = event(11, src_ip="198.51.100.12", dst_port=443, **variation)
        assert not detect("network", [*rows[:-1], last], policy=ALL)
    unknown = [event(i, complete_flags=False) for i in range(12)]
    assert not detect_network(unknown).findings
    partial, = detect("network", unknown, policy=ALL)
    assert partial.rule_id == "network_port_diversity" and "不可核实" in partial.reason
    assert not detect("network", unknown, policy=ReviewPolicy(frozenset({"network_convergence"})))


@pytest.mark.parametrize("field", list(CHANGED))
def test_group_changes_require_complete_normalized_attribution(field):
    raw = CHANGED.copy()
    raw.pop(field)
    with pytest.raises(ValueError, match="invalid_group_observation"):
        parse_group_change(raw, source_id="node", event_id="id")


def test_group_changes_crosscheck_scope_actor_target_and_inclusive_start():
    raw = parse_group_change(CHANGED, source_id="node", event_id="id")
    approved = dict(CHANGED, source_id="node", valid_from=100, valid_until=200)
    assert not unconfirmed_privilege_change(raw, [approved])
    for update in (dict(actor_uid=True), dict(source_id="other"), dict(target="x"),
                   dict(actor="other"), dict(valid_until=100), dict(group="sudo"), dict(change_id="other")):
        signal, = detect("linux", [raw, raw], policy=ALL, approvals=[approved | update])
        assert signal.rule_id == "linux_privileged_group" and signal.references == (raw.key,)
    assert not detect("linux", [replace(raw, result="failure")], policy=ALL)
    assert not detect("linux", [replace(raw, group="staff")], policy=ALL)
    with pytest.raises(ValueError):
        detect("linux", [raw, replace(raw, target="different")], policy=ALL)


def test_context_overflow_is_unavailable_not_empty(monkeypatch):
    monkeypatch.setattr(signals, "MAX_ROWS", 1)
    with pytest.raises(ValueError, match="context_limit"):
        detect("ssh", [failure(1), failure(2)], policy=ALL)


def review(projection, current=1):
    return joint_review({"revision": 1, "current": {"revision": current, "refresh_state": "fresh"},
                         "projection": projection.to_dict()})


def test_shared_ip_is_only_a_pivot_with_explicit_scope_window_and_revision():
    baseline = project()
    actual = review(baseline)
    assert actual["observation_counts"] == {"network": 10, "ssh": 1}
    assert actual["review_required"] and not actual["action_authorized"] and not actual["source_states_changed"]
    assert any("人员身份" in m for m in actual["missing"])
    for candidate in (ssh(source_id="other"), ssh(event_ts_us=BASE+4_000_000_000)):
        item = review(project((candidate,)))
        assert "ssh" not in item["observation_counts"] and any("没有" in m for m in item["missing"])
    revised = project((ssh(), ssh(1, event_type="auth_success")))
    assert review(baseline, current=2)["conflicts"]
    assert review(revised)["evidence_sha256"] != actual["evidence_sha256"]
    assert revised.case_id == baseline.case_id
    assert review(project((ssh(), ssh()))) == actual
    assert review(project((ssh(event_id="net-2"),)))["shared_reference_count"] == 1
    gap = review(project(ssh_coverage=("journal_cursor_unavailable",)))
    assert any("缺口" in m for m in gap["missing"])
    assert review(project(ssh_coverage=("journal_clock_discontinuity",)))["conflicts"]
    assert review(correlate((mapping(),), network(active=False), (ssh(),)))["conflicts"]


@pytest.mark.parametrize("change,reason", [
    (dict(version="older"), "superseded"), (dict(verdict="abstain"), "abstain"),
    (dict(verdict="dismiss"), "downgrade_requires_review"), (dict(action="execute"), "invalid"),
    (dict(claims=[]), "unsupported"),
    (dict(claims=[dict(fact="one", reference="ref-b")]), "unsupported"),
    (dict(claims=[dict(fact="unknown", reference="ref-a")]), "unsupported"),
])
def test_advice_does_not_downgrade_unsubstantiated_claims(change, reason):
    inputs = dict(evidence_version="current", facts={"one": {"ref-a"}, "two": {"ref-b"}},
                  references={"ref-a", "ref-b"})
    raw = dict(version="current", verdict="escalate", claims=[dict(fact="one", reference="ref-a")])
    checked = validate_advice(raw | change, **inputs)
    assert checked == dict(verdict="review", reason=reason, manual_review=True, action_authorized=False)
    confirmed = validate_advice(raw, **inputs)
    assert confirmed["verdict"] == "escalate" and not confirmed["action_authorized"]
    assert validate_advice(raw, incomplete=True, **inputs)["verdict"] == "review"
    assert validate_advice(raw, conflicting=True, **inputs)["verdict"] == "review"


def test_current_and_historical_review_basis_cannot_be_mixed():
    run_dashboard(FIXTURE + r"""
const annotated={...jointResult,evidence_review:{case_revision:1,support:['支持甲'],conflicts:['矛盾乙'],missing:['缺失丙']}};
renderJointDetail(annotated);assert.match($('joint-review-basis').textContent,/支持甲.*矛盾乙.*缺失丙/s);
renderJointDetail({...annotated,revision:2});assert.doesNotMatch($('joint-review-basis').textContent,/支持甲/);
assert.match($('joint-review-basis').textContent,/需人工核对/);
""")


def test_offline_export_explicit_scope_disabled_missing_and_redacted(capsys, tmp_path):
    from scripts import replay_review_signals as cli
    fixtures = quality_corpus.DIRECTORY
    options = ["--policy", str(fixtures / "host-policy.json"), "--records", str(fixtures / "host-records.json")]
    assert cli.main(options) == 0
    text = capsys.readouterr().out
    assert "authored-actor" not in text and "authored-target" not in text
    response = json.loads(text)
    assert response["channels"]["ssh"]["state"] == "uncovered"
    assert response["channels"]["linux"]["signals"][0]["manual_review"]
    policy = json.loads((fixtures / "host-policy.json").read_text())
    records = json.loads((fixtures / "host-records.json").read_text())
    assert cli.evaluate(policy, records*2)["channels"]["linux"]["duplicate_rows"] == 1
    del policy["enabled"]
    assert cli.evaluate(policy, records)["channels"]["linux"]["state"] == "disabled"
    malformed = tmp_path / "bad.json"
    options[-1] = str(malformed)
    for item in ('[{"a":1,"a":2}]', "NaN", "[] trailing", '{"bad":true}', '[{"source_id":"unknown"}]'):
        malformed.write_text(item)
        assert cli.main(options) == 2
        assert json.loads(capsys.readouterr().out)["state"] == "unavailable"


def test_offline_export_authenticated_profiles_and_dedup():
    from dataclasses import asdict
    from scripts import replay_review_signals as cli
    from test_network_detection import journal, profile
    profile_data = asdict(profile(source_id="sensor"))
    policy = dict(version=1, sources={"sensor": dict(channel="network", profile=profile_data),
                                   "auth": dict(channel="ssh"), "portal": dict(channel="http", service_id="a")},
                  enabled=sorted(RULES))
    rows = []
    for index in range(12):
        raw = journal(index, src_ip=f"192.0.2.{index+1}", dst_port=443)
        rows.append(dict(source_id="sensor", event_id=raw["__CURSOR"], raw=raw))
        rows.append(dict(source_id="portal", event_id=str(index), raw=dict(
            timestamp=f"2026-01-01T00:{index//4:02}:{(index%4)*15:02}Z", status=401, method="GET",
            client_ip="192.0.2.4", path="/check")))
        rows.append(dict(source_id="auth", event_id=str(index), raw=dict(
            timestamp=f"2026-01-01T{index:02}:00:00Z",
            message="Failed password for person from 198.51.100.14 port 2020 ssh2")))
    result = cli.evaluate(policy, rows)
    for channel in ("ssh", "network", "http"):
        assert len(result["channels"][channel]["signals"]) == 1
    assert result["channels"]["network"]["state"] == "partial"
    with pytest.raises(ValueError):
        cli.evaluate(policy, [dict(rows[0], event_id="wrong")])
    edited = dict(rows[1], raw=dict(rows[1]["raw"], status=404))
    with pytest.raises(ValueError):
        cli.evaluate(policy, [*rows, edited])
