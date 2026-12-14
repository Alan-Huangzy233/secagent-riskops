"""Atomic SSH dispositions using synthetic batches, real rules and SQLite writes."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app.telemetry import store as module
from app.telemetry.store import TelemetryStore


NOW = datetime(2026, 12, 9, 23, 59, 30, tzinfo=timezone.utc)
PEER = "192.0.2.34"
START = {"code": "coverage_start", "message": "Synthetic coverage"}


@pytest.fixture
def clock(monkeypatch):
    tick = SimpleNamespace(now=NOW)
    monkeypatch.setattr(module, "_now", lambda: tick.now)
    return tick


@pytest.fixture
def store(tmp_path, clock):
    return TelemetryStore(tmp_path / "telemetry.sqlite")


def add(store, prefix="first", *, peer=PEER, source="alpha", offset=-110, users=("alice",) * 3,
        start=True, reports=(), verb="Failed password"):
    rows = [{"event_id": f"{prefix}-{i}", "timestamp": (NOW + timedelta(seconds=i + offset)).isoformat(),
             "message": f"{verb} for {user} from {peer} port 2222 ssh2", "identifier": "sshd"}
            for i, user in enumerate(users)]
    result = store.ingest(source, f"{source}.test", prefix, rows, reports=([START] if start else []) + list(reports))
    return next(iter(result["incident_ids"]), None)


def resolve(store, iid, *, revision=None, limit=40, daily_limit=5, job_id="job-1"):
    if revision is None:
        revision = store.ai_snapshot(iid, limit)["revision"]
    return store.resolve_ai(iid, revision=revision, limit=limit, daily_limit=daily_limit, job_id=job_id)


def test_audited_transition_preserves_raw_evidence_and_priority(store):
    iid = add(store)
    before = store.get_incident(iid)
    snapshot = store.ai_snapshot(iid)
    assert not snapshot["completeness_reasons"] and snapshot["evidence_count"] == 3
    assert store.ai_resolution_status(iid) is None
    assert resolve(store, iid) == "resolved"
    detail = store.get_incident(iid)
    assert detail["triage_status"] == "resolved"
    assert detail["assessment"] == before["assessment"]
    assert store.ai_snapshot(iid) == snapshot
    event, = detail["triage_log"]
    assert (event["actor"], event["cause"], event["reference"]) == ("system:ai", "ai", "job-1")
    reopened = TelemetryStore(store.path)
    assert reopened.ai_resolution_status(iid) == {"job_id": "job-1", "at": event["at"], "state": "resolved"}
    assert resolve(reopened, iid) == "prior_triage"
    assert len(reopened.get_incident(iid)["triage_log"]) == 1
    assert resolve(reopened, "missing-id", revision="not-present") == "missing"


def test_atomic_recheck_detects_new_evidence_inside_the_write_transaction(store, monkeypatch):
    iid = add(store)
    old = store.ai_snapshot(iid)
    add(store, "late", offset=-109, users=("alice",), start=False)
    assert resolve(store, iid, revision=old["revision"]) == "stale"
    assert store.get_incident(iid)["triage_log"] == []
    current = store.ai_snapshot(iid)
    observe = store._ai_snapshot
    locks = []

    def inspect(db, *args):
        locks.append(db.in_transaction)
        return observe(db, *args)

    monkeypatch.setattr(store, "_ai_snapshot", inspect)
    assert resolve(store, iid, revision=current["revision"]) == "resolved"
    assert locks == [True]


def test_authorization_must_still_be_valid_at_commit_time(store):
    iid = add(store)
    args = dict(job_id="bound-job", limit=40, daily_limit=1, revision=store.ai_snapshot(iid)["revision"])
    assert store.resolve_ai(iid, **args, verify_policy=lambda: False) == "authorization_changed"
    assert store.ai_resolution_status(iid) is None
    assert store.get_incident(iid)["triage_log"] == []
    assert store.resolve_ai(iid, **args, verify_policy=lambda: True) == "resolved"


def test_manual_custody_and_manual_reopen_take_precedence(store):
    iid = add(store)
    assert store.set_triage([iid], "acknowledged", actor="analyst")["changed"] == 1
    assert resolve(store, iid) == "prior_triage"
    assert store.set_triage([iid], "pending", actor="analyst")["changed"] == 1
    assert resolve(store, iid) == "prior_triage"
    second = add(store, "other", peer="192.0.2.101", start=False)
    assert resolve(store, second) == "resolved"
    store.set_triage([second], "pending", actor="analyst")
    assert resolve(store, second, job_id="different-job") == "prior_triage"
    assert store.ai_resolution_status(second)["state"] == "pending"
    assert store.ai_candidates(0, NOW.timestamp()) == []


def test_new_and_replayed_late_evidence_have_different_effects(store):
    iid = add(store)
    assert resolve(store, iid) == "resolved"
    assert add(store) == iid
    assert store.rebuild_detections()["evidence_added"] == 0
    assert store.ai_resolution_status(iid)["state"] == "resolved"
    add(store, "older", offset=-151, users=("alice",), start=False)
    detail = store.get_incident(iid)
    assert detail["triage_status"] == "pending"
    assert detail["triage_log"][0]["cause"] == "evidence"
    assert resolve(store, iid) == "prior_triage"
    # A later human decision retains the usual treatment of late evidence,
    # even if the operator's name happens to equal the automation actor.
    store.set_triage([iid], "resolved", actor="system:ai")
    add(store, "older-again", offset=-152, users=("alice",), start=False)
    assert store.get_incident(iid)["triage_status"] == "resolved"


def test_parser_correction_reopens_only_the_affected_automatic_disposition(store, monkeypatch):
    iid = add(store)
    second = add(store, "other", peer="192.0.2.101", start=False)
    assert resolve(store, iid) == "resolved"
    assert resolve(store, second) == "resolved"
    original = module._classify

    def revised(*args):
        kind, ip, user = original(*args)
        return kind, ip, "corrected" if ip == PEER else user

    monkeypatch.setattr(module, "_classify", revised)
    assert store.reparse_sshd()["changed_evidence"] == 3
    assert store.ai_resolution_status(iid)["state"] == "pending"
    assert store.ai_resolution_status(second)["state"] == "resolved"


@pytest.mark.parametrize("auto_survives", [True, False])
def test_merge_reopens_previously_closed_family_and_never_closes_merged_cases(store, clock, auto_survives):
    ids = sorted([add(store, offset=-1100), add(store, "second", start=False)])
    auto, human = ids if auto_survives else ids[::-1]
    assert resolve(store, auto) == "resolved"
    store.set_triage([human], "resolved", actor="analyst")
    clock.now += timedelta(seconds=1)
    add(store, "bridge", offset=-600, users=("alice",) * 6, start=False)
    assert store.get_incident(auto)["triage_status"] == "pending"
    assert store.get_incident(human)["triage_log"][0]["cause"] == "merge"
    assert store.ai_resolution_status(auto)["state"] == "pending"
    assert resolve(store, ids[1]) == "merged"
    assert resolve(store, ids[0]) == "prior_triage"


def test_existing_family_and_late_merge_cannot_reuse_a_prior_snapshot(store):
    first = add(store, offset=-1100)
    second = add(store, "second", start=False)
    old = store.ai_snapshot(first)
    add(store, "bridge", offset=-600, users=("alice",) * 6, start=False)
    assert resolve(store, first, revision=old["revision"]) == "merged"
    assert resolve(store, second) == "merged"


@pytest.mark.parametrize("kwargs, reason", [
    ({"start": False}, "incomplete"),
    ({"reports": [{"code": "page_full"}]}, "incomplete"),
    ({"reports": [{"code": "message_truncated"}]}, "incomplete"),
    ({"users": ("root",) * 3}, "unsafe_evidence"),
    ({"users": ("ADMIN",) * 3}, "unsafe_evidence"),
    ({"users": ("invalid user alice",) * 3}, "unsafe_evidence"),
    ({"users": ("alice", "bob", "alice")}, "unsafe_evidence"),
    ({"users": ("",) * 3}, "unsafe_evidence"),
    ({"users": ("alice", "bob", "chris")}, "high_risk"),
    ({"users": ("alice",) * 12}, "high_risk"),
])
def test_unsafe_observations_never_close(store, kwargs, reason):
    iid = add(store, **kwargs)
    assert resolve(store, iid) == reason
    assert not store.get_incident(iid)["triage_log"]


def test_missing_assessment_truncation_and_stale_source_fail_closed(store, clock):
    iid = add(store)
    assert resolve(store, iid, limit=2) == "incomplete"
    with store._connection(write=True) as db:
        db.execute("DELETE FROM incident_scores WHERE incident_id=?", (iid,))
    assert resolve(store, iid) == "high_risk"
    clock.now += timedelta(seconds=301)
    assert resolve(store, iid) == "incomplete"
    assert not store.get_incident(iid)["triage_log"]


def test_mixed_sources_and_successful_login_never_close(store):
    iid = add(store, users=("alice",) * 4)
    add(store, "other-source", source="bravo", users=("alice",) * 2)
    assert resolve(store, iid) == "high_risk"
    another = add(store, "different", peer="192.0.2.60", start=False)
    add(store, "login", peer="192.0.2.60", users=("alice",), offset=-55, start=False, verb="Accepted password")
    assert resolve(store, another) == "high_risk"


def test_duplicate_workers_and_utc_budget_are_serialized(store, clock):
    first = add(store)
    second = add(store, "second", peer="192.0.2.60", start=False)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda iid: resolve(store, iid, job_id=iid, daily_limit=1),
                                [first, second, first, second]))
    assert sorted(results) == ["daily_limit", "daily_limit", "prior_triage", "resolved"]
    pending, = store.ai_candidates(0, NOW.timestamp())
    closed = first if pending == second else second
    store.set_triage([closed], "pending", actor="analyst")
    assert resolve(store, pending, daily_limit=1) == "daily_limit"
    clock.now += timedelta(seconds=31)
    assert resolve(store, pending, daily_limit=1) == "resolved"


def test_candidate_window_order_limit_and_invalid_bounds(store):
    older = add(store, offset=-210)
    newer = add(store, "second", peer="192.0.2.1", start=False)
    after = NOW.timestamp() - 208
    before = NOW.timestamp() - 108
    assert store.ai_candidates(after, before) == [newer, older]
    assert store.ai_candidates(after, before, limit=1) == [newer]
    assert store.ai_candidates(after + 1, before - 1) == []
    for bounds in ((after, before, 101), (0, 1, False), (0, float("inf")), (before, after), (None, 1)):
        with pytest.raises(ValueError):
            store.ai_candidates(*bounds)
    for kwargs in ({"limit": 0}, {"limit": 41}, {"job_id": "a\nb"}, {"daily_limit": 0}, {"daily_limit": True}):
        with pytest.raises(ValueError):
            resolve(store, newer, revision="invalid", **kwargs)
