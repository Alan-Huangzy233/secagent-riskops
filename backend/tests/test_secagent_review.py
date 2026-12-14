"""Offline regression cases for SecAgent RiskOps cc58ecd.

Copy into backend/tests/ in an isolated checkout, then run
python -m pytest -q backend/tests/test_secagent_review.py
The assertions describe intended behavior and should fail before the fixes.
Only synthetic fixtures, temporary SQLite stores and mock providers are used.
"""
import json
import time

import pytest

from app.telemetry import ai_monitor, ai_policy, traffic_map, traffic_review
from app.telemetry.ai_jobs import Ledger
from test_ai_monitor import KEY, model
from test_dashboard_control import run_dashboard
from test_manual_ai_triage import api_service, enqueue, world as world
from test_network_detection import profile
from test_network_store import batch
from test_traffic_map import ssh, state as state
from test_traffic_review import aliases


def test_in_window_gap_survives_sixteen_successful_polls(state):
    """A recent heartbeat and a whole hour of clean coverage mean different things."""
    end = time.time_ns() // 1000
    ssh(state, end, ["192.0.2.17"])
    source = profile()
    observed = []
    for i in range(17):
        at = end - (16 - i) * 60_000_000
        data = batch(i, entries=[], source_profile=source, collected=at,
                     reports=[] if i else ["journal_cursor_unavailable"], caught_up=i > 0)
        state.network_store.ingest(data, source, now_us=at)
        if i in (15, 16):
            view = traffic_map.build_map(state, minutes=60, now_us=end, geography=False)
            case = traffic_review.build_summary(view, aliases)
            assert view["sources"][0]["network"]["status"] == "current"
            assert case["total"] == 1
            observed.append(case["evidence_status"])
    assert observed == ["partial", "partial"], "The 16-minute-old gap is still inside the hour"


@pytest.mark.parametrize("damaged", ["{", "null", "[]", "{}"])
def test_bad_paid_receipt_cannot_starve_later_analysis(world, damaged):
    """Simulate a crash after a mock charge and subsequent damage in a disposable DB."""
    svc, calls = api_service(world)
    first = enqueue(world, svc)
    job = svc.jobs.claim()
    svc.provider(json.loads(job["dossier_json"]), job, Ledger(svc.jobs, job))
    charge = svc.jobs.budget()["charged_usd"]
    assert len(calls) == 1 and charge > 0
    with svc.jobs.connection(write=True) as db:
        db.execute("UPDATE ai_calls SET record=? WHERE id=?", (damaged, job["call_id"]))
    svc.jobs.finish(job, "uncertain", error="synthetic_local_failure")
    world.tick.value += 1
    world.add("late", offset=10)
    second = enqueue(world, svc)
    assert second["id"] != first["id"]
    assert svc.run_once()
    assert svc.jobs.budget()["charged_usd"] == charge and len(calls) == 1
    assert svc.run_once()
    broken, following = svc.jobs.get(first["id"]), svc.jobs.get(second["id"])
    assert (broken["state"], broken["error_code"], following["state"]) == (
        "review", "invalid_analysis_record", "complete")
    assert broken["attempt_count"] == 1 and broken["result"] is None
    assert len(calls) == 2 and not svc.run_once()
    with svc.jobs.connection() as db:
        assert db.execute("SELECT record FROM ai_calls WHERE id=?", (job["call_id"],)).fetchone()[0] == damaged


@pytest.mark.parametrize("change", ["acknowledged", "expired"])
def test_recheck_ssh_eligibility_before_scheduled_send(world, change):
    """No provider call after operator triage or age-out while waiting in the queue."""
    calls = []

    def synthetic(case, job, ledger):
        calls.append(case["kind"])
        raise AssertionError("Scheduled job is no longer eligible")

    svc = model(world, handler=synthetic)
    ai_policy.replace_key(svc, KEY, "operator")
    world.tick.value += 40 if change == "acknowledged" else 3450
    # No map is attached. The scheduler still selects the eligible SSH candidate.
    ai_monitor.scheduled(svc)
    queued, = [row for row in ai_monitor.recent(svc) if row["kind"] == "ssh"]
    assert queued["automatic"] and queued["state"] == "queued"
    if change == "acknowledged":
        world.store.set_triage([world.iid], change, actor="operator")
    else:
        world.tick.value += 120  # Past 60 minutes of age, inside the 15-minute queue TTL.
    assert world.iid not in world.store.ai_candidates(world.tick.value-3600, world.tick.value-120)
    before = svc.jobs.budget()
    svc.run_once()
    assert calls == [], "Unexpected provider invocation after eligibility changed"
    assert svc.jobs.budget() == before
    assert svc.jobs.get(queued["id"])["state"] not in ("queued", "running", "recoverable")


def test_feedback_draft_stays_with_its_incident():
    """Exercise the shipped JavaScript with the project's inert DOM and mock fetch."""
    result = run_dashboard(r"""
route = path => {
 if (path === '/api/ai/status') return response({enabled:true, mode:'offline', model:'offline-review'});
 const id = path.split('/')[3];
 const job = {id, state:'complete', case:{revision:id}, created:1800000000, audit:[], result:null};
 return response({case:{revision:id,evidence_status:'complete'},meta:{observed_included:1,evidence_count:1},history:[job]});
};
detailIncident='A'; await loadAnalysis('A');
assert.equal(aiJob.id,'A');
$('ai-review').value='disagree'; $('ai-note').value='Draft for A only';
clearDetails(); detailIncident='B'; await loadAnalysis('B');
assert.equal(aiJob.id,'B');
return {note:$('ai-note').value, verdict:$('ai-review').value};
""")
    assert result["note"] == "" and result["verdict"] != "disagree", result
