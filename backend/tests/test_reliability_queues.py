"""No external transport. Verify the paid/unpaid boundary and races in the shipped UI."""
import json
import sqlite3
from threading import BoundedSemaphore
from types import SimpleNamespace

import pytest

from app.telemetry import ai_monitor, ai_policy, traffic_map
from app.telemetry.ai_jobs import Ledger
from test_ai_monitor import KEY, current_map, model
from test_dashboard_control import run_dashboard
from test_manual_ai_triage import api_service, enqueue, world as world


def scheduled(world, handler):
    service = model(world, handler=handler)
    ai_policy.replace_key(service, KEY, "operator")
    world.tick.value += 40
    ai_monitor.scheduled(service)
    row, = ai_monitor.recent(service)
    assert row["state"] == "queued" and row["kind"] == "ssh"
    return service, row["id"]


@pytest.mark.parametrize("change", ["resolved", "reopened", "changed", "silence", "db_paused", "budget"])
def test_unpaid_job_is_rechecked_and_makes_no_reservation(world, change):
    service, jid = scheduled(world, lambda *args: pytest.fail("No provider dispatch allowed"))
    if change in ("resolved", "reopened"):
        world.store.set_triage([world.iid], "resolved", actor="operator")
        if change == "reopened":
            world.store.set_triage([world.iid], "pending", actor="operator")
    elif change == "changed":
        world.add("new", offset=5)
    elif change == "silence":
        world.tick.value -= 21
    else:
        with service.jobs.connection(write=True) as db:
            if change == "budget":
                db.execute("UPDATE ai_meta SET value='1' WHERE name='halted'")
            else:
                db.execute("INSERT OR REPLACE INTO ai_meta VALUES('payments_paused','1')")
    before = service.jobs.budget()
    assert service.run_once()
    assert service.jobs.get(jid)["state"] in ("stale", "budget_exhausted")
    assert service.jobs.budget() == before
    with service.jobs.connection() as db:
        assert not db.execute("SELECT 1 FROM ai_calls").fetchone()


def test_change_between_dispatch_and_reserve_denies_even_with_valid_lease(world):
    def dispatch(case, job, ledger):
        world.store.set_triage([world.iid], "resolved", actor="operator")
        ledger.reserve(job["call_id"], 1)
        pytest.fail("reservation after disposition")

    service, jid = scheduled(world, dispatch)
    assert service.run_once()
    assert service.jobs.get(jid)["state"] == "stale"
    assert service.jobs.budget()["reserved_usd"] == 0


def test_eligible_and_manual_jobs_do_not_hold_writer_locks_during_transport(world):
    called = []

    def dispatch(case, job, ledger):
        ledger.reserve(job["call_id"], 500)
        for store in (service.jobs, world.store):
            db = sqlite3.connect(store.path, timeout=0)
            try:
                db.execute("BEGIN IMMEDIATE")
                db.rollback()
            finally:
                db.close()
        called.append(job["actor"])
        result = service._offline_call(case, job["request_sha"])
        ledger.complete(job["call_id"], 50, result.to_record())
        return result

    service, first = scheduled(world, dispatch)
    assert service.run_once() and service.jobs.get(first)["state"] == "review"
    world.add("changed", offset=5)
    world.store.set_triage([world.iid], "resolved", actor="operator")
    enqueue(world, service)
    assert service.run_once()
    assert called == ["scheduler:ssh", "operator"]


def test_transient_storage_error_keeps_paid_call_recoverable(world, monkeypatch):
    service, calls = api_service(world)
    jid = enqueue(world, service)["id"]
    job = service.jobs.claim()
    service.provider(json.loads(job["dossier_json"]), job, Ledger(service.jobs, job))
    service.jobs.finish(job, "uncertain")
    balance = service.jobs.budget()
    original = service.jobs.cached_call

    def unavailable(_):
        raise sqlite3.OperationalError("synthetic transient lock")

    monkeypatch.setattr(service.jobs, "cached_call", unavailable)
    assert service.run_once() and service.jobs.get(jid)["state"] == "uncertain"
    monkeypatch.setattr(service.jobs, "cached_call", original)
    service.payments_paused = True
    assert service.run_once() and service.jobs.get(jid)["state"] == "complete"
    assert len(calls) == 1 and service.jobs.budget() == balance


def test_null_paid_ssh_receipt_does_not_starve_traffic(world, monkeypatch):
    calls = []

    def simulate(case, job, ledger):
        calls.append(case["kind"])
        ledger.reserve(job["call_id"], 100)
        call = svc._offline_call(case, job["request_sha"])
        ledger.complete(job["call_id"], 10, call.to_record())
        return call

    svc, jid = scheduled(world, simulate)
    job = svc.jobs.claim()
    simulate(json.loads(job["dossier_json"]), job, Ledger(svc.jobs, job))
    with svc.jobs.connection(write=True) as db:
        db.execute("UPDATE ai_calls SET record=NULL")
    svc.jobs.finish(job, "uncertain")
    world.tick.value += 1
    svc.map_state = SimpleNamespace(traffic_gate=BoundedSemaphore(1))
    monkeypatch.setattr(traffic_map, "build_map", lambda *a, **kw: current_map())
    second = svc.submit(ai_monitor.traffic_bundle(svc), "operator")
    assert svc.run_once() and svc.jobs.get(jid)["error_code"] == "invalid_analysis_record"
    assert svc.run_once() and svc.jobs.get(second["id"])["result"]
    assert calls == ["ssh", "traffic_review"] and not svc.run_once()
    assert svc.jobs.budget()["charged_usd"] == .00002


def test_unknown_or_gapped_short_window_is_never_dispatched(world, monkeypatch):
    service = model(world, handler=lambda *args: pytest.fail("Unverified window"))
    ai_policy.replace_key(service, KEY, "operator")
    service.map_state = SimpleNamespace(traffic_gate=BoundedSemaphore(1))
    world.store.set_triage([world.iid], "acknowledged", actor="operator")
    scopes = []

    def data(*args, minutes, now_us, **kw):
        scopes.append((minutes, now_us))
        item = current_map(minutes)
        if minutes == 60:
            return dict(item, warnings=["sample_limit"], partial=True, truncated=True)
        item["sources"][0]["network"].update(coverage="unknown")
        return item

    monkeypatch.setattr(traffic_map, "build_map", data)
    ai_monitor.scheduled(service)
    assert [m for m, _ in scopes] == [60, 15] and scopes[0][1] == scopes[1][1]
    assert not ai_monitor.recent(service)


def test_history_and_save_races_isolate_drafts_disable_old_submit_and_ignore_wrong_reply():
    run_dashboard(r"""
const task=id=>({id,state:'complete',case:{revision:id},created:1800000000,audit:[],result:null});
let releaseSave,releaseLoad,posts=[];
route=(path,options)=>{
 if(path==='/api/ai/status')return response({enabled:true,mode:'offline',model:'offline-review'});
 if(path.endsWith('/review')){
  posts.push([path,JSON.parse(options.body)]);
  return new Promise(resolve=>releaseSave=()=>resolve(response(task('A'))));
 }
 if(path==='/api/ai/jobs/older')return new Promise(resolve=>releaseLoad=()=>resolve(response(task('older'))));
 if(path==='/api/ai/jobs/wrong')return response(task('different'));
 if(path==='/api/ai/jobs/failed')throw new Error('failed');
 if(path==='/api/ai/jobs/A')return response(task('A'));
 const id=path.split('/')[3];
 return response({case:{revision:id,evidence_status:'complete'},meta:{observed_included:1,evidence_count:1},
  history:[task(id),task('older'),task('wrong'),task('failed')]});
};
const submit=()=> $('ai-feedback').listeners.submit({preventDefault(){}});
const choose=n=>$('ai-history').children[n].listeners.click();
detailIncident='A';await loadAnalysis('A');
$('ai-note').value='A only';$('ai-review').value='disagree';
const old=choose(1);
assert.equal($('ai-note').value,'');assert.equal($('ai-review-save').disabled,true);
await submit();assert.equal(posts.length,0);
await choose(0);releaseLoad();await old;
assert.equal(aiJob.id,'A');assert.equal($('ai-note').value,'A only');
await choose(2);assert.equal(aiJob,null);await submit();
await choose(3);assert.equal(aiJob,null);await submit();assert.equal(posts.length,0);
clearDetails();detailIncident='B';await loadAnalysis('B');
assert.equal($('ai-note').value,'');$('ai-note').value='B only';
clearDetails();detailIncident='A';await loadAnalysis('A');
assert.equal($('ai-note').value,'A only');const pending=submit();await submit();
assert.equal(posts.length,1);assert.equal(posts[0][0],'/api/ai/jobs/A/review');assert.equal(posts[0][1].note,'A only');
clearDetails();detailIncident='B';await loadAnalysis('B');releaseSave();await pending;
assert.equal(aiJob.id,'B');assert.equal($('ai-note').value,'B only');assert.equal($('ai-review').value,'agree');
assert.equal($('ai-review-save').disabled,false);
""")


@pytest.mark.parametrize("damage", ["encoding", "numeric", "tokens", "metadata", "nested"])
def test_damaged_paid_record_does_not_abort_claim_or_decode_as_a_success(world, damage):
    service, sent = api_service(world)
    jid = enqueue(world, service)["id"]
    job = service.jobs.claim()
    call = service.provider(json.loads(job["dossier_json"]), job, Ledger(service.jobs, job))
    record = call.to_record()
    if damage == "numeric":
        record["usd"] = float("nan")
    elif damage == "tokens":
        record["input_tokens"] = True
    elif damage == "metadata":
        record.pop("metadata")
    elif damage == "nested":
        del record["metadata"]["evidence_validation"]["proposal"]
    with service.jobs.connection(write=True) as db:
        raw = b"\xff" if damage == "encoding" else json.dumps(record).encode()
        db.execute("UPDATE ai_calls SET record=CAST(? AS TEXT) WHERE id=?", (raw, job["call_id"]))
    service.jobs.finish(job, "uncertain")
    assert service.run_once() and not service.run_once()
    assert service.jobs.get(jid)["error_code"] == "invalid_analysis_record"
    assert len(sent) == 1
    with service.jobs.connection() as db:
        assert db.execute("SELECT CAST(record AS BLOB) FROM ai_calls").fetchone()[0] == raw
