"""Three isolated worker processes share one final worst-case reservation."""

import json
import multiprocessing
from pathlib import Path

import httpx

from app.agents.joint_triage_api import JointAPITriage, fingerprint
from app.agents.model_triage import BudgetExceeded
from app.agents.triage_api import APITriage
from app.evaluation.joint_ai_scenarios import scenarios
from app.telemetry.ai_jobs import Jobs, Ledger
from app.telemetry.ai_summary import Aliases
from app.telemetry.traffic_review import build_summary
from test_ai_monitor import current_map
from test_joint_triage_transport_flow import payload, profile
from test_triage_evidence import sample
from weekly_fixture import simulated_week


def _now():
    return 1_790_000_000


def _queues(path, channel):
    charge = profile().reservation()
    owner = Jobs(path / "owner.sqlite", clock=_now)
    owner.set_budget(10 * charge, 5 * charge, monthly=True, weekly=simulated_week(limit=charge))
    if channel == "joint":
        return Jobs(path / "joint.sqlite", budget_owner=owner, queue_kind="joint", clock=_now)
    return owner


def _worker(path, channel, job, gate):
    model = profile()
    jobs = _queues(path, channel)
    assert not jobs.admission(model.reservation())[1]
    ledger = Ledger(jobs, job)

    def send(_):
        # A second send, even after an earlier settlement, must be detected
        # independently of the billing row and each worker's return value.
        with (path / "sent.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(channel) + "\n")
        return httpx.Response(200, json=payload(model, "{}", inputs=100, outputs=20))

    kwargs = dict(ledger=ledger, transport=httpx.MockTransport(send))
    client = (JointAPITriage(model, "fixture", **kwargs) if channel == "joint" else
              APITriage(model, "fixture", tape=Path(job["run_id"]), **kwargs))
    gate.wait(timeout=60)
    try:
        client.triage(json.loads(job["dossier_json"]))
    except BudgetExceeded as exc:
        result = str(exc)
        jobs.finish(job, "budget_exhausted", error=result)
    else:
        result = "settled"
        jobs.finish(job, "review")
    (path / (channel + ".json")).write_text(json.dumps(result))


def test_ssh_traffic_and_joint_compete_for_the_last_weekly_allowance(tmp_path):
    model = profile()
    owner = _queues(tmp_path, "ssh")
    inputs = dict(
        ssh=sample("ssh_owned_spray")["case"],
        traffic=build_summary(current_map(), Aliases(owner.secret())),
        joint=scenarios()[0]["case"],
    )
    ctx = multiprocessing.get_context("spawn")
    gate = ctx.Barrier(len(inputs))
    workers = []
    for channel, case in inputs.items():
        queue = _queues(tmp_path, channel)
        request = fingerprint(model, case) if channel == "joint" else model.fingerprint(case)
        jid = queue.enqueue(channel, dict(case=case, meta=dict(execution_mode="api"), local_refs={}),
                            "fixture-config", request, "operator")
        job = queue.claim()
        assert job["id"] == jid
        workers.append(ctx.Process(target=_worker, args=(tmp_path, channel, job, gate)))
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=90)
            assert worker.exitcode == 0
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=10)
    result = {channel: json.loads((tmp_path / (channel + ".json")).read_text()) for channel in inputs}
    assert sorted(result.values()) == ["settled", "weekly_exhausted", "weekly_exhausted"]
    single_send, = (tmp_path / "sent.jsonl").read_text().splitlines()
    winner = json.loads(single_send)
    assert result[winner] == "settled"
    with owner.connection() as db:
        entry, = db.execute("SELECT channel,reserved,charged,status FROM ai_calls").fetchall()
    assert tuple(entry) == (winner, model.reservation(), 160, "complete")
    weekly = owner.budget()["weekly"]
    assert weekly["charged"] == 160 and weekly["reserved"] == weekly["all_unsettled"] == 0
    assert weekly["left"] == model.reservation() - 160
    joint = _queues(tmp_path, "joint")
    assert owner.budget() == joint.budget()
    with joint.connection() as db:
        assert not db.execute("SELECT 1 FROM ai_calls").fetchone()
    print(json.dumps(dict(admissions=result, simulated_sends=[winner], real_sends=0,
                          reservation=entry["reserved"], charged=entry["charged"],
                          weekly=weekly), sort_keys=True))
