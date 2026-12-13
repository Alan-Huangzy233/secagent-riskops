"""The old worker, scheduler and HTTP routes use the same local spending decision."""

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.model_triage import BudgetExceeded
from app.agents.triage_api import APIConfig, APITriage
from app.agents.triage_budget import BudgetLedger
from app.evaluation import triage, triage_benchmark
from app.investigation import model
from app.investigation.access import Viewer
from app.live_api import create_app
from app.telemetry import ai_monitor, ai_weekly
from app.telemetry.ai_jobs import Jobs, Ledger
from app.telemetry.ai_triage import Service, Settings
from test_ai_monitor import AUTH, config
from test_ai_shared_budget import rows
from test_manual_ai_triage import ROOT, enqueue, password_hash as password_hash, world as world
from weekly_fixture import mock_transport, simulated_week


PROFILE = ROOT / "examples/model-triage/openai-luna-low.json"
ADMIN = Viewer("operator", "", None, True, True)


def settings(w, policy, *, background=False):
    path = w.path / "synthetic.json"
    if not path.exists():
        path.write_text(json.dumps({APIConfig.load(PROFILE).key_name: "synthetic-local-fixture"}))
        path.chmod(0o600)
    return Settings(mode="api", database_path=w.path / "account.sqlite", profile_path=PROFILE,
                    keys_file=path, allow_external=True, approved_summary_version=1,
                    approved_traffic_version="traffic-v1", daily_budget_usd=1, total_budget_usd=5,
                    background_analysis=background, weekly=policy)


def worker(w, policy, **kwargs):
    cfg = settings(w, policy, background=kwargs.pop("background", False))
    return Service(w.store, cfg, clock=lambda: w.tick.value, **kwargs)


@pytest.mark.parametrize("limit,reason", [(None, "weekly_unknown"), (1, "weekly_exhausted")])
def test_ssh_traffic_soc_and_background_block_before_charge(world, password_hash, monkeypatch, limit, reason):
    policy = simulated_week(limit=limit) if limit else None
    service = worker(world, policy, transport=mock_transport(), background=True)
    monkeypatch.setattr("app.telemetry.ai_triage.read_key", lambda *a: pytest.fail("blocked credential read"))
    before = service.jobs.path.read_bytes()
    with TestClient(create_app(config(world, password_hash), store=world.store, ai=service)) as client:
        status = client.get("/api/ai/status", auth=AUTH).json()
        assert reason in status["blockers"] and not status["external_calls"] and not status["paid_available"]
        headers = {"X-RiskOps-CSRF": status["csrf_token"]}
        incident = f"/api/incidents/{world.iid}/ai"
        ssh = client.get(incident + "/preview", auth=AUTH).json()
        traffic = client.get("/api/ai/traffic/preview", auth=AUTH).json()
        soc = client.get("/api/soc", auth=AUTH).json()["ai"]
        for row in (ssh["execution"], traffic["execution"], soc):
            assert reason in row["blockers"] and row["budget"]["weekly"] == status["budget"]["weekly"]
        assert soc["free_preview"] and not soc["paid_available"]
        if not limit:
            for value in (ssh["execution"], traffic["execution"], soc):
                assert not value.get("reservation_micro") and not value.get("estimated_usd")
                assert not {"daily_usd", "reserved_usd", "left_usd", "unsettled"} & value["budget"].keys()
                assert not {"left", "limit", "charged", "all_reserved", "all_unsettled", "uncertain"} & (
                    value["budget"]["weekly"].keys()
                )
        assert client.post(incident, auth=AUTH, headers=headers,
                           json={"preview_key": ssh["preview_key"]}).status_code == 409
        assert client.post("/api/ai/traffic", auth=AUTH, headers=headers, json={
            **traffic["meta"]["scope"], "preview_key": traffic["preview_key"]}).status_code == 409
    assert service.jobs.path.read_bytes() == before
    limited = model.status(service, replace(ADMIN, budget=False))
    assert limited["blockers"] == ["budget_restricted"] and limited["paid_available"] is False
    assert all(limited[k] is None for k in ("schedule", "budget", "estimated_usd"))
    for _ in range(2):
        ai_monitor.scheduled(service)
        assert not service.run_once()
    assert not rows(service.jobs, "ai_jobs") and not rows(service.jobs, "ai_calls")
    skipped = [json.loads(row["details"]) for row in rows(service.jobs, "ai_audit") if row["event"] == "slot_skipped"]
    assert sorted((item["channel"], item["reason"]) for item in skipped) == [("ssh", reason), ("traffic", reason)]
    assert model.status(service, ADMIN)["schedule"]["error_code"] == reason


def old_claim(w, service):
    bundle = service._bundle(w.iid)
    service.jobs.enqueue(w.iid, bundle, service.config_sha, service.request_sha(bundle["case"]), "operator")
    return service.jobs.claim()


@pytest.mark.parametrize("charged", [False, True])
def test_old_calls_survive_upgrade_without_credential_read_or_redispatch(world, monkeypatch, charged):
    old = worker(world, None)
    job = old_claim(world, old)
    with pytest.raises(BudgetExceeded, match="weekly_unknown"):
        Ledger(old.jobs, job).reserve(job["call_id"], 50)
    case = json.loads(job["dossier_json"])
    record = replace(old._offline_call(case, job["request_sha"]), usd=13 / 1e6).to_record()
    day = datetime.fromtimestamp(world.tick.value, timezone.utc).date().isoformat()
    with old.jobs.connection(write=True) as db:
        db.execute("INSERT INTO ai_calls VALUES(?,?,?,?,?,?,NULL)",
                   (job["call_id"], day, 50, 13 if charged else None, "complete" if charged else "uncertain",
                    json.dumps(record) if charged else None))
    old.jobs.finish(job, "uncertain")
    monkeypatch.setattr("app.telemetry.ai_triage.read_key", lambda *a: pytest.fail("recovery credential read"))
    new = worker(world, simulated_week(), transport=mock_transport())
    assert new.run_once() is charged
    if not charged:
        # A changed preview binding cannot replay the old unresolved charge.
        assert enqueue(world, new)["id"] == job["id"]
        assert not new.run_once()
        assert new.jobs.budget()["weekly"]["all_reserved"] == 50
        Ledger(new.jobs, job).complete(job["call_id"], 13, record)
        assert new.run_once()
    saved = new.job(job["id"])
    assert saved["state"] == "review" and saved["attempt_count"] == 1
    assert enqueue(world, new)["id"] == job["id"]
    assert saved["result"]["metadata"]["recovered"] and saved["result"]["metadata"]["additional_usd"] == 0
    assert new.jobs.budget()["weekly"]["charged"] == 13
    assert len(rows(new.jobs, "ai_calls")) == len(rows(new.jobs, "ai_jobs")) == 1
    assert not new.run_once()


def test_legacy_unsubmitted_job_needs_fresh_approval(world, monkeypatch):
    old = worker(world, None)
    claim = old_claim(world, old)
    old.jobs.retry_unsubmitted(claim)
    assert not old.run_once()
    assert old.job(claim["id"])["attempt_count"] == 1
    new = worker(world, simulated_week(), transport=mock_transport())
    monkeypatch.setattr("app.telemetry.ai_triage.read_key", lambda *a: pytest.fail("old key read"))
    assert new.run_once() and new.job(claim["id"])["state"] == "stale"
    assert not rows(new.jobs, "ai_calls")


def test_authority_revoked_between_preview_and_owner_transaction(world):
    def paused(_, job, ledger):
        with service.jobs.connection(write=True) as db:
            db.execute("INSERT INTO ai_meta VALUES('payments_paused','1')")
        ledger.reserve(job["call_id"], service.profile.reservation())
        pytest.fail("payment passed after pause")

    service = worker(world, simulated_week(), provider=paused)
    assert service.status()["external_calls"] and not service.status()["paid_available"]
    task = enqueue(world, service)
    assert service.run_once()
    assert service.job(task["id"])["error_code"] == "paused"
    assert not rows(service.jobs, "ai_calls")
    assert not service.status()["external_calls"] and "paused" in model.status(service, ADMIN)["blockers"]


@pytest.mark.parametrize("transport", [None, object()])
def test_simulation_cannot_authorize_the_http_boundary(world, transport, monkeypatch):
    service = worker(world, simulated_week(), transport=mock_transport())
    enqueue(world, service)
    job = service.jobs.claim()
    ledger = Ledger(service.jobs, job, service=service)
    adapter = APITriage(service.profile, "fixture", ledger=ledger, tape=Path(job["run_id"]), transport=transport)
    monkeypatch.setattr(httpx, "Client", lambda **k: pytest.fail("no HTTP client"))
    case = json.loads(job["dossier_json"])
    with pytest.raises(BudgetExceeded, match="weekly_transport_mismatch"):
        adapter.triage(case)
    with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
        adapter._send({})
    assert not rows(service.jobs, "ai_calls")


@pytest.mark.parametrize("module", [triage, triage_benchmark])
def test_cli_live_requires_owner_before_credentials_or_new_budget(tmp_path, monkeypatch, capsys, module):
    monkeypatch.setattr(module, "read_key", lambda *a, **kw: pytest.fail("key read"))
    monkeypatch.setattr(module.APIConfig, "load", lambda *a: pytest.fail("unapproved profile read"))
    ledger = tmp_path / "standalone.sqlite"
    args = ["--config", str(PROFILE), "--live", "--keys-file", str(tmp_path / "missing"),
            "--ledger", str(ledger), "--budget-usd", "10", "--tape", str(tmp_path / "tape"),
            "--out", str(tmp_path / "report")]
    args += ["--data", str(tmp_path)] if module is triage else ["--split", "development"]
    with pytest.raises(SystemExit) as exc:
        module.main(args)
    assert exc.value.code == 2 and "weekly_owner_required" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_direct_unbound_evaluation_cannot_open_a_network_client(tmp_path, monkeypatch):
    ledger = BudgetLedger(tmp_path / "independent.db", "1")
    api = APITriage(APIConfig.load(PROFILE), "fixture", ledger=ledger, tape=tmp_path / "tape")
    monkeypatch.setattr(httpx, "Client", lambda **k: pytest.fail("unbound client"))
    with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
        api.triage({"incident_id": "synthetic", "record_sample": []})
    assert ledger.summary()["attempts"] == 0


def approval_policy(world):
    cfg = settings(world, None)
    owner = Jobs(cfg.database_path, clock=lambda: world.tick.value)
    owner.set_budget(5_000_000, 1_000_000)
    with owner.connection() as db:
        approval = dict(owner_sha256=ai_weekly.owner_sha256(db, owner.path),
                        opening_sha256=ai_weekly.opening_sha256(db),
                        credential_sha256=hashlib.sha256(b"synthetic-local-fixture").hexdigest(),
                        profile_sha256=ai_weekly.digest(APIConfig.load(PROFILE).model_dump(mode="json")),
                        valid_from=int(world.tick.value) - 10, valid_until=int(world.tick.value) + 60)
    return simulated_week(scope="local_owner", approval=approval)


def test_explicit_approval_pins_one_owner_and_credential_without_any_send(world, monkeypatch):
    monkeypatch.setattr(httpx, "Client", lambda **k: pytest.fail("no external client"))
    policy = approval_policy(world)
    service = worker(world, policy)
    assert service.status()["paid_available"] and model.status(service, ADMIN)["paid_available"]
    task = enqueue(world, service)
    job = service.jobs.claim()
    assert job["id"] == task["id"]
    profile = service.profile
    body = profile.request(json.loads(job["dossier_json"]))
    with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
        Ledger(service.jobs, job).reserve_api(job["call_id"], profile, "synthetic-local-fixture", body, None)
    ledger = Ledger(service.jobs, job, service=service)
    with pytest.raises(BudgetExceeded, match="weekly_mismatch"):
        ledger.reserve_api(job["call_id"], profile, "wrong-fixture", body, None)
    with pytest.raises(BudgetExceeded, match="weekly_mismatch"):
        ledger.reserve_api(job["call_id"], profile, "synthetic-local-fixture", {}, None)
    assert not rows(service.jobs, "ai_calls")
    assert ledger.reserve_api(job["call_id"], profile, "synthetic-local-fixture", body, None) is None
    # Consume locally. This fixture never instantiates an HTTP adapter.
    ledger.consume_permit(profile, "synthetic-local-fixture", body)
    with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
        ledger.consume_permit(profile, "synthetic-local-fixture", body)
    ledger.fail(job["call_id"], "synthetic_timeout")
    assert service.jobs.budget()["weekly"]["all_reserved"] == profile.reservation()
    service.settings.keys_file.write_text("{}")
    assert not service.status()["paid_available"]
    world.tick.value += 61
    assert "weekly_approval_expired" in service.status()["blockers"]
    sibling = Jobs(world.path / "other.sqlite", clock=lambda: world.tick.value - 61)
    sibling.set_budget(5_000_000, 1_000_000)
    with pytest.raises(ValueError, match="weekly_approval_mismatch"):
        sibling.set_budget(5_000_000, 1_000_000, weekly=policy)
    assert not rows(sibling, "ai_calls") and "weekly" not in sibling.budget()


@pytest.mark.parametrize("module", [triage, triage_benchmark])
@pytest.mark.parametrize("mode", ["unbound", "custom"])
def test_programmatic_evaluation_rejects_unbound_clients_before_writing_protocol(tmp_path, module, mode):
    tape = tmp_path / "local.jsonl"
    config = APIConfig.load(PROFILE)
    client = (APITriage(config, "fixture", ledger=BudgetLedger(tmp_path / "local.db", 1), tape=tape)
              if mode == "unbound" else object())
    input_value = tmp_path if module is triage else "development"
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    with pytest.raises(ValueError, match="weekly_owner_required"):
        module.evaluate(input_value, tape, config=config, live=client)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_unprivileged_availability_does_not_expose_account_model_or_scheduler(world):
    policy = approval_policy(world)
    service = worker(world, policy)
    limited = replace(ADMIN, budget=False)
    available = model.status(service, limited)
    assert available["paid_available"] and available["mode"] == "restricted"
    assert available["blockers"] == ["budget_restricted"]
    assert not any(available[key] for key in ("model", "budget", "estimated_usd", "scheduled", "schedule"))
    with service.jobs.connection(write=True) as db:
        db.execute("INSERT INTO ai_meta VALUES('payments_paused','1')")
    assert model.status(service, limited) == {**available, "paid_available": False}


@pytest.mark.parametrize("change", [
    dict(allow_external=False), dict(approved_summary_version=None), dict(approved_summary_version=True),
])
def test_revoke_authorization_after_preview_blocks_before_credential_read(world, monkeypatch, change):
    service = worker(world, simulated_week(), transport=mock_transport())
    queued = enqueue(world, service)
    service.settings = service.settings.model_copy(update=change)
    monkeypatch.setattr("app.telemetry.ai_triage.read_key", lambda *a: pytest.fail("revoked credential read"))
    status = service.status()
    assert status["blockers"] == ["summary_approval_required"] and not status["external_calls"]
    with pytest.raises(ValueError, match="summary_approval_required"):
        enqueue(world, service)
    assert service.run_once()
    assert service.job(queued["id"])["error_code"] == "summary_approval_required"
    assert not rows(service.jobs, "ai_calls")


def test_one_attempt_cannot_use_a_cheaper_profile_or_partial_reservation(world):
    service = worker(world, simulated_week(), transport=mock_transport())
    enqueue(world, service)
    claim = service.jobs.claim()
    ledger = Ledger(service.jobs, claim, service=service)
    case = json.loads(claim["dossier_json"])
    profile = service.profile
    cheaper = profile.model_copy(update=dict(max_input_tokens=profile.max_input_tokens // 2))
    assert profile.request(case) == cheaper.request(case) and profile.reservation() > cheaper.reservation()
    with pytest.raises(BudgetExceeded, match="weekly_mismatch"):
        ledger.reserve_api(claim["call_id"], cheaper, "fixture", cheaper.request(case), service.transport)
    with pytest.raises(BudgetExceeded, match="weekly_mismatch"):
        ledger.reserve(claim["call_id"], profile.reservation() - 1)
    assert not rows(service.jobs, "ai_calls")


def test_a_synthetic_callback_holds_the_full_maximum_and_gets_no_transport_permit(world, monkeypatch):
    monkeypatch.setattr(httpx, "Client", lambda **k: pytest.fail("no external client"))
    observed = []

    def synthetic(case, job, ledger):
        ledger.reserve(job["call_id"], 1)
        observed.append(service.jobs.budget()["weekly"]["reserved"])
        client = APITriage(service.profile, "fixture", ledger=ledger, tape=Path(job["run_id"]))
        with pytest.raises(BudgetExceeded, match="weekly_authorization_required"):
            client._send(service.profile.request(case))
        result = service._offline_call(case, job["request_sha"])
        ledger.complete(job["call_id"], 7, result.to_record())
        return result

    service = worker(world, simulated_week(), provider=synthetic)
    task = enqueue(world, service)
    assert service.run_once() and service.job(task["id"])["state"] == "review"
    assert observed == [service.profile.reservation()] and observed[0] > 1
    assert service.jobs.budget()["weekly"]["charged"] == 7
