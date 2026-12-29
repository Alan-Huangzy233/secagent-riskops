"""Failure injection on real immutable branches and the independent team database."""

from contextlib import closing
from datetime import datetime, timedelta
import json
from pathlib import Path
import sqlite3
from unittest.mock import patch

import pytest

from app.investigation import cases
from app.investigation.access import Rejected
from app.team import (
    audit,
    generation_view as view,
    generations as gen,
    migration,
    shift_state,
)
from app.team.api import create_team_app
from app.team.base import IntegrityError, metadata, transaction
from app.telemetry import http_incidents
from app.telemetry.http_store import HttpBatch, HttpStore
from app.telemetry.store import TelemetryStore
from scripts.r2_fixture import (
    START,
    http_sample,
    late_config,
    shift_policy,
    shift_team,
    team_source,
)
from scripts import r2_snapshots
from team_support import detail, send, session
from test_r2_shifts import action, get, archive


@pytest.fixture
def t(tmp_path):
    return shift_team(tmp_path)


def totals(t):
    with transaction(t.site) as db:
        return dict(
            epoch=view.active(db, t.site, full=True)[1]["id"],
            chain=audit.head(db, t.site),
            amounts=migration.accounting(db),
            business=[
                db.execute("SELECT count(*) FROM " + name).fetchone()[0]
                for name in (
                    "team_generations",
                    "team_shift_events",
                    "team_shift_receipts",
                    "team_people",
                    "team_sessions",
                    "team_plans",
                    "team_reviews",
                    "team_simulation",
                )
            ],
            queue=[(doc["id"], doc["version"]) for doc in shift_state.rows(db, t.site)],
        )


def test_install_is_explicit_atomic_and_foreign_to_old_apps(tmp_path):
    t = team_source(tmp_path, sample=http_sample(tmp_path))
    legacy = create_team_app(t.site, enabled=True)
    t.app = legacy
    alice = session(t, "alice")
    cfg = t.sample.source.config
    send(alice, "shifts/list", status=404)
    assert alice.get("/shifts").status_code == 404
    with pytest.raises(Rejected, match="synthetic_only"):
        gen.install(t.site, cfg, shift_policy())
    for cut in ("copied_ssh", "cases", "pointer", "commit"):

        def interrupt(stage):
            if stage == cut:
                raise InterruptedError()

        with pytest.raises(InterruptedError):
            gen.install(
                t.site, cfg, shift_policy(), synthetic=True, checkpoint=interrupt
            )
        with transaction(t.site) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 1
            assert "team_generations" not in migration._tables(db)
            assert not metadata(db, t.site).get("shifts")
        assert detail(alice, t.east)["case"]["evidence_count"] == 4
    assert gen.install(t.site, cfg, shift_policy(), synthetic=True)["installed"]
    assert not gen.install(t.site, cfg, shift_policy(), synthetic=True)["installed"]
    detail(alice, t.east, status=503)
    with pytest.raises(Rejected, match="already_installed"):
        gen.install(t.site, cfg, shift_policy(case_seconds=10), synthetic=True)
    with pytest.raises(Rejected, match="reconcile_required"):
        migration.cutback(t.site, cfg, jobs=t.sample.source.jobs)


def test_switch_faults_and_readonly_overlays(t, tmp_path):
    a, b = session(t, "alice"), session(t, "bob")
    archive(a, b, t.east, claim=True)
    base = totals(t)
    new = late_config(t.config, tmp_path / "b")
    frozen = migration._inputs(new, None)
    token = gen.preview(t.site, new, synthetic=True)["ticket"]
    for cut in (
        "copied_ssh",
        "copied_joint",
        "compared",
        "cases",
        "published",
        "pointer",
        "commit",
    ):

        def stop(at):
            if cut == at:
                raise InterruptedError()

        with pytest.raises(InterruptedError):
            gen.switch(t.site, new, token, synthetic=True, checkpoint=stop)
        assert totals(t) == base
        assert detail(a, t.east)["case"]["evidence_count"] == 4
        assert get(b, t.east)["status"] == "archived"
    result = gen.switch(t.site, new, token, synthetic=True)
    assert result["reopened"] == 1
    assert (
        totals(t)["amounts"] == base["amounts"]
        and migration._inputs(new, None) == frozen
    )
    with transaction(t.site, write=True) as db:
        view.pin(db, t.site, t.app.state, gen.READER)
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            db.execute("UPDATE observed.incidents SET title='mutated'")
        assert (
            db.execute("SELECT count(*) FROM main.incident_evidence").fetchone()[0] == 8
        )
        assert db.execute("SELECT count(*) FROM incident_evidence").fetchone()[0] == 9
    assert detail(a, t.east)["case"]["evidence_count"] == 5


def test_expired_preview_old_generation_and_legacy_conflict(t, tmp_path):
    a = session(t, "alice")
    new = late_config(t.config, tmp_path / "b")
    with pytest.raises(Rejected, match="migration_conflict"):
        migration.migrate(
            t.site,
            new,
            operator=t.config.operator_username,
            passphrase=t.sample.source.passphrase,
            members=t.people.values(),
            jobs=t.sample.source.jobs,
        )
    token = gen.preview(t.site, new, synthetic=True)["ticket"]
    action(a, t.west, "claim")
    with pytest.raises(Rejected, match="preview_expired"):
        gen.switch(t.site, new, token, synthetic=True)
    with pytest.raises(Rejected, match="preview_required"):
        gen.switch(t.site, new, None, synthetic=True)
    token = gen.preview(t.site, new, synthetic=True)["ticket"]
    gen.switch(t.site, new, token, synthetic=True)
    with pytest.raises(Rejected, match="history_conflict|old_generation"):
        gen.preview(t.site, t.config, synthetic=True)
    assert get(a, t.west)["owner"] == "alice" and get(a, t.east)["observations"] == 5


def test_irrelevant_heartbeat_does_not_reopen_but_expires_navigation(t, tmp_path):
    a, b = session(t, "alice"), session(t, "bob")
    archive(a, b, t.east, claim=True)
    first = send(a, "shifts/list", {"tab": "all", "limit": 1})
    new = late_config(t.config, tmp_path / "b", heartbeat=True)
    old = get(a, t.east)
    before = detail(a, t.east)["case"]
    preview = gen.preview(t.site, new, synthetic=True)
    assert not preview["differences"]
    assert gen.switch(t.site, new, preview["ticket"], synthetic=True)["changed"] == 0
    assert get(a, t.east) == old
    assert detail(a, t.east)["case"] == before
    send(a, "shifts/list", dict(tab="all", limit=1, cursor=first["next"]), status=409)


def test_new_case_can_be_reviewed_without_copying_upstream_triage(t, tmp_path):
    a = session(t, "alice")
    new = late_config(t.config, tmp_path / "b", heartbeat=True)
    with patch("app.telemetry.store._now", return_value=START):
        store = TelemetryStore(new.database_path)
        store.ingest(
            "east",
            "east.example.invalid",
            "second",
            [
                dict(
                    event_id=f"other-{i}",
                    timestamp=(START - timedelta(seconds=41 + i)).isoformat(),
                    message="Failed password for sample from 192.0.2.90 port 2222 ssh2",
                    identifier="sshd",
                )
                for i in range(4)
            ],
        )
        iid = next(
            i["incident_id"]
            for i in store.list_incidents(source_id="east")
            if i["src_ip"] == "192.0.2.90"
        )
        store.set_triage(
            [iid], "acknowledged", actor="pilot", note="not a team decision"
        )
    p = gen.preview(t.site, new, synthetic=True)
    assert p["added"] == 1 and not p["changed"]
    gen.switch(t.site, new, p["ticket"], synthetic=True)
    case = detail(a, iid)["case"]
    assert case["triage"] == "pending" and case["last_review"] == 0
    send(
        a,
        "/api/soc/review",
        dict(
            incident_id=iid,
            state="acknowledged",
            version=case["version"],
            note="human check",
        ),
        confirm=True,
    )
    assert detail(a, iid)["case"]["log"][0]["actor"] == "alice"
    assert get(a, iid)["recent"] == "reviewed"


def test_late_http_only_reopens_a_linked_case_and_requires_refresh(t, tmp_path):
    a, b = session(t, "alice"), session(t, "bob")
    action(a, t.east, "claim")
    ref = next(
        r
        for r in send(a, "shifts/references", dict(incident_id=t.east))["items"]
        if r["kind"] == "http"
    )
    action(a, t.east, "attach", reference=ref["reference"])
    archive(a, b, t.east)
    archive(b, a, t.west, claim=True)
    here = tmp_path / "late-http.sqlite3"
    migration._duplicate(Path(t.config.http_ingest.database_path), here, "http")
    later = t.config.model_copy(
        update=dict(
            http_ingest=t.config.http_ingest.model_copy(
                update=dict(database_path=str(here))
            )
        )
    )
    store = HttpStore(here)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return (START + timedelta(seconds=30)).astimezone(tz)

    with patch("app.telemetry.http_store.datetime", Clock):
        reply = store.ingest(
            HttpBatch(
                source_id="web",
                service_id="shop",
                batch_id="next",
                collected_at=START.isoformat(),
                records=[
                    dict(
                        event_id="web-late",
                        timestamp=(START - timedelta(seconds=129)).isoformat(),
                        client_ip="192.0.2.1",
                        method="GET",
                        path="/catalog/late",
                        status=404,
                    )
                ],
                caught_up=True,
            )
        )
    assert reply["accepted"] == 1
    for _ in range(8):
        if http_incidents.process(store, START.timestamp() + 90)["caught_up"]:
            break
    report = gen.preview(t.site, later, synthetic=True)
    assert report["reopened"] == report["changed"] == 1
    assert [d["field"] for d in report["differences"][0]["changes"]] == ["http"]
    gen.switch(t.site, later, report["ticket"], synthetic=True)
    assert get(a, t.west)["status"] == "archived"
    assert get(a, t.east)["stale"] == 1
    action(a, t.east, "submit", status=403)
    action(a, t.east, "withdraw", reference=ref["reference"])
    new = send(a, "shifts/references", dict(incident_id=t.east))["items"][0]
    assert new["kind"] == "http" and new["version"] != ref["version"]
    action(a, t.east, "attach", reference=new["reference"])
    archive(a, b, t.east)


def test_receipt_or_snapshot_tampering_rollback_and_peer_alone(t, tmp_path):
    a = session(t, "alice")
    assert send(a, "shifts/references", {"incident_id": t.west})["items"] == []
    new = late_config(t.config, tmp_path / "b")
    original = totals(t)
    with closing(sqlite3.connect(new.database_path)) as db:
        db.execute(
            "UPDATE event_receipts SET received_at='changed' WHERE source_id='west'"
        )
        db.commit()
    with pytest.raises(Rejected, match="history_conflict"):
        gen.preview(t.site, new, synthetic=True)
    other = late_config(t.config, tmp_path / "c")
    with closing(sqlite3.connect(other.database_path)) as db:
        db.execute(
            "UPDATE incident_evidence SET snapshot_json=json_set(snapshot_json,'$.message','different')"
        )
        db.commit()
    with pytest.raises(IntegrityError):
        gen.preview(t.site, other, synthetic=True)
    assert totals(t) == original and get(a, t.east)["observations"] == 4


def test_changed_generation_during_response_refuses_mixed_view(
    t, tmp_path, monkeypatch
):
    a = session(t, "alice")
    newer = late_config(t.config, tmp_path / "b")
    ticket = gen.preview(t.site, newer, synthetic=True)["ticket"]
    old = cases.detail

    def change(*args):
        result = old(*args)
        gen.switch(t.site, newer, ticket, synthetic=True)
        return result

    with monkeypatch.context() as m:
        m.setattr(cases, "detail", change)
        detail(a, t.east, status=409)
    assert detail(a, t.east)["case"]["evidence_count"] == 5


def test_a_case_with_many_lines_opens_in_a_generation(t, monkeypatch):
    """Its lines are those of another file, shown through a view without row numbers."""
    from app.investigation import large_cases

    a = session(t, "alice")
    small = detail(a, t.east)
    monkeypatch.setattr(large_cases, "MANY", 3)
    view = detail(a, t.east)
    assert view["lines"]["total"] == view["case"]["evidence_count"] == len(view["events"]) == 4
    assert view["events"] == small["events"] and view["case"]["source_ids"] == small["case"]["source_ids"]
    assert view["case"]["evidence_sha256"] is None and view["ai"]["history"] == "archived"
    export = dict(incident_id=t.east, version=view["case"]["version"])
    assert send(a, "cases/export", export, confirm=True, status=409)["code"] == "case_too_large"


def test_tampered_child_or_schema_refused(t):
    a = session(t, "alice")
    with transaction(t.site) as db:
        _, gen0 = view.active(db, t.site)
    file = view.directory(t.site, gen0) / "ssh.sqlite3"
    file.chmod(0o600)
    send(a, "shifts/list", status=503)
    with pytest.raises(IntegrityError):
        create_team_app(t.site, enabled=True, shifts=True)
    with transaction(t.site, write=True) as db:
        db.execute("PRAGMA user_version=1")
    with pytest.raises(IntegrityError):
        with transaction(t.site):
            pass


def test_cli_binds_generated_exercise_and_rejects_wrong_inputs(tmp_path):
    root = tmp_path / "ab"
    created = r2_snapshots.create(root)
    assert created["synthetic"]
    with pytest.raises(FileExistsError):
        r2_snapshots.create(root)
    diff = r2_snapshots.inspect(root)
    assert diff["changed"] == 1
    assert r2_snapshots.switch(root, diff["ticket"])["applied"]
    assert r2_snapshots.inspect(root)["added"] == 0
    marker = json.loads((root / "lab.json").read_text())
    marker["body"]["seed"] = "f" * 64
    (root / "lab.json").write_text(json.dumps(marker))
    with pytest.raises(IntegrityError):
        r2_snapshots.inspect(root)
