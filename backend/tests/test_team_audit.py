"""Integrity, external pinning, failure atomicity and redaction for the offline chain."""

from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from app.team import audit, plans
from app.team.base import IntegrityError, transaction
from team_support import (
    ROOT,
    detail,
    read,
    request,
    review,
    send,
    session,
    team as team,
    vote,
)


def test_signed_log_is_append_only_and_independent_anchor_rejects_tampering(
    team, tmp_path
):
    auditor = session(team, "auditor")
    body = send(auditor, "audit/export", confirm=True)
    pin = auditor.get(ROOT + "audit/anchor").json()
    original = body["events"]
    assert audit.verify(original, pin)
    for sql in (
        "DELETE FROM team_audit WHERE seq=1",
        "UPDATE team_audit SET body='{}'",
    ):
        with (
            pytest.raises(sqlite3.IntegrityError),
            transaction(team.site, write=True) as db,
        ):
            db.execute(sql)
    for mutation in (
        "role",
        "content",
        "order",
        "remove",
        "suffix",
        "extension",
        "foreign_field",
        "head",
    ):
        rows = deepcopy(original)
        anchor = dict(pin)
        if mutation == "role":
            rows[1]["payload"]["role"] = "approver"
        if mutation == "content":
            rows[0]["actor"] = "foreign"
        if mutation == "order":
            rows[1], rows[2] = rows[2], rows[1]
        if mutation == "remove":
            del rows[1]
        if mutation == "suffix":
            rows.pop()
        if mutation == "extension":
            rows.append(rows[-1])
        if mutation == "foreign_field":
            rows[-1]["payload"]["private_note"] = "do-not-print"
        if mutation == "head":
            anchor["head"] = "sha256:" + "f" * 64
        with pytest.raises(IntegrityError):
            audit.verify(rows, anchor)
    root = Path(__file__).resolve().parents[2]
    export = tmp_path / "events.json"
    saved = tmp_path / "head.json"
    args = [
        sys.executable,
        "scripts/verify_team_audit.py",
        str(export),
        "--anchor",
        str(saved),
    ]
    export.write_text(json.dumps(body))
    saved.write_text(json.dumps(pin))
    ok = subprocess.run(args, cwd=root, timeout=30, capture_output=True, text=True)
    assert ok.returncode == 0 and f"Verified {len(original)}" in ok.stdout
    export.write_text('{"events":"do-not-print","events":' + json.dumps(original) + "}")
    bad = subprocess.run(args, cwd=root, timeout=30, capture_output=True, text=True)
    assert bad.returncode == 1 and "do-not-print" not in bad.stdout + bad.stderr
    export.write_text(json.dumps({"events": original[:-1]}))
    removed = subprocess.run(args, cwd=root, timeout=30, capture_output=True, text=True)
    assert removed.returncode == 1


def fail_at(site, kind):
    assert kind in {
        "plan.approved",
        "plan.verified",
        "case.reviewed",
        "account.changed",
        "simulation.checked",
        "simulation.restored",
        "audit.exported",
        "session.started",
    }
    with transaction(site, write=True) as db:
        db.execute(f"""CREATE TRIGGER inject_failure BEFORE INSERT ON team_audit
            WHEN json_extract(new.body,'$.event_type')='{kind}'
            BEGIN SELECT RAISE(ABORT,'synthetic-private-disk-fault'); END""")


def test_review_fails_closed_if_audit_rejected(team):
    analyst = session(team, "analyst")
    before = detail(analyst, team.east)
    fail_at(team.site, "case.reviewed")
    assert review(analyst, team.east, status=503) == {"code": "unavailable"}
    assert detail(analyst, team.east)["case"] == before["case"]
    with transaction(team.site) as db:
        assert db.execute("SELECT count(*) FROM team_reviews").fetchone()[0] == 0


def test_audit_failure_recovers_no_login_or_disablement_and_export_leak(team):
    manager = session(team, "manager")
    auditor = session(team, "auditor")
    analyst = session(team, "analyst")
    fail_at(team.site, "account.changed")
    entry = next(
        i for i in manager.get(ROOT + "accounts").json() if i["name"] == "analyst"
    )
    assert send(
        manager, "accounts", {**entry, "enabled": False}, confirm=True, status=503
    ) == {"code": "unavailable"}
    assert analyst.get(ROOT + "me").status_code == 200
    # Replace fault trigger in this test DB, preserving the previous failed transaction.
    with transaction(team.site, write=True) as db:
        db.execute("DROP TRIGGER inject_failure")
    fail_at(team.site, "audit.exported")
    assert send(auditor, "audit/export", confirm=True, status=503) == {
        "code": "unavailable"
    }
    with transaction(team.site, write=True) as db:
        db.execute("DROP TRIGGER inject_failure")
    fail_at(team.site, "session.started")
    analyst.headers["X-RiskOps-CSRF"] = "login"
    send(analyst, "login", {"name": "analyst"}, status=503, confirm=True)
    assert analyst.get(ROOT + "me").status_code == 200


@pytest.mark.parametrize(
    "kind",
    ["plan.approved", "simulation.checked", "simulation.restored", "plan.verified"],
)
def test_failure_including_after_simulated_mutation_rolls_back_every_write(
    team, kind, monkeypatch
):
    a = session(team, "analyst")
    b = session(team, "checker")
    review(a, team.east)
    item = request(a, team.east)
    if kind != "plan.approved":
        item = vote(b, item)
    if kind == "simulation.restored":
        monkeypatch.setattr(plans, "_observed", lambda *_: False)
    fail_at(team.site, kind)
    with transaction(team.site) as db:
        anchor = audit.anchor(db, team.site)
        count = db.execute("SELECT count(*) FROM team_work").fetchone()[0]
    result = (
        vote(b, item, status=503)
        if kind == "plan.approved"
        else vote(a, item, "simulate", status=503)
    )
    assert result == {"code": "unavailable"}
    assert read(a, item) == item
    with transaction(team.site) as db:
        assert audit.anchor(db, team.site) == anchor
        assert db.execute("SELECT count(*) FROM team_work").fetchone()[0] == count
        assert not db.execute("SELECT 1 FROM team_simulation").fetchone()


@pytest.mark.parametrize(
    "target",
    ["plan", "decision", "review", "log", "authority", "head", "chain", "workflow"],
)
def test_corrupt_or_missing_authorization_blocks_simulation(team, target):
    a = session(team, "analyst")
    b = session(team, "checker")
    review(a, team.east)
    item = vote(b, request(a, team.east))
    sql = {
        "plan": "UPDATE team_plans SET body=json_set(body,'$.proposal.parameters.label','priority')",
        "decision": "DELETE FROM team_work WHERE collection='approvals'",
        "review": "UPDATE team_reviews SET mac='invalid'",
        "log": "UPDATE incident_triage_log SET note='changed'",
        "authority": "UPDATE team_people SET mac='invalid' WHERE name='checker'",
        "head": "DELETE FROM team_head",
        "chain": "DELETE FROM team_audit WHERE seq=3",
        "workflow": "DELETE FROM team_work WHERE collection='flows'",
    }[target]
    with transaction(team.site, write=True) as db:
        if target == "chain":
            db.execute("DROP TRIGGER team_no_delete")
        db.execute(sql)
    assert vote(a, item, "simulate", status=503) == {"code": "unavailable"}
    with transaction(team.site) as db:
        assert db.execute("SELECT count(*) FROM team_simulation").fetchone()[0] == 0
        assert db.execute("SELECT state FROM team_plans").fetchone()[0] == "approved"
