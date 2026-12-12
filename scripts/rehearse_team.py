"""Rehearse the complete team lifecycle with synthetic data, no listener or provider."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.investigation.access import Rejected
from app.team import audit, migration, plans
from app.team.api import create_team_app
from app.team.base import fingerprint, transaction
from app.telemetry.config import LiveConfig
from team_fixture import fixture, pilot


def check(value):
    if not value:
        raise RuntimeError("offline rehearsal invariant failed")


def legacy_sample(root, backend):
    """Load only a maintainer-selected trusted *code* snapshot in the child.

    The synthetic credentials travel through an in-memory pipe. No service,
    configuration or database path is accepted from the old installation.
    """
    backend = backend.resolve(strict=True)
    child = """
import json,sys
from pathlib import Path
sys.path[:0]=sys.argv[1:3]
import app
if Path(app.__file__).resolve()!=Path(sys.argv[1])/'app'/'__init__.py':
    raise RuntimeError('unexpected import')
from team_fixture import pilot
obj=pilot(Path.cwd())
print(json.dumps(dict(config=obj.config.model_dump(mode='json'),passphrase=obj.passphrase,ids=obj.ids,job=obj.job)))
"""
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            child,
            str(backend),
            str(Path(__file__).resolve().parent),
        ],
        cwd=root,
        env={"HOME": str(root), "TMPDIR": str(root), "LANG": "C.UTF-8"},
        timeout=60,
        capture_output=True,
    )
    check(result.returncode == 0)
    data = json.loads(result.stdout)
    config = LiveConfig.model_validate(data["config"])
    check(
        Path(config.database_path) == root / "telemetry.sqlite3"
        and not config.network_ingest
        and not config.http_ingest
        and not config.joint_cases
    )
    return SimpleNamespace(**{**data, "config": config}, jobs=root / "jobs.sqlite3")


class Operator:
    def __init__(self, app, sample, name):
        self.c = TestClient(
            app,
            base_url=sample.site.origin,
            headers={
                "Origin": sample.site.origin,
                "X-RiskOps-CSRF": "login",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.passphrase = sample.people[name].passphrase
        self.c.headers["X-RiskOps-CSRF"] = self.send(
            "login", dict(name=name), confirm=True
        )["csrf"]

    def send(self, resource, data, *, confirm=False, code=200):
        path = resource if resource.startswith("/") else "/api/team/" + resource
        values = {**data, "passphrase": self.passphrase} if confirm else data
        response = self.c.post(path, json=values)
        if response.status_code != code:
            raise RuntimeError(f"unexpected {response.status_code} on {resource}")
        return response.json()

    def current(self, iid):
        return self.send("/api/soc/case", dict(incident_id=iid))["case"]["version"]

    def review(self, iid, state):
        return self.send(
            "/api/soc/review",
            dict(
                incident_id=iid,
                version=self.current(iid),
                state=state,
                note="synthetic private confirmation",
            ),
            confirm=True,
        )

    def apply(self, iid, label="watch"):
        args = dict(
            incident_id=iid,
            version=self.current(iid),
            label=label,
            reason="verify_coverage",
            ttl=120,
        )
        preview = self.send("plans/preview", args)
        body = {
            **args,
            "ticket": preview["ticket"],
            "issued": preview["issued"],
            "idem": secrets.token_hex(16),
        }
        doc = self.send("plans/submit", body, confirm=True)
        check(doc["plan_hash"] == preview["plan_hash"] and doc["state"] == "pending")
        return doc, body

    def act(self, doc, action, code=200):
        reason = dict(
            approve="checked",
            reject="insufficient",
            revoke="withdrawn",
            simulate="manual_test",
        )[action]
        body = dict(
            id=doc["id"],
            version=doc["version"],
            plan_hash=doc["plan_hash"],
            action=action,
            reason=reason,
            idem=secrets.token_hex(16),
        )
        return self.send("plans/decide", body, confirm=True, code=code)


def run(root, legacy):
    old = legacy_sample(root, legacy) if legacy else pilot(root)
    old_files = [Path(old.config.database_path), old.jobs]
    before = list(map(fingerprint, old_files))
    t = fixture(root, source=old)

    def interrupt(step):
        if step == "accounts":
            raise InterruptedError

    try:
        t.install(checkpoint=interrupt)
    except InterruptedError:
        check(not t.site.directory.exists())
    else:
        raise RuntimeError("expected interruption")
    installed = t.install()
    check(t.install() == {**installed, "created": False})
    # Independent pristine branch for the permitted cutback.
    clean = replace(t.site, directory=root / "clean", key=secrets.token_bytes(32))
    migration.migrate(
        clean,
        old.config,
        operator="pilot",
        passphrase=old.passphrase,
        members=t.people.values(),
        jobs=old.jobs,
    )
    check(migration.cutback(clean, old.config, jobs=old.jobs)["status"] == "sealed")
    app = create_team_app(t.site, enabled=True)
    a, b = Operator(app, t, "analyst"), Operator(app, t, "checker")
    initial = a.send("/api/soc/case", dict(incident_id=t.east))
    check(initial["ai"]["jobs"][0]["id"] == old.job and initial["events"])
    a.send("/api/soc/case", dict(incident_id=t.west), code=404)
    a.review(t.east, "acknowledged")
    expired, _ = a.apply(t.east)
    t.tick.value += 120
    check(b.act(expired, "approve", 409)["code"] == "expired")
    cancelled, _ = a.apply(t.east)
    check(a.act(cancelled, "revoke")["state"] == "revoked")
    refused, _ = a.apply(t.east)
    check(b.act(refused, "reject")["state"] == "rejected")
    stale, _ = a.apply(t.east)
    outdated = b.act(stale, "approve")
    a.review(t.east, "pending")
    check(a.act(outdated, "simulate", 409)["code"] == "invalidated")
    a.review(t.east, "acknowledged")
    pending, body = a.apply(t.east)
    check(a.act(pending, "approve", 403)["code"] == "self_approval")
    restart = create_team_app(t.site, enabled=True)
    a = Operator(restart, t, "analyst")
    check(a.send("plans/submit", body, confirm=True) == {**pending, "replayed": True})
    approved = b.act(pending, "approve")
    with transaction(t.site) as db:
        check(plans._label(db, t.site, t.east) is None)
    success = a.act(approved, "simulate")
    check(success["state"] == "verified" and success["verified"])
    a.act(approved, "simulate", 409)
    pending, _ = a.apply(t.east, "priority")
    approved = b.act(pending, "approve")
    with patch.object(plans, "_observed", return_value=False):
        failed = a.act(approved, "simulate")
    check(failed["state"] == "rolled_back" and failed["rolled_back"])
    with transaction(t.site) as db:
        check(plans._label(db, t.site, t.east) == "watch")
    try:
        migration.cutback(t.site, old.config, jobs=old.jobs)
    except Rejected as error:
        check(error.code == "reconcile_required")
    else:
        raise RuntimeError("unsafe cutback")
    auditor = Operator(restart, t, "auditor")
    trace = auditor.send("audit/trace", dict(id=failed["id"]))
    check(any(e["event_type"] == "simulation.restored" for e in trace["events"]))
    exported = auditor.send("audit/export", {}, confirm=True)
    pin = auditor.c.get("/api/team/audit/anchor").json()
    audit.verify(exported["events"], pin)
    check(before == list(map(fingerprint, old_files)))
    check(
        not any(
            x in json.dumps(exported)
            for x in (
                old.passphrase,
                a.passphrase,
                b.passphrase,
                old.job,
                "192.0.2.",
                "synthetic private",
                "legacy-private",
            )
        )
    )
    current = migration.inspect(t.site)
    check(current["amounts"] == installed["amounts"] and current["changed"])
    check(
        current["amounts"]["reserved_micro"] == 20
        and current["amounts"]["charged_micro"] == 12
    )
    counts = {
        kind: sum(e["event_type"] == kind for e in exported["events"])
        for kind in (
            "plan.pending",
            "plan.approved",
            "plan.rejected",
            "plan.revoked",
            "plan.expired",
            "plan.invalidated",
            "simulation.started",
            "plan.verified",
            "plan.rolled_back",
            "simulation.restored",
        )
    }
    check(all(counts.values()) and counts["simulation.started"] == 2)
    return (
        dict(
            offline=True,
            trusted_legacy_backend=bool(legacy),
            caller_supplied_data=False,
            migration_version=installed["version"],
            accounts=installed["users"],
            counts=installed["counts"],
            pilot_unchanged=True,
            interruption_recovered=True,
            idempotent_upgrade=True,
            clean_cutback="sealed",
            cutback_after_review="refused",
            ledger_simulated=installed["amounts"],
            states=counts,
            success="verified",
            failure="restored",
            repeated_execution="refused",
            self_approval="refused",
            foreign_scope="refused",
            different_session_replay="same_record",
            chain_verified=True,
            audit_count=pin["count"],
            real_calls=0,
            external_actions=0,
        ),
        exported,
        pin,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pilot-backend",
        type=Path,
        help="Optional trusted legacy code tree's backend directory. Never supply a deployment path.",
    )
    parser.add_argument(
        "--evidence",
        type=Path,
        help="New directory for the synthetic audit, anchor and summary",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="collaboration-sample-") as scratch:
        summary, events, pin = run(Path(scratch).resolve(), args.pilot_backend)
    if args.evidence:
        folder = args.evidence
        folder.mkdir(mode=0o700)
        for name, value in (
            ("audit.json", events),
            ("anchor.json", pin),
            ("report.json", summary),
        ):
            with os.fdopen(
                os.open(folder / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
            ) as stream:
                json.dump(value, stream, ensure_ascii=False, indent=2, sort_keys=True)
                stream.write("\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
