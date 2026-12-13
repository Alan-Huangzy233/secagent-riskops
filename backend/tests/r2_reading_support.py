"""Independent teams reading exactly the same immutable, versioned synthetic episodes."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import secrets
from types import SimpleNamespace
from unittest.mock import patch

from app.team import generations, migration, shift_state
from app.team.api import create_team_app
from app.team.base import Site, transaction
from app.team.identity import Member, Login
from app.team.shift_schema import Action, Policy
from app.telemetry.store import TelemetryStore
from app.telemetry.config import LiveConfig, SourceConfig, hash_operator_password
from scripts.team_fixture import ORIGIN, START


def stream(root, series):
    pilot = secrets.token_urlsafe(24)
    cfg = LiveConfig(
        database_path=str(root / "input.sqlite3"),
        operator_username="pilot",
        operator_password_pbkdf2=hash_operator_password(pilot),
        notifications_enabled=False,
        sources=[
            SourceConfig(
                id=s,
                hostname=f"{s}.example.invalid",
                token_sha256=secrets.token_hex(32),
            )
            for s in ("east", "west")
        ],
    )
    source = TelemetryStore(cfg.database_path)
    truth = {}
    late = []
    for node_id, node in enumerate(cfg.sources):
        rows = []
        for subject in range(5):
            if subject % 2 != node_id:
                continue
            account = f"reader{series}{subject}"
            peer = f"192.0.2.{series * 16 + subject + 1}"
            for slot in range(2):
                at = (
                    START
                    - timedelta(hours=3, minutes=45)
                    + timedelta(hours=3 * slot, minutes=subject * 3)
                )
                positive = (slot + subject) % 2 == 0
                is_late = slot == 1 and subject < 2

                def entry(i, positive=False):
                    verb = "Accepted publickey" if positive else "Failed password"
                    return dict(
                        event_id=f"s{series}-{subject}-{slot}-{i}",
                        identifier="sshd",
                        timestamp=(at + timedelta(seconds=i)).isoformat(),
                        message=f"{verb} for {account} from {peer} port {4000 + i} ssh2",
                    )

                group = [entry(i) for i in range(4)]
                if positive:
                    group.append(entry(5, True))
                ids = [r["event_id"] for r in group]
                if is_late:
                    delayed = entry(4)
                    late.append((node, delayed))
                    ids.append(delayed["event_id"])
                truth[ids[0]] = dict(
                    subject=subject,
                    series=series,
                    positive=positive,
                    recheck=is_late,
                    refs=sorted(ids),
                    node=node.id,
                )
                rows.extend(group)
        with patch("app.telemetry.store._now", return_value=START):
            source.ingest(
                node.id,
                node.hostname,
                "paired",
                sorted(rows, key=lambda r: r["timestamp"]),
            )
    first = Path(cfg.database_path)
    first.chmod(0o600)
    second = root / "late.sqlite3"
    migration._duplicate(first, second, "ssh")
    later = cfg.model_copy(update={"database_path": str(second)})
    next_source = TelemetryStore(second)
    with patch("app.telemetry.store._now", return_value=START + timedelta(minutes=1)):
        for node, event in late:
            next_source.ingest(node.id, node.hostname, "late", [event])
    second.chmod(0o600)
    by_id = {}
    with next_source._connection() as db:
        for (iid,) in db.execute(
            "SELECT incident_id FROM incidents WHERE merged_into IS NULL"
        ):
            ids = sorted(
                r[0]
                for r in db.execute(
                    "SELECT event_id FROM incident_evidence WHERE incident_id=?", (iid,)
                )
            )
            expected = truth[ids[0]]
            assert expected["refs"] == ids
            by_id[iid] = expected
    assert len(by_id) == len(truth) == 10
    return SimpleNamespace(
        config=cfg,
        late=later,
        pilot=pilot,
        expected=by_id,
        baseline=migration._inputs(cfg, None),
        updated=migration._inputs(later, None),
    )


def prepare(root, data, *, guided, workflow=True):
    tick = SimpleNamespace(value=int(START.timestamp()) + 120)
    site = Site(root, ORIGIN, secrets.token_bytes(32), clock=lambda: tick.value)
    enrolled = migration.keys(data.config)
    people = {
        n: Member(n, r, scope, secrets.token_urlsafe(24))
        for n, r, scope in (
            ("manager", "admin", enrolled),
            ("alice", "analyst", enrolled),
            ("bob", "analyst", enrolled),
            ("observer", "viewer", frozenset({"ssh/east"})),
            ("limited", "analyst", frozenset({"ssh/west"})),
        )
    }
    migration.migrate(
        site,
        data.config,
        operator=data.config.operator_username,
        passphrase=data.pilot,
        members=people.values(),
    )
    generations.install(site, data.config, Policy(case_seconds=7200), synthetic=True)
    app = create_team_app(site, enabled=True, shifts=True, guided_review=guided)
    team = SimpleNamespace(
        tick=tick, site=site, app=app, people=people, expected=data.expected
    )
    if workflow:
        _submit(team, data)
    return team


def _submit(team, data):
    service = team.app.state.team
    people = team.people

    def writer(name):
        proof = people[name].passphrase
        cookie, csrf = service.auth.login(Login(name=name, passphrase=proof))

        def command(iid, action, version):
            current = service.auth.lookup(cookie, csrf=csrf)
            cmd = Action(
                incident_id=iid,
                version=version,
                request_id=secrets.token_hex(16),
                action=action,
                reason="已核对现有合成证据",
                passphrase=proof,
            )
            result = service.post(team.app.state, current, "shifts/action", cmd)
            assert result["version"] == version + 1 and not result["replay"]

        return command

    analyst, other = writer("alice"), writer("bob")
    for iid, record in data.expected.items():
        analyst(iid, "claim", 1)
        analyst(iid, "submit", 2)
        if record["recheck"]:
            other(iid, "archive", 3)
    team.tick.value += 60
    plan = generations.preview(team.site, data.late, synthetic=True)
    assert plan["changed"] == plan["reopened"] == 2
    generations.switch(team.site, data.late, plan["ticket"], synthetic=True)
    for iid, record in data.expected.items():
        if record["recheck"]:
            analyst(iid, "submit", 5)
    with transaction(team.site) as db:
        for doc in shift_state.rows(db, team.site):
            expected = data.expected[doc["id"]]
            assert doc["submission"]["by"] == "alice" and doc["owner"] == "alice"
            assert doc["recheck"] is expected["recheck"]
            assert len(expected["refs"]) == doc["facts"]["count"]
            assert doc["version"] == (6 if expected["recheck"] else 3)
    assert data.baseline == migration._inputs(data.config, None)
    assert data.updated == migration._inputs(data.late, None)
