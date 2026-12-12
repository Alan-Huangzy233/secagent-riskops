"""Synthetic, throw-away fixtures shared by the offline collaboration drills."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
from types import SimpleNamespace
from unittest.mock import patch

from app.telemetry import ai_policy
from app.telemetry.ai_triage import Service, Settings
from app.telemetry.config import LiveConfig, SourceConfig, hash_operator_password
from app.telemetry.store import TelemetryStore

ORIGIN = "https://console.example.invalid"
START = datetime(2026, 10, 15, 12, 0, 0, tzinfo=timezone.utc)


def pilot(root: Path):
    """Uses only the pre-collaboration API, with no background workers."""
    pilot_passphrase = secrets.token_urlsafe(24)
    config = LiveConfig(
        database_path=str(root / "telemetry.sqlite3"),
        notifications_enabled=False,
        operator_username="pilot",
        operator_password_pbkdf2=hash_operator_password(pilot_passphrase),
        sources=[
            SourceConfig(
                id=name,
                hostname=name + ".example.invalid",
                token_sha256=secrets.token_hex(32),
            )
            for name in ("east", "west")
        ],
    )
    ids = {}
    store = TelemetryStore(config.database_path)
    with patch("app.telemetry.store._now", return_value=START):
        for number, source in enumerate(config.sources, 1):
            store.ingest(
                source.id,
                source.hostname,
                "sample",
                [
                    dict(
                        event_id=f"log-{source.id}-{i}",
                        timestamp=(START - timedelta(seconds=130 - i)).isoformat(),
                        message=f"Failed password for sample from 192.0.2.{number} port 2222 ssh2",
                        identifier="sshd",
                    )
                    for i in range(4)
                ],
                reports=[{"code": "coverage_start", "message": "Synthetic"}],
            )
            ids[source.id] = store.list_incidents(source_id=source.id)[0]["incident_id"]
        store.set_triage(
            [ids["west"]],
            "acknowledged",
            actor="pilot",
            note="legacy-private-annotation",
        )
    jobs = root / "jobs.sqlite3"
    svc = Service(store, Settings(database_path=jobs), clock=START.timestamp)
    item = svc.preview(ids["east"])
    task = svc.enqueue(ids["east"], item["preview_key"], "pilot")
    if (
        not svc.run_once()
        or svc.jobs.get(task["id"])["state"] != "review"
        or not svc.jobs.get(task["id"])["result"]
    ):
        raise RuntimeError("offline sample missing")
    svc.jobs.feedback(task["id"], "needs_more", "legacy-private-reason", "pilot")
    svc.jobs.set_budget(1_000_000, 500_000)
    snapshot = store.ai_snapshot(ids["east"], 40)
    key = ai_policy.approval_key(svc, snapshot)
    with svc.jobs.connection(write=True) as db:
        # Historical authorization is archived, never considered a team decision.
        db.execute(
            "INSERT INTO ai_meta VALUES(?,?)", (key, str(int(START.timestamp()) + 3600))
        )
        svc.jobs._audit(
            db, ids["east"], "authorized_activity", actor="pilot", evidence_version=key
        )
        db.executemany(
            "INSERT INTO ai_calls VALUES(?,?,?,?,?,NULL,NULL)",
            [
                ("recorded-a", "2026-10-15", 15, 12, "settled"),
                ("recorded-b", "2026-10-15", 20, None, "uncertain"),
            ],
        )
    for path in (config.database_path, jobs):
        os.chmod(path, 0o600)
    return SimpleNamespace(
        config=config, passphrase=pilot_passphrase, ids=ids, job=task["id"], jobs=jobs
    )


def fixture(root, *, source=None):
    from app.team.base import Site
    from app.team.identity import Member
    from app.team.migration import keys, migrate

    old = source or pilot(root)
    tick = SimpleNamespace(value=int(START.timestamp()) + 300)
    site = Site(
        root / "workspace", ORIGIN, secrets.token_bytes(32), clock=lambda: tick.value
    )
    enrolled = keys(old.config)
    people = {}
    for name, role, scope in (
        ("observer", "viewer", {"ssh/east"}),
        ("analyst", "analyst", {"ssh/east"}),
        ("other", "analyst", {"ssh/west"}),
        ("checker", "approver", {"ssh/east"}),
        ("second", "approver", {"ssh/east"}),
        ("manager", "admin", enrolled),
        ("auditor", "auditor", enrolled),
        ("limited", "auditor", {"ssh/west"}),
    ):
        people[name] = Member(name, role, frozenset(scope), secrets.token_urlsafe(24))

    def install(**overrides):
        options = dict(
            operator="pilot",
            passphrase=old.passphrase,
            members=people.values(),
            jobs=old.jobs,
        )
        return migrate(site, old.config, **{**options, **overrides})

    return SimpleNamespace(
        old=old,
        tick=tick,
        site=site,
        people=people,
        install=install,
        enrolled=enrolled,
        east=old.ids["east"],
        west=old.ids["west"],
    )
