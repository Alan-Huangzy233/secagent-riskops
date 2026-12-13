"""Build one synthetic two-source review desk on a new private path."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import secrets
from types import SimpleNamespace
from unittest.mock import patch

from app.team import generations, migration
from app.team.api import create_team_app
from app.team.base import Site
from app.team.identity import Member
from app.team.shift_schema import Policy
from app.telemetry import source_totals
from app.telemetry.config import LiveConfig, SourceConfig, hash_operator_password
from app.telemetry.store import TelemetryStore
from scripts.r2_demo import Analyst
from scripts.r2_inputs import private_new
from scripts.team_fixture import START, ORIGIN


def _check(ok):
    if not ok:
        raise ValueError("invalid_synthetic_desk")


def _logs(n):
    """Two unrelated episodes for each synthetic subject within one reading shift."""
    samples = []
    for subject in range(n, 14, 2):
        for hour in (0, 3):
            at = (
                START
                - timedelta(hours=3, minutes=55)
                + timedelta(hours=hour, minutes=2 * subject)
            )
            for seq in range(4):
                samples.append(
                    dict(
                        event_id=f"shift-{subject}-{hour}-{seq}",
                        timestamp=(at + timedelta(seconds=seq)).isoformat(),
                        identifier="sshd",
                        message=f"Failed password for sample{subject} from 192.0.2.{21 + subject} port 2222 ssh2",
                    )
                )
    return sorted(samples, key=lambda row: row["timestamp"])


def _batch(config):
    totals = dict(accepted=0, replayed=0, commits=0)
    with (
        patch("app.telemetry.store._now", return_value=START),
        TelemetryStore(config.database_path, batch_writes=True) as store,
    ):
        for n, source in enumerate(config.sources):
            events = _logs(n)
            for first in range(0, len(events), 20):
                batch = events[first : first + 20]
                args = (source.id, source.hostname, "desk-" + str(first), batch)
                ack = store.ingest(*args)
                _check(ack["accepted"] == len(batch) and ack["durable"])
                totals["commits"] += 1
                totals["accepted"] += ack["accepted"]
                if first == 0:
                    retry = store.ingest(*args)
                    _check(retry["replayed_batch"] and retry["accepted"] == 0)
                    totals["replayed"] += retry["duplicates"]
    with TelemetryStore(config.database_path) as earlier:
        _check(source_totals.verify(earlier)["differing_groups"] == 0)
        # Set up the workflow transitions on east deliberately. Incident IDs
        # are random. Sorting both sources together changes the archived scope.
        candidates = []
        for node in ("east", "west"):
            group = earlier.list_incidents(source_id=node)
            _check(len(group) == 14)
            candidates.extend(sorted(row["incident_id"] for row in group))
    _check(len(candidates) == len(set(candidates)) == 28)
    return totals, candidates


def desk(path: Path, *, guided=True):
    root = private_new(path)
    proof = secrets.token_urlsafe(24)
    db = root / "synthetic.sqlite3"
    config = LiveConfig(
        database_path=str(db),
        operator_username="pilot",
        operator_password_pbkdf2=hash_operator_password(proof),
        notifications_enabled=False,
        sources=[
            SourceConfig(
                id=s,
                hostname=s + ".example.invalid",
                token_sha256=secrets.token_hex(32),
            )
            for s in ("east", "west")
        ],
    )
    totals, candidates = _batch(config)
    db.chmod(0o600)
    initial = migration._inputs(config, None)
    clock = SimpleNamespace(value=int(START.timestamp()) + 120)
    site = Site(
        root / "private", ORIGIN, secrets.token_bytes(32), clock=lambda: clock.value
    )
    enrolled = migration.keys(config)
    people = {
        name: Member(name, role, scope, secrets.token_urlsafe(24))
        for name, role, scope in (
            ("manager", "admin", enrolled),
            ("alice", "analyst", enrolled),
            ("bob", "analyst", enrolled),
            ("checker", "approver", enrolled),
            ("limited", "analyst", frozenset({"ssh/east"})),
            ("observer", "viewer", enrolled),
        )
    }
    migration.migrate(
        site, config, operator="pilot", passphrase=proof, members=people.values()
    )
    generations.install(
        site, config, Policy(case_seconds=2800, handoff_seconds=90), synthetic=True
    )
    app = create_team_app(
        site, enabled=True, shifts=True, guided_review=guided, review_planning=True
    )
    team = SimpleNamespace(
        tick=clock,
        site=site,
        app=app,
        people=people,
        config=config,
        initial=initial,
        totals=totals,
        ids=candidates,
    )
    clock.value += 60
    alice, bob = Analyst(team, "alice"), Analyst(team, "bob")
    try:
        first, second, third, fourth, fifth = candidates[:5]
        bob.act(first, "claim", "核对本班记录")
        bob.act(first, "offer", "请接班人核实来源", target="alice")
        alice.act(second, "claim", "核对合成样本")
        alice.act(second, "submit", "请另一人复核")
        bob.act(third, "claim", "正在核对")
        alice.act(fourth, "claim", "查看独立记录")
        alice.act(fourth, "submit", "提交核对结果")
        bob.act(fourth, "archive", "已独立核实")
        bob.act(fifth, "claim", "检查记录版本")
        bob.act(fifth, "submit", "等待独立确认")
    finally:
        for analyst in (alice, bob):
            analyst.post("logout", {})
            analyst.client.close()
    _check(migration._inputs(config, None) == initial)
    return team
