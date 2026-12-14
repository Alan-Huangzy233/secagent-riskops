"""Synthetic records through real source, analysis and saved observation stores."""

from dataclasses import asdict
import json
from pathlib import Path
import secrets
from types import SimpleNamespace
from unittest.mock import patch

from app.telemetry import network_incidents
from app.telemetry.config import LiveConfig
from app.telemetry.joint_case_contract import AnchorRequest, CaseScope, validate_read
from app.telemetry.joint_case_query import open_query
from app.telemetry.joint_case_store import JointCaseStore
from app.telemetry.joint_evidence import AssetMapping, NetworkBinding
from app.telemetry.joint_reader import read_joint_evidence
from app.telemetry.network_parse import SourceProfile
from app.telemetry.network_protocol import journal_entry
from app.telemetry.network_store import NetworkStore
from app.telemetry.store import TelemetryStore

if __package__:
    from .team_fixture import START, pilot
else:
    from team_fixture import START, pilot

PEER = "192.0.2.1"
NOW_US = int(START.timestamp() * 1_000_000)
PROFILE = SourceProfile(
    source_id="north",
    ruleset_sha256="b" * 64,
    log_labels=("[UFW BLOCK]",),
    rejection_labels=("[UFW BLOCK]",),
    local_input_labels=("[UFW BLOCK]",),
    local_input_interfaces=("eth0",),
    logging_limit="rate_limited",
    retention="bounded",
)


def _observations(store, destinations):
    # Authored kernel-like observations. No records are read from the host.
    cursor = None
    for n, destination in enumerate(destinations):
        entries = []
        for i in range(10):
            offset = i * 1_000_000 + n
            record = {
                "_TRANSPORT": "kernel",
                "_BOOT_ID": "1" * 32,
                "__CURSOR": f"synthetic-{n}-{i}",
                "__REALTIME_TIMESTAMP": str(NOW_US - 135_000_000 + offset),
                "__MONOTONIC_TIMESTAMP": str(400_000_000 + offset),
                "MESSAGE": (
                    f"[UFW BLOCK] IN=eth0 OUT= SRC={PEER} DST={destination} "
                    f"LEN=60 PROTO=TCP SPT=45200 DPT={9000 + i} WINDOW=1024 RES=0x00 SYN URGP=0"
                ),
            }
            entries.append(journal_entry(record, PROFILE))
        reply = store.ingest(
            dict(
                version=1,
                source_id=PROFILE.source_id,
                profile_revision=PROFILE.revision,
                batch_id=f"synthetic-{n}",
                collected_at_us=NOW_US - 10_000_000,
                cursor_before=cursor,
                cursor_after=entries[-1]["event"]["journal_cursor"],
                entries=entries,
                reports=[],
                caught_up=True,
            ),
            PROFILE,
            now_us=NOW_US,
        )
        cursor = reply["cursor_after"]
        if reply["accepted"] != 10:
            raise RuntimeError("network_fixture")
    for _ in range(50):
        if network_incidents.process(store, NOW_US / 1_000_000)["caught_up"]:
            break
    rows = store.incidents()["items"]
    if len(rows) != len(destinations):
        raise RuntimeError("network_analysis_fixture")
    return rows


def joint_source(root: Path, *, count=7, linked=(7,)):
    """Only the given ranks (newest first) have a saved SSH incident reference.

    Other observations share the peer and time range but were captured before
    the SSH batch was received. Both reads use the real, retained evidence.
    """
    if not 1 <= count <= 32 or any(not 1 <= rank <= count for rank in linked):
        raise ValueError("fixture_rank")
    if not root.is_dir() or any(root.iterdir()):
        raise ValueError("empty_synthetic_directory_required")
    ssh_path = root / "telemetry.sqlite3"
    TelemetryStore(ssh_path)
    destinations = tuple(f"198.51.100.{i + 1}" for i in range(count))
    mapping = AssetMapping(
        "east-service",
        ("east",),
        (NetworkBinding(PROFILE.source_id, destinations, (PROFILE.revision,)),),
    )
    with patch("app.telemetry.network_store._now_us", return_value=NOW_US):
        net = NetworkStore(root / "network.sqlite3")
        rows = _observations(net, destinations)
    Path(net.path).chmod(0o600)
    with net.connection() as db:
        scope = CaseScope((mapping,), network_incidents.meta(db, "producer_id"))
    derived = JointCaseStore.create(root / "saved" / "joint.sqlite3", scope)
    requests = tuple(AnchorRequest(r["incident_id"], r["revision"]) for r in rows)
    derived.register(requests)

    def read(req):
        data = read_joint_evidence(
            net.path, ssh_path, scope.mappings, req.incident_id, req.revision
        )
        return validate_read(scope, req, data)

    saved = {req.incident_id: read(req) for req in requests}
    source = pilot(root)
    for rank in linked:
        request = requests[-rank]
        saved[request.incident_id] = read(request)
    derived.begin_cycle()
    while item := derived.next_item():
        if derived.publish(item, saved[item.incident_id]) != "published":
            raise RuntimeError("saved_fixture")
    page = open_query(derived.path, scope, derived.limits).list_cases(limit=50)
    order = [r["case_id"] for r in page["items"]]
    if order != [saved[r.incident_id].case_id for r in reversed(requests)]:
        raise RuntimeError("joint_order")
    source.config = LiveConfig.model_validate(
        dict(
            source.config.model_dump(),
            network_ingest=dict(
                database_path=str(net.path),
                sources=[
                    dict(
                        id=PROFILE.source_id,
                        hostname="edge.example.invalid",
                        profiles=[asdict(PROFILE)],
                        token_sha256=secrets.token_hex(32),
                    )
                ],
            ),
            joint_cases=dict(
                database_path=str(derived.path), scope=json.loads(scope.to_json())
            ),
        )
    )
    return SimpleNamespace(
        source=source,
        network=net,
        joint=derived,
        order=order,
        ranks=linked,
        east=source.ids["east"],
        west=source.ids["west"],
    )


def team_source(root, *, sample=None, extended=False):
    """Unchanged one-time migration with individually generated throwaway users."""
    from app.team.base import Site
    from app.team.identity import Member
    from app.team.migration import keys, migrate

    sample = sample or joint_source(root)
    old = sample.source
    tick = SimpleNamespace(value=int(START.timestamp()) + 300)
    site = Site(
        root / "workspace",
        "https://console.example.invalid",
        secrets.token_bytes(32),
        clock=lambda: tick.value,
    )
    enrolled = keys(old.config)
    users = [
        ("manager", "admin", enrolled),
        ("alice", "analyst", enrolled),
        ("bob", "analyst", enrolled),
        ("observer", "viewer", frozenset({"ssh/east"})),
    ]
    if extended:
        users.extend(
            [
                ("checker", "approver", enrolled),
                ("second", "approver", enrolled),
                ("auditor", "auditor", enrolled),
            ]
        )
    people = {
        name: Member(name, role, scope, secrets.token_urlsafe(24))
        for name, role, scope in users
    }
    migrate(
        site,
        old.config,
        operator=old.config.operator_username,
        passphrase=old.passphrase,
        members=people.values(),
        jobs=old.jobs,
    )
    return SimpleNamespace(
        sample=sample,
        site=site,
        tick=tick,
        people=people,
        enrolled=enrolled,
        east=sample.east,
        west=sample.west,
    )


def http_sample(root, *, sample=None):
    """A registered web stream sharing a peer and a time window with SSH east."""
    from datetime import datetime, timedelta
    from app.telemetry import http_incidents
    from app.telemetry.http_store import HttpBatch, HttpStore

    sample = sample or joint_source(root)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return START.astimezone(tz)

    path = root / "http.sqlite3"
    if path.exists():
        raise ValueError("new_http_fixture_required")
    store = HttpStore(path)
    with patch("app.telemetry.http_store.datetime", Clock):
        batch = HttpBatch(
            source_id="web",
            service_id="shop",
            batch_id="web-first",
            collected_at=(START - timedelta(seconds=22)).isoformat(),
            records=[
                dict(
                    event_id=f"web-{i:03d}",
                    timestamp=(START - timedelta(seconds=140 - i)).isoformat(),
                    client_ip=PEER,
                    method="GET",
                    path=f"/catalog/{i}",
                    status=404,
                )
                for i in range(24)
            ],
            caught_up=True,
        )
        reply = store.ingest(batch)
        if (
            not reply["durable"]
            or reply["accepted"] != 24
            or store.ingest(batch) != reply
        ):
            raise RuntimeError("http_fixture")
    for _ in range(10):
        if http_incidents.process(store, START.timestamp() + 15)["caught_up"]:
            break
    (case,) = store.incidents()["items"]
    path.chmod(0o600)
    sample.source.config = LiveConfig.model_validate(
        dict(
            sample.source.config.model_dump(),
            http_ingest=dict(
                database_path=str(path),
                sources=[
                    dict(
                        id="web",
                        hostname="shop.example.invalid",
                        services=["shop"],
                        token_sha256=secrets.token_hex(32),
                    )
                ],
            ),
        )
    )
    sample.http = store
    sample.http_id = case["incident_id"]
    return sample


def shift_policy(*, case_seconds=300, handoff_seconds=90):
    from app.team.shift_schema import Policy, ServiceMap

    return Policy(
        case_seconds=case_seconds,
        handoff_seconds=handoff_seconds,
        services=[
            ServiceMap(asset_id="east-service", source_id="web", service_id="shop")
        ],
    )


def shift_team(root, *, policy=None):
    from app.team.api import create_team_app
    from app.team.generations import install

    t = team_source(root, sample=http_sample(root), extended=True)
    t.config = t.sample.source.config
    t.policy = policy or shift_policy()
    t.generation = install(t.site, t.config, t.policy, synthetic=True)["generation"]
    t.app = create_team_app(t.site, enabled=True, http_timeline=True, shifts=True)
    return t


def late_config(source, dest, *, serial=1, heartbeat=False, source_id="east"):
    """A synthetic producer writes into a fresh branch. Neither input is edited."""
    from datetime import timedelta
    from app.team.migration import _duplicate

    dest.mkdir(mode=0o700)
    path = dest / "telemetry.sqlite3"
    _duplicate(Path(source.database_path), path, "ssh")
    result = source.model_copy(update={"database_path": str(path)})
    now = START + timedelta(seconds=310 + serial)
    peer = PEER if source_id == "east" else "192.0.2.2"
    records = (
        []
        if heartbeat
        else [
            dict(
                event_id=f"late-{serial}",
                timestamp=(
                    START - timedelta(seconds=128, microseconds=serial)
                ).isoformat(),
                message=f"Failed password for sample from {peer} port 2222 ssh2",
                identifier="sshd",
            )
        ]
    )
    with patch("app.telemetry.store._now", return_value=now):
        store = TelemetryStore(path)
        store.ingest(
            source_id, source_id + ".example.invalid", f"late-{serial}", records
        )
    path.chmod(0o600)
    return result
