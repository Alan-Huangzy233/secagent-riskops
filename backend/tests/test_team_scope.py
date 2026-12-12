"""Every check uses direct calls with independently issued cookies and CSRF tokens."""

from dataclasses import asdict, replace
from datetime import timedelta
import secrets

import pytest

from app.team.api import create_team_app
from app.team.base import transaction
from app.telemetry.config import (
    HttpIngestConfig,
    HttpSourceConfig,
    NetworkIngestConfig,
    NetworkSourceConfig,
)
from scripts.team_fixture import START, fixture, pilot
from test_network_store import profile
from test_soc_search import state as state, query, window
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


def search(client, **kwargs):
    return send(
        client,
        "/api/soc/search",
        {
            "start": (START - timedelta(hours=1)).isoformat(),
            "end": (START + timedelta(minutes=30)).isoformat(),
            "channel": "ssh",
            **kwargs,
        },
    )["groups"][0]


MATRIX = {
    "observer": {"read"},
    "analyst": {
        "read",
        "review",
        "request",
        "withdraw",
        "simulate",
        "cases.export",
        "decisions",
    },
    "checker": {"read", "vote", "revoke", "decisions"},
    "manager": {"accounts", "settings", "budget"},
    "auditor": {"read", "cases.export", "decisions", "audit", "audit.export"},
    "limited": {"read", "cases.export", "decisions", "audit"},
}


@pytest.mark.parametrize("name", list(MATRIX))
def test_resource_gates_for_each_role(team, name):
    c = session(team, name)
    permissions = MATRIX[name]
    assert set(c.get(ROOT + "me").json()["permissions"]) == permissions
    for target in ("accounts", "settings", "budget", "audit/anchor"):
        key = "audit.export" if target == "audit/anchor" else target
        assert c.get(ROOT + target).status_code == (200 if key in permissions else 403)
    for endpoint, key in (
        ("accounts", "accounts"),
        ("settings", "settings"),
        ("plans/submit", "request"),
        ("audit/trace", "audit"),
    ):
        # A syntactically valid unauthorized command cannot use a guessed identifier.
        data = {
            "accounts": dict(
                name="other",
                epoch=1,
                role="analyst",
                sources=["ssh/east"],
                enabled=False,
            ),
            "settings": dict(history=False, version=1),
            "plans/submit": dict(
                incident_id=team.east,
                label="watch",
                reason="follow_up",
                ttl=90,
                version="a" * 64,
                issued=1,
                ticket="e" * 64,
                idem="d" * 32,
            ),
            "audit/trace": dict(id="e" * 32),
        }[endpoint]
        if key not in permissions:
            send(c, endpoint, data, status=403, confirm=endpoint != "audit/trace")
    send(
        c,
        "audit/export",
        confirm=True,
        status=200 if "audit.export" in permissions else 403,
    )
    send(c, "plans/list", status=200 if "decisions" in permissions else 403)
    if "read" not in permissions:
        detail(c, team.east, status=403)
        send(c, "/api/soc/search", status=403)
        return
    visible = team.west if name == "limited" else team.east
    facts = detail(c, visible)["case"]
    record = send(
        c,
        "cases/export",
        dict(incident_id=visible, version=facts["version"]),
        confirm=True,
        status=200 if "cases.export" in permissions else 403,
    )
    if "cases.export" in permissions:
        assert record["evidence_count"] == 4 and not any(
            field in str(record)
            for field in (
                "192.0.2.",
                visible,
                "legacy-private-annotation",
                "private-reason",
                "message",
            )
        )
    if "review" not in permissions:
        review(
            c,
            visible,
            state="pending" if name == "limited" else "acknowledged",
            status=403,
        )
    result = search(c)
    assert result["status"] == "ok" and visible in str(result)
    assert c.get("/api/soc").json()["ai"]["budget"] is None


def test_same_role_and_same_account_filtered_across_channels_and_attempts(team):
    east = session(team, "analyst")
    west = session(team, "other")
    auditor = session(team, "limited")
    for c, iid, other, source in (
        (east, team.east, team.west, "west"),
        (west, team.west, team.east, "east"),
    ):
        assert search(c)["items"][0]["incident_id"] == iid and other not in str(
            search(c)
        )
        assert search(c, source="ssh/" + source)["status"] == "forbidden"
        assert (
            search(c, channel="events", ip="192.0.2.1", source="ssh/" + source)[
                "status"
            ]
            == "forbidden"
        )
        detail(c, other, status=404)
        send(
            c,
            "cases/export",
            dict(incident_id=other, version="0" * 64),
            confirm=True,
            status=404,
        )
        review(c, other, version="0" * 64, status=404)
        assert other not in str(c.get("/api/soc").json())
    assert west.get("/api/soc").json()["recent"] == []
    review(east, team.east)
    plan = request(east, team.east)
    for c in (west, auditor):
        assert send(c, "plans/list")["items"] == []
        read(c, plan, status=404)
        vote(c, plan, status=404)
    send(auditor, "audit/trace", dict(id=plan["id"]), status=404)
    send(auditor, "audit/export", confirm=True, status=403)
    vote(session(team, "auditor"), plan, status=403)
    assert read(east, plan)["state"] == "pending"


@pytest.mark.parametrize("table", ["incident_sources", "incident_evidence"])
def test_multi_source_cases_require_every_grant_even_on_new_alias(team, table):
    observer = session(team, "observer")
    full = session(team, "auditor")
    iid = team.east
    assert detail(observer, iid)["case"]["incident_id"] == iid
    with transaction(team.site, write=True) as db:
        if table == "incident_sources":
            db.execute(
                "INSERT INTO incident_sources VALUES(?,?,?)",
                (iid, "west", "west.example.invalid"),
            )
        else:
            db.execute(
                "UPDATE incident_evidence SET source_id='west',snapshot_json=json_set(snapshot_json,'$.source_id','west') WHERE incident_id=?",
                (iid,),
            )
    detail(observer, iid, status=404)
    assert (
        search(observer)["items"] == []
        and observer.get("/api/soc").json()["recent"] == []
    )
    assert set(detail(full, iid)["case"]["source_ids"]) == {"west", "east"}
    with transaction(team.site, write=True) as db:
        db.execute(
            "UPDATE incidents SET merged_into=? WHERE incident_id=?", (iid, team.west)
        )
    detail(session(team, "other"), team.west, status=404)


def test_enrolled_http_and_network_are_copied_and_filtered_by_channel(tmp_path, state):
    old = pilot(tmp_path)
    http = HttpIngestConfig(
        database_path=str(state.http_store.path),
        sources=[
            HttpSourceConfig(
                id="web",
                hostname="web.example.invalid",
                token_sha256=secrets.token_hex(32),
                services=("public",),
            )
        ],
    )
    net = NetworkIngestConfig(
        database_path=str(state.network_store.path),
        sources=[
            NetworkSourceConfig(
                id="synthetic-a",
                hostname="sensor.example.invalid",
                token_sha256=secrets.token_hex(32),
                profiles=(asdict(profile()),),
            )
        ],
    )
    old.config = old.config.model_copy(
        update={"http_ingest": http, "network_ingest": net}
    )
    t = fixture(tmp_path, source=old)
    t.people["other"] = replace(
        t.people["other"], sources=frozenset({"http/web", "network/synthetic-a"})
    )
    t.install()
    t.app = create_team_app(t.site, enabled=True)
    observer = session(t, "observer")
    web = session(t, "other")
    assert {i["channel"] for i in web.get("/api/soc").json()["sources"]} == {
        "http",
        "network",
    }
    detail(web, t.east, status=404)
    for kind, total in (("http", 2), ("network", 4)):
        q = query(channel=kind, limit=10, **window(kind)).model_dump()
        assert (
            send(observer, "/api/soc/search", q)["groups"][0]["status"] == "forbidden"
        )
        rows = send(web, "/api/soc/search", q)["groups"][0]["items"]
        assert len(rows) == total
        if kind == "http":
            # The search-only fixture also contains one intentionally hollow header.
            iid = next(
                r["incident_id"] for r in rows if r["incident_id"].startswith("HTTP-")
            )
            item = dict(channel=kind, incident_id=iid)
            send(observer, "/api/soc/case", item, status=404)
            assert send(web, "/api/soc/case", item)["events"]
            send(
                web, "/api/soc/case", dict(channel=kind, incident_id="new"), status=409
            )
    path = t.site.directory / "http.sqlite3"
    assert path.stat().st_mode & 0o777 == 0o400
    path.chmod(0o600)
    path.write_bytes(path.read_bytes()[:32])
    assert web.get("/api/soc").status_code == 503
