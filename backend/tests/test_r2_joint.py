"""Full ingestion, saved revisions, authorization and API boundary regressions."""

from contextlib import contextmanager
import secrets
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from app.investigation import links
from app.investigation.access import Navigation, Rejected
from app.live_api import create_app
from app.team.api import create_team_app
from app.telemetry.joint_case_query import InvestigationWindow
from app.telemetry.joint_reconcile import reconcile_step
from app.telemetry.network_worker import NetworkWorker
from scripts.r2_fixture import joint_source, team_source
from team_support import detail, session, send
from test_joint_reader import store_digest

API = "/api/soc/case"


@contextmanager
def _pilot(sample):
    cfg = sample.source.config.model_copy(update={"console_cache_enabled": False})
    control = SimpleNamespace(csrf_token=secrets.token_urlsafe(32), block_listener=None)
    with patch.object(NetworkWorker, "start"), patch.object(NetworkWorker, "close"):
        app = create_app(
            cfg,
            control=control,
            ai=SimpleNamespace(enabled=False),
            joint_ai=SimpleNamespace(enabled=False),
        )
        with TestClient(app, base_url="https://console.example.invalid") as client:
            client.auth = (cfg.operator_username, sample.source.passphrase)
            client.headers["X-RiskOps-CSRF"] = client.get("/api/soc").json()["csrf"]
            yield client


def _resume(first):
    return dict(
        incident_id=first["case"]["incident_id"],
        version=first["case"]["version"],
        joint_cursor=first["joint"]["next"],
    )


@pytest.mark.parametrize("rank", [6, 7, 12, 13])
def test_only_reference_may_be_after_several_same_ip_pages(tmp_path, rank, monkeypatch):
    sample = joint_source(tmp_path, count=13, linked=(rank,))
    pages = []
    original = InvestigationWindow.list_cases

    def observe(self, **kwargs):
        result = original(self, **kwargs)
        pages.append((id(self.db), kwargs["page"], kwargs["limit"], result["snapshot"]))
        return result

    monkeypatch.setattr(InvestigationWindow, "list_cases", observe)
    with _pilot(sample) as client:
        paths = (
            sample.source.config.database_path,
            sample.network.path,
            sample.joint.path,
        )
        saved = [store_digest(p) for p in paths]
        result = detail(client, sample.east)["joint"]
        assert result["status"] == "ok"
        (case,) = result["items"]
        assert case["case_id"] == sample.order[rank - 1]
        assert len(case["network"]) == 10 and all(
            r["received_us"] for r in case["network"]
        )
        assert [(p, n) for _, p, n, _ in pages] == [(1, 6), (2, 6), (3, 6)]
        assert len({(conn, token) for conn, _, _, token in pages}) == 1
        assert all(i not in str(result) for i in set(sample.order) - {case["case_id"]})
        assert all(
            k not in result for k in ("total", "total_pages", "snapshot", "next")
        )
        assert [store_digest(p) for p in paths] == saved


def test_scoped_resume_never_discloses_hidden_positions_or_users(tmp_path, monkeypatch):
    sample = joint_source(tmp_path, count=13, linked=(13,))
    team = team_source(tmp_path, sample=sample)
    team.app = create_team_app(team.site, enabled=True)
    a, b, observer = (session(team, user) for user in ("alice", "bob", "observer"))
    monkeypatch.setattr(links, "MAX_PAGES", 1)
    first = detail(a, team.east)
    assert first["joint"]["status"] == "incomplete" and not first["joint"]["items"]
    assert set(first["joint"]) == {"status", "action", "reason", "items", "next"}
    command = _resume(first)
    assert len(command["joint_cursor"]) == 43
    assert send(b, API, command, status=409) == {"code": "expired"}
    assert send(observer, API, command, status=409) == {"code": "expired"}
    assert detail(observer, team.east)["joint"] == {
        "status": "outside_scope",
        "items": [],
    }
    assert not any(i in str(first) for i in sample.order)
    detail(observer, team.west, status=404)
    send(a, API, dict(command, incident_id=team.west), status=409)
    send(a, API, dict(command, version=None), status=409)
    send(a, API, dict(command, channel="http"), status=409)
    send(a, API, dict(command, page=2), status=409)
    send(a, API, dict(command, joint_cursor="z" * 43), status=409)
    second = send(a, API, command)
    assert second["joint"]["action"] == "continue" and not second["joint"]["items"]
    last = send(a, API, _resume(second))
    assert [r["case_id"] for r in last["joint"]["items"]] == [sample.order[-1]]
    assert "next" not in last["joint"]
    # Retry returns the same eligible rows. Restarting invalidates the old token.
    assert send(a, API, _resume(second))["joint"] == last["joint"]
    team.app.state.soc_navigation = Navigation(secrets.token_bytes(32))
    send(a, API, command, status=409)


def test_pinned_when_new_revisions_arrive_epoch_change_requires_restart(tmp_path):
    sample = joint_source(tmp_path, count=14, linked=tuple(range(1, 8)))
    with _pilot(sample) as client:
        first = detail(client, sample.east)
        assert [r["case_id"] for r in first["joint"]["items"]] == sample.order[:6]
        command = _resume(first)
        sample.joint.begin_cycle()
        for _ in range(3):
            reconcile_step(
                sample.joint,
                sample.network.path,
                sample.source.config.database_path,
                max_items=5,
            )
        assert detail(client, sample.east)["joint"]["items"][0]["revision"] == 2
        second = send(client, API, command)["joint"]
        assert [(r["case_id"], r["revision"]) for r in second["items"]] == [
            (sample.order[6], 1)
        ]
        assert "next" not in second
        with sqlite3.connect(sample.joint.path) as db:
            db.execute(
                "UPDATE joint_runtime SET query_epoch=?", (secrets.token_hex(16),)
            )
        assert send(client, API, command, status=409) == {"code": "expired"}


def test_total_bytes_partial_resume_no_duplicates_and_budget_timeout(
    tmp_path, monkeypatch
):
    sample = joint_source(tmp_path, count=13, linked=(2, 6, 7, 11, 13))
    with sqlite3.connect(sample.joint.path) as db:
        limit = db.execute(
            "SELECT sum(length(projection_json)+length(first_read_metadata_json)) "
            "FROM (SELECT * FROM joint_case_revisions ORDER BY publish_generation DESC LIMIT 7)"
        ).fetchone()[0]
    with _pilot(sample) as client:
        monkeypatch.setattr(links, "MAX_BYTES", limit + 3000)
        first = detail(client, sample.east)
        assert first["joint"]["reason"] == "budget"
        found = list(first["joint"]["items"])
        current = first
        for _ in range(5):
            if "next" not in current["joint"]:
                break
            current = send(client, API, _resume(current))
            found.extend(current["joint"]["items"])
        assert "next" not in current["joint"]
        assert [row["case_id"] for row in found] == [
            sample.order[i - 1] for i in sample.ranks
        ]
        monkeypatch.setattr(links, "MAX_SECONDS", 0)
        assert detail(client, sample.east)["joint"] == dict(
            status="incomplete", action="restart", reason="timeout", items=[]
        )


def test_page_bound_and_no_match_are_distinct(tmp_path):
    sample = joint_source(tmp_path, count=25, linked=())
    with _pilot(sample) as client:
        first = detail(client, sample.east)
        assert first["joint"]["reason"] == "window" and not first["joint"]["items"]
        assert send(client, API, _resume(first))["joint"] == {
            "status": "no_match",
            "items": [],
        }


def test_tokens_expire_across_pages_and_cache_is_bounded():
    now = [100]
    nav = Navigation(secrets.token_bytes(32), clock=lambda: now[0])
    token = nav.save_private("actor", (1, "sensitive"))
    assert "sensitive" not in token
    with pytest.raises(Rejected):
        nav.read_private(token, "other")
    pos, deadline = nav.read_private(token, "actor")
    now[0] += 299
    second = nav.save_private("actor", pos, deadline)
    now[0] += 1
    with pytest.raises(Rejected):
        nav.read_private(second, "actor")
    for _ in range(520):
        nav.save_private("actor", pos)
    assert len(nav._private) == 512


def test_timeout_mid_page_continues_at_first_unread_candidate(tmp_path, monkeypatch):
    sample = joint_source(tmp_path, count=13, linked=(3, 7, 8, 12, 13))
    read = InvestigationWindow.detail
    visited = []
    with _pilot(sample) as client:

        def deadline(self, row):
            visited.append(row["case_id"])
            if len(visited) == 8:
                # Deadline hits before the record is delivered to the caller.
                self.until = 0
            return read(self, row)

        with monkeypatch.context() as changes:
            changes.setattr(InvestigationWindow, "detail", deadline)
            first = detail(client, sample.east)
        assert first["joint"]["reason"] == "timeout"
        assert visited == sample.order[:8]
        assert [r["case_id"] for r in first["joint"]["items"]] == [
            sample.order[2],
            sample.order[6],
        ]
        second = send(client, API, _resume(first))
        assert [r["case_id"] for r in second["joint"]["items"]] == [
            sample.order[7],
            sample.order[11],
            sample.order[12],
        ]
        assert "next" not in second["joint"]


def test_live_references_must_still_be_present(tmp_path):
    sample = joint_source(tmp_path, count=1, linked=(1,))
    # Simulate loss of the referenced IDs while retaining peer, source and
    # incident identity. A saved family ID alone cannot bind another event.
    import json

    with sqlite3.connect(sample.source.config.database_path) as db:
        for event_id, snapshot in db.execute(
            "SELECT event_id,snapshot_json FROM incident_evidence WHERE incident_id=?",
            (sample.east,),
        ).fetchall():
            data = json.loads(snapshot)
            new_id = "replacement-" + event_id
            data["event_id"] = new_id
            db.execute(
                "UPDATE incident_evidence SET event_id=?,snapshot_json=? WHERE source_id='east' AND event_id=?",
                (new_id, json.dumps(data), event_id),
            )
    with _pilot(sample) as client:
        assert detail(client, sample.east)["joint"] == {
            "items": [],
            "status": "incomplete",
            "action": "refresh",
            "reason": "timeline",
        }
