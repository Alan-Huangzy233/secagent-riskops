"""Page-local, strictly scoped reading groups never become a bulk authorization."""

from copy import deepcopy
import json

import pytest

from app.investigation import review_queue as q
from app.investigation.access import Rejected, Viewer, digest
from app.team import generations, migration
from app.team.api import create_team_app
from r2_reading_support import prepare, stream
from team_support import account, send, session, detail
from test_r2_shifts import action


def test_group_keys_require_one_source_account_peer_and_shift():
    first = dict(
        source_id="east",
        ssh_user="same",
        src_ip="192.0.2.1",
        event_ts=28800,
        event_type="auth_failure",
    )
    second = dict(first, event_ts=29900, event_type="auth_success")

    def context(*records, total=2):
        return q.ssh_context(records, proof=digest, total=total)

    key = context(first, second)
    assert key == context(second, first) and key is not None
    assert context(first, second, total=3) is None
    for change in (
        dict(source_id="west"),
        dict(ssh_user="other"),
        dict(ssh_user=None),
        dict(ssh_user=" "),
        dict(src_ip="192.0.2.2"),
        dict(event_ts=28799),
        dict(event_type="other"),
        dict(event_ts=True),
        dict(event_ts=float("nan")),
    ):
        assert context(first, dict(second, **change)) is None
    a = q.Task("a", ("ssh/east",), 2, key)
    b = q.Task("b", ("ssh/east",), 1, key)
    denied = q.Task("c", ("ssh/east", "http/web"), 2, key)
    single = q.Task("d", ("ssh/east",), 2, None)
    viewer = Viewer("analyst", "", frozenset({"ssh/east"}), True, False)
    result = q.groups([a, single, denied, b], viewer)
    assert [g["ids"] for g in result] == [["a", "b"], ["d"]]
    assert result[0]["observations"] == 3
    assert len(q.groups([a, single, denied, b], viewer, separated=True)) == 3
    with pytest.raises(Rejected):
        q.groups([a, b, a], viewer)


def test_guided_reading_is_off_by_default_and_respects_versions(tmp_path):
    data = stream(tmp_path, 1)
    t = prepare(tmp_path / "desk", data, guided=False, workflow=False)
    blocked = session(t, "bob")
    assert "guided" not in blocked.get("/api/team/me").json()
    send(blocked, "shifts/groups", status=404)
    t.app = create_team_app(t.site, enabled=True, shifts=True, guided_review=True)
    bob = session(t, "bob")
    observer = session(t, "observer")
    assert bob.get("/api/team/me").json()["guided"] is True
    assert "guided" not in observer.get("/api/team/me").json()
    send(observer, "shifts/groups", status=403)
    send(bob, "shifts/groups", dict(limit=21), status=422)
    send(bob, "shifts/groups", dict(separated=1), status=422)
    normal = send(bob, "shifts/list")
    grouped = send(bob, "shifts/groups")
    separate = send(bob, "shifts/groups", dict(separated=True))
    assert grouped["snapshot"] == normal["snapshot"] == separate["snapshot"]
    assert grouped["counts"] == normal["counts"] == separate["counts"]
    assert len(grouped["groups"]) == 5 and len(separate["groups"]) == 10
    for member in grouped["groups"]:
        assert member["total"] == 2 and member["observations"] == 9
        assert len({data.expected[k]["subject"] for k in member["ids"]}) == 1
    before = deepcopy(grouped)
    assert "reader1" not in json.dumps(grouped) and "192.0.2" not in json.dumps(grouped)
    for r in grouped["items"]:
        inspected = detail(bob, r["incident_id"])
        assert r["evidence"] == inspected["case"]["evidence_sha256"]
        assert r["support"] == inspected["case"].get("support_version")
        assert r["observations"] == len(inspected["events"])
    assert grouped == before
    cursor = send(bob, "shifts/groups", dict(limit=2))["next"]
    assert cursor
    old_page = send(bob, "shifts/groups", dict(cursor=cursor, limit=2))
    chosen = old_page["items"][-1]["incident_id"]
    revised = send(bob, "shifts/groups", dict(locate=chosen, limit=2))
    assert (
        revised["items"] == old_page["items"]
        and revised["here"]
        and revised["previous"]
    )
    first_page = send(bob, "shifts/groups", dict(cursor=revised["previous"], limit=2))
    assert first_page["items"] == grouped["items"][:2]
    send(bob, "shifts/groups", dict(cursor=cursor, remaining=[chosen]), status=422)
    send(bob, "shifts/groups", dict(remaining=[chosen, chosen]), status=422)
    limited = session(t, "limited")
    west = send(limited, "shifts/groups")
    assert west["counts"]["all"] == len(west["items"]) == 4
    assert "east" not in json.dumps(west)
    hidden = next(iid for iid, d in data.expected.items() if d["node"] == "east")
    relocated = send(limited, "shifts/groups", dict(locate=hidden, remaining=[hidden]))
    assert relocated == west and hidden not in json.dumps(relocated)
    send(limited, "shifts/groups", dict(cursor=cursor, limit=2), status=409)
    plan = generations.preview(t.site, data.late, synthetic=True)
    generations.switch(t.site, data.late, plan["ticket"], synthetic=True)
    send(bob, "shifts/groups", dict(cursor=cursor, limit=2), status=409)
    changed = [iid for iid, r in data.expected.items() if r["recheck"]]
    assert len(changed) == 2
    action(bob, changed[0], "claim", version=1, status=409)
    updated = send(bob, "shifts/groups")
    assert sum(g["observations"] for g in updated["groups"]) == 47
    account(session(t, "manager"), "bob", sources=["ssh/west"])
    send(bob, "shifts/groups", status=401)
    fresh = session(t, "bob")
    assert len(send(fresh, "shifts/groups")["groups"]) == 2
    assert data.baseline == migration._inputs(data.config, None)
    assert data.updated == migration._inputs(data.late, None)
