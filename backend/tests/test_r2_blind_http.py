"""Browser and API use the same team database, sample versions and permissions."""

import json

import pytest

from app.evaluation import blind
from app.investigation.access import Rejected
from app.team.api import create_team_app
from scripts import r2_blind
from scripts.r2_fixture import shift_team
from team_support import account, send, session

PEOPLE = {"alice": "participant-1", "bob": "participant-2"}


def packets():
    batch = r2_blind.synthetic(2)
    for sample in batch:
        for e in sample["evidence"]:
            e["source"] = "ssh/east"
    a, b = batch[0]["evidence"][:2]
    a.update(source="http/web", kind="http", service="shop", status=401)
    b.update(source="network/north", kind="network")
    batch[0].update(advice="escalate", rule="dismiss", truth="positive")
    return batch


def enable(t):
    t.pack = packets()
    t.batch = blind.install(t.site, t.pack, reviewers=PEOPLE)
    t.app = create_team_app(t.site, enabled=True, shifts=True, blind_review=True)
    return t


def test_blind_off_by_default_and_authorized_per_source(tmp_path):
    t = shift_team(tmp_path)
    with pytest.raises(Rejected, match="unavailable"):
        create_team_app(t.site, enabled=True, shifts=True, blind_review=True)
    disabled = session(t, "alice")
    assert disabled.get("/blind").status_code == 404
    assert "blind" not in disabled.get("/api/team/me").json()
    enable(t)
    send(disabled, "blind/list", status=404)
    analyst, read_only = session(t, "alice"), session(t, "observer")
    assert "blind" not in read_only.get("/api/team/me").json()
    send(read_only, "blind/list", status=403)
    response = analyst.get("/blind")
    assert response.status_code == 200 and "双人" in response.text
    assert "no-store" in response.headers["cache-control"]
    assert "sha256-" in response.headers["content-security-policy"]
    assert analyst.get("/api/team/me").json()["blind"] is True
    assert len(send(analyst, "blind/list")["items"]) == 2
    one, two = t.batch["items"]
    view = send(analyst, "blind/read", one)
    assert view["phase"] == "blind"
    assert sorted(v["channel"] for v in view["evidence"]) == ["http", "network", "ssh"]
    assert not ({"rule", "advice", "comparison", "truth"} & view.keys())
    send(analyst, "blind/read", {**one, "advice": "escalate"}, status=422)
    send(analyst, "blind/export", one, status=422)
    exported = send(analyst, "blind/export", one, confirm=True)
    raw = json.dumps(exported)
    for s in (
        "alice",
        "bob",
        "shop",
        "192.0.2.",
        "escalate",
        "positive",
        "event-",
        "practice-",
    ):
        assert s not in raw
    signed = send(
        analyst,
        "blind/seal",
        dict(**exported, evidence=[view["evidence"][0]["id"]], verdict="dismiss"),
        confirm=True,
    )
    peer = session(t, "bob")
    send(peer, "blind/import", signed, confirm=True, status=403)
    account(session(t, "manager"), "alice", sources=["ssh/east"])
    send(analyst, "blind/read", one, status=401)
    current = session(t, "alice")
    items = send(current, "blind/list")["items"]
    assert [i["sample_id"] for i in items] == [two["sample_id"]]
    for action, data in [("read", one), ("export", one), ("import", signed)]:
        send(current, "blind/" + action, data, status=404, confirm=action != "read")
    send(current, "blind/read", two)
    current.headers["X-RiskOps-CSRF"] = "wrong"
    send(current, "blind/list", status=403)


def test_blind_version_change_does_not_overwrite_previous_answer(tmp_path):
    t = enable(shift_team(tmp_path))
    analyst = session(t, "alice")
    old = t.batch["items"][0]
    view = send(analyst, "blind/read", old)
    decision = dict(
        ticket=view["ticket"], verdict="dismiss", evidence=[view["evidence"][0]["id"]]
    )
    send(analyst, "blind/submit", decision, confirm=True)
    t.pack[0]["evidence"][0]["status"] = 404
    new = blind.install(t.site, t.pack, reviewers=PEOPLE)["items"][0]
    assert new["sample_id"] == old["sample_id"] and new["version"] != old["version"]
    send(analyst, "blind/submit", decision, confirm=True, status=409)
    send(analyst, "blind/read", old, status=409)
    assert send(analyst, "blind/read", new)["phase"] == "blind"
    assert blind.verify(t.site)["versions"] == 3


def test_blind_drill_mixed_dataset(tmp_path):
    from copy import deepcopy
    from app.evaluation.mixed_samples import verify_links

    links = []
    result = r2_blind.simulate(packets(), completed=links.extend)
    assert verify_links(packets(), result, links) == 2
    with pytest.raises(ValueError, match="study_selector"):
        verify_links(packets(), result, list(reversed(links)))
    corrupt = deepcopy(result)
    corrupt["samples"][0]["evidence"][0]["offset_s"] = 22
    with pytest.raises(ValueError, match="study_event"):
        verify_links(packets(), corrupt, links)
    for sample in result["samples"]:
        assert "candidate" not in sample and "key" not in sample
    output = tmp_path / "redacted"
    assert r2_blind.write(result, output)["initial_decisions"] == 4
    assert r2_blind.verify(output)["imported"] == 2
    assert {p["channel"] for s in result["samples"] for p in s["evidence"]} == {
        "ssh",
        "network",
        "http",
    }


def test_blind_navigation_and_session_lease_only_for_eligible_reviewers(tmp_path):
    root = tmp_path / "exercise"
    root.mkdir(mode=0o700)
    t = r2_blind.workspace(root, {"ssh/node-1"}, others={"third": "analyst"})
    blind.install(t.site, r2_blind.synthetic(1), reviewers=r2_blind.REVIEWERS)
    t.app = create_team_app(t.site, enabled=True, blind_review=True)
    other = session(t, "third")
    me = other.get("/api/team/me").json()
    assert "blind" not in me
    send(other, "blind/list", status=403)
    enrolled = session(t, "reader1")
    info = enrolled.get("/api/team/me").json()
    assert info["blind"] and 0 < info["lease_seconds"] <= 900
    # Repeated activity cannot extend the absolute lifetime.
    for _ in range(35):
        t.tick.value += 800
        assert enrolled.get("/api/team/me").status_code == 200
    t.tick.value += 799
    assert enrolled.get("/api/team/me").json()["lease_seconds"] == 1
    t.tick.value += 1
    assert enrolled.get("/api/team/me").status_code == 401
