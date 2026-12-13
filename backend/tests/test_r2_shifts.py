"""End-to-end synthetic handoff, authorization and receipt invariants."""

from concurrent.futures import ThreadPoolExecutor
import json
import secrets
from threading import Barrier

import pytest

from app.investigation.access import Rejected
from app.team import audit, generations, migration, shift_state
from app.team.api import create_team_app
from app.team.base import metadata, transaction
from scripts.r2_fixture import late_config, shift_team, shift_policy
from team_support import (
    ROOT,
    account,
    detail,
    proposal,
    read,
    request,
    review,
    send,
    session,
    vote,
)


@pytest.fixture
def lab(tmp_path):
    return shift_team(tmp_path)


def get(client, iid, **params):
    return send(client, "shifts/read", dict(incident_id=iid, **params))


def action(client, iid, action, *, version=None, status=200, **kwargs):
    if version is None:
        version = get(client, iid)["version"]
    command = dict(incident_id=iid, action=action, version=version)
    command.update(reason="checked synthetic handoff", request_id=secrets.token_hex(16))
    command.update(kwargs)
    return send(client, "shifts/action", command, confirm=True, status=status)


def archive(owner, verifier, iid, *, claim=False):
    if claim:
        action(owner, iid, "claim")
    action(owner, iid, "submit")
    action(verifier, iid, "archive")
    assert get(owner, iid)["status"] == "archived"


def attach_all(client, iid):
    candidates = send(client, "shifts/references", dict(incident_id=iid))
    assert candidates["joint_status"] == "ok" and not candidates["incomplete"]
    for kind in ("http", "network", "joint"):
        target = next(item for item in candidates["items"] if item["kind"] == kind)
        action(client, iid, "attach", reference=target["reference"])
    links = get(client, iid)["links"]
    assert {i["kind"] for i in links} == {"http", "network", "joint"}
    assert all(
        i["version"]
        and i["reason"]
        and i["sources"]
        and i["window"][1] >= i["window"][0]
        for i in links
    )
    return links


def test_cross_shift_replay_late_evidence_and_unchanged_west(lab, tmp_path):
    t = lab
    a, b, check = [session(t, x) for x in ("alice", "bob", "checker")]
    iid = t.east
    before = migration._inputs(t.config, t.sample.source.jobs)
    initial = send(a, "shifts/list", dict(tab="unclaimed", source="ssh/east"))
    assert initial["counts"]["all"] == initial["counts"]["unclaimed"] == 1
    assert detail(a, iid)["joint"]["items"][0]["case_id"] == t.sample.order[6]
    action(a, iid, "claim")
    links = attach_all(a, iid)
    action(a, iid, "offer", target="bob", reason="to next shift")
    assert get(a, iid)["owner"] == "alice"
    assert send(b, "shifts/list", {"tab": "incoming"})["counts"]["incoming"] == 1
    action(b, iid, "decline", reason="missing context")
    assert get(a, iid)["history"][0]["reason"] == "missing context"
    action(a, iid, "offer", target="bob")
    action(b, iid, "accept")
    assert get(a, iid)["owner"] == "bob"
    action(a, iid, "withdraw", reference=links[0]["reference"], status=403)
    action(b, iid, "submit")
    action(b, iid, "archive", status=403)
    action(check, iid, "archive")
    archive(a, check, t.west, claim=True)
    west = get(b, t.west)
    assert send(a, "shifts/list", dict(tab="archived"))["counts"]["archived"] == 2
    review(b, iid)
    # A new manual disposition requires an independent check even with identical input.
    assert get(b, iid)["recheck"]
    archive(b, check, iid)
    plan = request(b, iid)
    approved = vote(check, plan)
    assert approved["state"] == "approved"
    old = get(b, iid)
    ticket = proposal(a, iid, label="priority")
    original = detail(a, iid)["case"]
    newer = late_config(t.config, tmp_path / "later")
    late = migration._inputs(newer, None)
    t.tick.value += 20
    preview = generations.preview(t.site, newer, synthetic=True)
    assert (preview["added"], preview["changed"], preview["reopened"]) == (0, 1, 1)
    assert get(b, iid) == dict(old)
    result = generations.switch(t.site, newer, preview["ticket"], synthetic=True)
    assert result["applied"] and result["reopened"] == 1
    assert get(b, t.west) == west
    new = get(b, iid)
    assert (
        new["recheck"]
        and new["owner"] == "bob"
        and new["version"] == old["version"] + 1
    )
    assert new["observations"] == 5 and not new["stale"]
    assert all(link["reason"] for link in new["links"])
    after = detail(a, iid)["case"]
    assert after["version"] != original["version"] and after["evidence_count"] == 5
    assert after["last_review"] == original["last_review"]
    assert read(b, approved)["state"] == "invalidated"
    send(a, "plans/submit", ticket, confirm=True, status=409)
    assert send(a, "shifts/list", {"tab": "recheck"})["counts"]["recheck"] == 1
    with transaction(t.site) as db:
        count = audit.head(db, t.site)
        assert migration.accounting(db) == metadata(db, t.site)["amounts"]
    again = generations.switch(t.site, newer, preview["ticket"], synthetic=True)
    assert (
        not again["applied"]
        and again["changed"] == again["added"] == again["reopened"] == 0
    )
    with transaction(t.site) as db:
        assert count == audit.head(db, t.site)
        assert not db.execute("SELECT * FROM team_simulation").fetchall()
    assert migration._inputs(t.config, t.sample.source.jobs) == before
    assert migration._inputs(newer, None) == late
    assert migration.inspect(t.site)["version"] == 2
    restarted = create_team_app(t.site, enabled=True, http_timeline=True, shifts=True)
    assert get(session(t, "bob", app=restarted), iid)["owner"] == "bob"


def test_claim_race_and_lost_response(lab):
    t = lab
    clients = [session(t, x) for x in ("alice", "bob")]
    barrier = Barrier(2)
    ids = [secrets.token_hex(16) for _ in clients]

    def race(i):
        client = clients[i]
        barrier.wait(timeout=5)
        return client.post(
            ROOT + "shifts/action",
            json=dict(
                passphrase=client.passphrase,
                incident_id=t.east,
                version=1,
                request_id=ids[i],
                action="claim",
                reason="checked synthetic handoff",
            ),
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        codes = list(pool.map(race, range(2)))
    assert sorted(codes) == [200, 409]
    k = codes.index(200)
    receipt = action(clients[k], t.east, "claim", version=1, request_id=ids[k])
    assert receipt["replay"] and receipt["version"] == 2
    assert get(clients[k], t.east)["owner"] == ("alice", "bob")[k]
    action(
        clients[k],
        t.east,
        "claim",
        version=1,
        request_id=ids[k],
        reason="conflict",
        status=409,
    )
    assert len(get(clients[k], t.east)["history"]) == 2


def test_review_required_after_link_or_withdraw(lab):
    t = lab
    a, check = session(t, "alice"), session(t, "checker")
    action(a, t.east, "claim")
    review(a, t.east)
    p = request(a, t.east)
    original = detail(a, t.east)["case"]["version"]
    ref = send(a, "shifts/references", dict(incident_id=t.east))["items"][0][
        "reference"
    ]
    action(a, t.east, "attach", reference=ref)
    assert read(check, p)["state"] == "invalidated"
    version = detail(a, t.east)["case"]["version"]
    assert original != version
    action(a, t.east, "withdraw", reference=ref)
    assert detail(a, t.east)["case"]["version"] not in (original, version)
    event = get(a, t.east)["history"][0]
    assert event["reference"]["reference"] == ref
    action(a, t.east, "withdraw", reference=ref, status=403)
    action(a, t.east, "attach", reference="f" * 64, status=409)


def test_scope_change_reauthorizes_every_entry_and_masks_past_references(lab):
    t = lab
    a, b, admin = [session(t, x) for x in ("alice", "bob", "manager")]
    iid = t.east
    action(a, iid, "claim")
    link = send(a, "shifts/references", {"incident_id": iid})["items"][0]
    assert link["kind"] == "http"
    rid = secrets.token_hex(16)
    action(
        a,
        iid,
        "attach",
        reason="private cross-source note",
        reference=link["reference"],
        request_id=rid,
    )
    old = get(a, iid)
    listing = send(a, "shifts/list", dict(tab="all", limit=1))
    assert listing["next"] and listing["counts"]["all"] == 2
    exp = dict(filters=dict(tab="all"), snapshot=listing["snapshot"])
    before = send(a, "shifts/export", exp, confirm=True)
    assert len(before["items"]) == 2 and "alice" not in json.dumps(before)
    assert iid not in json.dumps(before)
    account(admin, "alice", sources=["ssh/east"])
    send(a, "shifts/list", {}, status=401)
    a = session(t, "alice")
    again = send(a, "shifts/list", dict(tab="all"))
    assert not again["items"] and not any(again["counts"].values())
    send(a, "shifts/list", dict(tab="all", limit=1, cursor=listing["next"]), status=409)
    send(a, "shifts/export", exp, confirm=True, status=409)
    output = send(
        a,
        "shifts/export",
        dict(filters=dict(tab="all"), snapshot=again["snapshot"]),
        confirm=True,
    )
    assert output["items"] == []
    for path in ("shifts/read", "shifts/references"):
        send(a, path, dict(incident_id=iid, version=old["version"]), status=404)
    action(
        a,
        iid,
        "attach",
        version=2,
        request_id=rid,
        reference=link["reference"],
        reason="private cross-source note",
        status=404,
    )
    action(a, iid, "offer", target="bob", version=old["version"], status=404)
    detail(a, iid, status=404)
    result = send(
        a,
        "/api/soc/search",
        dict(channel="ssh", start="2026-10-15T11:40:00Z", end="2026-10-15T12:10:00Z"),
    )
    assert iid not in json.dumps(result) and not result["groups"][0]["items"]
    assert get(b, iid)["status"] == "reassign"
    action(b, iid, "reassign", reason="scope changed")
    action(b, iid, "withdraw", reference=link["reference"])
    authorized = json.dumps(get(a, iid))
    assert (
        "private cross-source note" not in authorized and link["id"] not in authorized
    )
    assert get(b, iid)["owner"] == "bob"
    with transaction(t.site) as db:
        chain = json.dumps(audit.export(db, t.site))
        assert "private cross-source note" not in chain and link["id"] not in chain


def test_timeout_recipient_disabled_and_manual_takeover(lab):
    t = lab
    a, b, admin = [session(t, x) for x in ("alice", "bob", "manager")]
    action(a, t.east, "claim")
    action(a, t.east, "offer", target="bob")
    t.tick.value += 90
    assert get(a, t.east)["owner"] == "alice"
    assert get(b, t.east)["handoff_timed_out"]
    action(b, t.east, "accept", status=409)
    assert send(b, "shifts/list", dict(tab="overdue"))["counts"]["overdue"] == 1
    action(b, t.east, "reassign")
    assert get(b, t.east)["owner"] == "bob"
    action(b, t.east, "offer", target="alice")
    account(admin, "alice", enabled=False)
    assert get(b, t.east)["status"] == "receiver_changed"
    action(b, t.east, "cancel")
    action(b, t.east, "offer", target="alice", status=409)
    account(admin, "alice", enabled=True)
    account(admin, "bob", enabled=False)
    a = session(t, "alice")
    assert get(a, t.east)["status"] == "reassign"
    action(a, t.east, "reassign")
    assert get(a, t.east)["owner"] == "alice"


def test_no_implicit_deadline_or_reviewer_privilege(tmp_path):
    t = shift_team(
        tmp_path, policy=shift_policy(case_seconds=None, handoff_seconds=None)
    )
    a, b, c, watcher = [session(t, x) for x in ("alice", "bob", "checker", "observer")]
    action(a, t.east, "claim")
    action(a, t.east, "offer", target="bob")
    t.tick.value += 601
    data = get(b, t.east)
    assert all(
        data[k] is None for k in ("due", "overdue", "handoff_due", "handoff_timed_out")
    )
    assert data["wait_seconds"] == 601
    assert send(b, "shifts/list", dict(tab="overdue"))["items"] == []
    assert not get(watcher, t.east)["actions"]
    action(watcher, t.east, "claim", status=403)
    action(c, t.east, "accept", status=403)
    action(b, t.east, "accept")
    action(b, t.east, "submit")
    action(c, t.east, "return", reason="need evidence")
    action(b, t.east, "submit")
    action(a, t.east, "archive")
    assert get(a, t.east)["archive"]["by"] == "alice"
    assert "vote" not in b.get(ROOT + "me").json()["permissions"]
    assert not get(a, t.east)["dispatch"]


def test_actions_denied_by_default_and_freshly_authenticated(lab):
    t = lab
    with pytest.raises(Rejected):
        create_team_app(t.site, enabled=True)
    a = session(t, "alice")
    cmd = dict(
        action="claim",
        incident_id=t.east,
        version=1,
        request_id=secrets.token_hex(16),
        reason="check",
    )
    send(a, "shifts/action", cmd, status=422)
    invalid = secrets.token_urlsafe(24)
    assert invalid != a.passphrase
    send(a, "shifts/action", dict(cmd, passphrase=invalid), status=401)
    send(a, "shifts/action", dict(cmd, version=True), confirm=True, status=422)
    send(a, "shifts/action", dict(cmd, reason=" "), confirm=True, status=422)
    send(a, "shifts/action", dict(cmd, reason="silent\u202e"), confirm=True, status=422)
    send(a, "shifts/action", dict(cmd, target="bob"), confirm=True, status=422)
    send(a, "shifts/action", dict(cmd, external=True), confirm=True, status=422)
    del a.headers["X-RiskOps-CSRF"]
    send(a, "shifts/action", cmd, confirm=True, status=403)
    with transaction(t.site) as db:
        assert shift_state.load(db, t.site, t.east)["version"] == 1


def test_audit_failure_is_atomic_and_recoverable(lab, monkeypatch):
    t = lab
    a = session(t, "alice")
    before = get(a, t.east)
    receipt = secrets.token_hex(16)
    original = audit.record

    def fail(db, site, actor, event, **kw):
        seq = original(db, site, actor, event, **kw)
        if event == "shift.claim":
            raise OSError("synthetic audit fault")
        return seq

    with monkeypatch.context() as m:
        m.setattr(audit, "record", fail)
        action(a, t.east, "claim", request_id=receipt, status=503)
    assert get(a, t.east) == before
    with transaction(t.site) as db:
        assert db.execute("SELECT count(*) FROM team_shift_receipts").fetchone()[0] == 0
        assert not [
            e for e in audit.export(db, t.site) if e["event_type"] == "shift.claim"
        ]
    assert not action(a, t.east, "claim", request_id=receipt)["replay"]


def test_paging_filter_and_status_reflect_one_snapshot(lab):
    t = lab
    a, b = [session(t, x) for x in ("alice", "bob")]
    filters = dict(priority="unranked", limit=1)
    first = send(a, "shifts/list", filters)
    page = dict(filters, cursor=first["next"])
    second = send(a, "shifts/list", page)
    assert {i["incident_id"] for i in first["items"] + second["items"]} == {
        t.east,
        t.west,
    }
    send(b, "shifts/list", page, status=409)
    action(b, t.east, "claim")
    send(a, "shifts/list", page, status=409)
    assert (
        len(send(a, "shifts/list", dict(owner="bob", source="ssh/east"))["items"]) == 1
    )
    assert not send(a, "shifts/list", dict(owner="alice"))["items"]
    action(b, t.east, "offer", target="alice")
    action(a, t.east, "decline", reason="lacking sources")
    action(b, t.east, "offer", target="alice")
    action(b, t.east, "cancel")
    assert get(a, t.east)["target"] is None


def test_case_due_reassignment_keeps_overdue_and_protects_the_new_owner(lab):
    t = lab
    alice, bob = session(t, "alice"), session(t, "bob")
    action(alice, t.east, "claim")
    initial = get(alice, t.east)
    t.tick.value += t.policy.case_seconds
    action(bob, t.east, "reassign")
    after = get(bob, t.east)
    assert after["overdue"] and after["case_due"] == initial["case_due"]
    assert "reassign" not in get(alice, t.east)["actions"]


def test_append_only_receipts_and_reverting_one_signed_row_fails_closed(lab):
    import sqlite3

    t = lab
    a = session(t, "alice")
    with transaction(t.site) as db:
        initial = tuple(
            db.execute(
                "SELECT revision,body,mac FROM team_shifts WHERE incident=?", (t.east,)
            ).fetchone()
        )
    action(a, t.east, "claim")
    with transaction(t.site, write=True) as db:
        for table in (
            "team_shifts",
            "team_shift_events",
            "team_generations",
            "team_shift_receipts",
        ):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute("DELETE FROM " + table)
        db.execute(
            "UPDATE team_shifts SET revision=?,body=?,mac=? WHERE incident=?",
            (*initial, t.east),
        )
    send(a, "shifts/read", dict(incident_id=t.east), status=503)
    send(a, "shifts/list", status=503)


def test_cross_authority_consistent_prior_decisions_and_annotations(lab):
    t = lab
    a, b = session(t, "alice"), session(t, "bob")
    action(a, t.east, "claim")
    review(a, t.east)
    link = send(a, "shifts/references", dict(incident_id=t.east))["items"][0]
    action(a, t.east, "attach", reference=link["reference"])
    facts = detail(a, t.east)["case"]
    response = send(
        a,
        "plans/preview",
        dict(
            incident_id=t.east,
            version=facts["version"],
            label="priority",
            ttl=300,
            reason="verify_coverage",
        ),
        status=409,
    )
    assert response["code"] == "evidence_changed"
    assert get(b, t.east)["owner"] == "alice"
    action(a, t.east, "offer", target="bob")
    old = get(b, t.east)
    review(b, t.east, state="resolved")
    action(b, t.east, "accept", version=old["version"], status=409)
    assert not get(b, t.east)["target"]
