"""Offline shift summaries. Use actual authenticated requests and current grants."""

import json
import secrets
import re

import pytest
from fastapi.testclient import TestClient

from app.investigation.access import Rejected
from app.team import audit, briefing, generations, migration
from app.team.api import create_team_app
from app.team.base import transaction
from scripts.r2_fixture import late_config, shift_team, shift_policy
from team_support import ROOT, account, send, session


def enable(t):
    t.app = create_team_app(
        t.site, enabled=True, http_timeline=True, shifts=True, briefs=True
    )
    return t


@pytest.fixture
def lab(tmp_path):
    return enable(shift_team(tmp_path))


def period(t, duration=28800):
    return dict(start=t.tick.value + 1 - duration, end=t.tick.value + 1)


def action(client, iid, verb, **extra):
    record = send(client, "shifts/read", dict(incident_id=iid))
    return send(
        client,
        "shifts/action",
        dict(
            incident_id=iid,
            action=verb,
            version=record["version"],
            request_id=secrets.token_hex(16),
            reason="sensitive synthetic note",
            **extra,
        ),
        confirm=True,
    )


def download(t, client, *, fees=False, status=200, window=None, **extra):
    return send(
        client,
        "brief/fees" if fees else "brief/cases",
        {**(window or period(t)), **extra},
        confirm=True,
        status=status,
    )


def follow(client, item, *, fees=False, status=200):
    prefix, token = item["link"].split("#")
    assert prefix == "/brief" and re.fullmatch(r"[cf](\.[0-9a-f]{64}){3}", token)
    return send(
        client,
        "brief/fee" if fees else "brief/case",
        dict(reference=token),
        status=status,
    )


def test_default_off_requires_prepared_site(tmp_path):
    from scripts.team_fixture import fixture

    initial_team = fixture(tmp_path)
    initial_team.install()
    (tmp_path / "prepared").mkdir(mode=0o700)
    with pytest.raises(Rejected):
        create_team_app(initial_team.site, enabled=True, briefs=True)
    t = shift_team(tmp_path / "prepared")
    c = session(t, "alice")
    assert "brief" not in c.get(ROOT + "me").json()
    assert c.get("/brief").status_code == 404
    for endpoint in briefing.POST:
        send(c, endpoint, {}, status=404)
    app = create_team_app(t.site, enabled=True, shifts=True, briefs="yes")
    assert TestClient(app, base_url=t.site.origin).get("/brief").status_code == 404


def test_deterministic_duty_and_versioned_bookmarks(lab):
    t = lab
    original = migration._inputs(t.config, t.sample.source.jobs)
    a, b = [session(t, name) for name in ("alice", "bob")]
    assert a.get(ROOT + "me").json()["brief"] == dict(kind="cases", now=t.tick.value)
    action(a, t.east, "claim")
    action(a, t.east, "offer", target="bob")
    window = period(t)
    value = download(t, a)
    assert value["counts"] == dict(
        handoff=1, unassigned=1, review=0, overdue=0, evidence=0, recheck=0
    )
    assert len(value["items"]) == 2
    east = next(r for r in value["items"] if r["status"] == "pending")
    assert east["owner"] == "self" and east["next"] == east["receiver"] != "self"
    assert east["action"] == "respond" and not east["overdue"]
    assert download(t, a, window=window, previous=value["seal"]) == value
    assert "archive" not in value and "as_of" not in value
    raw = json.dumps(value)
    for word in (
        t.east,
        t.west,
        "alice",
        "bob",
        "staff-password",
        "sensitive",
        "192.0.2.",
        "web-first",
        "ssh/",
        "http/",
        "network/",
        "budget",
        "charged",
        "fee-",
        "incidents",
        "hint",
        a.passphrase,
        a.headers["X-RiskOps-CSRF"],
    ):
        assert word not in raw
    other = download(t, b)
    incoming = next(r for r in other["items"] if r["status"] == "pending")
    assert (
        incoming["owner"] != "self"
        and incoming["receiver"] == incoming["next"] == "self"
    )
    assert incoming["alias"] != east["alias"] and incoming["link"] != east["link"]
    assert follow(a, east)["incident_id"] == t.east
    assert follow(b, east, status=404) == {"code": "not_found"}
    replacement = session(t, "alice")
    t.tick.value += 89
    assert download(t, replacement, window=window) == value
    assert follow(replacement, east)["status"] == "pending"
    action(b, t.east, "accept")
    assert follow(a, east, status=409) == {"code": "version_changed"}
    download(t, a, window=window, previous=value["seal"], status=409)
    assert download(t, a)["counts"]["handoff"] == 0
    with transaction(t.site) as db:
        events = audit.export(db, t.site)
        logs = [e for e in events if e["event_type"].startswith("brief.")]
        assert any(e["event_type"] == "brief.checked" for e in logs)
        assert logs[0]["payload"]["binding"] == value["seal"]
        assert db.execute("SELECT COUNT(*) FROM team_simulation").fetchone()[0] == 0
    assert migration._inputs(t.config, t.sample.source.jobs) == original


def test_archived_pending_amount_never_authorizes_case_or_fee_actions(lab):
    t = lab
    manager, alice, auditor = [session(t, k) for k in ("manager", "alice", "auditor")]
    assert manager.get(ROOT + "me").json()["brief"]["kind"] == "fees"
    before = manager.get(ROOT + "budget").json()
    with transaction(t.site) as db:
        frozen = migration._summarize(db, migration.AI)
    data = download(t, manager, fees=True)
    assert data == download(t, manager, fees=True, previous=data["seal"])
    assert data["archive"] == "read_only" and data["as_of"] == before["as_of"]
    assert "counts" not in data
    (call,) = data["items"]
    assert call["reserved_micro"] == call["outstanding_micro"] == "20"
    assert call["charged_micro"] is None and call["next"] == "budget_owner"
    assert call["status"] == "uncertain"
    assert follow(manager, call, fees=True) == dict(
        item=call, as_of=data["as_of"], archive="read_only", paid=False
    )
    prior = download(
        t, manager, fees=True, window=dict(start=data["as_of"] - 60, end=data["as_of"])
    )
    assert (
        prior["archive"] == "later" and prior["items"] == [] and prior["as_of"] is None
    )
    t.tick.value += 60
    later = download(t, manager, fees=True, window=period(t, 30))
    assert later["items"] == data["items"]
    assert all(
        k not in json.dumps(data)
        for k in (
            t.east,
            t.west,
            "recorded-b",
            "case-",
            "ssh/",
            "owner_binding",
            "approved",
            "handoff",
        )
    )
    for actor in (alice, auditor):
        visible = download(t, actor)
        follow(manager, visible["items"][0], status=403)
        follow(actor, call, fees=True, status=403)
        assert "charged" not in json.dumps(visible) and "fees" not in visible
        download(t, actor, fees=True, status=403)
    download(t, manager, status=403)
    with transaction(t.site) as db:
        assert frozen == migration._summarize(db, migration.AI)
    assert manager.get(ROOT + "budget").json() == before


def test_insufficient_roles_and_unconfirmed_exports(lab):
    for name in ("observer", "checker"):
        c = session(lab, name)
        assert "brief" not in c.get(ROOT + "me").json()
        for fees in (False, True):
            assert download(lab, c, fees=fees, status=403) == {"code": "forbidden"}
    a = session(lab, "alice")
    send(a, "brief/cases", period(lab), status=422)
    send(
        a,
        "brief/cases",
        dict(period(lab), passphrase=secrets.token_urlsafe(24)),
        status=401,
    )
    a.headers["X-RiskOps-CSRF"] = "wrong"
    download(lab, a, status=403)
    with transaction(lab.site) as db:
        assert not any(
            e["event_type"] == "brief.exported" for e in audit.export(db, lab.site)
        )


def test_strict_utc_cutoff_and_timed_out_handoffs(lab):
    t = lab
    a = session(t, "alice")
    action(a, t.east, "claim")
    action(a, t.east, "offer", target="bob")
    handoff = t.tick.value
    t.tick.value += 90
    latest = download(t, a)
    (east,) = [x for x in latest["items"] if "handoff" in x["flags"]]
    assert east["status"] == "expired" and east["next"] == east["owner"] == "self"
    assert east["action"] == "renew" and east["overdue"] and east["receiver"] is None
    earlier = download(t, a, window=dict(start=handoff, end=handoff + 90))
    assert earlier["counts"]["overdue"] == 0
    assert (
        next(x for x in earlier["items"] if "handoff" in x["flags"])["status"]
        == "pending"
    )
    assert follow(a, east)["status"] == "expired"
    for start, end in (
        (True, handoff),
        (handoff, handoff),
        (handoff + 1, handoff),
        (handoff - 86401, handoff),
        (handoff, handoff + 92),
        (0, 1),
        ("1970", handoff),
    ):
        download(t, a, window=dict(start=start, end=end), status=422)
    download(t, a, status=422, source="ssh/east")
    assert download(t, a, window=period(t, 86400))["counts"]["overdue"] == 1


def test_downgrade_rechecks_even_a_previously_valid_bookmark(lab):
    t = lab
    a, b, m = [session(t, name) for name in ("alice", "bob", "manager")]
    action(b, t.east, "claim")
    ref = send(b, "shifts/references", dict(incident_id=t.east))["items"][0]
    action(b, t.east, "attach", reference=ref["reference"])
    value = download(t, a)
    assert value["counts"]["evidence"] == 1
    east = next(i for i in value["items"] if i["changes"])
    assert follow(a, east)["incident_id"] == t.east
    account(m, "alice", sources=["ssh/east"])
    follow(a, east, status=401)
    limited = session(t, "alice")
    assert follow(limited, east, status=404) == {"code": "not_found"}
    assert download(t, limited, previous=value["seal"], status=409) == {
        "code": "version_changed"
    }
    redacted = download(t, limited)
    assert redacted["items"] == [] and not any(redacted["counts"].values())
    action(b, t.west, "claim")
    assert download(t, limited) == redacted
    action(b, t.east, "withdraw", reference=ref["reference"])
    # The current case is authorized again. Both the historical addition and
    # withdrawal include the now-hidden source. Neither may affect counts.
    action(b, t.east, "offer", target="alice")
    after = download(t, limited)
    assert len(after["items"]) == 1 and after["counts"]["evidence"] == 0
    assert after["items"][0]["changes"] == [] and after["items"][0]["next"] == "self"
    assert follow(limited, after["items"][0])["version"] == 5
    follow(limited, east, status=404)
    account(m, "alice", sources=sorted(t.enrolled))
    full = session(t, "alice")
    follow(full, east, status=404)
    assert download(t, full)["counts"]["evidence"] == 1


def test_evidence_change_once_and_end_exclusive(lab, tmp_path):
    t = lab
    a, c = [session(t, k) for k in ("alice", "checker")]
    action(a, t.east, "claim")
    action(a, t.east, "submit")
    assert download(t, a)["counts"]["review"] == 1
    action(c, t.east, "archive")
    before = download(t, a)
    assert before["counts"]["evidence"] == 0
    newer = late_config(t.config, tmp_path / "late")
    t.tick.value += 8
    preview = generations.preview(t.site, newer, synthetic=True)
    generations.switch(t.site, newer, preview["ticket"], synthetic=True)
    switched = t.tick.value
    old = download(t, a, window=dict(start=switched - 50, end=switched))
    assert old["counts"]["evidence"] == old["counts"]["recheck"] == 0
    selected = download(t, a, window=dict(start=switched, end=switched + 1))
    assert selected["counts"]["evidence"] == selected["counts"]["recheck"] == 1
    east = next(i for i in selected["items"] if i["changes"])
    assert east["changes"] == ["updated"] and follow(a, east)["incident_id"] == t.east
    t.tick.value += 2
    assert download(t, a, window=period(t, 1))["counts"]["evidence"] == 0
    assert download(t, a, window=period(t, 1))["counts"]["recheck"] == 1
    action(a, t.east, "offer", target="bob")
    after = download(t, a, window=dict(start=switched, end=switched + 1))
    item = next(i for i in after["items"] if i["changes"])
    assert (
        item["status"] == "newer_version" and item["owner"] is item["receiver"] is None
    )
    assert item["next"] == "current_team" and item["action"] == "reopen"
    assert follow(a, east, status=409) == {"code": "version_changed"}


def test_reassigned_receiver_and_disabled_owner(lab):
    t = lab
    a, m, reviewer = [session(t, k) for k in ("alice", "manager", "auditor")]
    action(a, t.east, "claim")
    action(a, t.east, "offer", target="bob")
    account(m, "bob", enabled=False)
    waiting = next(i for i in download(t, reviewer)["items"] if "handoff" in i["flags"])
    assert (
        waiting["status"] == "receiver_changed" and waiting["next"] == waiting["owner"]
    )
    assert waiting["receiver"] is None
    account(m, "alice", enabled=False)
    pending = download(t, reviewer)
    east = next(i for i in pending["items"] if "handoff" in i["flags"])
    assert east["status"] == "reassign" and east["owner"] is None
    assert east["next"] == "eligible_analyst" and east["action"] == "assign"


def test_no_inferred_sla_missing_config(tmp_path):
    t = enable(
        shift_team(
            tmp_path, policy=shift_policy(case_seconds=None, handoff_seconds=None)
        )
    )
    a = session(t, "alice")
    t.tick.value += 600
    result = download(t, a)
    assert len(result["items"]) == 2 and result["counts"]["overdue"] == 0
    assert all(i["overdue"] is None and i["due"] is None for i in result["items"])


def test_denied_export_or_corrupted_reference_has_no_side_effect(lab, monkeypatch):
    t = lab
    a = session(t, "alice")
    old = download(t, a)
    item = old["items"][0]
    for index in (10, 86, -1):
        chars = list(item["link"])
        chars[index] = "a" if chars[index] != "a" else "b"
        follow(a, dict(link="".join(chars)), status=404)
    send(a, "brief/case", dict(reference="https://example.invalid/test"), status=422)
    send(
        a,
        "brief/case",
        dict(reference=item["link"].split("#")[1], source="west"),
        status=422,
    )
    original = audit.record

    def stop(db, site, actor, event, **kwargs):
        result = original(db, site, actor, event, **kwargs)
        if event == "brief.exported":
            raise OSError("stop before commit")
        return result

    with monkeypatch.context() as m:
        m.setattr(audit, "record", stop)
        download(t, a, status=503)
    with transaction(t.site) as db:
        assert (
            sum(e["event_type"] == "brief.exported" for e in audit.export(db, t.site))
            == 1
        )
    with monkeypatch.context() as m:
        m.setattr(briefing, "MAX_ITEMS", 1)
        assert download(t, a, status=422) == {"code": "refine_filters"}
    assert download(t, a) == old


def test_fee_export_is_exact_across_legacy_integer_range_and_receipt_states(
    tmp_path, monkeypatch
):
    from contextlib import closing
    import sqlite3
    from types import SimpleNamespace
    from app.team.base import Site, Principal

    site = Site(tmp_path, "https://console.example.invalid", secrets.token_bytes(32))
    person = Principal("manager", "admin", 1, frozenset({"ssh/east"}), True, "")
    links = briefing.Links(site, person, "synthetic", "f")
    largest = 2**63 - 1
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.execute(
            "CREATE TABLE ai_calls(id TEXT PRIMARY KEY,day TEXT,reserved INTEGER,charged INTEGER,status TEXT)"
        )
        db.executemany(
            "INSERT INTO ai_calls VALUES(?,'2026-10-15',?,?,?)",
            [
                ("unclear", largest, None, "uncertain"),
                ("disputed", 300, 20, "conflict"),
                ("excess", 12, 2**53 + 1, "settled"),
                ("normal", 1, 1, "settled"),
            ],
        )
        meta = dict(has_ai=True, baseline=migration._summarize(db, ("ai_calls",)))

        def view(db, site):
            return dict(as_of=1792010400, accounting=dict(reserved_micro=largest))

        monkeypatch.setattr(briefing.evidence, "budget", view)
        result = briefing._liabilities(db, site, meta, links)
        saved = {a["status"]: a for a in result["items"]}
        assert set(saved) == {"uncertain", "conflict", "overrun"}
        assert saved["uncertain"]["reserved_micro"] == str(largest)
        assert saved["uncertain"]["charged_micro"] is None
        assert saved["overrun"]["charged_micro"] == str(2**53 + 1)
        assert saved["conflict"]["outstanding_micro"] == "0"
        assert sum(int(r["outstanding_micro"]) for r in saved.values()) == largest
        assert not any(
            k in json.dumps(result) for k in ("disputed", "unclear", "excess", "normal")
        )
        token = saved["conflict"]["link"].split("#")[1]
        assert (
            briefing._fee(db, site, meta, links, SimpleNamespace(reference=token))[
                "item"
            ]
            == saved["conflict"]
        )
        db.execute("UPDATE ai_calls SET id='changed' WHERE id='unclear'")
        from app.team.base import IntegrityError

        with pytest.raises(IntegrityError):
            briefing._liabilities(db, site, meta, links)
