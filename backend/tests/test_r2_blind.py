"""Isolated synthetic review sessions. No evaluation corpus or model provider."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import json
import secrets
import sqlite3
from threading import Barrier

import pytest
from pydantic import ValidationError

from app.evaluation import blind
from app.investigation.access import Rejected, encode
from app.team import audit
from app.team.base import IntegrityError, metadata, transaction, update_meta
from app.team.identity import Account, Login
from scripts import r2_blind as drill


@pytest.fixture
def lab(tmp_path):
    root = tmp_path / "sandbox"
    root.mkdir(mode=0o700)
    team = drill.workspace(
        root,
        {"ssh/node-1", "ssh/node-2"},
        others={"viewer": "viewer", "other": "analyst"},
    )
    team.batch = drill.synthetic(2)
    team.batch[0].update(
        key="internal-scenario-name", truth="positive", rule="escalate", advice="review"
    )
    sample = team.batch[0]["evidence"]
    sample[0].update(ref="secret-event", account="private-account")
    sample[1].update(source="ssh/node-2")
    return team


@pytest.fixture
def study(lab):
    lab.installed = blind.install(lab.site, lab.batch, reviewers=drill.REVIEWERS)
    lab.one, lab.two = lab.installed["items"]
    lab.left = drill.client(lab, "reader1")
    lab.right = drill.client(lab, "reader2")
    return lab


def reject(reason):
    return pytest.raises(Rejected, match="^" + reason + "$")


def identity(team, name):
    auth = team.directory
    raw, csrf = auth.login(Login(name=name, passphrase=team.people[name].passphrase))
    return auth.lookup(raw, csrf=csrf)


def restrict(team, sources, epoch=1):
    admin = identity(team, "manager")
    update = Account(
        passphrase=team.people["manager"].passphrase,
        name="reader1",
        epoch=epoch,
        role="analyst",
        enabled=True,
        sources=sources,
    )
    return team.directory.sensitive(admin, update, "accounts", team.directory.change)


def choice(view, verdict="dismiss"):
    return dict(verdict=verdict, evidence=[view["evidence"][0]["id"]])


def answer(reader, view, verdict="dismiss"):
    return reader("submit", ticket=view["ticket"], **choice(view, verdict))


def test_off_by_default_and_atomic_offline_enrollment(lab):
    reviewer = drill.client(lab, "reader1")
    with reject("not_found"):
        reviewer("list")
    with transaction(lab.site) as db:
        original = metadata(db, lab.site)
        pin = audit.anchor(db, lab.site)
        version = db.execute("PRAGMA user_version").fetchone()[0]
        assert "blind" not in original
    for roster in (
        {"reader1": "person-a", "reader2": "person-a"},
        {"reader1": "person-a", "reader2": "Person-A"},
        {"reader1": "person-a"},
    ):
        with reject("independent_reviewers"):
            blind.install(lab.site, lab.batch, reviewers=roster)
    for user in ("viewer", "manager", "absent"):
        with reject("forbidden"):
            blind.install(lab.site, lab.batch, reviewers={"reader1": "pa", user: "pb"})
    with reject("duplicate_key"):
        blind.install(lab.site, [lab.batch[0]] * 2, reviewers=drill.REVIEWERS)
    denied = deepcopy(lab.batch)
    denied[1]["evidence"][0]["source"] = "ssh/unregistered"
    with reject("forbidden"):
        blind.install(lab.site, denied, reviewers=drill.REVIEWERS)
    with transaction(lab.site) as db:
        assert metadata(db, lab.site) == original
        assert audit.anchor(db, lab.site) == pin
        assert not db.execute(
            "SELECT 1 FROM sqlite_master WHERE name LIKE 'team_blind_%'"
        ).fetchone()
    result = blind.install(lab.site, lab.batch, reviewers=drill.REVIEWERS)
    assert result["changed"] == 2 and len(reviewer("list")["items"]) == 2
    with transaction(lab.site) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == version
        assert metadata(db, lab.site)["id"] == original["id"]
    for reviewers, simulated in (
        ({"reader1": "pa", "other": "pb"}, True),
        (drill.REVIEWERS, False),
    ):
        with reject("study_conflict"):
            blind.install(lab.site, lab.batch, reviewers=reviewers, simulated=simulated)


def test_no_labels_or_private_content_until_both_independent_votes(study):
    a, b = study.left, study.right
    item = study.one
    seen = a("read", **item)
    assert seen["phase"] == "blind" and seen["ticket"]["stage"] == "initial"
    assert set(seen) == {
        "sample_id",
        "version",
        "simulated",
        "evidence",
        "ticket",
        "phase",
    }
    assert [e["offset_s"] for e in seen["evidence"]] == [0, 1, 2]
    assert seen["evidence"][0]["peer"] == seen["evidence"][1]["peer"]
    assert seen["evidence"][0]["source"] != seen["evidence"][1]["source"]
    private_inputs = (
        "reader1",
        "reader2",
        "person-a",
        "person-b",
        "192.0.2.",
        "private-account",
        "secret-event",
        "internal-scenario-name",
        "positive",
        "truth",
    )
    sensitive = (*private_inputs, "escalate", "review", "dismiss", "advice", "rule")
    listing = b("list")
    exported = a("export", **item)["packet"]
    encoded = encode([listing, seen, exported]).decode()
    assert not any(term in encoded for term in (*sensitive, "node-1", "node-2"))
    study.tick.value += 7
    assert a("read", **item) == seen
    waiting = answer(a, seen)
    assert waiting["phase"] == "waiting"
    assert (
        not {"advice", "rule", "initial", "comparison", "truth", "ticket"}
        & waiting.keys()
    )
    assert b("list") == listing
    second = b("read", **item)
    assert set(second) == set(seen) and second["evidence"] == seen["evidence"]
    assert second["ticket"] != seen["ticket"]
    assert not any(term in encode(second).decode() for term in sensitive)
    with reject("closed"):
        a("export", **item)
    study.tick.value += 4
    reveal2 = answer(b, second, "escalate")
    reveal1 = a("read", **item)
    for revealed, duration in ((reveal1, 7), (reveal2, 4)):
        assert revealed["phase"] == "reveal" and revealed["ticket"]["stage"] == "final"
        assert revealed["rule"] == "escalate" and revealed["advice"] == "review"
        assert revealed["initial"]["elapsed_s"] == duration
        assert not {"comparison", "truth", "final"} & revealed.keys()
    study.tick.value += 3
    waiting_final = answer(a, reveal1, "escalate")
    assert (
        waiting_final["phase"] == "waiting_final" and "comparison" not in waiting_final
    )
    assert b("read", **item) == reveal2
    study.tick.value += 5
    done2 = answer(b, reveal2, "escalate")
    done1 = a("read", **item)
    assert done1["phase"] == done2["phase"] == "complete"
    assert done1["final"]["elapsed_s"] == 3 and done2["final"]["elapsed_s"] == 8
    assert done1["comparison"] == dict(
        peer_initial=done2["initial"],
        peer_final=done2["final"],
        changed=True,
        peer_changed=False,
        initial_disagreement=True,
        final_disagreement=False,
    )
    assert "ticket" not in done1 and "truth" not in done1
    assert blind.verify(study.site)["completed"] == 1
    with transaction(study.site) as db:
        events = audit.export(db, study.site)
        payloads = encode(
            [e["payload"] for e in events if e["event_type"].startswith("blind.")]
        )
        body = db.execute(
            "SELECT body FROM team_blind_versions WHERE sample_id=?",
            (item["sample_id"],),
        ).fetchone()[0]
    assert not any(term in payloads.decode() for term in sensitive)
    # Signed private records need the suggestions for the second round. Only
    # their post-vote projection may include those values.
    assert not any(term in body for term in private_inputs)
    stored = json.loads(body)
    assert (stored["rule"], stored["advice"]) == ("escalate", "review")


def test_current_authenticated_account_is_the_only_authority(study):
    item = study.one
    for user in ("other", "manager", "viewer"):
        post = drill.client(study, user)
        with reject("forbidden"):
            post("list")
        with reject("forbidden"):
            post("read", **item)
    actor = identity(study, "reader1")
    with transaction(study.site, write=True) as db, reject("login"):
        blind.handle(
            db,
            study.site,
            replace(actor, name="reader2"),
            "blind/list",
            blind.Command(),
        )
    view = study.left("read", **item)
    payload = dict(ticket=view["ticket"], **choice(view))
    with reject("credentials"):
        study.left("submit", passphrase=secrets.token_urlsafe(27), **payload)
    with reject("invalid_packet"):
        study.right("submit", **payload)
    for extra in ({"reviewer": "reader2"}, {"elapsed_s": 0}, {"advice": "dismiss"}):
        with pytest.raises(ValidationError):
            study.left("submit", **payload, **extra)
    alias = drill.client(study, "reader1")
    assert alias("read", **item) == view
    assert alias("submit", **payload)["phase"] == "waiting"
    with reject("duplicate"):
        study.left("submit", **payload)
    with reject("conflict"):
        study.left("submit", **{**payload, "verdict": "review"})
    assert study.left("read", **item)["phase"] == "waiting"
    assert blind.verify(study.site)["initial"] == 1


def test_signed_files_tamper_conflict_and_sealed_elapsed(study):
    a, b = study.left, study.right
    item = study.one
    packet = json.loads(encode(a("export", **item)["packet"]))
    selection = choice(packet)
    for field in ("phase", "evidence", "rule", "ticket"):
        changed = deepcopy(packet)
        if field == "phase":
            changed["phase"] = "reveal"
        if field == "evidence":
            changed["evidence"][0]["kind"] = "success"
        if field == "rule":
            changed["rule"] = "review"
        if field == "ticket":
            changed["ticket"]["expires"] += 1
        with reject("invalid_packet"):
            a("seal", packet=changed, **selection)
    study.tick.value += 19
    sealed = a("seal", packet=packet, **selection)["submission"]
    contrary = a("seal", packet=packet, **choice(packet, "review"))["submission"]
    assert set(sealed) == {"ticket", "verdict", "evidence", "elapsed_s", "signature"}
    assert sealed["elapsed_s"] == 19
    with reject("invalid_packet"):
        b("import", submission=sealed)
    for update in (
        dict(verdict="review"),
        dict(elapsed_s=0),
        dict(evidence=["0" * 32]),
    ):
        with reject("invalid_packet"):
            a("import", submission={**sealed, **update})
    study.tick.value += 60
    new_session = drill.client(study, "reader1")
    assert (
        new_session("import", submission=json.loads(encode(sealed)))["phase"]
        == "waiting"
    )
    with reject("duplicate"):
        a("import", submission=sealed)
    with reject("conflict"):
        a("import", submission=contrary)
    answer(b, b("read", **item))
    view = a("read", **item)
    assert view["initial"] == {**selection, "elapsed_s": 19}
    final_packet = a("export", **item)["packet"]
    assert (
        final_packet["initial"] == view["initial"] and "comparison" not in final_packet
    )
    study.tick.value += 3
    submitted = a("seal", packet=final_packet, **choice(view, "review"))["submission"]
    assert a("import", submission=submitted)["phase"] == "waiting_final"
    with transaction(study.site) as db:
        events = audit.export(db, study.site)
    assert [
        event["payload"]["reason"]
        for event in events
        if event["event_type"] == "blind.rejected"
    ] == ["duplicate", "conflict"]


def test_no_out_of_scope_access_even_after_relogin_and_restore(study):
    a = study.left
    packet = a("export", **study.one)["packet"]
    submission = a("seal", packet=packet, **choice(packet))["submission"]
    restrict(study, ["ssh/node-2"])
    with reject("login"):
        a("list")
    limited = drill.client(study, "reader1")
    listing = limited("list")["items"]
    assert [row["sample_id"] for row in listing] == [study.two["sample_id"]]
    for action, params in (
        ("read", study.one),
        ("export", study.one),
        ("submit", dict(ticket=packet["ticket"], **choice(packet))),
        ("seal", dict(packet=packet, **choice(packet))),
        ("import", dict(submission=submission)),
    ):
        with reject("not_found"):
            limited(action, **params)
    with reject("forbidden"):
        blind.install(study.site, study.batch, reviewers=drill.REVIEWERS)
    restrict(study, ["ssh/node-1", "ssh/node-2"], epoch=2)
    restored = drill.client(study, "reader1")
    with reject("invalid_packet"):
        restored("import", submission=submission)
    assert restored("read", **study.one)["ticket"] != packet["ticket"]


def test_registered_service_is_rechecked_on_every_access(tmp_path):
    root = tmp_path / "http-sandbox"
    root.mkdir(mode=0o700)
    team = drill.workspace(root, {"ssh/node-1"}, http_services=("shop", "accounts"))
    item = drill.synthetic(1)[0]
    event = item["evidence"][0]
    event.update(source="http/web", kind="http", status=404)
    with reject("forbidden"):
        blind.install(team.site, [item], reviewers=drill.REVIEWERS)
    event["service"] = "unregistered"
    with reject("forbidden"):
        blind.install(team.site, [item], reviewers=drill.REVIEWERS)
    event["service"] = "shop"
    selected = blind.install(team.site, [item], reviewers=drill.REVIEWERS)["items"][0]
    first = drill.client(team, "reader1")
    packet = first("export", **selected)["packet"]
    assert packet["evidence"][0]["channel"] == "http"
    assert "shop" not in encode(packet).decode()
    sealed = first("seal", packet=packet, **choice(packet))["submission"]
    # Simulate removal from the signed service catalog, retaining source access.
    with transaction(team.site, write=True) as db:
        meta = metadata(db, team.site)
        meta["sources"]["http"][0]["services"] = ["accounts"]
        update_meta(db, team.site, meta)
    assert first("list")["items"] == []
    with reject("not_found"):
        first("read", **selected)
    with reject("not_found"):
        first("export", **selected)
    with reject("not_found"):
        first("import", submission=sealed)


def test_expiry_is_exclusive_and_refresh_does_not_reset_first_open(study):
    a = study.left
    packet = a("export", **study.one)["packet"]
    signed = a("seal", packet=packet, **choice(packet))["submission"]
    study.tick.value += blind.TTL
    again = drill.client(study, "reader1")
    with reject("expired"):
        again("import", submission=signed)
    with reject("expired"):
        answer(again, packet)
    current = again("read", **study.one)
    assert current["ticket"]["issued"] == packet["ticket"]["expires"]
    with reject("expired"):
        again("import", submission=signed)
    study.tick.value -= 1
    rolled = drill.client(study, "reader1")
    with reject("clock"):
        rolled("read", **study.one)
    study.tick.value += 5
    answer(again, current)
    peer = drill.client(study, "reader2")
    answer(peer, peer("read", **study.one))
    assert again("read", **study.one)["initial"]["elapsed_s"] == blind.TTL + 4


def test_versioned_replacement_idempotent_reorder_and_no_resurrection(study):
    a = study.left
    packet = a("export", **study.one)["packet"]
    signed = a("seal", packet=packet, **choice(packet))["submission"]
    answer(study.right, study.right("read", **study.one), "escalate")
    batch = deepcopy(study.batch)
    batch[0]["evidence"].reverse()
    same = blind.install(study.site, batch, reviewers=drill.REVIEWERS)
    assert same == {**study.installed, "changed": 0}
    assert a("read", **study.one)["ticket"] == packet["ticket"]
    selector = study.one
    for field, value in (
        ("truth", "negative"),
        ("advice", "dismiss"),
        ("rule", "review"),
    ):
        batch[0][field] = value
        changed = blind.install(study.site, batch, reviewers=drill.REVIEWERS)
        assert changed["changed"] == 1 and changed["items"][1] == study.two
        new = changed["items"][0]
        assert new["sample_id"] == selector["sample_id"]
        assert new["version"] != selector["version"]
        with reject("stale"):
            a("read", **selector)
        selector = new
    restored = blind.install(study.site, study.batch, reviewers=drill.REVIEWERS)[
        "items"
    ][0]
    assert restored != selector and restored != study.one
    for action, params in (
        ("read", study.one),
        ("export", study.one),
        ("submit", dict(ticket=packet["ticket"], **choice(packet))),
        ("seal", dict(packet=packet, **choice(packet))),
        ("import", dict(submission=signed)),
    ):
        with reject("stale"):
            a(action, **params)
    assert study.right("read", **restored)["phase"] == "blind"
    assert blind.verify(study.site) == dict(
        simulated=True, count=2, versions=6, initial=1, final=0, completed=0
    )


def test_invalid_evidence_bounds_and_raw_fields_cannot_enter(study):
    a = study.left
    item = study.one
    view = a("read", **item)
    reference = view["evidence"][0]["id"]
    unrelated = a("read", **study.two)["evidence"][0]["id"]
    for refs in ([reference, reference], [unrelated], ["f" * 32]):
        with reject("invalid_evidence"):
            a("submit", ticket=view["ticket"], verdict="review", evidence=refs)
    for refs in ([reference] * 33, [], ["raw-identifier"]):
        with pytest.raises(ValidationError):
            a("submit", ticket=view["ticket"], verdict="review", evidence=refs)
    event = study.batch[0]["evidence"][0]
    for evidence in (
        [{**event, "raw": "untrusted-raw-text"}],
        [event, event],
        [{**event, "at": True}],
        [{**event, "kind": "escalate"}],
        [{**event, "ref": str(i)} for i in range(33)],
    ):
        with pytest.raises(ValidationError):
            blind.install(
                study.site,
                [{**study.batch[0], "evidence": evidence}],
                reviewers=drill.REVIEWERS,
            )
    assert blind.verify(study.site)["initial"] == 0


def test_maximum_signed_packet_and_confirmation_fit_http_ceiling(study):
    sample = study.batch[0]
    sample["evidence"] = [
        {
            **sample["evidence"][0],
            "ref": "event-" + str(i),
            "port": 65535,
            "status": 599,
            "at": 253402257599 if i else 1,
        }
        for i in range(blind.MAX_POINTS)
    ]
    selector = blind.install(study.site, [sample], reviewers=drill.REVIEWERS)["items"][
        0
    ]
    a, b = study.left, study.right
    view = a("read", **selector)
    refs = [e["id"] for e in view["evidence"]]
    a("submit", ticket=view["ticket"], verdict="escalate", evidence=refs)
    answer(b, b("read", **selector))
    packet = a("export", **selector)["packet"]
    request = dict(packet=packet, verdict="escalate", evidence=refs)
    widest = chr(0x1F642) * 256
    assert len(widest.encode()) == 1024
    assert len(encode(dict(**request, passphrase=widest))) <= 16384
    sealed = a("seal", **request)["submission"]
    assert a("import", submission=sealed)["phase"] == "waiting_final"


def test_parallel_aliases_cannot_double_submit(study):
    a = study.left
    alias = drill.client(study, "reader1")
    view = a("read", **study.one)
    gate = Barrier(2)

    def submit(args):
        reader, verdict = args
        gate.wait(timeout=5)
        try:
            return answer(reader, view, verdict)["phase"]
        except Rejected as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(submit, [(a, "dismiss"), (alias, "review")]))
    assert sorted(results) == ["conflict", "waiting"]
    assert blind.verify(study.site)["initial"] == 1


def test_failure_of_audit_rolls_back_answer_and_manifest(study):
    a = study.left
    view = a("read", **study.one)
    with transaction(study.site, write=True) as db:
        before = metadata(db, study.site)
        pin = audit.anchor(db, study.site)
        db.execute(
            """CREATE TRIGGER stop_answer BEFORE INSERT ON team_audit
            WHEN NEW.body LIKE '%blind.submitted%'
            BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END"""
        )
    with pytest.raises(sqlite3.IntegrityError):
        answer(a, view)
    with transaction(study.site, write=True) as db:
        assert metadata(db, study.site) == before
        assert audit.anchor(db, study.site) == pin
        db.execute("DROP TRIGGER stop_answer")
    assert blind.verify(study.site)["initial"] == 0
    assert a("read", **study.one) == view
    assert answer(a, view)["phase"] == "waiting"


def test_valid_old_signed_rows_cannot_erase_a_decision(study):
    a = study.left
    view = a("read", **study.one)
    with transaction(study.site) as db:
        meta = db.execute("SELECT * FROM team_meta").fetchone()
        index = db.execute("SELECT * FROM team_blind_index").fetchone()
        row = db.execute(
            "SELECT * FROM team_blind_versions WHERE sample_id=?",
            (study.one["sample_id"],),
        ).fetchone()
    answer(a, view)
    with transaction(study.site, write=True) as db:
        db.execute(
            "INSERT OR REPLACE INTO team_blind_versions VALUES(?,?,?,?)", tuple(row)
        )
    with pytest.raises(IntegrityError):
        a("read", **study.one)
    with transaction(study.site, write=True) as db:
        db.execute("INSERT OR REPLACE INTO team_meta VALUES(?,?,?)", tuple(meta))
        db.execute(
            "INSERT OR REPLACE INTO team_blind_index VALUES(?,?,?)", tuple(index)
        )
    with pytest.raises(IntegrityError):
        answer(a, view)


def test_archive_verification_detects_missing_prior_evidence(study):
    sample = study.batch[0]
    sample["evidence"][0]["at"] += 123
    blind.install(study.site, [sample], reviewers=drill.REVIEWERS)
    assert blind.verify(study.site)["versions"] == 3
    with transaction(study.site, write=True) as db:
        db.execute(
            "DELETE FROM team_blind_versions WHERE sample_id=? AND revision=1",
            (study.one["sample_id"],),
        )
    with pytest.raises(IntegrityError):
        blind.verify(study.site)


def test_thirty_synthetic_samples_have_checkable_evidence_and_no_human_claims(tmp_path):
    result = drill.simulate()
    report = result["report"]
    assert report["samples"] == report["exported"] == report["imported"] == 30
    assert report["initial_decisions"] == report["final_decisions"] == 60
    assert report["changed"] > 0 and report["initial_disagreements"] > 0
    assert report["audit_events"] == dict(
        opened=90, exported=30, sealed=31, imported=30, submitted=90, rejected=2
    )
    assert all("events" not in row and "denied" not in row for row in result["samples"])
    for mutation in ("omitted", "account", "sequence", "opaque", "extra", "denied"):
        altered = deepcopy(result)
        one = altered["records"][0]
        events = one["events"]
        if mutation == "omitted":
            del events[1]
        elif mutation == "account":
            events[0]["actor"] = 2
        elif mutation == "sequence":
            events[1]["seq"] = events[0]["seq"]
        elif mutation == "opaque":
            events[0]["digest"] = "sha256:" + "0" * 64
        elif mutation == "extra":
            events[0]["private"] = "disallowed"
        else:
            one["denied"][0][1] = "duplicate"
        with pytest.raises(ValueError):
            drill.validate(altered)
    assert (
        report["real_reviewers"]
        == report["real_model_calls"]
        == report["external_actions"]
        == 0
    )
    assert all(
        report[k] == "未评估"
        for k in ("real_agreement", "real_model_improvement", "real_time_saved")
    )
    root = tmp_path / "redacted"
    assert drill.write(result, root) == report
    with pytest.raises(FileExistsError):
        drill.write(result, root)
    for file in root.iterdir():
        assert not file.stat().st_mode & 0o077
        data = file.read_text()
        for marker in (
            "node-",
            "192.0.2.",
            "practice-",
            "session",
            "passphrase",
            "reader1",
            "truth",
            "token",
            "ticket",
        ):
            assert marker not in data
    samples = root / "samples.json"
    assert all(
        term not in samples.read_text()
        for term in ("verdict", "rule", "advice", "changed")
    )
    assert drill.verify(root) == report
    samples.write_bytes(samples.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        drill.verify(root)
    tampered = deepcopy(result)
    tampered["records"][0]["initial"][0]["elapsed_s"] += 1
    with pytest.raises(ValueError):
        drill.validate(tampered)
    result["records"][0]["initial"][0]["evidence"] = ["0" * 32]
    with pytest.raises(ValueError):
        drill.validate(result)


def test_a_known_expired_ticket_cannot_revive_without_reissue(study):
    opened = study.left("read", **study.one)
    start = study.tick.value
    study.tick.value += blind.TTL
    expired = drill.client(study, "reader1")
    with reject("expired"):
        answer(expired, opened)
    study.tick.value -= 1
    rollback = drill.client(study, "reader1")
    with reject("clock"):
        answer(rollback, opened)
    study.tick.value = start + blind.TTL + 1
    with transaction(study.site) as db:
        assert (
            sum(
                entry["event_type"] == "blind.expired"
                for entry in audit.export(db, study.site)
            )
            == 1
        )
        assert metadata(db, study.site)["blind"]["sequence"] > 0
    # Reconstruct the directory after closing every prior request connection.
    from app.team.identity import Directory

    study.directory = Directory(study.site, study.directory.enrolled)
    fresh = drill.client(study, "reader1")
    view = fresh("read", **study.one)
    assert view["ticket"] != opened["ticket"]
    answer(fresh, view)
    peer = drill.client(study, "reader2")
    answer(peer, peer("read", **study.one))
    assert fresh("read", **study.one)["initial"]["elapsed_s"] == blind.TTL + 1
