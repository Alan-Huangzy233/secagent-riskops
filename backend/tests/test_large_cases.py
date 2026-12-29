"""A case with more lines than one look may read opens, and one can go through all of its lines. Made-up lines only."""
from dataclasses import replace
import json
import random
import time

import pytest
from fastapi.testclient import TestClient

from app.investigation import cases, large_cases, links
from app.investigation.access import Rejected, Viewer
from app.investigation.search import reader
from app.live_api import create_app
from app.telemetry.config import LiveConfig, SourceConfig
from app.telemetry.joint_case_contract import CaseStoreError
from test_evidence_base import ACCEPTED, FAILED, INVALID, hub as hub  # noqa: F401
from test_live_api import PASSWORD, password_hash as password_hash  # noqa: F401

ALL = Viewer("operator", "pilot", None, True, True)


@pytest.fixture
def many(monkeypatch):
    """A hundred lines are many here."""
    monkeypatch.setattr(large_cases, "MANY", 100)


class Desk:
    """One operator at the page of the investigation view."""

    def __init__(self, hub, password_hash):
        config = LiveConfig(database_path=str(hub.store.path), notifications_enabled=False, operator_username="operator",
                            operator_password_pbkdf2=password_hash, sources=[SourceConfig(id=name, hostname=name, token_sha256=str(place) * 64)
                                                                             for place, name in enumerate(("a", "b"))])
        self.hub, self.app = hub, create_app(config, store=hub.store)

    def __enter__(self):
        self.client = TestClient(self.app, base_url="https://console.example.invalid").__enter__()
        self.client.auth = ("operator", PASSWORD)
        self.client.headers["X-RiskOps-CSRF"] = self.client.get("/api/soc").json()["csrf"]
        return self

    def __exit__(self, *problem):
        self.client.__exit__(*problem)

    @property
    def case(self):
        with self.hub.store._connection() as db:
            return db.execute("SELECT incident_id FROM incidents WHERE status!='merged' ORDER BY failure_count DESC").fetchone()[0]

    def ask(self, status=200, **more):
        answer = self.client.post("/api/soc/case", json={"incident_id": self.case, **more})
        assert answer.status_code == status, answer.text
        return answer.json()

    def review(self, view, state, status=200):
        answer = self.client.post("/api/soc/review", json={"incident_id": self.case, "version": view["case"]["version"], "state": state, "note": "核对"})
        assert answer.status_code == status, answer.text

    def stored(self):
        """All lines of the case in the order in which they have to be shown."""
        with self.hub.store._connection() as db:
            return [tuple(row) for row in db.execute(
                "SELECT source_id,event_id FROM incident_evidence WHERE incident_id=? ORDER BY event_ts,source_id,event_id", (self.case,))]


@pytest.fixture
def desk(hub, password_hash):  # noqa: F811
    with Desk(hub, password_hash) as one:
        yield one


def shown(view):
    return [(event["source_id"], event["event_id"]) for event in view["events"]]


def walk(desk, way, meanwhile=lambda: None):
    """From one end to the other, as the buttons do it."""
    up = way == "after"
    view, seen = desk.ask(lines="first" if up else "last"), []
    while True:
        assert len(view["events"]) <= large_cases.PAGE
        seen = seen + shown(view) if up else shown(view) + seen
        if not view["lines"][way]:
            return seen
        source, event = shown(view)[-1 if up else 0]
        meanwhile()
        view = desk.ask(lines=way, line=event, line_source=source)


def test_it_opens_with_its_first_and_last_lines(hub, desk, many):  # noqa: F811
    hub.attack(250)
    view, all_lines = desk.ask(), desk.stored()
    assert view["lines"] == {"total": 250, "gap": 10, "before": False, "after": False}
    assert shown(view) == all_lines[:10] + all_lines[-30:]
    facts = view["case"]
    assert (facts["evidence_count"], facts["failure_count"], facts["success_count"], facts["source_ids"], facts["evidence_sha256"]) == (250, 250, 0, ["a"], None)
    assert facts["assessment"]["score"] is not None and view["ai"]["evidence_count"] == 250


def test_one_can_go_through_all_lines_in_both_directions(hub, desk, many):  # noqa: F811
    hub.attack(130)
    for way in ("after", "before"):
        assert walk(desk, way) == desk.stored()
    first, last = desk.ask(lines="first"), desk.ask(lines="last")
    assert (first["lines"]["before"], first["lines"]["after"], last["lines"]["before"], last["lines"]["after"]) == (False, True, True, False)


@pytest.mark.parametrize("seed", range(4))
def test_lines_of_the_same_second_are_neither_left_out_nor_shown_twice(hub, desk, many, seed):  # noqa: F811
    dice = random.Random(seed)
    for _ in range(12):
        at = hub.at + dice.choice([0, 0, 1, 30])
        hub.deliver(*((at + dice.choice([0, 0, 0, 2]), INVALID, f"user{i % 5}") for i in range(dice.randint(5, 40))), source=dice.choice("ab"))
    if len(desk.stored()) <= 100:
        hub.attack(100)
    assert walk(desk, "after") == walk(desk, "before") == desk.stored()


def test_new_lines_do_not_disturb_whoever_is_reading(hub, desk, many):  # noqa: F811
    hub.attack(150)
    before = desk.stored()
    assert walk(desk, "before", meanwhile=lambda: hub.attack(3)) == before
    assert walk(desk, "after", meanwhile=lambda: hub.attack(3)) == desk.stored()


def test_more_refused_attempts_do_not_make_another_version_but_everything_else_does(hub, desk, many):  # noqa: F811
    hub.attack(150, text=FAILED)
    view = desk.ask()
    hub.attack(50, text=FAILED)
    again = desk.ask()
    assert again["case"]["version"] == view["case"]["version"] and again["case"]["evidence_count"] == 200
    desk.review(view, "acknowledged")               # Lines have come while the note was written.
    desk.review(view, "resolved", status=409)       # But the case was reviewed meanwhile.
    versions = [desk.ask()["case"]["version"]]
    for change in (lambda: hub.deliver((hub.at + 5, FAILED, "root"), source="b"), lambda: hub.deliver((hub.at + 9, ACCEPTED, "user1"))):
        change()
        versions.append(desk.ask()["case"]["version"])
    assert len(set(versions)) == 3


def test_whoever_is_reading_hears_about_a_login_that_worked(hub, desk, many):  # noqa: F811
    """Refused attempts do not disturb a step. Everything that makes another version stops it, like a page of a small case."""
    hub.attack(150, text=FAILED)
    view = desk.ask()
    source, event = shown(view)[9]
    step = dict(lines="after", line=event, line_source=source, version=view["case"]["version"])
    hub.attack(20, text=FAILED)
    assert desk.ask(**step)["case"]["evidence_count"] == 170
    hub.deliver((hub.at + 5, ACCEPTED, "user1"))
    assert desk.ask(status=409, **step) == {"code": "evidence_changed"}
    assert desk.ask(**{**step, "version": desk.ask()["case"]["version"]})["case"]["success_count"] == 1
    desk.ask(status=409, version="0" * 64)


def test_the_list_does_not_read_the_lines_of_a_large_case(hub, desk, many):  # noqa: F811
    """With some large cases it would never end. A small case is still compared with all of its lines."""
    hub.attack(120)
    hub.deliver(*((hub.at + i, INVALID, "x", "198.51.100.99") for i in range(1, 9)))
    query = dict(channel="ssh", start="2026-09-20T00:00:00+00:00", end="2026-09-21T00:00:00+00:00")

    def listed():
        group, = desk.client.post("/api/soc/search", json=query).json()["groups"]
        return group["status"], sorted(item["src_ip"] for item in group["items"])
    assert listed() == ("ok", ["198.51.100.7", "198.51.100.99"])
    with hub.store._connection(write=True) as db:       # Lines of a server that nobody has enrolled, in both cases.
        db.execute("UPDATE incident_evidence SET source_id='unknown' WHERE rowid IN (SELECT min(rowid) FROM incident_evidence GROUP BY incident_id)")
    assert listed() == ("ok", ["198.51.100.7"])


def test_the_longest_line_number_can_be_a_place(hub, desk, many):  # noqa: F811
    hub.attack(120)
    with hub.store._connection(write=True) as db:
        name = "n" * 512
        db.execute("UPDATE incident_evidence SET event_id=?,snapshot_json=json_set(snapshot_json,'$.event_id',?) WHERE event_id=?", (name, name, desk.stored()[50][1]))
    assert shown(desk.ask(lines="after", line=name, line_source="a")) == desk.stored()[51:91]


def test_a_small_case_stays_as_it_was(hub, desk, many):  # noqa: F811
    hub.attack(100)
    view = desk.ask()
    assert view["lines"] is None and len(view["events"]) == 40 and len(view["case"]["evidence_sha256"]) == 64
    assert len(desk.ask(page=3, version=view["case"]["version"])["events"]) == 20
    desk.ask(status=422, lines="last")
    hub.attack(1)
    assert desk.ask()["lines"]["total"] == 101      # One line more, and page numbers would no longer hold.
    desk.ask(status=409, page=2, version=view["case"]["version"])


@pytest.mark.parametrize("lines", [15, 40, 41, 60])
def test_few_lines_can_be_too_long_as_well(hub, desk, monkeypatch, lines):  # noqa: F811
    hub.attack(lines)
    assert desk.ask()["lines"] is None
    monkeypatch.setattr(large_cases, "MANY_BYTES", 3000)
    view = desk.ask()
    assert view["lines"] == {"total": lines, "gap": None if lines <= 40 else 10, "before": False, "after": False}
    assert view["case"]["evidence_sha256"] is None and walk(desk, "after") == desk.stored() and len(set(shown(view))) == len(view["events"]) == min(lines, 40)


def test_a_place_has_to_be_a_line_of_this_case(hub, desk, many):  # noqa: F811
    hub.attack(120)
    source, event = desk.stored()[50]
    hub.deliver(*((hub.at + i, INVALID, "x", "198.51.100.99") for i in range(1, 9)))
    with hub.store._connection() as db:
        other = db.execute("SELECT event_id FROM incident_evidence WHERE incident_id!=?", (desk.case,)).fetchone()[0]
    for line in ("nothing", other):
        desk.ask(status=409, lines="after", line=line, line_source=source)
    for wrong in ({"lines": "after"}, {"lines": "before", "line": event}, {"line": event, "line_source": source}, {"lines": "first", "line": event, "line_source": source},
                  {"lines": "last", "page": 2}, {"lines": "last", "channel": "http"}, {"lines": "middle"}):
        desk.ask(status=422, **wrong)


def test_every_server_of_the_case_has_to_be_allowed(hub, desk, many):  # noqa: F811
    hub.attack(120)
    hub.deliver((hub.at + 1, INVALID, "x"), source="b")
    state, request = desk.app.state, cases.Case(incident_id=desk.case)
    assert cases.detail(state, ALL, request)["case"]["source_ids"] == ["a", "b"]
    with pytest.raises(Rejected):
        cases.detail(state, replace(ALL, sources=frozenset({"ssh/a"})), request)


def test_a_line_of_a_server_that_the_case_does_not_name_is_not_shown(hub, desk, many):  # noqa: F811
    """The servers of a large case are not looked up in all of its lines, so every line is compared when it is shown."""
    hub.attack(120)
    with hub.store._connection(write=True) as db:
        db.execute("UPDATE incident_evidence SET source_id='b',snapshot_json=json_set(snapshot_json,'$.source_id','b') WHERE event_id=?", (desk.stored()[60][1],))
    assert len(desk.ask()["events"]) == 40
    source, event = desk.stored()[40]
    assert desk.ask(status=409, lines="after", line=event, line_source=source) == {"code": "evidence_changed"}
    with hub.store._connection(write=True) as db:       # The model's preview has more lines than the first view shows.
        db.execute("UPDATE incident_evidence SET source_id='b',snapshot_json=json_set(snapshot_json,'$.source_id','b') WHERE event_id=?", (desk.stored()[-35][1],))
    assert desk.ask(status=409) == {"code": "evidence_changed"}


def test_whoever_needs_a_digest_over_all_lines_is_refused(hub, desk, many):  # noqa: F811
    hub.attack(120)
    with reader(hub.store.path, bytes_limit=524288) as db, pytest.raises(Rejected, match="case_too_large"):
        cases._identity(db, desk.app.state, ALL, desk.case)


def test_a_linked_case_finds_the_same_lines_as_in_a_small_one(hub, desk):  # noqa: F811
    hub.attack(40)
    kept = set()
    with hub.store._connection() as db:
        for row in db.execute("SELECT * FROM incident_evidence WHERE incident_id=?", (desk.case,)):
            links.retain(kept, row, json.loads(row["snapshot_json"]))
    source, event, at, peer, kind = next(iter(kept))
    with large_cases.stored(hub.store, desk.case) as stored:
        assert len(kept) == 40 and all(reference in stored for reference in kept)
        for other in ((source, "nothing", at, peer, kind), ("b", event, at, peer, kind), (source, event, at + 1, peer, kind), (source, event, at, "198.51.100.8", kind)):
            assert other not in stored
        assert (source, event, at, peer, kind) not in large_cases.Stored(stored.db, "another")
        began = time.monotonic()
        assert sum((source, event, at, peer, kind) in stored for _ in range(3000)) == 3000 and time.monotonic() - began < 1.5      # One connection for all.
        stored.db.set_progress_handler(lambda: 1, 1)
        with pytest.raises(CaseStoreError, match="joint_store_busy"):
            (source, event, at, peer, kind) in stored       # noqa: B015
        stored.db.set_progress_handler(None, 0)


def test_a_case_of_real_size_opens_within_the_limits(hub, desk):  # noqa: F811
    hub.attack(12_000)
    began = time.monotonic()
    view = desk.ask()
    middle = desk.stored()[6000]
    window = desk.ask(lines="after", line=middle[1], line_source=middle[0])
    assert time.monotonic() - began < 4
    assert view["lines"]["total"] == 12_000 and shown(window) == desk.stored()[6001:6041]
