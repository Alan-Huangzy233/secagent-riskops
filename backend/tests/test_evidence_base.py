"""A large case costs no more per delivery than a small one, and its numbers are those of all its lines. Made-up lines only."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import random
import re

import pytest

from app.reduction.score import assess_summary
from app.telemetry import evidence_base, scoring, store as module
from app.telemetry.store import TelemetryStore

NOW = datetime(2026, 9, 20, 12, tzinfo=timezone.utc)
PEER = "198.51.100.7"
FAILED, INVALID, CLOSED, ACCEPTED = ("Failed password for {} from {} port 4 ssh2", "Failed password for invalid user {} from {} port 4 ssh2",
                                     "Connection closed by authenticating user {} {} port 4 [preauth]", "Accepted password for {} from {} port 4 ssh2")


class Hub:
    def __init__(self, path, monkeypatch):
        self.store, self.at, self.number = TelemetryStore(path / "live.sqlite"), 0, 0
        monkeypatch.setattr(module, "_now", lambda: NOW + timedelta(seconds=self.at))

    def deliver(self, *lines, source="a", host=None):
        """Each line: seconds after NOW, text, name, address. The hub's clock is at the latest line."""
        records = []
        for at, text, name, *peer in lines:
            self.number, self.at = self.number + 1, max(self.at, at)
            records.append({"event_id": f"{self.number:06}", "timestamp": (NOW + timedelta(seconds=at)).isoformat(), "identifier": "sshd",
                            "message": text.format(name, *(peer or [PEER]))})
        return self.store.ingest(source, host or source, f"batch-{self.number}", records)

    def attack(self, count, start=None, *, text=INVALID, every=20, source="a"):
        start = self.at + every if start is None else start
        for first in range(0, count, 400):
            self.deliver(*((start + i * every, text, f"user{i % 7}") for i in range(first, min(count, first + 400))), source=source)

    def kept(self):
        with self.store._connection() as db:
            return {row[0]: row[1] for row in db.execute("SELECT incident_id,last_row FROM incident_evidence_base")}

    def check(self):
        """What is stored of every case is what all its lines say, computed in the plain way. Returns the number of lines of the cases."""
        sizes = []
        with self.store._connection() as db:
            for case, in db.execute("SELECT incident_id FROM incidents WHERE status!='merged' ORDER BY incident_id").fetchall():
                lines = [{**json.loads(row["snapshot_json"]), "source": row["source_id"], "ts": row["event_ts"]} for row in
                         db.execute("SELECT * FROM incident_evidence WHERE incident_id=?", (case,))]
                failed = [line for line in lines if line["event_type"] in module._FAILURE_TYPES]
                logins = [line for line in lines if line["event_type"] == "auth_success"]
                refused = [line for line in lines if line["event_type"] in ("auth_failure", "invalid_user")]
                late = sum(sum(other["source"] == line["source"] and other["src_ip"] == line["src_ip"] and line["ts"] - 1800 <= other["ts"] < line["ts"]
                               for other in refused) >= 3 for line in logins)
                names = {line["ssh_user"] for line in lines if line["ssh_user"]}
                unknown = {line["ssh_user"] for line in lines if line["event_type"] == "invalid_user" or "invalid user " in line["message"].lower()}
                known = {line["ssh_user"] for line in lines if line["event_type"] == "auth_failure" and line["ssh_user"]} - unknown - {"root"}
                times = [line["ts"] for line in lines]
                score = assess_summary(failure_count=len(failed), success_count=late, existing_accounts=len(known),
                                       host_count=len({line["source"] for line in lines}), span=max(times) - min(times))
                assert tuple(db.execute("SELECT success_count,evidence_count,username_count,usernames_json FROM incident_details WHERE incident_id=?", (case,)).fetchone()) \
                    == (len(logins), len(lines), len(names), json.dumps(sorted(names)[:100], ensure_ascii=False, separators=(",", ":")))
                assert tuple(db.execute("SELECT failure_count,first_ts,last_ts FROM incidents WHERE incident_id=?", (case,)).fetchone()) \
                    == (len(failed), min(times), max(times))
                assert {row[0]: row[1] for row in db.execute("SELECT source_id,hostname FROM incident_sources WHERE incident_id=?", (case,))} \
                    == {source: max(line["hostname"] for line in lines if line["source"] == source) for source in {line["source"] for line in lines}}
                assert tuple(db.execute("SELECT score,priority,surfaced,reasons_json,evidence_count FROM incident_scores WHERE incident_id=?", (case,)).fetchone()) \
                    == (score.score, score.priority, score.surfaced, json.dumps(score.reasons, ensure_ascii=False), len(lines))
                sizes.append(len(lines))
        return sizes


@pytest.fixture
def hub(tmp_path, monkeypatch):
    return Hub(tmp_path, monkeypatch)


@pytest.mark.parametrize("seed", range(6))
@pytest.mark.parametrize("large,near", [(8, 25), (1, 0), (15, 10**9)])
def test_the_numbers_are_those_of_all_lines_after_every_delivery(hub, monkeypatch, seed, large, near):
    monkeypatch.setattr(evidence_base, "LARGE", large)
    monkeypatch.setattr(evidence_base, "NEAR", near)
    dice, now, used = random.Random(seed), 0, 0
    for step in range(45):
        now += dice.choice([20, 120, 120, 900, 900, 4000])
        old = dice.choice([0, 0, 0, 0, 0, 1700, 9000, 40000])     # A server that was away delivers its lines late.
        hub.deliver(*((now - old - dice.choice([0, 0, 1, 30, 600, 1800]) * dice.random(), dice.choice([FAILED, FAILED, INVALID, CLOSED, ACCEPTED]),
                       dice.choice(["root", "admin", "Müller", "用户", "test", "deploy"]), dice.choice([PEER, PEER, PEER, "2001:db8::5"]))
                      for _ in range(dice.choice([1, 2, 4, 9]))), source=dice.choice("abc"), host=dice.choice([None, None, "renamed"]))
        what = dice.random()
        if what < .05:
            hub.store.rebuild_detections()
        elif what < .1:
            with monkeypatch.context() as older:    # The parser of an older release did not know the names.
                older.setattr(module, "_classify", lambda message, *_, known=module._classify: (*known(message, *_)[:2], None))
                hub.store.reparse_sshd()
            hub.check()
            hub.store.reparse_sshd()
        used += bool(hub.kept())
        sizes = hub.check()
    assert used > 20 and max(sizes) > 30


@pytest.mark.parametrize("seed", range(8))
def test_the_numbers_of_any_evidence_in_any_order(hub, monkeypatch, seed):
    """Also of lines that the present rules would not link: a login that only a later line, which came late, makes suspicious."""
    monkeypatch.setattr(evidence_base, "LARGE", 6)
    monkeypatch.setattr(evidence_base, "NEAR", 12)
    dice, lines, kept = random.Random(seed), {"one": [], "two": []}, 0
    with hub.store._connection(write=True) as db:
        for case in lines:
            db.execute("INSERT INTO incidents VALUES(?,'a','a',?,'t','open','t','t',1,1,0,'t','t',NULL)", (case, PEER))
        for step in range(120):
            for number in range(dice.choice([1, 1, 2, 5])):
                case, source = dice.choice(["one", "one", "one", "two"]), dice.choice("ab")
                line = {"event_type": dice.choice(["auth_failure", "auth_failure", "invalid_user", "ssh_failure", "auth_success", "ssh_success", "preauth_abort", "other", None]),
                        "src_ip": dice.choice([PEER, PEER, PEER, "2001:db8::5", None, ""]), "ssh_user": dice.choice(["root", "amara", "test", "", None]),
                        "message": dice.choice(["", "Failed password for Invalid user test", "Failed password for illegal user test", None]), "hostname": dice.choice([source, "renamed", None])}
                at = step * 200 - dice.choice([0, 0, 0, 300, 1700, 1800, 1900, 5000]) + dice.choice([0, 0, .1, .30000000000000004])
                db.execute("INSERT INTO incident_evidence VALUES(?,?,?,?,?)", (source, f"{step}-{number}", case, at, json.dumps(line)))
                lines[case].append((source, at, line))
            for case, all_lines in lines.items():
                if not all_lines:
                    assert evidence_base.read(db, case, keep=True) is None
                    continue
                found = evidence_base.read(db, case, keep=True)
                failures = {(source, line["src_ip"], at, index) for index, (source, at, line) in enumerate(all_lines) if line["event_type"] in ("auth_failure", "invalid_user", "ssh_failure")}
                logins = [(source, line["src_ip"], at) for source, at, line in all_lines if line["event_type"] in ("auth_success", "ssh_success")]
                assert found.compromised == sum(bool(ip) and sum(row[:2] == (source, ip) and at - 1800 <= row[2] < at for row in failures) >= 3 for source, ip, at in logins)
                assert any("login succeeded" in reason for reason in scoring.evaluate(db, case)[0].reasons) == bool(found.compromised)
                assert found[:3] == (len(all_lines), sum(line["event_type"] in module._FAILURE_TYPES for _, _, line in all_lines), len(logins))
                assert (found.first, found.last) == (min(row[1] for row in all_lines), max(row[1] for row in all_lines))
                assert found.hosts == {source: max((line["hostname"] for other, _, line in all_lines if other == source and line["hostname"] is not None), default=source)
                                       for source in {row[0] for row in all_lines}}
                assert found.users == {name: [any(line["ssh_user"] == name and line["event_type"] == "auth_failure" for _, _, line in all_lines),
                                              any(line["ssh_user"] == name and (line["event_type"] == "invalid_user" or re.search("(invalid|illegal) user ", (line["message"] or "").lower()))
                                                  for _, _, line in all_lines)] for name in {line["ssh_user"] for _, _, line in all_lines} - {"", None}}
            kept += db.execute("SELECT count(*) FROM incident_evidence_base").fetchone()[0]
    assert kept > 200
    with hub.store._connection(write=True) as db:
        db.execute("DELETE FROM incident_evidence_base")
        db.execute("PRAGMA query_only=ON")
        assert evidence_base.read(db, "one").lines == len(lines["one"]) == scoring.evaluate(db, "one")[1]    # Without writes.


def test_a_large_case_costs_no_more_than_a_smaller_one(hub, monkeypatch):
    cost, original = [0], hub.store._connection

    @contextmanager
    def counted(**kwargs):
        with original(**kwargs) as db:
            db.set_progress_handler(lambda: cost.__setitem__(0, cost[0] + 1), 100)
            db.set_trace_callback(lambda sql: cost.append(sql) if sql.startswith(("UPDATE events", "INSERT OR IGNORE INTO incident_evidence")) else None)
            yield db

    monkeypatch.setattr(hub.store, "_connection", counted)
    read, reads, costs = evidence_base.read, [], []
    monkeypatch.setattr(evidence_base, "read", lambda db, case, **options: reads.append(case) or read(db, case, **options))
    for size in 700, 1400, 2800:
        hub.attack(size - (sum(hub.check()) if costs else 0) - 400)
        hub.attack(400)     # The same two hours before both.
        del cost[1:], reads[:]
        cost[0] = 0
        hub.deliver((hub.at + 20, INVALID, "user1"), (hub.at + 21, ACCEPTED, "user1"))
        costs.append(cost[0])
        # The two new lines are written, for each of the rules that they belong to. All others are linked already.
        assert len({sql for sql in cost[1:]}) == 4 and len(reads) == 1
    assert max(costs) < 1.2 * min(costs) and len(hub.kept()) == 1
    assert hub.check() == [2802]
    linked = "SELECT count(*) FROM events WHERE incident_id IS NOT NULL"
    with hub.store._connection(write=True) as db:   # A raw line of the last two hours that has lost its case gets it back.
        assert db.execute(linked).fetchone()[0] == 2802
        db.execute("UPDATE events SET incident_id=NULL WHERE event_id='002790'")
    hub.deliver((hub.at + 20, INVALID, "user1"))
    with hub.store._connection() as db:
        assert db.execute(linked).fetchone()[0] == 2803


def test_a_small_case_is_read_as_a_whole(hub, monkeypatch):
    monkeypatch.setattr(evidence_base, "NEAR", 3)
    hub.deliver(*((i * 20, INVALID, f"name{i * 7 % 130}") for i in range(130)))     # The case lists the first hundred names.
    assert not hub.kept() and hub.check() == [130]


def test_bursts_that_become_a_case_of_their_own_first_keep_the_numbers(hub, monkeypatch):
    """Five attempts every ten minutes, as after a block of ten minutes: each burst is a new case that the same delivery joins to the large one."""
    monkeypatch.setattr(evidence_base, "LARGE", 50)
    kept = set()
    for burst in range(30):
        hub.deliver(*((burst * 600 + i, FAILED, "admin") for i in range(5)))
        kept.update(hub.kept().values())
    assert hub.check() == [150] and kept == {50, 100, 150}


def test_only_a_change_of_included_rows_drops_the_numbers(hub, monkeypatch):
    monkeypatch.setattr(evidence_base, "LARGE", 5)
    hub.attack(6, every=1)
    for row, dropped in (6, False), (5, True):
        with hub.store._connection(write=True) as db:
            db.execute("UPDATE incident_evidence_base SET last_row=5")
            db.execute("UPDATE incident_evidence SET snapshot_json=snapshot_json WHERE rowid=?", (row,))
        assert bool(hub.kept()) != dropped


def test_rows_that_change_or_get_other_numbers_are_read_again(hub, monkeypatch):
    monkeypatch.setattr(evidence_base, "LARGE", 5)
    hub.attack(30)
    hub.attack(20, hub.at + 40000)     # After a pause of eleven hours it is another case.
    assert sorted(hub.check()) == [20, 30] and len(hub.kept()) == 2
    hub.attack(80, hub.at - 40000, every=500)     # Lines that come late join both: one case takes over the other one.
    assert hub.check() == [130] and len(hub.kept()) == 1
    with hub.store._connection(write=True) as db:
        # The number of the last row is given out again. What is kept must not take the new line for an old one.
        db.execute("DELETE FROM incident_evidence WHERE rowid IN (3, (SELECT max(rowid) FROM incident_evidence))")
    assert not hub.kept()
    hub.deliver((hub.at + 20, FAILED, "admin"))
    # The raw line of the last row is still there and in the two hours that are looked at, so it comes back as well.
    assert hub.check() == [130] and list(hub.kept().values()) == [131]
    with hub.store._connection(write=True) as db:   # As in a copy of the database that closes the gap at row 3.
        db.execute("DROP TRIGGER evidence_base_update")
        db.execute("UPDATE incident_evidence SET rowid=rowid-1 WHERE rowid>3")
    TelemetryStore(hub.store.path)
    assert list(hub.kept().values()) == [131]
    hub.deliver((hub.at + 20, FAILED, "deploy"), (hub.at + 21, ACCEPTED, "deploy"))
    assert hub.check() == [132] and list(hub.kept().values()) == [132]


def test_a_row_number_that_is_given_out_again_belongs_to_a_new_line(hub, monkeypatch):
    monkeypatch.setattr(evidence_base, "LARGE", 5)
    hub.deliver(*((i, FAILED, "root", address) for address in (PEER, "2001:db8::5") for i in range(10)))
    assert hub.check() == [10, 10] and list(hub.kept().values()) == [20, 20]    # Both name the last row, which is a line of one of them.
    with hub.store._connection(write=True) as db:
        other = db.execute("SELECT incident_id FROM incident_evidence WHERE rowid=20").fetchone()[0]
        db.execute("DELETE FROM incident_evidence WHERE rowid=20")
        peer, = db.execute("SELECT src_ip FROM incidents WHERE incident_id!=?", (other,)).fetchone()
    assert other not in hub.kept() and list(hub.kept().values()) == [20]
    hub.deliver((hub.at + 20, FAILED, "root", peer))
    with hub.store._connection(write=True) as db:   # The case that has lost a line is not read again before it changes.
        assert db.execute("SELECT max(rowid) FROM incident_evidence").fetchone()[0] == 20
        assert db.execute("SELECT evidence_count FROM incident_details WHERE incident_id!=?", (other,)).fetchone()[0] == 11


def test_lines_of_an_older_release_and_numbers_of_another_one(hub, monkeypatch):
    monkeypatch.setattr(evidence_base, "LARGE", 5)
    hub.attack(30)
    (case, row), = hub.kept().items()
    with monkeypatch.context() as older:    # It knows nothing of what is kept, and reads everything.
        older.setattr(evidence_base, "_VERSION", "another")
        older.setattr(evidence_base, "LARGE", 10**9)
        hub.attack(9)
        hub.deliver((hub.at + 5, ACCEPTED, "user1"))
        assert hub.kept() == {case: row}
    hub.deliver((hub.at + 20, FAILED, "user1"))
    assert hub.check() == [41] and hub.kept()[case] > row
    with hub.store._connection(write=True) as db:   # Numbers that a release with other rules has kept are not used.
        db.execute("UPDATE incident_evidence_base SET version='another',numbers_json='[{},{},7]'")
    hub.deliver((hub.at + 20, FAILED, "user1"))
    assert hub.check() == [42]
