"""Who tries to get in: made-up login lines through the real store, and wrong passwords at the console."""
from datetime import datetime, timezone
import sqlite3
import time

import pytest

from app.telemetry import notifications, operator_auth, store as telemetry_store, visitors
from app.telemetry.store import TelemetryStore

NOW = 1_800_000_000
DAY = 86400
KEYS = ["ssh-dss", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384"]


class World:
    def __init__(self, path):
        self.store, self.now, self.number = TelemetryStore(path), NOW, 0

    def lines(self, *messages, source="server-a", ago=5):
        records = []
        for message in messages:
            self.number += 1
            stamp = datetime.fromtimestamp(self.now - ago, timezone.utc).isoformat().replace("+00:00", "Z")
            records.append({"event_id": f"line-{self.number}", "timestamp": stamp, "message": message, "identifier": "sshd"})
        self.number += 1
        self.store.ingest(source, source, f"batch-{self.number}", records)

    def news(self, seconds=30, wrong_logins=0):
        self.now += seconds
        self.store.run_notifications([], now=self.now, protected=lambda address: address == "9.9.9.9", wrong_logins=wrong_logins)
        return [(notice["news"], notice.get("ip")) for notice in self.notices()]

    def store_db(self):
        db = sqlite3.connect(self.store.path)
        db.row_factory = sqlite3.Row
        return db

    def notices(self):
        return [item["payload"] for item in reversed(self.store.list_notifications(limit=100, kind="access")["items"])]


def failed(address, user="root"):
    return f"Failed password for {user} from {address} port 50000 ssh2"


def accepted(address, user="root"):
    return f"Accepted publickey for {user} from {address} port 50000 ssh2: ED25519 SHA256:made-up"


@pytest.fixture
def world(tmp_path, monkeypatch):
    made = World(tmp_path / "live.sqlite")
    monkeypatch.setattr(telemetry_store, "_now", lambda: datetime.fromtimestamp(made.now, timezone.utc))
    made.lines(accepted("10.0.0.1"), accepted("10.0.0.2"), ago=3 * DAY)
    made.lines("Server listening on 0.0.0.0 port 22.", source="server-b", ago=3 * DAY)
    assert made.news() == []        # What was there before is no news.
    return made


def test_known_devices_are_no_news(world):
    for _ in range(3):
        world.lines(accepted("10.0.0.1"), failed("10.0.0.2"), "Connection closed by 10.0.0.1 port 50001")
    assert world.news() == []


def test_a_stranger_and_a_first_login_are_told_once(world):
    world.lines(failed("10.0.0.9"))
    assert world.news() == [("new", "10.0.0.9")]
    world.lines(accepted("10.0.0.9"))
    assert world.news() == [("new", "10.0.0.9"), ("login", "10.0.0.9")]
    for _ in range(4):
        world.now += 4 * 3600
        world.lines(accepted("10.0.0.9"), failed("10.0.0.9"))
        assert len(world.news()) == 2


def test_a_server_that_was_never_open_to_the_internet_reports_the_first_public_address(world):
    world.lines(failed("8.8.8.8"))
    assert world.news() == [("open", "8.8.8.8")]
    world.lines(failed("1.1.1.1"), failed("8.8.4.4"))
    assert len(world.news()) == 1       # Now it is known. More addresses are the same problem.
    world.lines(accepted("8.8.8.8"))
    assert world.news()[1:] == [("login", "8.8.8.8")]


def test_a_server_that_is_open_as_usual_does_not_report_every_stranger(world):
    world.lines(failed("1.1.1.1"), source="server-b", ago=2 * DAY)
    assert world.news() == []
    world.lines(failed("8.8.8.8"), failed("8.8.4.4"), source="server-b")
    assert world.news() == []


def test_the_own_public_address_is_no_stranger_from_the_internet(world):
    world.lines(failed("9.9.9.9"))
    assert world.news() == []


@pytest.mark.parametrize("kinds,found", [(KEYS, True), (KEYS[:3], True), (KEYS[:2], False), ([KEYS[0]] * 5, False)], ids=["nmap", "three", "two", "one kind"])
def test_the_scripts_of_a_scanner_ask_for_one_kind_of_key_after_the_other(world, kinds, found):
    lines = [f"Unable to negotiate with 10.0.0.2 port {40000 + index}: no matching host key type found. Their offer: {kind} [preauth]" for index, kind in enumerate(kinds)]
    world.lines(*lines[:2])
    assert world.news(3) == []
    world.lines(*lines[2:], ago=7)
    assert world.news(3) == ([("scan", "10.0.0.2")] if found else [])


def test_what_a_server_had_logged_before_its_first_contact_is_no_news(world):
    world.lines(accepted("10.0.0.7"), failed("10.0.0.6"), source="server-new", ago=2 * 3600)
    assert world.news() == []
    world.lines(accepted("10.0.0.7"), accepted("10.0.0.5"), source="server-new")
    assert world.news() == [("login", "10.0.0.5")]      # The other one is known from the older line.


def test_a_login_that_an_outage_held_up_is_told_with_its_time(world):
    world.now += 3 * DAY
    world.lines(accepted("10.0.0.7"), ago=2 * DAY)
    world.lines(accepted("10.0.0.7"), ago=5)
    assert world.news() == [("login", "10.0.0.7")]
    assert world.notices()[0]["logins"]["server-a"]["at"] == pytest.approx(world.now - 30 - 2 * DAY)


def test_the_clock_of_a_server_can_be_ahead_but_lines_from_a_wrong_clock_of_the_console_are_no_news(world):
    world.lines(failed("10.0.0.8"), ago=-590)
    assert world.news() == [("new", "10.0.0.8")]
    world.now += 3 * 3600
    world.lines(accepted("10.0.0.9"))
    world.now -= 3 * 3600
    assert world.news() == [("new", "10.0.0.8")]


def test_a_login_through_the_server_itself_or_without_a_plain_address_is_told_once_for_each_server(world):
    strange = ["127.0.0.1", "::1", "UNKNOWN", "fe80::5%eth0"]
    world.lines(*map(failed, strange), "Accepted key ED25519 SHA256:made-up found at /home/ops/.ssh/authorized_keys:1")
    assert world.news() == []
    world.lines(*map(accepted, strange))
    first = world.news()
    assert sorted(first) == [("login", address) for address in sorted(strange)]
    by = {notice["ip"]: notice for notice in world.notices()}
    assert by["::1"]["title"] == "第一次有人从 server-a 本机（::1）登录 server-a" and by["::1"]["from"] == "itself"
    assert by["fe80::5%eth0"]["title"] == "有人从不明地址（fe80::5%eth0）登录 server-a" and by["fe80::5%eth0"]["from"] == "unclear"
    assert by["UNKNOWN"]["logins"]["server-a"]["users"] == ["root"]
    world.lines(*map(accepted, strange))
    assert world.news() == first
    world.lines(accepted("127.0.0.1"), accepted("UNKNOWN", "ops"), source="server-b")
    assert sorted(world.news()[4:]) == [("login", "127.0.0.1"), ("login", "UNKNOWN")]
    world.now += 100 * DAY
    world.lines(accepted("::1"))
    assert world.news()[6:] == [("login", "::1")] and world.notices()[6]["title"] == "隔了 100 天又有人从 server-a 本机（::1）登录 server-a"


def test_the_kept_lines_know_a_login_through_the_server_itself(world):
    world.lines(accepted("127.0.0.1"), source="server-new", ago=2 * 3600)       # From before the first contact.
    assert world.news() == []
    world.lines(accepted("127.0.0.1"), source="server-new")
    assert world.news() == []
    world.lines(accepted("127.0.0.1"))
    assert world.news() == [("login", "127.0.0.1")]


def test_the_first_login_names_all_servers_and_own_addresses_carry_their_mark(world):
    world.lines(accepted("10.0.0.12"), accepted("10.0.0.12", "ops"), accepted("10.0.0.12"))
    world.lines(accepted("10.0.0.12", "deploy"), source="server-b")
    world.lines(accepted("9.9.9.9"))
    world.news()
    first, own = world.notices()
    assert first["title"] == "10.0.0.12 第一次登录 server-a、server-b" and {name: login["users"] for name, login in first["logins"].items()} == {"server-a": ["root", "ops"], "server-b": ["deploy"]}
    assert own["title"] == "管理白名单里的 9.9.9.9 第一次登录 server-a" and own["protected"]


@pytest.mark.parametrize("address,again,other", [
    ("2a00:1450:4001:81::5", "2a00:1450:4001:81:9d2c:1:2:3", "2a00:1450:4001:82::5"),
    ("2a00:1450:4001:0:9d2c:1:2:3", "2a00:1450:4001::7", "2a00:1450:4001:1::7"),
    ("2a00:1450::7", "2a00:1450:0:0:9d2c:1:2:3", "2a00:1450:0:1::7"),
])
def test_a_device_that_changes_its_public_ipv6_address_logs_in_for_the_first_time_once(world, address, again, other):
    world.lines(accepted(address))
    first = world.news()
    assert ("login", address) in first
    for days in range(20):
        world.now += DAY
        world.lines(accepted(again if days % 2 else address))
        assert world.news() == first
    world.lines(accepted(other))
    assert world.news() == [*first, ("login", other)]


def test_many_strangers_at_once_are_counted_and_own_addresses_do_not_hide_them(world):
    world.lines(failed("9.9.9.9"), ago=2 * 3600)
    assert world.news() == []
    world.now += 2 * DAY
    world.lines(*[failed(f"8.8.{index}.8") for index in range(40)])
    world.news()
    notice, = world.notices()
    assert (notice["news"], notice["addresses"]) == ("open", 40)


def test_each_scan_of_ssh_is_told_for_each_server(world):
    lines = [f"Unable to negotiate with 10.0.0.2 port {40000 + index}: no matching host key type found. Their offer: {kind} [preauth]" for index, kind in enumerate(KEYS)]
    world.lines(*lines)
    world.lines(*lines, source="server-b")
    assert world.news() == [("scan", "10.0.0.2")] * 2 and {notice["servers"][0] for notice in world.notices()} == {"server-a", "server-b"}
    world.now += 3600
    world.lines(*lines)
    assert len(world.news()) == 2
    world.now += 6 * 3600
    world.lines(*lines)
    assert len(world.news()) == 3


def test_trouble_with_the_visitors_does_not_hold_up_the_other_notices(world, monkeypatch):
    with world.store._connection(write=True) as db:
        db.execute("INSERT INTO notification_meta VALUES('visitors','{\"another\": 1}') ON CONFLICT(name) DO UPDATE SET value=excluded.value")
    assert world.news() == []
    world.lines(failed("10.0.0.9"))
    assert world.news() == [("new", "10.0.0.9")]        # The place could not be used any more, so it began anew.

    def broken(*args, **kwargs):
        raise KeyError("synthetic")
    def problems():
        return [item["payload"]["title"] for item in world.store.list_notifications(kind="health")["items"]]
    working = visitors.tick
    monkeypatch.setattr(visitors, "tick", broken)
    world.store.run_notifications([], now=world.now + 60, health=[{"key": "capacity", "status": "low", "title": "磁盘可用空间不足"}])
    assert problems() == ["磁盘可用空间不足"]
    for minutes in range(2, 63):        # Nobody would hear of a stranger meanwhile. After an hour this is a problem of its own.
        world.store.run_notifications([], now=world.now + 60 * minutes)
    assert problems() == ["登录日志里的新访客无法检查，期间的陌生登录要等恢复后才会提醒，请告知维护人员", "磁盘可用空间不足"]
    monkeypatch.setattr(visitors, "tick", working)
    with world.store._connection(write=True) as db:     # An earlier release ran for a while and knows no such check.
        notifications._set(db, "health", [])
    world.store.run_notifications([], now=world.now + 2 * 3600)
    assert problems()[0] == "新访客检查已恢复"
    world.store.run_notifications([], now=world.now + 3 * 3600)
    monkeypatch.setattr(visitors, "tick", broken)
    world.store.run_notifications([], now=world.now + 4 * 3600)
    assert len(problems()) == 3         # A single bad round is no news.


def test_a_flood_of_names_does_not_fill_the_page(world):
    world.lines(*[accepted("10.0.0.9", f"user{index}" + "x" * 200) for index in range(300)])
    world.news()
    login, = world.notices()
    users = login["logins"]["server-a"]["users"]
    assert len(users) == visitors.USERS and all(len(user) == visitors.USER_LETTERS for user in users)


def test_a_scan_is_told_in_the_middle_of_a_flood_of_more_important_notices(world):
    with world.store._connection(write=True) as db:
        notifications.enqueue(db, "network:x:scan:1-1", "network_scan", {"title": "scan", "scans": []}, world.now, priority=1)
    for number in range(3):
        with world.store._connection(write=True) as db:
            for index in range(60):
                notifications.enqueue(db, f"flood:{number}:{index:02}", "access", {"title": "x", "news": "scan", "ip": "8.8.8.8"}, world.now, priority=2)
        world.news()
    assert world.store.list_notifications(kind="network_scan")["total"] == 1


@pytest.mark.parametrize("address", ["::1234", "::", "::ffff:8.8.8.8", "fe80::1", "64:ff9b::808:808", "2001:db8::5", "ff02::1"])
def test_a_strange_address_does_not_stop_the_look_at_the_others(world, address):
    """Everybody with a shell on a server can write such a line. It must not hide what comes after it."""
    world.lines(accepted(address), accepted("10.0.0.9"))
    assert ("login", "10.0.0.9") in world.news()
    world.lines(failed(address), accepted("10.0.0.10"))
    assert ("login", "10.0.0.10") in world.news()


def test_a_line_that_cannot_be_handled_is_left_out_alone(world, monkeypatch):
    note = visitors._note
    monkeypatch.setattr(visitors, "_note", lambda row, *others: [][1] if row["src_ip"] == "10.0.0.8" else note(row, *others))
    world.lines(accepted("10.0.0.8"), accepted("10.0.0.9"))
    assert world.news() == [("login", "10.0.0.9")]


def test_many_looks_from_one_network_are_one_notice_and_do_not_hold_up_a_login(world):
    for index in range(70):
        address = f"2a00:1450:4001:81::{index + 1:x}"
        world.lines(*[f"Unable to negotiate with {address} port {40000 + number}: no matching host key type found. Their offer: {kind} [preauth]" for number, kind in enumerate(KEYS)])
    assert [news for news, _ in world.news()].count("scan") == 1
    with world.store._connection(write=True) as db:     # Sixty small ones are due already, and one step delivers fifty.
        for index in range(60):
            notifications.enqueue(db, f"small:{index:02}", "access", {"title": "x", "news": "scan", "ip": "8.8.8.8"}, world.now, priority=2)
    world.lines(accepted("10.0.0.9"))
    assert ("login", "10.0.0.9") in world.news()


def test_wrong_logins_at_the_console_are_told_once_an_hour(world):
    assert world.news(wrong_logins=4) == []
    for _ in range(20):
        assert world.news(wrong_logins=7) == [("console", None)]
    assert world.news(3600, wrong_logins=5) == [("console", None)] * 2
    assert len(world.news(7200)) == 2


def test_the_console_counts_different_wrong_logins_and_keeps_none(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(operator_auth.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(operator_auth, "verify_operator_password", lambda password, stored: password == "right")
    verifier = operator_auth.OperatorVerifier()
    for _ in range(50):     # A page that repeats an old password.
        assert not verifier.verify("operator", "old", "operator", "hash")
    assert verifier.wrong_logins() == 1 and verifier.verify("operator", "right", "operator", "hash") and verifier.wrong_logins() == 1
    for number in range(500):
        verifier.verify("operator", f"guess-{number}", "operator", "hash")
    assert verifier.wrong_logins() == 100 and not any(isinstance(kept, str) or b"guess" in kept for kept in verifier._wrong)
    clock[0] += 599
    verifier.verify("somebody", "right", "operator", "hash")
    clock[0] += 2
    assert verifier.wrong_logins() == 1


def told(world):
    """Without the notice about the first public address at a server."""
    return [news for news in world.news() if news[0] != "open"]


def notes(world):
    return [notice for notice in world.notices() if notice["news"] != "open"]


def test_who_logged_in_is_remembered_longer_than_the_lines(world):
    world.lines(accepted("10.0.0.1"), accepted("8.8.4.4"))
    assert told(world) == [("login", "8.8.4.4")]
    first = notes(world)[0]
    assert first["title"] == "8.8.4.4 第一次登录 server-a" and first["last"] is None
    for _ in range(3):                      # Always before two weeks are over.
        world.now += 13 * DAY
        world.lines(accepted("10.0.0.1"), accepted("8.8.4.4"))
        assert told(world) == [("login", "8.8.4.4")]
    at = world.now
    world.now += 100 * DAY                  # The lines have left long ago.
    world.lines(accepted("8.8.4.4"), source="server-b")
    assert told(world) == [("login", "8.8.4.4")] * 2
    back = notes(world)[1]
    assert back["title"] == "8.8.4.4 隔了 100 天又登录成功，这次是 server-b" and at - 3600 <= back["last"] <= at
    world.now += 14 * DAY
    world.lines(accepted("8.8.4.4"))
    assert told(world) == [("login", "8.8.4.4")] * 3 and "隔了 14 天" in notes(world)[2]["title"]


def test_a_private_address_that_comes_back_is_told_as_a_return(world):
    world.lines(failed("10.0.0.9"))
    assert told(world) == [("new", "10.0.0.9")] and notes(world)[0]["last"] is None
    world.now += 10 * DAY
    world.lines(failed("10.0.0.9"))
    assert len(told(world)) == 1
    world.now += 90 * DAY
    world.lines(failed("10.0.0.9"))
    assert told(world) == [("new", "10.0.0.9")] * 2
    back = notes(world)[1]
    assert back["title"] == "很久没来的地址 10.0.0.9 连到了 SSH" and back["last"] < world.now - 89 * DAY
    world.now += 100 * DAY                  # A login says it all, and the address is no second notice.
    world.lines(accepted("10.0.0.9"))
    assert [kind for kind, _ in told(world)] == ["new", "new", "login"] and "第一次登录" in notes(world)[2]["title"]
    world.lines(failed("10.0.0.9"))
    assert len(told(world)) == 3


def test_the_kept_lines_have_a_say_and_a_late_notice_swallows_no_return(world):
    world.lines(accepted("2a00:1450:4001:81::5"))
    assert len(told(world)) == 1
    with world.store._connection(write=True) as db:     # As if an earlier release had run for weeks: it remembers nothing.
        notifications._set(db, visitors.KNOWN, {"login 2a00:1450:4001:81:/64": world.now - 40 * DAY})
    world.now += DAY
    world.lines(accepted("2a00:1450:4001:81::5"))
    assert len(told(world)) == 1
    world.now += 30 * DAY
    world.lines(accepted("2a00:1450:4001:81:9d2c:1:2:3"), source="server-b")
    assert len(told(world)) == 2 and notes(world)[1]["title"] == "2a00:1450:4001:81:9d2c:1:2:3 所在的网段隔了 30 天又登录成功，这次是 server-b"
    world.lines(accepted("8.8.4.4"), ago=2 * DAY)       # An outage has held it up.
    assert told(world)[2:] == [("login", "8.8.4.4")]
    world.now += 12.5 * DAY
    world.lines(accepted("8.8.4.4"))
    assert told(world)[3:] == [("login", "8.8.4.4")] and "隔了 14 天" in notes(world)[3]["title"]


@pytest.mark.parametrize("row", ["x", [1], {"login 8.8.4.4": "ab"}, {"login 8.8.4.4": [9, 1]}, {"login 8.8.4.4": NOW + 3650 * DAY}, None])
def test_a_memory_that_cannot_be_read_begins_anew(world, row):
    with world.store._connection(write=True) as db:
        notifications._set(db, visitors.KNOWN, row)
    world.lines(accepted("10.0.0.1"), accepted("8.8.4.4"))
    assert told(world) == [("login", "8.8.4.4")] and "第一次登录" in notes(world)[0]["title"]
    assert set(visitors._known(world.store_db(), world.now)) == {"login 10.0.0.1", "new 10.0.0.1", "login 8.8.4.4"}


def test_the_memory_stays_small(world, monkeypatch):
    monkeypatch.setattr(visitors, "MANY", 3)
    for number in range(1, 6):
        world.now += DAY
        world.lines(accepted(f"8.8.4.{number}"))
        told(world)
    world.lines(*[failed(f"10.0.9.{number}") for number in range(5)])       # Whoever only knocks pushes no login out.
    told(world)
    assert set(visitors._known(world.store_db(), world.now)) == {"login 8.8.4.5", "login 8.8.4.4", "login 8.8.4.3"}
    monkeypatch.setattr(visitors, "MANY", 1000)
    world.now += visitors.REMEMBER - DAY + 60
    world.lines(accepted("8.8.4.9"))
    told(world)
    assert set(visitors._known(world.store_db(), world.now)) == {"login 8.8.4.9", "login 8.8.4.5"}


def test_a_failed_step_remembers_nothing(world, monkeypatch):
    world.lines(accepted("8.8.4.4"))
    with monkeypatch.context() as patch:
        patch.setattr(visitors, "_remember", lambda *args: 1 / 0)
        assert told(world) == []
    assert told(world) == [("login", "8.8.4.4")]


def test_a_first_login_is_told_although_a_later_one_came_in_with_it(world):
    world.now += DAY
    world.lines(failed("2a00:1450:4001:81:aaaa::1"), ago=7 * 3600)
    world.lines(accepted("2a00:1450:4001:81:ffff::1"), ago=6 * 3600)
    world.lines(accepted("2a00:1450:4001:81:aaaa::1"), ago=4 * 3600)
    assert told(world) == [("login", "2a00:1450:4001:81:ffff::1")]


def test_a_first_login_is_told_although_more_lines_wait_than_one_step_takes(world, monkeypatch):
    monkeypatch.setattr(visitors, "LINES", 2)
    world.now += DAY
    world.lines(accepted("8.8.4.4"), failed("10.0.0.9"), ago=2 * 3600)
    world.lines(accepted("8.8.4.4"), failed("10.0.0.9"), source="server-b", ago=5 * 3600)
    first = told(world)
    assert sorted(first) == [("login", "8.8.4.4"), ("new", "10.0.0.9")]
    assert told(world) == first     # The rest of the lines.


def test_the_kept_lines_know_who_came_while_an_earlier_release_ran(world):
    world.lines(accepted("8.8.4.4"))
    assert told(world) == [("login", "8.8.4.4")]
    for _ in range(20):         # That release looks at the lines and remembers nobody.
        world.now += DAY
        world.lines(accepted("8.8.4.4"))
        with world.store._connection(write=True) as db:
            notifications._set(db, visitors.STATE, {"row": db.execute("SELECT max(rowid) FROM events").fetchone()[0], "open": {}})
    world.now += DAY
    world.lines(accepted("8.8.4.4"))
    assert told(world) == [("login", "8.8.4.4")]


def test_a_return_is_about_the_login_and_not_about_the_address(world):
    world.lines(accepted("10.0.0.9"))
    told(world)
    for _ in range(3):                      # Who has tried in vain meanwhile was not away.
        world.now += 10 * DAY
        world.lines(failed("10.0.0.9"))
        assert len(told(world)) == 1
    world.lines(accepted("10.0.0.9"))
    assert len(told(world)) == 2 and notes(world)[1]["title"] == "10.0.0.9 隔了 30 天又登录成功，这次是 server-a"


@pytest.mark.parametrize("line,news", [(accepted, "login"), (failed, "new")])
def test_who_came_just_before_an_update_is_not_told_again(world, line, news):
    world.lines(line("10.0.0.9"))
    assert told(world) == [(news, "10.0.0.9")]
    with world.store._connection(write=True) as db:     # An earlier release remembers nobody.
        db.execute("DELETE FROM notification_meta WHERE name=?", (visitors.KNOWN,))
    for later in (1200, 3700):
        world.now += later
        world.lines(line("10.0.0.9"))
        assert told(world) == [(news, "10.0.0.9")]


def test_who_has_tried_for_days_and_then_gets_in_is_told(world):
    for _ in range(3):
        world.lines(failed("8.8.4.4"), failed("10.0.0.9"))
        world.now += DAY
        told(world)
    world.lines(accepted("8.8.4.4"), accepted("10.0.0.9"))
    assert sorted(told(world)[-2:]) == [("login", "10.0.0.9"), ("login", "8.8.4.4")]
    assert all("第一次登录" in notice["title"] for notice in notes(world)[-2:])


def test_a_notice_that_cannot_be_stored_comes_later(world):
    with world.store._connection(write=True) as db:
        db.execute("CREATE TRIGGER made_up BEFORE INSERT ON notification_outbox WHEN new.topic LIKE 'ssh-login:%' BEGIN SELECT RAISE(ABORT,'made up'); END")
    world.lines(accepted("8.8.4.4"))
    assert told(world) == []
    with world.store._connection(write=True) as db:
        db.execute("DROP TRIGGER made_up")
    assert told(world) == [("login", "8.8.4.4")]


def test_a_long_forged_line_costs_no_time_and_hides_nobody(world):
    forged = "Accepted x for " + " from a port " * 312 + "\nz"
    begun = time.process_time()
    assert all(visitors.LOGIN.match(line) for line in [forged] * 300 + ["Accepted none for root from  port 0 ssh2"])
    assert time.process_time() - begun < 1
    world.lines(forged, accepted("8.8.4.4"))
    assert sorted(told(world)) == [("login", "8.8.4.4"), ("login", "a")]


def test_a_strange_name_does_not_turn_our_own_words_around(world):
    world.lines(accepted("8.8.4.4", "\u202eadmin"), "Accepted password for a\u2066b from \u202ehost port 5 ssh2")
    assert sorted(told(world)) == [("login", "8.8.4.4"), ("login", "?host")]
    assert {name for notice in notes(world) for name in notice["logins"]["server-a"]["users"]} == {"?admin", "a?b"}
