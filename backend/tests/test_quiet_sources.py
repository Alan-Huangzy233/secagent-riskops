"""A server that answers but sends no new line. Its log can end without any error, so the console has to say it."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from app.telemetry import notifications
from app.telemetry import store as module
from app.telemetry.network_protocol import journal_entry
from app.telemetry.network_store import NetworkStore
from app.telemetry.network_worker import source_health
from app.telemetry.store import TelemetryStore
from test_network_api import PASSWORD, app, config as config, password_hash as password_hash, profile

START = datetime(2026, 9, 20, 12, tzinfo=timezone.utc)
QUIET = "no_recent_records"


class Login:
    """The login log of one server with the real store. All times are hours after START."""
    topic = "source:a"
    problems = {"it cannot be read": {"reports": ["ssh_timeout"]}}

    def __init__(self, path, monkeypatch):
        self.path, self.console, self.hour, self.pages = path, TelemetryStore(path / "console.sqlite"), 0, 0
        self.started = False    # As long as there is no line, every page names the beginning of its coverage.
        monkeypatch.setattr(module, "_now", lambda: START + timedelta(hours=self.hour))

    def page(self, hour, *lines, reports=(), behind=False, collected=None):
        """What the collector delivers at this hour: one line for each time in ``lines``. It can have waited since it was collected."""
        self.hour, self.pages, self.started = hour, self.pages + 1, self.started or bool(lines)
        reports = (*reports, *["page_full"] * behind, *["coverage_start"] * (not self.started or self.pages == 1))
        self.last = {"batch_id": f"page-{self.pages}", "records": [
            {"event_id": f"{self.pages}-{number}", "timestamp": (START + timedelta(hours=line)).isoformat(), "identifier": "sshd",
             "message": "Server listening on 0.0.0.0 port 22."} for number, line in enumerate(lines)],
            "reports": [{"code": code, "message": code} for code in reports],
            "collected_at": (START + timedelta(hours=hour if collected is None else collected)).isoformat()}
        self.again(hour)

    def again(self, hour):
        """The last page, perhaps once more: its receipt was lost when the hub stopped."""
        self.hour = hour
        self.console.ingest("a", "a", **self.last)

    def silent(self, hour):
        """It has been read every few minutes for an hour before this one, or since the last page. There was no new line."""
        start = max(self.hour, hour - 1.1)
        for step in range(1, 17):
            self.page(start + (hour - start) * step / 16)
            if step % 5 == 1:
                self.look(self.hour)

    def judge(self, now):
        pass    # The worker that delivers the notices also looks at the login logs.

    def look(self, hour):
        """All notices so far, the oldest first: other problems, whether silence is one, and since which hour."""
        self.judge(START.timestamp() + hour * 3600)
        self.console.run_notifications(["a"] if type(self) is Login else [], now=START.timestamp() + hour * 3600)
        payloads = [item["payload"] for item in self.console.list_notifications(limit=100)["items"] if "conditions" in item["payload"]]
        assert all(payload["active"] == bool(payload["conditions"]) and QUIET not in payload["conditions"][1:] for payload in payloads)
        return [(self.others(payload), QUIET in payload["conditions"], round((payload["since"] - START.timestamp()) / 3600, 3))
                for payload in reversed(payloads)]

    def others(self, payload):
        return bool(set(payload["conditions"]) - {QUIET})


class Firewall(Login):
    """The same for the firewall log, with its own store and worker."""
    topic = "network-source:net-a"
    problems = {"other rules": {"reports": ["profile_drift"], "behind": True}, "refused records": {"message": "[UFW BLOCK] nonsense"},
                "more are waiting": {"behind": True}}

    def __init__(self, path, monkeypatch, **options):
        super().__init__(path, monkeypatch)
        self.store, self.cursor, self.count = NetworkStore(path / "network.sqlite", **options), None, 0

    def page(self, hour, *lines, reports=(), behind=False, collected=None,
             message="[UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.9 DST=192.0.2.20 LEN=60 PROTO=TCP SPT=45000 DPT=8000 SYN"):
        entries, before = [], self.cursor
        for line in lines:
            self.count += 1
            self.cursor = f"line-{self.count}"
            entries.append(journal_entry({
                "_TRANSPORT": "kernel", "_BOOT_ID": "1" * 32, "__CURSOR": self.cursor, "__MONOTONIC_TIMESTAMP": str(self.count),
                "__REALTIME_TIMESTAMP": str(int((START.timestamp() + line * 3600) * 1e6)),
                "MESSAGE": message}, profile()))
        self.pages += 1
        self.last = {"version": 1, "source_id": "net-a", "profile_revision": profile().revision, "batch_id": f"page-{self.pages}",
                     "collected_at_us": int((START.timestamp() + (hour if collected is None else collected) * 3600) * 1e6),
                     "cursor_before": before, "cursor_after": self.cursor, "entries": entries,
                     "reports": [*reports, *["coverage_start"] * (before is None)], "caught_up": not behind}
        self.again(hour)

    def again(self, hour):
        self.hour = hour
        self.store.ingest(self.last, profile(), now_us=int((START.timestamp() + hour * 3600) * 1e6))

    def judge(self, now):
        source_health(self.store, self.console, [SimpleNamespace(id="net-a")], 300, now)


@pytest.fixture(params=[Login, Firewall])
def server(request, tmp_path, monkeypatch):
    return request.param(tmp_path, monkeypatch)


def test_silence_counts_after_six_hours_and_ends_with_the_next_line(server):
    server.page(0, 0)
    assert server.look(0) == []
    server.silent(6)
    assert server.look(6) == []
    server.page(6.01)
    assert server.look(6.01) == [(False, True, 0)], "since the last line"
    server.page(12)
    assert server.look(12) == [(False, True, 0)]
    server.page(30.02)
    assert server.look(30.02) == [(False, True, 0)] * 2, "once a day as long as it lasts"
    server.page(31, 30.99)
    assert server.look(31) == [(False, True, 0)] * 2 + [(False, False, 0)]
    server.silent(36)
    assert len(server.look(36)) == 3


def test_a_server_that_never_sent_a_line_is_silent_since_its_first_contact(server):
    server.page(0)
    assert server.look(0) == []
    server.silent(6.01)
    assert server.look(6.01) == [(False, True, 0)]


def test_lines_dated_ahead_do_not_hide_it(tmp_path, monkeypatch):
    server = Firewall(tmp_path, monkeypatch)
    server.page(0, 0.2)
    server.silent(6.01)
    assert server.store.sources()[0]["accepted_total"] == 1
    assert server.look(6.01) == [(False, True, 0)], "since the first contact"


def test_after_another_problem_silence_counts_an_hour_later(server):
    server.page(0, 0)
    for step in range(10):
        assert server.look(1 + step * 0.9) == [(True, False, 1)], "no line can come, so silence is not a second problem"
    server.page(10)
    assert server.look(10) == [(True, False, 1), (False, False, 1)]
    assert len(server.look(10 - 2 / 3600)) == 2, "another worker has read the clock two seconds earlier"
    server.silent(11)
    assert len(server.look(11)) == 2
    server.page(11.01)
    assert server.look(11.01)[2:] == [(False, True, 0)]


@pytest.fixture(params=[(kind, name) for kind in (Login, Firewall) for name in kind.problems], ids=lambda param: param[1])
def troubled(request, tmp_path, monkeypatch):
    """A server, and a page of it at an hour that shows one of its other problems."""
    server, problem = request.param[0](tmp_path, monkeypatch), request.param[0].problems[request.param[1]]
    return server, lambda hour: server.page(hour, *[hour - 0.01] * ("message" in problem), **problem)


def test_silence_does_not_count_during_any_other_problem(troubled):
    """It begins in the very moment in which silence would count, and lasts for more than an hour."""
    server, trouble = troubled
    server.page(0, 0)
    server.silent(6)
    assert server.look(6) == []
    for step in range(20):
        trouble(6.01 + step / 15)
        assert server.look(6.01 + step / 15) == [(True, False, 6.01)]
    server.page(7.3)
    assert server.look(7.3)[1:] == [(False, False, 6.01)]
    server.silent(8.3)
    assert len(server.look(8.3)) == 2
    server.page(8.31)
    assert server.look(8.31)[2:] == [(False, True, 0)], "since the last line that was accepted"


def test_a_long_backlog_of_old_lines_is_not_silence(server):
    server.page(0, 0)
    server.look(0)
    assert server.look(1) == [(True, False, 1)]
    for step in range(20):
        server.page(9 + step / 15, 1 + step / 10, behind=True)
        server.look(9 + step / 15)
    server.page(10.3, 10.29)
    notices = server.look(10.3)
    assert notices[-1][:2] == (False, False) and not any(silent for _, silent, _ in notices)


def test_reported_silence_lasts_during_every_other_problem(troubled):
    server, trouble = troubled
    server.page(0, 0)
    server.silent(7)
    assert server.look(7) == [(False, True, 0)]
    trouble(8.1)
    server.look(8.1)
    trouble(8.2)
    assert server.look(8.2)[1:] == [(True, True, 0)]
    server.page(9.3)
    assert server.look(9.3)[2:] == [(False, True, 0)]


def test_reported_silence_lasts_until_there_is_a_line_whatever_else_fails(server):
    server.page(0, 0)
    server.silent(7)
    assert server.look(7) == [(False, True, 0)]
    assert server.look(9) == [(False, True, 0), (True, True, 0)], "now it does not answer, either"
    server.page(11)
    assert server.look(11)[2:] == [(False, True, 0)], "it answers again, but there is still no line"
    server.page(12, 11.99)
    assert server.look(12)[3:] == [(False, False, 0)]


def test_a_problem_that_begins_while_the_server_was_not_looked_at_is_not_silence(server):
    """For example after a stop of the whole hub: at the first look every last line is old."""
    server.page(0, 0)
    assert server.look(0) == []
    assert server.look(20) == [(True, False, 20)]
    server.page(20.1, 20.09)
    assert server.look(20.1) == [(True, False, 20), (False, False, 20)]


@pytest.mark.parametrize("hour", [8.1, 20])
@pytest.mark.parametrize("first", [{"behind": True}, {"collected": 1.05}, None], ids=["more are waiting", "collected before", "sent before"])
def test_the_first_page_after_a_stop_of_the_hub_is_not_silence(server, first, hour):
    """It can come before the first look, and its lines are old."""
    server.page(0, 0)
    server.page(1, 1)
    assert server.look(1) == []
    server.page(hour, 1.04, **first) if first else server.again(hour)
    server.look(hour)
    server.page(hour + 0.05, hour - 0.1, hour + 0.04)
    assert not any(silent for _, silent, _ in server.look(hour + 0.05))


@pytest.mark.parametrize("ahead", [False, True])
def test_after_a_stop_of_the_hub_silence_counts_an_hour_later(server, ahead):
    """The first page comes before the first look and has no new line. The server can have been off as well. Nor does a clock count
    that was days ahead before the stop."""
    server.page(0, 0)
    assert server.look(0) == []
    with server.console._connection(write=True) as db:
        for name in "last_run", "looking_since":
            notifications._set(db, name, START.timestamp() + 99 * 3600 * ahead)
    server.page(20)
    assert server.look(20) == []
    server.silent(21)
    assert server.look(21) == []
    server.page(21.01)
    assert server.look(21.01) == [(False, True, 0)]


def test_old_lines_that_come_late_are_not_silence(server):
    server.page(0, 0)
    server.look(0)
    assert server.look(1) == [(True, False, 1)]
    server.page(9, 0.5, 1.5, behind=True)
    server.look(9)
    server.page(9.02, 8.9, 9)
    notices = server.look(9.02)
    assert notices[-1] == (False, False, 1) and not any(silent for _, silent, _ in notices)


def test_a_problem_of_another_server_does_not_hold_it_back(tmp_path, monkeypatch):
    server = Login(tmp_path, monkeypatch)
    server.page(0, 0)
    server.silent(6.01)
    server.console.ingest("b", "b", "page-1", [], reports=[{"code": "ssh_timeout", "message": "ssh_timeout"}])
    assert server.look(6.01) == [(False, True, 0)]


def test_a_restart_of_the_console_neither_ends_nor_repeats_it(server):
    server.page(0, 0)
    server.silent(7)
    assert server.look(7) == [(False, True, 0)]
    server.console = TelemetryStore(server.path / "console.sqlite")
    server.page(8)
    assert server.look(8) == [(False, True, 0)]


def test_a_recovery_dated_in_the_future_does_not_hold_it_back(server):
    server.page(0, 0)
    server.look(1)
    server.page(2)
    assert server.look(2) == [(True, False, 1), (False, False, 1)]
    with server.console._connection(write=True) as db:      # The clock of the hub was days ahead at that moment.
        db.execute("UPDATE notification_outbox SET updated_at=updated_at+? WHERE topic=?", (99 * 3600, server.topic))
        for name in "last_run", "looking_since":
            notifications._set(db, name, START.timestamp() + 99 * 3600)
    server.silent(7)
    assert server.look(7)[2:] == [(False, True, 0)]


@pytest.mark.parametrize("lines,since", [([10], 17.01), ([], 0)])
def test_a_last_line_that_has_expired_is_as_old_as_the_retention(lines, since, tmp_path, monkeypatch):
    """The first contact would be a wrong beginning, for there were lines after it. Only without any line it is the right one."""
    server = Firewall(tmp_path, monkeypatch, retention_days=1)
    server.page(0)
    server.page(10, *lines)
    assert server.look(11) == [(True, False, 11)]
    server.page(40)
    assert server.look(40)[1:] == [(False, False, 11)]
    server.silent(41.01)
    assert server.store.sources()[0]["last_event_at_us"] is None
    assert server.look(41.01)[2:] == [(False, True, since)]


def test_after_a_rollback_and_an_upgrade_it_is_reported_again(server, monkeypatch):
    server.page(0, 0)
    server.silent(7)
    assert server.look(7) == [(False, True, 0)]
    with monkeypatch.context() as earlier:      # The release before this one does not know silence.
        earlier.setattr(notifications, "is_quiet", lambda *_: False)
        server.page(8)
        assert server.look(8) == [(False, True, 0), (False, False, 0)]
    server.silent(9)
    assert len(server.look(9)) == 2
    server.page(9.01)
    assert server.look(9.01)[2:] == [(False, True, 0)]


@pytest.mark.parametrize("enabled", [True, False])
def test_the_pages_say_what_the_notice_says(config, enabled, monkeypatch):
    """Without notices nobody looks, and an old notice says nothing about today."""
    for worker in ("app.telemetry.notifications.NotificationWorker", "app.telemetry.network_worker.NetworkWorker"):
        monkeypatch.setattr(worker + ".start", lambda self: None)
        monkeypatch.setattr(worker + ".close", lambda self: None)
    with TestClient(app(config.model_copy(update={"notifications_enabled": enabled}))) as client:
        def pages():
            network, overview, nodes = (client.get(path, auth=("operator", PASSWORD)).json()["sources"]
                                        for path in ("/api/network/status", "/api/summary", "/api/traffic-map"))
            on_the_map = {node[log]["id"]: node[log]["quiet_since_us"] for node in nodes for log in ("ssh", "network") if node[log]}
            said = [(source["source_id"], source["quiet_since"]) for source in (*network, *overview)]
            assert on_the_map == {source: since and since * 1e6 for source, since in said}
            return said
        assert pages() == [("net-a", None), ("ssh-a", None)]
        for codes, since in ([QUIET], 5.0), ([QUIET, "stale"], 5.0), (["stale"], None), ([], None):
            with client.app.state.store._connection(write=True) as db:
                for topic in "network-source:net-a", "source:ssh-a":
                    notifications.enqueue(db, topic, "collection", {"active": bool(codes), "conditions": codes, "since": 5.0}, 9.0)
            assert pages() == [("net-a", since if enabled else None), ("ssh-a", since if enabled else None)]
            state, topics = client.app.state, ["source:ssh-b", "network-source:net-a", "source:ssh-a"]
            silent = dict.fromkeys(topics[1:], since) if enabled and since else {}
            assert notifications.quiet_since(state.store, state.config, topics) == silent
