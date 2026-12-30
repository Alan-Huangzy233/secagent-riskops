"""Once a day one notice sums up the scans that were found the day before."""
from datetime import datetime, timezone
import json
import time
from types import SimpleNamespace

import pytest

from app.telemetry import network_scans as scans, network_worker, notifications, survey_scanners
from app.telemetry.network_worker import NetworkWorker, daily_report
from app.telemetry.store import TelemetryStore
from test_dashboard_control import run_dashboard
from test_network_detection import profile
from test_network_scans import HOUR, World, world as world

DAY = 24 * HOUR
OTHER = profile(source_id="sensor-b", log_labels=("[UFW BLOCK]", "[SCAN]"))


@pytest.fixture
def console(tmp_path):
    return TelemetryStore(tmp_path/"console.sqlite")


@pytest.fixture
def surveys(monkeypatch):
    monkeypatch.setattr(survey_scanners, "SURVEYS", (("Survey A", "https://example.org/a", "2026-01-01", ("8.8.4.0/24",)),))
    survey_scanners._spans.cache_clear()
    yield
    survey_scanners._spans.cache_clear()


def midnight(world):
    """Go on to the next midnight (UTC)."""
    world.now = (world.now // DAY + 1) * DAY
    return world.now


def visit(world, address, ports=range(1000, 1006), *, ago=100, **more):
    enrolled = {name: value for name, value in more.items() if name == "source_profile"}
    world.deliver([world.line(port, ago=ago - index, src=address, **more) for index, port in enumerate(ports)], **enrolled)
    world.look()


def reports(console):
    with console._connection() as db:
        return [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM notification_outbox WHERE topic LIKE 'briefing:scans:%' ORDER BY topic")]


def counts(console):
    return [(report["scans"], report["before"]) for report in reports(console)]


def test_the_numbers_are_those_of_the_day(world, console, surveys):
    visit(world, "8.8.8.8")                                 # Found before this day.
    midnight(world)
    world.now += 10 * HOUR
    visit(world, "9.9.9.9", [22, 80, 443, 8080, 22, 80])
    visit(world, "9.9.9.9", range(2000, 2006), source_profile=OTHER)    # The same scan on another server.
    visit(world, "8.8.4.7", [22, 2222, 22222, 222])
    visit(world, "10.0.0.9", [22, 23, 80])
    visit(world, "1.1.1.1", sorted(scans.NMAP_FIRST)[:14], label="[SCAN]")
    world.now += 7 * HOUR
    visit(world, "9.9.9.9", [22, 5000, 5001, 5002])         # After more than six hours: a second scan.
    midnight(world)
    visit(world, "9.9.9.1", ago=-1)
    world.now += network_worker.REPORT_AFTER - 1
    assert not daily_report(world.store, console, world.now) and reports(console) == []
    world.now += 1
    assert daily_report(world.store, console, world.now, protected=lambda address: address == "9.9.9.9")
    report, = reports(console)
    date = datetime.fromtimestamp(world.now - DAY, timezone.utc).date().isoformat()
    assert (report["title"], report["report_type"], report["date"]) == (date + " 扫描日报（UTC）：5 次", "scan_daily", date)
    assert {key: report[key] for key in ("scans", "addresses", "surveys", "by_tool", "own", "before")} == {
        "scans": 5, "addresses": 4, "surveys": 1, "by_tool": 1, "own": 3, "before": 1}
    assert report["ports"] == [[22, 5], [80, 3], [23, 2]] and report["servers"] == {"sensor-a": 5, "sensor-b": 1}
    assert report["widest"]["ip"] == "1.1.1.1" and report["widest"]["asked"] >= 14


def test_the_doubtful_cases_are_counted_right(world, console, surveys):
    start = midnight(world)
    world.now += HOUR
    visit(world, "8.8.4.8", [22, 80, 443, 8080])            # A survey that also sends odd packets is none.
    world.deliver([world.line(443, ago=50 - index, src="8.8.4.8", flags=flags) for index, flags in enumerate(("", "URG PSH SYN FIN", "SYN FIN"))])
    visit(world, "8.8.4.9", [22, 80, 443, 8080])            # An own device in the network of a survey counts once.
    visit(world, "9.9.9.9", [22, 80, 443, 8080])
    visit(world, "9.9.9.9", [22, 80, 443, 8081], source_profile=OTHER)      # The same ports on another server count once.
    visit(world, "1.1.1.1", [5000, 5001], label="[SCAN]")
    midnight(world)
    visit(world, "9.9.9.1")                                 # Began on that day, but nobody knew it before midnight.
    worker = NetworkWorker(world.store, console, protected=lambda address: address in ("9.9.9.9", "8.8.4.9"))
    worker.tick(start + DAY + HOUR)
    report, = reports(console)
    assert {key: report[key] for key in ("scans", "addresses", "surveys", "by_tool", "own")} == {"scans": 4, "addresses": 4, "surveys": 0, "by_tool": 1, "own": 2}
    assert report["ports"] == [[22, 3], [80, 3], [443, 3], [8080, 3]] and report["widest"] == {"ip": "1.1.1.1", "asked": 9}


def test_only_the_five_ports_that_most_scans_have_asked_for(world, console):
    midnight(world)
    world.now += HOUR
    for index in range(4):
        visit(world, f"9.9.9.{index}", [1000 + index, *range(20 + index, 28)])
    midnight(world)
    assert daily_report(world.store, console, world.now + HOUR)
    assert reports(console)[0]["ports"] == [[23, 4], [24, 4], [25, 4], [26, 4], [27, 4]]


def test_a_slow_scan_is_in_exactly_one_report(world, console):
    start = midnight(world)
    for hour in range(18, 30, 2):           # One new port every two hours. The sixth one, at 04:00, makes it a scan.
        world.now = start + hour * HOUR
        visit(world, "9.9.9.9", [5000 + hour], ago=1)
        daily_report(world.store, console, world.now + HOUR)
    for back in (2, 3):
        world.now = start + back * DAY + HOUR
        world.look()
        assert daily_report(world.store, console, world.now)
    assert counts(console) == [(0, 0), (0, 0), (1, 0), (0, 1)]


def test_lines_from_before_the_first_start_count_on_their_own_days(tmp_path, monkeypatch, console):
    from app.telemetry import network_store
    world = World(tmp_path / "network.sqlite3")
    monkeypatch.setattr(network_store, "_now_us", lambda: int(world.now * 1_000_000))
    midnight(world)
    for scans_of_the_day in (1, 3, 2):
        world.now += HOUR
        for index in range(scans_of_the_day):
            world.deliver([world.line(1000 + port, ago=100 - port, src=f"9.9.9.{index}") for port in range(6)])
        midnight(world)
    world.now += HOUR
    assert not daily_report(world.store, console, world.now)        # Nobody has looked at them yet.
    world.look()
    assert daily_report(world.store, console, world.now)
    assert counts(console) == [(2, 3)] and world.notices() == []


def test_old_scans_of_the_release_before_do_not_all_count_on_one_day(world, console):
    """It gave each of them the time of its own first start."""
    start = midnight(world)
    for day in range(3):
        world.now += HOUR
        for index in range(day + 1):
            visit(world, f"9.9.{day}.{index}")
        midnight(world)
    with world.store.write_connection() as db:
        state = scans.meta(db, scans.STATE)
        del state["dated"]
        scans.set_meta(db, scans.STATE, state)
        for name in scans._names(db):
            scans.set_meta(db, name, {**scans.meta(db, name), "found": int(world.now * 1e6), "told": int(world.now * 1e6)})
    world.now += HOUR
    visit(world, "8.8.8.8")                     # The first look of the new release.
    with world.store.connection() as db:
        assert [scans.day(db, start + day * DAY)["scans"] for day in range(4)] == [1, 2, 3, 1] and scans.meta(db, scans.STATE)["dated"]
    assert daily_report(world.store, console, world.now) and counts(console) == [(3, 2)]
    with world.store.write_connection() as db:      # It happens once. Later both times can be equal for another reason.
        name = scans._names(db)[0]
        scans.set_meta(db, name, {**scans.meta(db, name), "found": 5, "told": 5, "last": 1})
    world.look(60)
    with world.store.connection() as db:
        assert scans.meta(db, name)["found"] == 5


def test_an_upgrade_does_not_wait_for_a_new_line(world):
    with world.store.write_connection() as db:
        state = scans.meta(db, scans.STATE)
        del state["dated"]
        scans.set_meta(db, scans.STATE, state)
    world.look()
    with world.store.connection() as db:
        assert scans.meta(db, scans.STATE)["dated"]


def test_it_comes_once_and_waits_until_every_line_has_been_looked_at(world, console):
    midnight(world)
    world.now += 600
    world.deliver([world.line(1000 + index, ago=1000 - index) for index in range(6)])
    world.now += HOUR
    assert not daily_report(world.store, console, world.now)        # Nobody has looked at these lines yet.
    world.look()
    world.deliver([world.line(1000 + index, ago=50 - index, src="9.9.9.9") for index in range(6)])      # These are from today.
    assert daily_report(world.store, console, world.now) and not daily_report(world.store, console, world.now + 5)
    world.look()
    midnight(world)
    assert not daily_report(world.store, console, world.now + 60) and daily_report(world.store, console, world.now + HOUR)
    midnight(world)
    assert daily_report(world.store, console, world.now + HOUR)
    assert counts(console) == [(0, 0), (2, 0), (0, 2)] and reports(console)[0]["widest"] is None


def test_after_a_standstill_only_the_last_day_is_told(world, console):
    midnight(world)
    assert daily_report(world.store, console, world.now + HOUR)
    world.now += 4 * DAY + HOUR
    world.look()
    assert daily_report(world.store, console, world.now)
    assert [report["date"] for report in reports(console)] == [
        datetime.fromtimestamp(world.now - back * DAY, timezone.utc).date().isoformat() for back in (5, 1)]


def test_a_clock_that_was_ahead_does_not_silence_it(world, console):
    midnight(world)
    assert daily_report(world.store, console, world.now + 300 * DAY + HOUR)
    assert daily_report(world.store, console, world.now + HOUR)
    assert len(reports(console)) == 2


def test_a_report_from_before_the_end_of_its_day_is_made_again(world, console):
    start = midnight(world)
    assert daily_report(world.store, console, start + HOUR)
    world.now = start + 23 * HOUR
    visit(world, "9.9.9.9")
    assert daily_report(world.store, console, world.now + 2 * HOUR)     # The clock is two hours ahead for a while.
    assert not daily_report(world.store, console, world.now)            # Then it is right again. The day before has its report.
    visit(world, "8.8.8.8", ago=10)
    midnight(world)
    assert daily_report(world.store, console, world.now + 1000) and not daily_report(world.store, console, world.now + 1600)
    assert counts(console) == [(0, 0), (2, 0)]
    # The same when the wrong one was made later in its hour than the right one will be.
    visit(world, "9.9.9.7", ago=10)
    world.now += 22 * HOUR
    assert daily_report(world.store, console, world.now + 2 * HOUR + 1500)
    assert not daily_report(world.store, console, world.now)
    midnight(world)
    assert daily_report(world.store, console, world.now + 1000)
    assert counts(console) == [(0, 0), (2, 0), (1, 2)]
    # And one that is behind for a while brings nothing twice.
    assert not daily_report(world.store, console, start + 2 * HOUR)
    with console._connection() as db:
        assert [row[0] for row in db.execute("SELECT revision FROM notification_outbox WHERE topic LIKE 'briefing:scans:%' ORDER BY topic")] == [1, 2, 2]


def test_two_workers_tell_it_once(world, console, monkeypatch):
    midnight(world)
    real = scans.day

    def other(*arguments, **more):          # While the first one counts, the second one does all of it.
        monkeypatch.setattr(network_worker.network_scans, "day", real)
        assert daily_report(world.store, console, world.now + HOUR)
        return real(*arguments, **more)
    monkeypatch.setattr(network_worker.network_scans, "day", other)
    assert not daily_report(world.store, console, world.now + HOUR)
    assert len(reports(console)) == 1


def test_logins_of_that_day_are_counted(world, console):
    start = midnight(world)
    with console._connection(write=True) as db:
        for at, kind, news in ((-1, "access", "login"), (0, "access", "login"), (5 * HOUR, "access", "new"), (DAY - 1, "access", "login"), (DAY, "access", "login"), (9, "incident", None)):
            db.execute("INSERT INTO notification_inbox(topic,revision,kind,payload_json,delivered_at) VALUES(?,1,?,?,?)", (f"{at}-{time.monotonic_ns()}", kind, json.dumps({"news": news}), start + at))
    assert daily_report(world.store, console, start + DAY + HOUR)
    assert (reports(console)[0]["access"], reports(console)[0]["logins"]) == (3, 2)


def test_it_names_who_could_not_see_everything(world, console):
    start = midnight(world)
    with console._connection(write=True) as db:
        notifications._set(db, "last_run", start + DAY + HOUR)          # The notices have been running all the time.
        notifications._set(db, "looking_since", start)
        for source, *history in (("before", (-2, 1), (-1, 0)), ("into it", (-2, 1), (5, 0)), ("all day", (-2, 1)), ("in it", (3, 1), (4, 0)),
                                 ("after", (DAY, 1)), ("well", (3, 0)), ("removed", (3, 1)), ("long ago", (-9, 1), (-8, 0))):
            for revision, (at, problem) in enumerate(history):
                db.execute("INSERT INTO notification_inbox(topic,revision,kind,payload_json,delivered_at) VALUES(?,?,'network_collection',?,?)",
                           ("network-source:" + source, revision, json.dumps({"conditions": ["stale"] * problem}), start + at))
    sources = [SimpleNamespace(id=name) for name in ("after", "all day", "before", "in it", "into it", "long ago", "never", "well")]
    worker = NetworkWorker(world.store, console, sources=sources)
    worker.tick(start + DAY + HOUR)
    assert reports(console)[0]["troubled"] == ["all day", "in it", "into it", "well"]


@pytest.mark.parametrize("last_run,looking_since,troubled", [
    (DAY + HOUR - 30, 0, False),            # Nothing special, and looking since the very beginning of that day.
    (DAY + HOUR - 30, 5 * HOUR, True),      # It came back on that day.
    (DAY + HOUR - 30, DAY + 600, True),     # It came back only after midnight, and the notices have noticed it already.
    (20 * HOUR, 0, True),                   # It has just come back, and this report is faster than the notices.
])
def test_it_says_that_the_hub_itself_stood_still(world, console, last_run, looking_since, troubled):
    start = midnight(world)
    with console._connection(write=True) as db:
        notifications._set(db, "last_run", start + last_run)
        notifications._set(db, "looking_since", start + looking_since)
    assert daily_report(world.store, console, start + DAY + HOUR)
    assert reports(console)[0]["troubled"] == ["中控"] * troubled


def test_the_worker_delivers_it_and_tries_again_only_after_ten_minutes(world, console, monkeypatch):
    midnight(world)
    asked = []

    def broken(*arguments, **more):
        asked.append(1)
        raise OSError
    monkeypatch.setattr(network_worker, "daily_report", broken)
    worker = NetworkWorker(world.store, console)
    for seconds in (1000, 1005, 1010, 1599):
        worker.tick(world.now + seconds)
    assert len(asked) == 1
    monkeypatch.setattr(network_worker, "daily_report", daily_report)
    worker.tick(world.now + 1600)
    assert len(reports(console)) == 1
    console.run_notifications([], now=world.now + 1601)
    assert [item["payload"].get("report_type") for item in console.list_notifications(kind="briefing")["items"]].count("scan_daily") == 1
    worker.tick(world.now + 3000)
    assert len(reports(console)) == 1


def test_what_the_notices_do_afterwards_brings_no_second_one(world, console):
    midnight(world)
    assert daily_report(world.store, console, world.now + HOUR)
    console.run_notifications([], now=world.now + HOUR + 60)        # It is delivered.
    assert not daily_report(world.store, console, world.now + 2 * HOUR) and not daily_report(world.store, console, world.now + 23 * HOUR)


REPORT = r"""
const report={title:'2026-01-02 扫描日报（UTC）：31 次',report_type:'scan_daily',date:'2026-01-02',scans:31,addresses:27,surveys:12,by_tool:1,own:0,before:44,servers:{'server-a':30,'server-b':4},ports:[[22,9],[8080,7]],widest:{ip:'8.8.8.8',asked:263},access:2,logins:1,troubled:[]};
const say=payload=>{renderNotifications({items:[{id:1,kind:'briefing',read_at:null,delivered_at:1800000000,payload}],page:1,total_pages:1,total:1,unread:1,pending:0,retrying:0,enabled:true,health:[],last_run:Date.now()/1000});return $('notification-rows').children[0].children[2].children;};
"""


def test_the_page_says_it_in_words():
    run_dashboard(REPORT + r"""
let [title,description,button]=say(report);
assert.equal(title.textContent,report.title);assert.equal(button.textContent,'查看扫描名单');
assert.equal(description.textContent,'这一天发现的扫描 31 次，来自 27 个地址；前一天 44 次。其中公开普查 12 次、方式像 nmap 1 次。按服务器（一次扫描可以涉及几台）：server-a 30 次、server-b 4 次。问得最多的端口：22（9 次）、8080（7 次）。问到端口最多的地址：8.8.8.8，至少 263 个。访问提醒 2 条，其中首次登录或隔了很久的登录 1 条，请核对是不是您本人。只统计防火墙写进日志的扫描；日志有限速或不写拦截记录的服务器会漏掉一部分，见网络检测页“扫描”上方的说明。');
[title,description]=say({...report,scans:0,addresses:0,surveys:0,by_tool:0,servers:{},ports:[],widest:null,access:0,logins:0,troubled:['中控','server-b']});
assert(description.textContent.startsWith('这一天没有看到扫描；前一天 44 次。访问提醒 0 条。当天采集出过问题：中控、server-b。那段时间的扫描可能漏掉，或者等日志补到的那天才计入。只统计'));
[title,description]=say({...report,widest:{ip:'9.9.9.1',asked:0},ports:[]});      // Nothing but packets with odd flags, whose ports are not kept.
assert(description.textContent.includes('server-b 4 次。访问提醒 2 条')&&!description.textContent.includes('至少'));
""")


def test_the_button_leads_to_the_whole_list():
    run_dashboard(REPORT + r"""
route=()=>response({enabled:true,items:[],page:1,total_pages:1,total:0,surveys:0,surveyors:[],sight:[],pending:false});
scanAddress='9.9.9.9';$('network-scan-ip').value='9.9.9.9';setNetworkView('logs');
await say(report)[2].listeners.click();
assert.equal(scanAddress,'');assert.equal($('network-scan-ip').value,'');assert.equal($('network-scan-surveys').checked,true);assert.equal($('network-scans').hidden,false);
""")
