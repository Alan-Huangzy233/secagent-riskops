"""More about the reasons for silent sources: several sources, a new source, the first notice, the whole application."""
from dataclasses import asdict
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
import network_collector as collector
from app.telemetry import network_failures as failures, notifications
from app.telemetry.dashboard import DASHBOARD_HTML
from app.telemetry.network_worker import source_health
from app.telemetry.store import TelemetryStore
from test_dashboard_control import run_dashboard
from test_network_api import app, config as console_config, password_hash as password_hash, payload, post, profile, read  # noqa: F401
from test_network_collector import config as collector_config  # noqa: F401
from test_network_dashboard import FIXTURE
from test_network_failures import GOOD, SAYS, report

KEY, SET = ('ssh_export_failed', 'ssh_key_refused'), ('ssh_export_failed', 'unsafe_dynamic_terminal_set')
OTHER = 'synthetic-other-network-token-1234567890'


# --- The collector ----------------------------------------------------------------------------------------------------

def ask(program, request=b'', seconds=20):
    words = bytearray()
    return collector._ask([sys.executable, '-c', 'import os, sys\n' + program], request, time.monotonic() + seconds, words), bytes(words)


def test_the_source_gets_the_question_and_little_of_the_environment(monkeypatch):
    monkeypatch.setenv('SSH_ASKPASS', '/somewhere')
    answer, _ = ask('sys.stdout.write(sys.stdin.read() + str(sorted(os.environ.keys() & {"SSH_ASKPASS", "LC_ALL"})))', b'question')
    assert answer == b"question['LC_ALL']"


def test_a_page_of_an_exporter_that_fails_is_not_taken():
    with pytest.raises(collector.CollectorError, match='ssh_export_failed'):
        ask('sys.stdout.write("{}"); sys.stdout.flush(); sys.exit(1)')


def test_the_farewell_of_ssh_does_not_push_the_word_away():
    _, words = ask(f'sys.stderr.write({SAYS!r} + "Connection to source.invalid closed by remote host.\\n" * 5)')
    assert failures.detail(words) == 'unsafe_dynamic_terminal_set'


def test_ssh_gives_up_before_the_collector_does(collector_config):  # noqa: F811
    limits = [part for seconds in (10, 5, 4.7, 1, 0.5) for part in collector.ssh_command(collector_config, seconds) if 'ConnectTimeout' in part]
    assert limits == ['-oConnectTimeout=' + str(seconds) for seconds in (9, 4, 3, 1, 1)]


def test_a_killed_ssh_that_does_not_end_at_once_keeps_its_words(monkeypatch):
    def slow(process):
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise subprocess.TimeoutExpired('ssh', 1)
    monkeypatch.setattr(collector, '_stop', slow)
    words = bytearray()
    with pytest.raises(collector.CollectorError, match='ssh_timeout'):
        collector._ask([sys.executable, '-c', f'import sys, time; sys.stderr.write({SAYS!r}); sys.stderr.flush(); time.sleep(60)'],
                       b'', time.monotonic() + 3, words)
    assert failures.detail(words) == 'unsafe_dynamic_terminal_set'


@pytest.mark.parametrize('words, word', [
    ('Received disconnect from source.invalid port 22:2: Too many authentication failures\nDisconnected from source.invalid port 22\n', 'ssh_key_refused'),
    ('ssh: connect to host source.invalid port 22: Network is unreachable\n', 'ssh_unreachable'),
    ('Connection closed by source.invalid port 22\n', 'ssh_broken'),
    ('Load key "/a/key": Permission denied\r\nuser@192.0.2.20: Permission denied (publickey).\r\n', 'ssh_key_unusable'),
    ('Load key "/a/key": error in libcrypto\r\nuser@192.0.2.20: Permission denied (publickey).\r\n', 'ssh_key_unusable'),
    ('no such identity: /a/key: No such file or directory\r\nuser@192.0.2.20: Permission denied (publickey).\r\n', 'ssh_key_unusable')])
def test_more_of_what_ssh_says(words, word):
    assert failures.detail(words.encode()) == word


# --- The console ------------------------------------------------------------------------------------------------------

@pytest.fixture
def two_sources(console_config):  # noqa: F811
    network = console_config.network_ingest.model_dump()
    network['sources'] = (*network['sources'], {'id': 'net-b', 'hostname': 'other.example.invalid', 'profiles': [asdict(profile('net-b'))],
                                                'token_sha256': hashlib.sha256(OTHER.encode()).hexdigest()})
    return type(console_config).model_validate({**console_config.model_dump(), 'network_ingest': network})


def test_two_sources_do_not_touch_each_other(two_sources):
    with TestClient(app(two_sources)) as client:
        def shown():
            return [item['last_failure'] and item['last_failure']['detail'] for item in read(client, 'sources').json()['items']]
        assert report(client, {**GOOD, 'source_id': 'net-b', 'detail': 'run_deadline'}, OTHER).status_code == 200
        assert shown() == [None, 'run_deadline']
        assert report(client, GOOD).status_code == 200
        assert shown() == ['unsafe_dynamic_terminal_set', 'run_deadline']
        assert post(client, payload()).status_code == 200
        assert shown() == [None, 'run_deadline']


def test_only_a_page_that_the_store_has_taken_ends_a_failure(console_config):  # noqa: F811
    with TestClient(app(console_config)) as client:
        body = payload()
        assert post(client, body).status_code == 200
        assert report(client, GOOD).status_code == 200
        assert post(client, {**body, 'collected_at_us': body['collected_at_us'] + 1}).status_code == 409
        assert read(client, 'sources').json()['items'][0]['last_failure']
        drift = {**payload(), 'batch_id': 'drift', 'cursor_before': body['cursor_after'], 'cursor_after': body['cursor_after'],
                 'entries': [], 'reports': ['profile_drift'], 'caught_up': False}
        assert post(client, drift).status_code == 200  # The source answers again, even if only with this.
        assert read(client, 'sources').json()['items'][0]['last_failure'] is None


@pytest.mark.parametrize('path', ['batches', 'failures'])
def test_the_token_is_looked_at_first(console_config, path):  # noqa: F811
    with TestClient(app(console_config)) as client:
        for headers in ({}, {'Authorization': 'Bearer ' + 'x' * 40}):
            answer = client.post('/api/network/' + path, content=b'{', headers={**headers, 'Content-Type': 'text/plain'})
            assert answer.status_code == 401 and answer.headers['www-authenticate'] == 'Bearer'


def test_the_application_gives_the_reports_to_the_notices(console_config):  # noqa: F811
    with TestClient(app(console_config.model_copy(update={'notifications_enabled': True}))) as client:
        assert report(client, GOOD).status_code == 200
        client.app.state.network_worker.tick(time.time())
        with client.app.state.store._connection() as db:
            assert notifications.last_payload(db, 'network-source:net-a')['reason'] == 'unsafe_dynamic_terminal_set'


def test_another_code_with_the_same_detail_is_another_reason():
    known = failures.SourceFailures()
    known.record('net-a', 'ssh_timeout', None, 100)
    known.record('net-a', 'http_rejected', None, 160)
    assert known.get('net-a')['since'] == 160


# --- The notices ------------------------------------------------------------------------------------------------------

@pytest.fixture
def world(tmp_path):
    console, known, start, rows = TelemetryStore(tmp_path / 'console.sqlite'), failures.SourceFailures(), time.time(), {}

    def delivered(name, second, reports=(), late=0):
        """A page that was collected `late` seconds before it came."""
        at = start + second
        rows[name] = {'source_id': name, 'received_at_us': int(at * 1e6), 'first_received_at_us': 1, 'last_event_at_us': int(at * 1e6), 'last_report': {
            'collected_at_us': int((at - late) * 1e6), 'caught_up': not reports, 'reports': list(reports), 'results': []}}
        known.clear(name)

    def look(second, names='a', **reports):
        for name, words in reports.items():
            known.record(name, *words, start + second)
        source_health(SimpleNamespace(sources=lambda: list(rows.values())), console, [SimpleNamespace(id=name) for name in names], 180, start + second, known)
        console.run_notifications([], now=start + second)
        return [(item['payload']['source_id'], item['payload'].get('reason')) for item in console.list_notifications(kind='network_collection')['items']][::-1]
    return SimpleNamespace(delivered=delivered, look=look, console=console, start=start)


def test_every_source_has_its_own_reason_also_before_its_first_delivery(world):
    world.delivered('a', 0)
    assert world.look(240, 'ab', a=KEY, b=SET) == [('a', 'ssh_key_refused'), ('b', 'unsafe_dynamic_terminal_set')]


def test_a_failed_run_of_a_source_that_delivers_does_not_change_its_notice(world):
    world.delivered('a', 0, ['profile_drift'])
    assert world.look(10) == [('a', None)]
    world.delivered('a', 3990, ['profile_drift'])
    assert world.look(4000, a=KEY) == [('a', None)]


def test_a_wrong_clock_at_the_source_is_not_silence(world):
    for second in range(0, 3 * 3600, 70):  # Every page was collected ten minutes "ago"; each tenth run fails.
        if second // 70 % 10 != 9:
            world.delivered('a', second, late=600)
            seen = world.look(second + 5)
        else:
            seen = world.look(second + 5, a=SET)
    assert seen == [('a', None)]


def test_the_first_notice_of_a_source_that_falls_silent_has_the_reason(world):
    world.delivered('a', 0, late=3)
    assert world.look(160, a=SET) == []
    assert world.look(178, a=SET) == [('a', 'unsafe_dynamic_terminal_set')]  # Collected 181 seconds ago, received 178.
    assert world.look(185, a=SET) == [('a', 'unsafe_dynamic_terminal_set')]
    assert world.look(3900, a=SET) == [('a', 'unsafe_dynamic_terminal_set')]  # And no second notice an hour later.


def test_the_old_reason_goes_when_the_collector_stops_too(world):
    world.delivered('a', 0)
    assert world.look(240, a=SET) == [('a', 'unsafe_dynamic_terminal_set')]
    assert world.look(240 + 3700) == [('a', 'unsafe_dynamic_terminal_set'), ('a', None)]


def test_the_notice_says_when_the_silence_began(world):
    world.delivered('a', 0, ['profile_drift'])
    world.look(10)
    world.delivered('a', 86000, ['profile_drift'])
    world.look(86240, a=SET)
    item = world.console.list_notifications(kind='network_collection')['items'][0]['payload']
    assert item['reason'] and item['since'] < world.start + 20 and item['received_at'] == int(world.start + 86000)


# --- The page ---------------------------------------------------------------------------------------------------------

def test_each_sentence_fits_its_word():
    table = DASHBOARD_HTML[DASHBOARD_HTML.index('const networkFailures={'):]
    for word, part in (('ssh_port_refused', 'SSH 端口拒绝连接'), ('ssh_unreachable', '连接不到服务器'), ('ssh_name_unknown', '无法解析'), ('ssh_broken', '中断'),
                       ('ssh_timeout', '限定时间'), ('ssh_output_limit', '过大'), ('network_spool_capacity', '已满'), ('firewall_guard_tool_unavailable', '缺少'),
                       ('ssh_host_key_unknown', '未登记'), ('ssh_key_unusable', '控制台主机'), ('invalid_export_config', '缺失'),
                       ('invalid_export_request', '不一致'), ('http_rejected', '重发')):
        assert part in table[table.index(word + ":'"):].split("'")[1], word


def test_the_page_names_the_reason_right_after_the_state():
    run_dashboard(FIXTURE + r"""
networkFixture.sources=[{source_id:'net-a',hostname:'fixture.invalid',status:'stale',accepted_total:26,rejected_total:0,received_at_us:1767268800000000,last_event_at_us:null,last_report:{reports:[],results:[],caught_up:true},last_failure:{code:'ssh_export_failed',detail:'unsafe_dynamic_terminal_set',since:1767268800,last:1767268860}}];
await loadNetwork();const lines=$('network-sources').children[0].children[1].textContent.split('\n');
assert.match(lines[1],/^最近一次采集失败 .*核对过的规则/);assert.equal(lines.length,4);
const notice={kind:'network_collection',payload:{source_id:'net-a',conditions:['stale'],active:true,since:1767182400,reason:'ssh_timeout',received_at:1767268800,note:''}};
assert.ok(notificationText(notice).includes('（ssh_timeout），最后一次接收 '+when(1767268800000)+' · 持续自 '+when(1767182400000)));
""")
