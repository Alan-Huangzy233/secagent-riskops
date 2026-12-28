"""Why a source stands still: known words only, kept in memory, shown until the next accepted batch."""
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
import network_collector as collector
from app.telemetry import network_failures as failures
from app.telemetry.dashboard import DASHBOARD_HTML
from app.telemetry.network_worker import source_health
from app.telemetry.store import TelemetryStore
from test_dashboard_control import run_dashboard
from test_network_api import (HTTP_TOKEN, NET_TOKEN, SSH_TOKEN, app, config as console_config,  # noqa: F401
                              password_hash as password_hash, payload, post, profile, read)
from test_network_collector import batch, config as collector_config  # noqa: F401
from test_network_dashboard import FIXTURE

SCRIPTS = Path(__file__).resolve().parents[2] / 'scripts'
SAYS = json.dumps({'status': 'error', 'code': 'unsafe_dynamic_terminal_set'}) + '\n'


@pytest.mark.parametrize('words, known', [
    (SAYS, 'unsafe_dynamic_terminal_set'),
    ('Warning: something else\n' + SAYS, 'unsafe_dynamic_terminal_set'),
    (SAYS + 'Connection to 192.0.2.20 closed by remote host.\n', 'unsafe_dynamic_terminal_set'),
    ('ssh: connect to host 192.0.2.20 port 22: Connection timed out\n', 'ssh_unreachable'),
    ('Connection timed out during banner exchange\n', 'ssh_unreachable'),
    ('ssh: connect to host 192.0.2.20 port 22: No route to host\n', 'ssh_unreachable'),
    ('ssh: connect to host 192.0.2.20 port 22: Connection refused\n', 'ssh_port_refused'),
    ('ssh: Could not resolve hostname source.invalid: Name or service not known\n', 'ssh_name_unknown'),
    ('network-export@192.0.2.20: Permission denied (publickey).\n', 'ssh_key_refused'),
    ('No ED25519 host key is known for 192.0.2.20 and you have requested strict checking.\nHost key verification failed.\n', 'ssh_host_key_unknown'),
    ('kex_exchange_identification: read: Connection reset by peer\nConnection reset by 192.0.2.20 port 22\n', 'ssh_broken'),
    ('Timeout, server 192.0.2.20 not responding.\n', 'ssh_broken'),
    ('', None), ('bash: line 1: exporter: No such file or directory\n', None),
    ('{"status":"error","code":"a secret 192.0.2.20"}\n', None), ('{"status":"error","code":["run_deadline"]}\n', None),
    ('{"status":"ok","code":"run_deadline"}\n', None), ('["run_deadline"]\n', None), ('[' * 100_000, None)])
def test_only_known_words_are_taken_from_the_error_side(words, known):
    assert failures.detail(words.encode()) == known
    assert failures.detail(b'\xff\xfe\n' + words.encode()) == known


def test_the_lists_hold_every_word_of_the_programs():
    said = set(re.findall(r"ExportError\('([a-z_]+)'\)", (SCRIPTS / 'network_export.py').read_text())) | {'network_export_failed'}
    assert said == failures.EXPORTER
    source = (SCRIPTS / 'network_collector.py').read_text()
    ends = set(re.findall(r"(?:CollectorError\(|code=|= 'error', )'([a-z_]+)'", source))
    delivery = (SCRIPTS / 'telemetry_collector.py').read_text()
    delivery = delivery[delivery.index('def post_batch'):delivery.index('def read_json')]
    ends |= set(re.findall(r'(?:CollectorError\(|code = )"([a-z_]+)"', delivery))
    assert len(ends) > 20 and ends - {'invalid_network_config'} == failures.CODES | collector.NOT_REPORTED
    table = DASHBOARD_HTML[DASHBOARD_HTML.index('const networkFailures={'):]
    named = set(re.findall(r"([a-z_]+):'", table[:table.index('};')]))
    assert named <= failures.CODES | failures.DETAILS and failures.CODES - named == {
        'unsafe_network_lock', 'unsafe_network_spool_entry', 'unsafe_network_state_directory'}


@pytest.mark.parametrize('change', [
    {'version': 2}, {'version': True}, {'source_id': None}, {'code': 'collector_locked'}, {'code': 'made_up'}, {'code': []},
    {'detail': 'made_up'}, {'detail': {}}, {'detail': ''}, {'more': 1}])
def test_a_report_with_anything_else_is_refused(change):
    good = {'version': 1, 'source_id': 'net-a', 'code': 'ssh_export_failed', 'detail': None}
    assert failures.validate(good) is good and failures.validate({**good, 'detail': 'run_deadline'})
    for bad in ({**good, **change}, [good], None, {}, {key: good[key] for key in good if key != min(change)} if min(change) in good else 1):
        with pytest.raises(ValueError):
            failures.validate(bad)


def test_the_same_reason_keeps_its_beginning():
    known = failures.SourceFailures()
    assert known.get('net-a') is None
    known.record('net-a', 'ssh_export_failed', 'run_deadline', 100.7)
    known.record('net-a', 'ssh_export_failed', 'run_deadline', 160)
    assert known.get('net-a') == {'code': 'ssh_export_failed', 'detail': 'run_deadline', 'since': 100, 'last': 160}
    known.record('net-a', 'ssh_timeout', None, 220)
    assert known.get('net-a')['since'] == 220 and known.get('net-b') is None
    known.get('net-a')['code'] = 'changed'
    assert known.get('net-a')['code'] == 'ssh_timeout'
    known.clear('net-a')
    known.clear('net-a')
    assert known.get('net-a') is None


# --- The collector: ssh is played by a real process -------------------------------------------------------------------

def run(config, monkeypatch, program, timeout=5, **more):
    monkeypatch.setattr(collector, 'ssh_command', lambda config, timeout: [sys.executable, '-c', 'import os, sys, time\n' + program])
    return collector.run_once({**config, 'ssh_timeout_seconds': timeout, **more}, send=None)


@pytest.mark.parametrize('program, code, detail', [
    (f'sys.stdin.read(); sys.stderr.write({SAYS!r}); sys.exit(1)', 'ssh_export_failed', 'unsafe_dynamic_terminal_set'),
    (f'sys.stderr.write({SAYS!r}); sys.exit(1)', 'ssh_export_failed', 'unsafe_dynamic_terminal_set'),
    (f'os.write(2, {SAYS.encode()[:30]!r}); time.sleep(0.5); os.write(2, {SAYS.encode()[30:]!r}); sys.exit(1)',
     'ssh_export_failed', 'unsafe_dynamic_terminal_set'),
    ('os.close(0); os.write(2, b"Permission denied (publickey).\\n"); os._exit(255)', 'ssh_export_failed', 'ssh_key_refused'),
    (f'sys.stderr.write("noise " * 200_000 + "\\n" + {SAYS!r}); sys.exit(1)', 'ssh_export_failed', 'unsafe_dynamic_terminal_set'),
    ('sys.stderr.write("secret 192.0.2.20\\n"); sys.exit(1)', 'ssh_export_failed', None),
    ('sys.exit(1)', 'ssh_export_failed', None),
    ('os.kill(os.getpid(), 9)', 'ssh_export_failed', None),
    ('sys.stdout.write("x" * (1024 * 1024 + 2)); sys.stdout.flush(); time.sleep(60)', 'ssh_output_limit', None),
    ('sys.stderr.write("Connection timed out\\n"); sys.stderr.flush(); time.sleep(60)', 'ssh_timeout', 'ssh_unreachable'),
    ('os.close(1); os.close(2); time.sleep(60)', 'ssh_timeout', None),
    ('sys.stdout.write("{}")', 'invalid_network_export', None)])
def test_the_reason_of_a_failed_run(collector_config, monkeypatch, program, code, detail):  # noqa: F811
    began = time.monotonic()
    result = run(collector_config, monkeypatch, program, timeout=2 if code == 'ssh_timeout' else 10)
    assert (result['status'], result['code'], result['detail']) == ('error', code, detail)
    assert time.monotonic() - began < 9 and '192.0.2.20' not in json.dumps(result)


def test_the_words_of_an_ssh_that_ends_before_it_was_asked_count_too(collector_config, monkeypatch):  # noqa: F811
    real = collector.subprocess.Popen

    def ended(*arguments, **options):
        process = real(*arguments, **options)
        process.wait()
        return process
    monkeypatch.setattr(collector.subprocess, 'Popen', ended)
    result = run(collector_config, monkeypatch, 'os.write(2, b"Host key verification failed.\\r\\n"); os._exit(255)')
    assert (result['code'], result['detail']) == ('ssh_export_failed', 'ssh_host_key_unknown')


def test_a_program_that_cannot_be_started_is_a_failed_run(collector_config, monkeypatch):  # noqa: F811
    monkeypatch.setattr(collector, 'ssh_command', lambda config, timeout: ['/nonexistent/ssh'])
    result = collector.run_once(collector_config, send=None)
    assert (result['code'], result['detail']) == ('ssh_export_failed', None)


def test_noise_on_the_error_side_does_not_touch_a_good_answer(collector_config, monkeypatch):  # noqa: F811
    answer = json.dumps(batch(collector_config))
    program = f'sys.stderr.write("warning " * 100_000); sys.stdin.read(); sys.stdout.write({answer!r})'
    monkeypatch.setattr(collector, 'ssh_command', lambda config, timeout: [sys.executable, '-c', 'import sys\n' + program])
    assert json.loads(collector.ssh_export(collector_config, None, 10)) == batch(collector_config)


def test_only_the_end_of_much_noise_is_kept():
    words = bytearray()
    command = [sys.executable, '-c', f'import sys; sys.stderr.write("noise " * 200_000 + {SAYS!r})']
    assert collector._ask(command, b'', time.monotonic() + 20, words) == b''
    assert len(words) == collector.KEPT_WORDS and words.endswith(SAYS.encode())


def test_nothing_of_a_run_that_took_too_long_stays_behind(collector_config, monkeypatch, tmp_path):  # noqa: F811
    program = f'''
import subprocess
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
open({str(tmp_path / 'pid')!r}, 'w').write(str(child.pid))
time.sleep(60)'''
    assert run(collector_config, monkeypatch, program, timeout=3)['code'] == 'ssh_timeout'
    stat = Path('/proc') / (tmp_path / 'pid').read_text() / 'stat'
    for _ in range(100):
        if not stat.exists() or stat.read_text().rpartition(')')[2].split()[0] == 'Z':
            return
        time.sleep(0.05)
    raise AssertionError('its child still runs')


def test_only_the_words_are_reported_and_only_when_it_makes_sense(collector_config):  # noqa: F811
    sent = []
    result = {'source_id': 'synthetic-network', 'status': 'error', 'code': 'ssh_export_failed', 'detail': 'run_deadline', 'records': 5}
    collector.report_failure(collector_config, result, post=lambda *arguments: sent.append(arguments))
    assert sent == [('http://127.0.0.1:8088/api/network/failures', collector_config['token'],
                     {'version': 1, 'source_id': 'synthetic-network', 'code': 'ssh_export_failed', 'detail': 'run_deadline'}, 3)]
    for change in ({'status': 'acknowledged'}, {'status': 'degraded', 'code': 'profile_drift'}, *({'code': code} for code in collector.NOT_REPORTED)):
        collector.report_failure(collector_config, {**result, **change}, post=lambda *arguments: sent.append(arguments))
    assert len(sent) == 1

    def older_console(*_):
        raise collector.CollectorError('http_rejected', status=405)
    collector.report_failure(collector_config, result, post=older_console)


def test_the_program_reports_after_it_has_written_its_result(collector_config, monkeypatch, capsys, tmp_path):  # noqa: F811
    path = tmp_path / 'collector.json'
    path.write_text(json.dumps(collector_config))
    path.chmod(0o600)
    monkeypatch.setattr(sys, 'argv', ['network_collector.py', '--once', '--config', str(path)])
    monkeypatch.setattr(collector, 'ssh_command', lambda config, timeout: [sys.executable, '-c', f'import sys; sys.stderr.write({SAYS!r}); sys.exit(1)'])
    seen = []
    monkeypatch.setattr(collector, 'report_failure', lambda config, result: seen.append((result['detail'], capsys.readouterr().out)))
    assert collector.main() == 1
    assert seen[0][0] == 'unsafe_dynamic_terminal_set' and json.loads(seen[0][1])['detail'] == 'unsafe_dynamic_terminal_set'


def test_the_result_is_written_before_a_console_that_does_not_answer(collector_config, tmp_path):  # noqa: F811
    """systemd ends a run after 35 seconds; whatever happens to the report, the journal has the result by then."""
    with socket.create_server(('127.0.0.1', 0)) as deaf:
        path = tmp_path / 'collector.json'
        path.write_text(json.dumps({**collector_config, 'ssh_host': 'nobody.invalid',
                                    'endpoint': f'http://127.0.0.1:{deaf.getsockname()[1]}/api/network/batches'}))
        path.chmod(0o600)
        code = f"""
import sys, time
sys.path[:0] = [{str(SCRIPTS)!r}, {str(SCRIPTS.parent / 'backend')!r}]
import network_collector as collector
collector.ssh_command = lambda config, timeout: [sys.executable, '-c', 'import sys; sys.exit(1)']
sys.argv = ['network_collector.py', '--once', '--config', {str(path)!r}]
raise SystemExit(collector.main())"""
        with (tmp_path / 'out').open('wb') as out:
            process = subprocess.Popen([sys.executable, '-c', code], stdout=out)
            try:
                deaf.settimeout(20)
                asked, _ = deaf.accept()
                with asked:
                    assert json.loads((tmp_path / 'out').read_text())['code'] == 'ssh_export_failed'
                    began = time.monotonic()
                    assert process.wait(timeout=20) == 1 and time.monotonic() - began < 10
            finally:
                process.kill()
                process.wait()


# --- The console ------------------------------------------------------------------------------------------------------

def report(client, body, token=NET_TOKEN, kind='application/json'):
    return client.post('/api/network/failures', content=body if isinstance(body, (bytes, str)) else json.dumps(body),
                       headers={'Authorization': 'Bearer ' + token, 'Content-Type': kind})


GOOD = {'version': 1, 'source_id': 'net-a', 'code': 'ssh_export_failed', 'detail': 'unsafe_dynamic_terminal_set'}


def test_a_failure_is_shown_until_the_next_accepted_batch(console_config):  # noqa: F811
    with TestClient(app(console_config)) as client:
        assert read(client, 'sources').json()['items'][0]['last_failure'] is None
        assert report(client, GOOD).json() == {'recorded': True}
        for endpoint, key in (('sources', 'items'), ('status', 'sources')):
            shown = read(client, endpoint).json()[key][0]
            assert shown['status'] == 'never_seen'
            assert {name: shown['last_failure'][name] for name in ('code', 'detail')} == {name: GOOD[name] for name in ('code', 'detail')}
            assert 0 <= time.time() - shown['last_failure']['last'] < 60
        assert post(client, payload(selected=profile('net-b'))).status_code == 403
        assert read(client, 'sources').json()['items'][0]['last_failure']
        body = payload()
        assert post(client, body).status_code == 200
        assert read(client, 'sources').json()['items'][0]['last_failure'] is None
        assert report(client, {**GOOD, 'code': 'http_rejected', 'detail': None}).status_code == 200
        assert post(client, body).status_code == 200  # The same batch again after a lost answer: that is a delivery, too.
        assert read(client, 'sources').json()['items'][0]['last_failure'] is None


def test_only_the_collector_of_a_source_can_report_and_nothing_but_known_words(console_config):  # noqa: F811
    with TestClient(app(console_config)) as client:
        for token in (SSH_TOKEN, HTTP_TOKEN, 'x' * 40, 'short'):
            assert report(client, GOOD, token).status_code == 401
        assert client.post('/api/network/failures', json=GOOD).status_code == 401
        assert client.post('/api/network/failures', json=GOOD, auth=('operator', 'x')).status_code == 401
        assert report(client, {**GOOD, 'source_id': 'net-b'}).status_code == 403
        assert report(client, GOOD, kind='text/plain').status_code == 415
        assert report(client, json.dumps(GOOD) + ' ' * 2000).status_code == 413
        for bad in (b'{', b'\xff', b'[]', json.dumps(GOOD)[:-1] + ',"code":"ssh_timeout"}', {**GOOD, 'detail': '<b>192.0.2.20</b>'}):
            answer = report(client, bad)
            assert answer.status_code == 422 and '192.0.2.20' not in answer.text
        assert client.get('/api/network/failures').status_code == 405
        assert read(client, 'sources').json()['items'][0]['last_failure'] is None


def test_without_network_sources_there_is_nothing_to_report(console_config):  # noqa: F811
    config = console_config.model_copy(update={'network_ingest': None, 'http_ingest': None})
    with TestClient(app(config)) as client:
        assert report(client, GOOD).status_code == 404


@pytest.fixture
def notices(tmp_path):
    """Look at a source that delivered at second 0, and give every notice about it."""
    console, known, start = TelemetryStore(tmp_path / 'console.sqlite'), failures.SourceFailures(), time.time()
    state = SimpleNamespace(received=0, known=known)

    def look(second, **report):
        if report:
            known.record('net-a', report['code'], report.get('detail'), start + second)
        at = int((start + state.received) * 1e6)
        row = {'source_id': 'net-a', 'received_at_us': at, 'first_received_at_us': at, 'last_event_at_us': at,
               'last_report': {'collected_at_us': at, 'caught_up': True, 'reports': [], 'results': []}}
        source_health(SimpleNamespace(sources=lambda: [row]), console, [SimpleNamespace(id='net-a')], 180, start + second, state.known)
        console.run_notifications([], now=start + second)
        return [item['payload'].get('reason') for item in console.list_notifications(kind='network_collection')['items']][::-1]
    look.state = state
    return look


KEY, SET = {'code': 'ssh_export_failed', 'detail': 'ssh_key_refused'}, {'code': 'ssh_export_failed', 'detail': 'unsafe_dynamic_terminal_set'}


def test_the_notice_names_the_reason_and_the_all_clear_does_not(notices):
    assert notices(60, **SET) == []
    assert notices(240, **SET) == ['unsafe_dynamic_terminal_set']
    assert notices(300, **SET) == ['unsafe_dynamic_terminal_set']
    notices.state.received = 360
    notices.state.known.clear('net-a')
    assert notices(361) == ['unsafe_dynamic_terminal_set', None]
    assert notices(700, **KEY) == ['unsafe_dynamic_terminal_set', None, 'ssh_key_refused']  # The next problem has its own.


def test_another_reason_is_another_notice_only_after_an_hour(notices):
    notices(240, **SET)
    for second in range(300, 300 + 5 * 3600, 60):  # The two take turns.
        assert notices(second, **(KEY if second // 60 % 2 else SET)) == ['unsafe_dynamic_terminal_set']
    began = 300 + 5 * 3600
    for second in range(began, began + 3600, 60):
        assert notices(second, **KEY) == ['unsafe_dynamic_terminal_set'], second
    assert notices(began + 3660, **KEY) == ['unsafe_dynamic_terminal_set', 'ssh_key_refused']


def test_a_restart_of_the_console_keeps_the_reason(notices):
    notices(240, **SET)
    notices.state.known = failures.SourceFailures()
    assert notices(8000) == ['unsafe_dynamic_terminal_set']


def test_an_old_failure_is_no_reason_when_the_collector_does_not_run(notices):
    notices(10, **KEY)
    assert notices(400) == [None]


def test_a_run_without_a_known_detail_gives_its_code(notices):
    assert notices(240, code='ssh_timeout') == ['ssh_timeout']


def test_nobody_has_to_pass_reports(notices):
    notices.state.known = None
    assert notices(240) == [None]


def test_the_page_and_the_notice_say_it_in_words():
    run_dashboard(FIXTURE + r"""
networkFixture.sources=[{source_id:'net-a',hostname:'fixture.invalid',status:'stale',accepted_total:26,rejected_total:0,received_at_us:1767268800000000,last_event_at_us:null,last_report:{reports:[],results:[],caught_up:true},last_failure:{code:'ssh_export_failed',detail:'unsafe_dynamic_terminal_set',since:1767268800,last:1767268860}},
 {source_id:'net-b',hostname:'other.invalid',status:'never_seen',last_failure:{code:'invalid_network_spool',detail:null,since:1,last:1767268860}},
 {source_id:'net-c',hostname:'third.invalid',status:'current',last_failure:null},{source_id:'net-d',hostname:'fourth.invalid',status:'never_seen',last_failure:{code:'ssh_export_failed',detail:'journal_line_limit',since:1,last:1767268860}}];
await loadNetwork();const rows=$('network-sources').children.map(row=>row.textContent);
assert.ok(rows[0].includes('最近一次采集失败 '+when(1767268860000)+'：服务器上的动态封禁集合或其他核对过的规则缺失，或与登记不符（unsafe_dynamic_terminal_set）'));
assert.ok(rows[1].includes('控制台主机上的待发文件无效（invalid_network_spool）'));
assert.ok(!rows[2].includes('采集失败'));
const single={source_id:'net-e',status:'current',last_failure:{code:'http_rejected',detail:null,since:1767268860,last:1767268860}};
assert.equal(networkSourceState(single),'近期采集正常');single.last_failure.last+=60;assert.match(networkSourceState(single),/会重发（http_rejected）$/);assert.ok(rows[3].includes('采集程序报错（journal_line_limit）'));
const notice={kind:'network_collection',payload:{source_id:'net-a',conditions:['stale'],active:true,since:1767268800,reason:'ssh_key_refused',note:''}};
assert.match(notificationText(notice),/^net-a · 采集心跳过期，原因：服务器拒绝了采集用的 SSH 密钥（ssh_key_refused） · 持续自 /);
delete notice.payload.reason;assert.match(notificationText(notice),/^net-a · 采集心跳过期 · 持续自 /);
""")
