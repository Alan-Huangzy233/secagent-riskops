"""Network analysis lifecycle, auth isolation and idempotent console imports."""
from copy import deepcopy
import json
import time
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from app.telemetry import capacity, network_incidents as analysis, network_trim, network_worker
from app.telemetry import notifications
from app.telemetry.network_store import NetworkStore
from app.telemetry.network_worker import NetworkWorker, publish, source_health
from app.telemetry.store import TelemetryStore
from test_dashboard_control import run_dashboard
from test_network_api import (app, config as config, password_hash as password_hash,
                              payload, post, profile, read, NET_TOKEN)
from test_network_dashboard import FIXTURE


def batch(start=0, end=10, *, before=None):
    rows = [payload(index) for index in range(start, end)]
    result = deepcopy(rows[-1])
    result.update(batch_id=f'group-{start}-{end}', cursor_before=before,
                  entries=[row['entries'][0] for row in rows])
    return result


def drain(store, now):
    for _ in range(100):
        if analysis.process(store, now)['caught_up']:
            return
    pytest.fail('network analysis did not catch up')


@pytest.fixture
def stores(tmp_path):
    return NetworkStore(tmp_path/'network.sqlite'), TelemetryStore(tmp_path/'console.sqlite')


def test_notification_import_survives_destination_commit_and_process_restart(stores):
    store, console = stores
    now = time.time()
    store.ingest(batch(), profile())
    drain(store, now)
    case = store.incidents()['items'][0]
    def crash():
        raise RuntimeError('simulated destination commit loss')
    with pytest.raises(RuntimeError):
        publish(store, console, now, after_import=crash)
    restarted = NetworkStore(store.path)
    assert publish(restarted, console, now) == 1
    assert publish(restarted, console, now) == 0
    console.run_notifications([], now=now)
    inbox = console.list_notifications(kind='network_incident')
    assert inbox['total'] == 1
    assert inbox['items'][0]['payload'] == case
    assert console.list_notifications(kind='incident')['total'] == 0
    assert console.list_notifications(kind='http_incident')['total'] == 0
    assert console.list_events() == []


def test_new_revision_race_is_not_acknowledged_by_previous_delivery(stores):
    store, console = stores
    now = time.time()
    store.ingest(batch(), profile())
    drain(store, now)
    def revise():
        store.ingest(batch(10, 11, before='opaque-cursor-9'), profile())
        drain(store, now+1)
    publish(store, console, now, after_import=revise)
    assert publish(store, console, now+1) == 1
    console.run_notifications([], now=now+1)
    inbox = console.list_notifications(kind='network_incident')
    assert inbox['total'] == 1 and inbox['items'][0]['payload']['revision'] == 2


def test_stale_revision_cancels_pending_notice_but_preserves_delivered_history(stores, monkeypatch):
    store, console = stores
    now = time.time()
    store.ingest(batch(), profile())
    drain(store, now)
    publish(store, console, now)
    console.run_notifications([], now=now)
    first = console.list_notifications(kind='network_incident')['items'][0]
    monkeypatch.setattr(analysis, 'MAX_CONTEXT_RECORDS', 10)
    store.ingest(batch(10, 11, before='opaque-cursor-9'), profile())
    drain(store, now+1)
    assert store.incidents()['items'][0]['stale']
    publish(store, console, now+1)
    console.run_notifications([], now=now+4000)
    assert console.list_notifications(kind='network_incident')['items'] == [first]
    with console._connection() as db:
        assert db.execute("SELECT count(*) FROM notification_outbox WHERE kind='network_incident' AND state='pending'").fetchone()[0] == 0


def test_collection_health_is_separate_deduplicated_and_recovers(stores):
    store, console = stores
    now = time.time()
    sources = [SimpleNamespace(id='net-a')]
    source_health(store, console, sources, 300, now)
    source_health(store, console, sources, 300, now+1)
    console.run_notifications([], now=now+1)
    inbox = console.list_notifications(kind='network_collection')
    assert inbox['total'] == 1
    assert inbox['items'][0]['payload']['conditions'] == ['never_seen']
    body = batch(0, 1)
    body['reports'] = ['coverage_start']
    store.ingest(body, profile())
    source_health(store, console, sources, 300, now+2)
    console.run_notifications([], now=now+2)
    recovered = console.list_notifications(kind='network_collection')
    assert recovered['total'] == 2 and not recovered['items'][0]['payload']['active']
    assert console.list_notifications(kind='network_incident')['total'] == 0
    source_health(store, console, sources, 300, now+400)
    console.run_notifications([], now=now+4000)
    conditions = console.list_notifications(kind='network_collection')['items'][0]['payload']['conditions']
    assert conditions == ['delayed', 'stale']


def test_report_and_rejection_health_does_not_raise_security_score(stores):
    store, console = stores
    now = time.time()
    body = batch(0, 1)
    body.update(reports=['journal_cursor_unavailable'], caught_up=False)
    store.ingest(body, profile())
    source_health(store, console, [SimpleNamespace(id='net-a')], 300, now)
    console.run_notifications([], now=now)
    conditions = console.list_notifications(kind='network_collection')['items'][0]['payload']['conditions']
    assert conditions == ['catching_up', 'journal_cursor_unavailable']
    assert console.list_notifications(kind='network_incident')['total'] == 0


def test_worker_notify_off_still_analyzes_and_close_is_safe(stores):
    store, console = stores
    store.ingest(batch(), profile())
    worker = NetworkWorker(store, console, notify=False)
    for _ in range(50):
        if worker.tick()['caught_up']:
            break
    assert store.incidents()['total'] == 1
    assert console.list_notifications(kind='network_incident')['total'] == 0
    with console._connection() as db:
        assert notifications._get(db, 'network-import:anything') is None
    worker.close()


@pytest.mark.parametrize('module,name', [
    (network_worker, 'capacity_health'), (capacity, 'sample'), (network_trim, 'trim'),
    (network_worker, 'publish'), (network_worker, 'source_health'), (analysis, 'process')])
def test_console_calls_detection_unavailable_only_when_it_failed_itself(stores, monkeypatch, caplog, module, name):
    store, console = stores

    def broken(*_args, **_options):
        raise RuntimeError('synthetic')
    monkeypatch.setattr(module, name, broken)
    worker = NetworkWorker(store, console)
    monkeypatch.setattr(worker.stop, 'wait', lambda _delay: worker.stop.set())   # One round of the thread.
    worker._run()
    status = store.analysis_status()
    failed = module is analysis
    assert (status['last_run'] is None) == failed and status['last_error'].endswith('暂时失败，将自动重试')
    step = {'capacity_health': 'capacity_notice', 'sample': 'capacity_sample', 'trim': 'trim', 'process': 'detection'}
    assert [record.getMessage() for record in caplog.records if record.name == network_worker.__name__] == [
        f"network_worker step={step.get(name, 'notices')} error=RuntimeError sqlite=None"]
    shown = ('检测暂不可用：' if failed else '') + status['last_error']
    run_dashboard(FIXTURE + rf"""
networkFixture.analysis.last_error={json.dumps(status['last_error'])};await loadNetwork();
assert.deepEqual($('network-health').textContent.split('\n').filter(line=>line.includes('失败')).join(),{json.dumps(shown)});
""")
    console.run_notifications([], now=time.time())
    for kind in ('network_collection', 'network_incident'):
        assert console.list_notifications(kind=kind)['total'] == 0


def test_the_journal_names_the_reason_of_a_failure_once_an_hour(stores, monkeypatch, caplog):
    store, console = stores
    worker, clock = NetworkWorker(store, console), [50.]   # Also right after the machine has started.
    monkeypatch.setattr(network_worker, 'time', SimpleNamespace(monotonic=lambda: clock[0]))

    def broken(*_args):
        with store.connection() as db:
            db.execute('SELECT private_value FROM private_name')
    monkeypatch.setattr(network_trim, 'trim', broken)

    def lines(now):
        assert worker.tick(now=now)['caught_up']
        return [record.getMessage() for record in caplog.records if record.name == network_worker.__name__]
    trim = 'network_worker step=trim error=network_storage_unavailable sqlite=SQLITE_ERROR'
    assert lines(1000) == [trim]
    clock[0] += 3599
    assert lines(1005) == [trim]
    monkeypatch.setattr(network_worker, 'source_health', broken)
    notices = 'network_worker step=notices error=network_storage_unavailable sqlite=SQLITE_ERROR'
    assert lines(1010) == [trim, notices], 'the same failure of another step is written at once'
    clock[0] += 1
    assert lines(1015) == [trim, notices, trim]


def test_operator_only_network_case_and_evidence_routes(config):
    with TestClient(app(config)) as client:
        worker = client.app.state.network_worker
        worker.close()
        assert post(client, batch()).status_code == 200
        for _ in range(50):
            if worker.tick()['caught_up']:
                break
        response = read(client, 'incidents', limit=1)
        assert response.status_code == 200, response.text
        case = response.json()['items'][0]
        identity = case['incident_id']
        endpoints = ['incidents', f'incidents/{identity}', f'incidents/{identity}/evidence']
        for endpoint in endpoints:
            assert client.get('/api/network/'+endpoint).status_code == 401
            assert client.get('/api/network/'+endpoint, headers={'Authorization': 'Bearer '+NET_TOKEN}).status_code == 401
        assert read(client, f'incidents/{identity}', revision=1).json() == case
        evidence = read(client, f'incidents/{identity}/evidence', revision=1, limit=3).json()
        assert evidence['total'] == 10 and len(evidence['items']) == 3
        assert read(client, 'incidents', source_id='unknown').status_code == 404
        assert read(client, 'incidents', focus='bad').status_code == 422
        assert read(client, 'incidents', limit=101).status_code == 422
        assert read(client, 'incidents/absent').status_code == 404
        assert read(client, f'incidents/{identity}', revision=900).status_code == 404
        assert read(client, f'incidents/{identity}/evidence', revision=900).status_code == 404
        assert read(client, f'incidents/{identity}/evidence', page=0).status_code == 422


def test_disabled_case_routes_do_not_create_database(config):
    config = config.model_copy(update={'network_ingest': None, 'http_ingest': None})
    with TestClient(app(config)) as client:
        assert client.app.state.network_worker is None
        for endpoint in ('incidents', 'incidents/NET-absent', 'incidents/NET-absent/evidence'):
            assert read(client, endpoint).status_code == 404


def test_analysis_read_errors_do_not_expose_storage_paths(config, monkeypatch):
    with TestClient(app(config)) as client:
        client.app.state.network_worker.close()
        def fail(*args, **kwargs):
            raise OSError('private-storage-location')
        for method, endpoint in [('incidents', 'incidents'), ('incident', 'incidents/NET-test'),
                                 ('evidence', 'incidents/NET-test/evidence')]:
            monkeypatch.setattr(client.app.state.network_store, method, fail)
            response = read(client, endpoint)
            assert response.status_code == 503 and 'private-storage-location' not in response.text
