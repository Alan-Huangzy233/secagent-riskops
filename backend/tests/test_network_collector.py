"""Synthetic durable retry, receipt binding and finite-work transport checks."""
from dataclasses import asdict
import functools
import json
from pathlib import Path
import sys
import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
import network_collector as collector
import network_export as exporter
from app.telemetry import network_store
from app.telemetry.network_parse import SourceProfile
from app.telemetry.network_protocol import encode, fingerprint, journal_entry, profile_from_dict
from test_network_export import firewall_commands
from test_network_guard import BLOCK, CALL, LOG, NATIVE, change, native, nft_table, replaced, state, udp, views

NOW = 1_790_000_000_000_000


@pytest.fixture
def config(tmp_path):
    ssh = tmp_path / 'network-ssh.conf'
    ssh.write_text('Host source-alias\n HostName 192.0.2.20\n User network-export\n IdentityFile /synthetic/key\n')
    ssh.chmod(0o600)
    return {'version': 1, 'endpoint': 'http://127.0.0.1:8088/api/network/batches',
            'state_dir': str(tmp_path / 'state'), 'ssh_config': str(ssh), 'ssh_host': 'source-alias',
            'token': 'synthetic-secret-never-in-pending-12345',
            'profile': asdict(SourceProfile(source_id='synthetic-network', ruleset_sha256='a' * 64,
                log_labels=('[UFW BLOCK]',), rejection_labels=('[UFW BLOCK]',),
                local_input_labels=('[UFW BLOCK]',), local_input_interfaces=('eth0',)))}


def batch(config, before=None, index=1, reports=None, empty=False):
    profile = profile_from_dict(config['profile'])
    row = {'_TRANSPORT': 'kernel', '_BOOT_ID': 'b' * 32, '__CURSOR': f'cursor-{index}',
           '__REALTIME_TIMESTAMP': str(NOW), '__MONOTONIC_TIMESTAMP': str(index),
           'MESSAGE': '[UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.23 DST=192.0.2.10 '
                      'PROTO=TCP SPT=40000 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0'}
    reports = [] if reports is None else reports
    return {'version': 1, 'source_id': profile.source_id, 'profile_revision': profile.revision,
            'batch_id': f'batch-{index}', 'collected_at_us': NOW, 'cursor_before': before,
            'cursor_after': before if empty else f'cursor-{index}',
            'entries': [] if empty else [journal_entry(row, profile)], 'reports': reports,
            'caught_up': not bool(set(reports) & {'catching_up', 'profile_drift', 'journal_cursor_unavailable'})}


def ack(body, duplicate=False):
    result = {key: value for key, value in body.items() if key != 'entries'}
    results = []
    for entry in body['entries']:
        value = next(iter(entry.values()))
        results.append({'event_id': value['event_id'], 'content_hash': value['content_hash'],
                        'status': 'duplicate' if duplicate else ('accepted' if 'event' in entry else 'rejected'),
                        'code': None if 'event' in entry else value['code']})
    result.update(payload_hash=fingerprint(body), durable=True, received_at_us=NOW + 10,
                  results=results, accepted=sum(r['status'] == 'accepted' for r in results),
                  rejected=sum(r['status'] == 'rejected' for r in results),
                  duplicates=sum(r['status'] == 'duplicate' for r in results))
    return result


def durable(endpoint, token, body, timeout):
    return ack(body)


def fail_send(*args):
    raise collector.CollectorError('http_unavailable')


def state_path(config):
    return Path(config['state_dir']) / 'network.state.json'


def pending_path(config):
    return Path(config['state_dir']) / 'network.pending.json'


def test_pending_is_durable_before_send_and_identical_after_lost_ack(config):
    sent, fetched = [], []
    def fetch(config, cursor, timeout):
        fetched.append(cursor)
        return encode(batch(config))
    def committed_but_lost_ack(endpoint, token, body, timeout):
        assert json.loads(pending_path(config).read_text())['batch'] == body
        sent.append(body)
        raise collector.CollectorError('http_timeout')
    first = collector.run_once(config, fetch, committed_but_lost_ack)
    assert first['code'] == 'http_timeout' and not state_path(config).exists()
    assert config['token'] not in pending_path(config).read_text()
    def retry(endpoint, token, body, timeout):
        sent.append(body)
        return ack(body, duplicate=True)
    second = collector.run_once(config, fetch, retry)
    assert second['status'] == 'acknowledged' and fetched == [None]
    assert sent[0] == sent[1]
    assert json.loads(state_path(config).read_text())['cursor'] == 'cursor-1'
    assert not pending_path(config).exists()


@pytest.mark.parametrize('change', [
    lambda value: value.update(source_id='wrong'), lambda value: value.update(durable=False),
    lambda value: value.update(payload_hash='c' * 64), lambda value: value.update(cursor_after='wrong'),
    lambda value: value.update(profile_revision='c' * 64), lambda value: value.update(results=[]),
    lambda value: value['results'][0].update(content_hash='c' * 64),
    lambda value: value['results'][0].update(status='rejected'), lambda value: value.update(accepted=True),
])
def test_every_ack_binding_is_required_before_cursor_advancement(config, change):
    def send(endpoint, token, body, timeout):
        value = ack(body)
        change(value)
        return value
    result = collector.run_once(config, lambda *a: encode(batch(config)), send)
    assert result['code'] == 'invalid_network_ack'
    assert pending_path(config).exists() and not state_path(config).exists()


def test_crash_after_state_commit_before_pending_unlink_replays_exact_batch(config, monkeypatch):
    original = Path.unlink
    def crash(path, *a, **kwargs):
        if path.name == 'network.pending.json':
            raise OSError('synthetic crash')
        return original(path, *a, **kwargs)
    monkeypatch.setattr(Path, 'unlink', crash)
    first = collector.run_once(config, lambda *a: encode(batch(config)), durable)
    assert first['code'] == 'local_network_storage_failed'
    assert state_path(config).exists() and pending_path(config).exists()
    pending = json.loads(pending_path(config).read_text())['batch']
    monkeypatch.setattr(Path, 'unlink', original)
    sent = []
    def send(endpoint, token, body, timeout):
        sent.append(body)
        return ack(body, duplicate=True)
    second = collector.run_once(config, lambda *a: pytest.fail('must replay'), send)
    assert second['status'] == 'acknowledged' and sent == [pending]


def test_failed_state_fsync_keeps_spooled_retry(config, monkeypatch):
    original = collector.atomic_write
    def fail_state(path, value):
        if path.name == 'network.state.json':
            raise OSError('synthetic storage failure')
        original(path, value)
    monkeypatch.setattr(collector, 'atomic_write', fail_state)
    result = collector.run_once(config, lambda *a: encode(batch(config)), durable)
    assert result['code'] == 'local_network_storage_failed' and pending_path(config).exists()
    assert not state_path(config).exists()
    monkeypatch.setattr(collector, 'atomic_write', original)
    assert collector.run_once(config, lambda *a: pytest.fail('retry expected'), durable)['status'] == 'acknowledged'


@pytest.mark.parametrize('change', [
    lambda value: value['batch'].update(cursor_after='corrupt'),
    lambda value: value.update(payload_hash='c' * 64),
    lambda value: value.update(identity='c' * 64),
    lambda value: value['batch'].update(source_id='wrong'),
    lambda value: value['batch'].update(profile_revision='c' * 64),
])
def test_corrupt_pending_never_fetches_or_advances(config, change):
    collector.run_once(config, lambda *a: encode(batch(config)), fail_send)
    value = json.loads(pending_path(config).read_text())
    change(value)
    collector.atomic_write(pending_path(config), value)
    result = collector.run_once(config, lambda *a: pytest.fail('unsafe fetch'), lambda *a: pytest.fail('unsafe send'))
    assert result['code'] == 'invalid_network_spool' and pending_path(config).exists()
    assert not state_path(config).exists()


def test_profile_endpoint_and_ssh_mapping_change_cannot_retarget_pending(config):
    collector.run_once(config, lambda *a: encode(batch(config)), fail_send)
    changes = [dict(endpoint='https://example.test/api/network/batches'), dict(ssh_host='other-alias'),
               dict(profile={**config['profile'], 'ruleset_sha256': 'c' * 64})]
    for other in changes:
        changed = {**config, **other}
        result = collector.run_once(changed, lambda *a: pytest.fail('no fetch'), lambda *a: pytest.fail('no send'))
        assert result['code'] == 'invalid_network_spool'
    with Path(config['ssh_config']).open('a') as stream:
        stream.write(' HostName 192.0.2.21\n')
    assert collector.run_once(config, lambda *a: b'', durable)['code'] == 'invalid_network_spool'


def test_token_rotation_preserves_mapping_and_retry(config):
    collector.run_once(config, lambda *a: encode(batch(config)), fail_send)
    rotated = {**config, 'token': 'new-synthetic-token-for-retry-123456'}
    result = collector.run_once(rotated, lambda *a: pytest.fail('must retry'), durable)
    assert result['status'] == 'acknowledged'


def test_spool_capacity_stops_before_send_without_checkpoint(config):
    limited = {**config, 'max_spool_bytes': 1024}
    result = collector.run_once(limited, lambda *a: encode(batch(config)), lambda *a: pytest.fail('spool before send'))
    assert result['code'] == 'network_spool_capacity'
    assert not state_path(config).exists() and not pending_path(config).exists()


def test_catchup_is_at_most_five_pages_and_passes_remaining_deadlines(config):
    fetches = []
    def fetch(config, cursor, timeout):
        index = len(fetches) + 1
        fetches.append((cursor, timeout))
        return encode(batch(config, before=cursor, index=index, reports=['catching_up']))
    result = collector.run_once(config, fetch, durable)
    assert result['pages'] == 5 and result['caught_up'] is False
    assert [c for c, _ in fetches] == [None, 'cursor-1', 'cursor-2', 'cursor-3', 'cursor-4']
    assert all(0 < timeout <= 10 for _, timeout in fetches)
    assert json.loads(state_path(config).read_text())['cursor'] == 'cursor-5'


def test_deadline_between_fetch_and_post_retains_pending(config):
    values = iter([0, 0, 21, 21])
    result = collector.run_once(config, lambda *a: encode(batch(config)), lambda *a: pytest.fail('budget exceeded'),
                                clock=lambda: next(values))
    assert result['code'] == 'run_deadline' and pending_path(config).exists()
    assert not state_path(config).exists()


@pytest.mark.parametrize('reports', [['profile_drift'], ['journal_cursor_unavailable'], ['profile_boundary']])
def test_source_health_reports_remain_visible_and_empty_batch_preserves_cursor(config, reports):
    body = batch(config, reports=reports, empty=True)
    result = collector.run_once(config, lambda *a: encode(body), durable)
    assert result['report_codes'] == reports and result['pages'] == 1
    assert json.loads(state_path(config).read_text())['cursor'] is None
    assert result['caught_up'] == (reports == ['profile_boundary'])
    assert result['status'] == ('acknowledged' if reports == ['profile_boundary'] else 'degraded')


@pytest.mark.parametrize('change', [
    {'max_pages_per_run': 6}, {'max_seconds_per_run': 21}, {'max_spool_bytes': 16 * 1024 * 1024 + 1},
    {'ssh_timeout_seconds': True}, {'endpoint': 'http://example.test/api/network/batches'},
    {'endpoint': 'https://example.test/api/telemetry/batches'}, {'ssh_host': '-oProxyCommand=bad'},
    {'ssh_command': ['arbitrary']}, {'state_dir': 'relative'},
])
def test_configuration_cannot_expand_namespace_scope_or_hard_limits(config, change):
    with pytest.raises(collector.CollectorError, match='invalid_network_config'):
        collector.validate_config({**config, **change})


def test_fixed_ssh_argv_and_request_contain_no_remote_command_or_token(config, monkeypatch):
    calls = []
    def ask(command, request, deadline, words):
        calls.append((command, request, words))
        return encode(batch(config))
    monkeypatch.setattr(collector, '_ask', ask)
    collector.ssh_export(config, 'opaque/cursor with spaces', 3)
    command, request, _ = calls[0]
    assert command[0] == '/usr/bin/ssh' and command[-1] == 'source-alias'
    assert '-F' in command and '-oStrictHostKeyChecking=yes' in command and '-oClearAllForwardings=yes' in command
    assert json.loads(request) == {'source_id': 'synthetic-network', 'cursor': 'opaque/cursor with spaces'}
    assert config['token'] not in repr(calls)


def test_duplicate_json_and_wrong_cursor_export_do_not_create_pending(config):
    for raw in (b'{"version":1,"version":1}', encode(batch(config, before='unrequested'))):
        result = collector.run_once(config, lambda *a: raw, durable)
        assert result['code'] == 'invalid_network_export'
        assert not pending_path(config).exists() and not state_path(config).exists()


def test_lock_and_private_state_permissions(config):
    directory = Path(config['state_dir'])
    directory.mkdir(mode=0o700)
    with collector.collector_lock(directory):
        result = collector.run_once(config, lambda *a: pytest.fail('locked'), durable)
        assert result['code'] == 'collector_locked'
    directory.chmod(0o755)
    with pytest.raises(collector.CollectorError, match='unsafe_network_state_directory'):
        collector.run_once(config, lambda *a: b'', durable)


@pytest.mark.parametrize('directive', ['Include /other/config', 'Match exec "id"', 'ProxyCommand arbitrary', 'RemoteCommand id'])
def test_ssh_mapping_requires_self_contained_nonexecuting_config(config, directive):
    Path(config['ssh_config']).write_text(directive + '\n')
    result = collector.run_once(config, lambda *a: pytest.fail('unsafe mapping'), durable)
    assert result['code'] == 'unsafe_network_ssh_config'


def test_secret_config_rejects_readable_permissions(config, tmp_path):
    path = tmp_path / 'collector.json'
    path.write_bytes(encode(config))
    path.chmod(0o644)
    with pytest.raises(collector.CollectorError, match='invalid_network_config'):
        collector.load_config(path)
    path.chmod(0o600)
    assert collector.load_config(path)['ssh_host'] == 'source-alias'


def test_rejected_metadata_commits_but_summary_is_degraded(config):
    body = batch(config)
    profile = profile_from_dict(config['profile'])
    record = {'_TRANSPORT': 'kernel', '_BOOT_ID': 'b' * 32, '__CURSOR': 'cursor-1',
              '__REALTIME_TIMESTAMP': str(NOW), '__MONOTONIC_TIMESTAMP': '1',
              'MESSAGE': '[UFW BLOCK] malformed synthetic record'}
    body['entries'] = [journal_entry(record, profile)]
    result = collector.run_once(config, lambda *a: encode(body), durable)
    assert result['status'] == 'degraded' and result['code'] == 'network_records_rejected'
    assert result['rejected_records'] == 1 and result['rejection_codes'] == ['invalid_record']
    assert json.loads(state_path(config).read_text())['cursor'] == 'cursor-1'


def test_orphan_atomic_write_temporaries_count_toward_spool_quota(config):
    directory = Path(config['state_dir'])
    directory.mkdir(mode=0o700)
    orphan = directory / ('network.pending.json.' + 'a' * 32 + '.tmp')
    with orphan.open('wb') as stream:
        stream.truncate(16 * 1024 * 1024 + 1)
    orphan.chmod(0o600)
    result = collector.run_once(config, lambda *a: pytest.fail('quota before fetch'), durable)
    assert result['code'] == 'network_spool_capacity' and orphan.exists()
    assert not state_path(config).exists() and not pending_path(config).exists()


def test_spool_reserves_cursor_atomic_write_before_transmission(config):
    body = batch(config)
    mapping = collector.identity(config)
    pending = {'version': 1, 'identity': mapping, 'payload_hash': fingerprint(body), 'batch': body}
    limited = {**config, 'max_spool_bytes': len(encode(pending)) + 50}
    result = collector.run_once(limited, lambda *a: encode(body), lambda *a: pytest.fail('no space for durable state'))
    assert result['code'] == 'network_spool_capacity'
    assert not pending_path(config).exists() and not state_path(config).exists()


@pytest.mark.parametrize('kind', ['foreign', 'symlink'])
def test_untrusted_spool_artifacts_do_not_escape_quota(config, kind):
    directory = Path(config['state_dir'])
    directory.mkdir(mode=0o700)
    if kind == 'foreign':
        (directory / 'foreign.data').write_text('unowned namespace')
    else:
        (directory / ('network.pending.json.' + 'a' * 32 + '.tmp')).symlink_to(config['ssh_config'])
    result = collector.run_once(config, lambda *a: pytest.fail('unsafe spool'), durable)
    assert result['code'] == 'unsafe_network_spool_entry'


def test_symlink_lock_does_not_create_or_touch_an_outside_target(config):
    directory = Path(config['state_dir'])
    directory.mkdir(mode=0o700)
    outside = directory.parent / 'outside-must-not-exist'
    (directory / 'collector.lock').symlink_to(outside)
    result = collector.run_once(config, lambda *a: pytest.fail('unsafe lock'), durable)
    assert result['code'] == 'unsafe_network_lock' and not outside.exists()


class LoggingSource:
    """A server with an authored firewall and journal, behind the real exporter, collector and store."""

    def __init__(self, config, path, label, claims):
        self.config, self.label, self.claims = config, label, claims
        self.now, self.firewall, self.journal, self.profiles = NOW, views(), [], {}
        self.store = network_store.NetworkStore(path)

    def digest(self, guard):
        labels = {'log_labels': (self.label,), 'claimed_labels': self.claims} if guard == 'netfilter-log-rules-v4' else {}
        return exporter.ruleset_fingerprint(deadline=time.monotonic() + 5, run=firewall_commands(self.firewall), guard_version=guard, **labels)

    def register(self, guard):
        """Change the profile and keep the held cursor. It is valid from the first record on, so waiting records count as events."""
        profile = SourceProfile(source_id='synthetic-network', ruleset_sha256=self.digest(guard), log_labels=(self.label,),
                                rejection_labels=self.claims, local_input_labels=self.claims,
                                local_input_interfaces=('eth0',) if self.claims else (), guard_version=guard, profile_valid_from_us=NOW)
        self.config['profile'] = asdict(profile)
        self.profiles[profile.revision] = profile
        if state_path(self.config).exists():
            held = json.loads(state_path(self.config).read_text())
            collector.atomic_write(state_path(self.config), held | {'identity': collector.identity(self.config)})

    def log(self, count):
        for index in range(len(self.journal), len(self.journal) + count):
            self.now += 1_000_000
            self.journal.append({'_TRANSPORT': 'kernel', '_BOOT_ID': 'b' * 32, '__CURSOR': f'cursor-{index}',
                                 '__REALTIME_TIMESTAMP': str(self.now), '__MONOTONIC_TIMESTAMP': str(index),
                                 'MESSAGE': f'{self.label} IN=eth0 OUT= SRC=198.51.100.23 DST=192.0.2.10 LEN=60 PROTO=TCP '
                                            'SPT=40000 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0'})

    def fetch(self, config, cursor, timeout):
        cursors = [row['__CURSOR'] for row in self.journal]
        def read(command, *, deadline):
            after = [word.split('=', 1)[1] for word in command if word.startswith('--after-cursor=')]
            return iter(self.journal[cursors.index(after[0]) + 1 if after else 0:])
        return encode(exporter.export_page(
            {'version': 1, 'profile': config['profile'], 'profile_valid_from_us': config['profile']['profile_valid_from_us']},
            {'source_id': 'synthetic-network', 'cursor': cursor}, now_us=self.now, exists=lambda cursor: cursor in cursors, read=read,
            rules=functools.partial(exporter.ruleset_fingerprint, run=firewall_commands(self.firewall, seen=len(self.journal)))))

    def run(self):
        """One collector run: its result and the source as the hub then shows it."""
        self.now += 60_000_000
        result = collector.run_once(self.config, self.fetch, lambda endpoint, token, body, timeout: self.store.ingest(
            body, self.profiles[body['profile_revision']], now_us=self.now))
        source, = self.store.sources()
        return result, source


@pytest.mark.parametrize('label,claims,harmless,meaning', [
    (NATIVE, (), [views(before=nft_table('bans', [{'drop': None}], hook='prerouting', prio=-300)), change('user', '-s 192.0.2.9/32 -j DROP')],
     [views(redirect=native(udp(46999), state())), views(redirect=[])]),
    (BLOCK, (BLOCK,), [change('user', '-p tcp --dport 8443 -j ACCEPT', at=0), views(after=nft_table('tool', [{'accept': None}]))],
     [replaced('before', 2), change('INPUT', '-j ACCEPT'), change('user', '-p tcp --dport 23 ' + LOG),
      views(after=nft_table('filter', [CALL], family='ip', prio=-10))]),
])
def test_only_a_change_around_the_log_rule_stops_a_source_and_no_record_is_lost(config, tmp_path, monkeypatch, label, claims, harmless, meaning):
    monkeypatch.setattr(exporter.os, 'access', lambda *a: True)
    source = LoggingSource(config, tmp_path / 'network.sqlite', label, claims)
    source.register('netfilter-full-v1')
    source.log(3)
    result, seen = source.run()
    assert (result['status'], result['records'], seen['accepted_total']) == ('acknowledged', 3, 3)

    # Under the complete check, any other rule stops delivery and the records wait.
    source.firewall = harmless[0]
    source.log(250)
    result, seen = source.run()
    assert (result['code'], result['records'], seen['checkpoint'], seen['accepted_total']) == ('profile_drift', 0, 'cursor-2', 3)

    # Under the new check the same firewall delivers them all from the held cursor.
    source.register('netfilter-log-rules-v4')
    result, seen = source.run()
    assert (result['status'], result['pages'], result['records'], result['rejected_records'], result['caught_up']) == ('acknowledged', 2, 250, 0, True)
    assert (seen['checkpoint'], seen['accepted_total']) == ('cursor-252', 253)
    for source.firewall in harmless:
        source.log(2)
        result, seen = source.run()
        assert (result['status'], result['records'], result['caught_up']) == ('acknowledged', 2, True)

    for changed in meaning:
        kept, source.firewall, total = source.firewall, changed, seen['accepted_total']
        source.log(4)
        for _ in range(2):
            result, stopped = source.run()
            assert (result['status'], result['code'], result['records']) == ('degraded', 'profile_drift', 0)
            assert [stopped[key] for key in ('checkpoint', 'accepted_total', 'last_event_at_us')] == [
                seen[key] for key in ('checkpoint', 'accepted_total', 'last_event_at_us')]
        source.firewall = kept
        result, seen = source.run()
        assert (result['status'], result['records'], result['caught_up'], seen['accepted_total']) == ('acknowledged', 4, True, total + 4)
        assert seen['last_event_at_us'] == int(source.journal[-1]['__REALTIME_TIMESTAMP'])

    pages = [source.store.page('synthetic-network', after=after, limit=200)['items'] for after in (0, 200)]
    events = [item for page in pages for item in page]
    assert [event['journal_cursor'] for event in events] == [row['__CURSOR'] for row in source.journal]
    assert seen['rejected_total'] == 0 and {event['parser_version'] for event in events[3:]} == {'netfilter-kernel-v3'}
    assert {(event['direction'], event['rejection_related']) for event in events} == {
        ('local_input', True) if claims else ('unknown', False)}
