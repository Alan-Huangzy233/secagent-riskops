"""Synthetic journal/export boundary checks; no source host is contacted."""
from dataclasses import asdict
import functools
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
import network_export as exporter
from app.telemetry.network_parse import SourceProfile
from app.telemetry.network_protocol import encode

NOW = 1_790_000_000_000_000


def source_profile():
    return SourceProfile(source_id='synthetic-network', ruleset_sha256='a' * 64,
                         log_labels=('[UFW BLOCK]',), rejection_labels=('[UFW BLOCK]',),
                         local_input_labels=('[UFW BLOCK]',), local_input_interfaces=('eth0',),
                         logging_limit='rate_limited')


@pytest.fixture
def config():
    return {'version': 1, 'profile': asdict(source_profile()), 'profile_valid_from_us': NOW - 300_000_000}


def record(index=0, **changes):
    value = {'_TRANSPORT': 'kernel', '_BOOT_ID': 'b' * 32, '__CURSOR': f'opaque-cursor-{index}',
             '__REALTIME_TIMESTAMP': str(NOW - 100_000_000 + index), '__MONOTONIC_TIMESTAMP': str(index),
             'MESSAGE': '[UFW BLOCK] IN=eth0 OUT= MAC=00:00:5e:00:53:01 SRC=198.51.100.23 DST=192.0.2.10 '
                        'LEN=60 PROTO=TCP SPT=40000 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0'}
    value.update(changes)
    return value


def page(config, records=(), cursor=None, **kwargs):
    return exporter.export_page(config, {'source_id': 'synthetic-network', 'cursor': cursor},
                                now_us=NOW, exists=kwargs.pop('exists', lambda _: True),
                                rules=kwargs.pop('rules', lambda **_: 'a' * 64),
                                read=kwargs.pop('read', lambda *a, **k: iter(records)), **kwargs)


def test_first_page_is_normalized_and_explicitly_limited_to_profile_context(config):
    commands = []
    def read(command, **kwargs):
        commands.append(command)
        return iter([record()])
    result = page(config, read=read)
    assert result['reports'] == ['coverage_start', 'profile_boundary']
    assert result['cursor_before'] is None and result['cursor_after'] == 'opaque-cursor-0'
    assert result['caught_up'] is True
    assert result['entries'][0]['event']['direction'] == 'local_input'
    assert b'MESSAGE' not in encode(result) and b'00:00:5e:00:53:01' not in encode(result)
    command = commands[0]
    assert command[0] == '/usr/bin/journalctl' and '_TRANSPORT=kernel' in command and '--all' in command
    assert not any(arg == '-n' or arg.startswith('--lines') for arg in command)
    assert '--since=' in ' '.join(command)
    assert any(arg.startswith('--grep=^') and r'\[UFW\ BLOCK\]' in arg for arg in command)


@pytest.mark.parametrize('labels', [('sample-seen:',), ('sample-seen:', 'other-seen:'), ('sample-seen:', '[UFW BLOCK]')])
def test_the_journal_is_searched_for_the_exact_case_of_a_label(labels):
    # journalctl ignores case if the whole pattern has no capital letter. A line it finds that way ends the run.
    profile = SourceProfile(source_id='synthetic-network', ruleset_sha256='a' * 64, log_labels=labels,
                            guard_version='netfilter-log-rules-v4', profile_valid_from_us=NOW)
    pattern, = [word.split('=', 1)[1] for word in exporter.journal_command(profile, None, valid_cursor=False, since_us=NOW) if word.startswith('--grep=')]
    found = re.compile(pattern, 0 if re.search('[A-Z]', pattern) else re.IGNORECASE)
    for message in [f'{label} IN=eth0' for label in labels] + ['Sample-Seen: IN=eth0', 'SAMPLE-SEEN: IN=eth0', '[ufw block] IN=eth0', 'sample-seen:IN=eth0', 'x sample-seen: IN=eth0']:
        assert bool(found.search(message)) is exporter.enrolled_message(message, labels), message


def test_exact_cursor_resume_and_vacuum_restart_have_distinct_visible_reports(config):
    commands = []
    def read(command, **kwargs):
        commands.append(command)
        return iter([record()])
    resumed = page(config, cursor='old opaque/cursor', read=read)
    assert resumed['reports'] == []
    assert '--after-cursor=old opaque/cursor' in commands[-1]
    reset = page(config, cursor='old opaque/cursor', exists=lambda _: False, read=read)
    assert 'journal_cursor_unavailable' in reset['reports'] and reset['caught_up'] is False
    assert not any(arg.startswith('--after-cursor') for arg in commands[-1])
    assert reset['cursor_before'] == 'old opaque/cursor'
    assert reset['cursor_after'] == 'opaque-cursor-0'
    empty = page(config, cursor='old opaque/cursor', exists=lambda _: False)
    assert empty['cursor_after'] == 'old opaque/cursor'  # No fabricated checkpoint.


def test_profile_context_and_reboot_are_not_conflated_with_missing_history(config):
    old = record(__REALTIME_TIMESTAMP=str(config['profile_valid_from_us'] - 1))
    recent = record(1, _BOOT_ID='c' * 32)
    result = page(config, [old, recent], cursor='previous')
    assert result['entries'][0]['rejection']['code'] == 'profile_context_unavailable'
    assert 'profile_boundary' in result['reports']
    assert 'journal_cursor_unavailable' not in result['reports']
    assert result['entries'][1]['event']['boot_id'] == 'c' * 32
    assert result['caught_up'] is True


@pytest.mark.parametrize('change_before', [True, False])
def test_rules_drift_discards_page_without_advancing(change_before, config):
    calls = []
    def rules(**kwargs):
        calls.append('rules')
        return 'c' * 64 if change_before or len(calls) == 2 else 'a' * 64
    result = page(config, [record()], cursor='previous', rules=rules)
    assert result['entries'] == [] and result['reports'] == ['profile_drift']
    assert result['cursor_before'] == result['cursor_after'] == 'previous'
    assert result['caught_up'] is False
    assert len(calls) == (1 if change_before else 2)


def test_oldest_record_prefix_is_bounded_and_generator_is_closed(config):
    visited = []
    closed = []
    def records():
        try:
            for index in range(300):
                visited.append(index)
                yield record(index)
        finally:
            closed.append(True)
    result = page(config, read=lambda *a, **k: records())
    assert len(result['entries']) == 200 and visited == list(range(200)) and closed == [True]
    assert result['cursor_after'] == 'opaque-cursor-199' and result['caught_up'] is False
    assert 'catching_up' in result['reports'] and len(encode(result)) <= 1024 * 1024


def test_batch_byte_limit_stops_before_next_uncommitted_record(config, monkeypatch):
    monkeypatch.setattr(exporter, 'MAX_BATCH_BYTES', 4096)
    result = page(config, [record(index) for index in range(10)])
    assert 0 < len(result['entries']) < 10 and len(encode(result)) <= 4096
    assert result['cursor_after'] == result['entries'][-1]['event']['journal_cursor']
    assert 'catching_up' in result['reports']


def test_malformed_packet_with_valid_journal_identity_is_a_redacted_rejection(config):
    result = page(config, [record(MESSAGE='[UFW BLOCK] secret malformed packet')])
    assert result['entries'][0]['rejection']['code'] == 'invalid_record'
    assert b'secret' not in encode(result)
    with pytest.raises(ValueError):
        page(config, [record(_BOOT_ID='unusable')])


@pytest.mark.parametrize('value', [
    {'source_id': 'other', 'cursor': None}, {'source_id': 'synthetic-network', 'cursor': None, 'limit': 500},
    {'source_id': 'synthetic-network', 'cursor': None, 'command': 'id'},
    {'source_id': 'synthetic-network', 'cursor': 'x' * 2049},
    {'source_id': 'synthetic-network', 'cursor': 'bad\ncursor'},
])
def test_caller_cannot_change_export_scope(value):
    with pytest.raises(exporter.ExportError, match='invalid_export_request'):
        exporter.validate_request(value, source_profile())


def test_rules_snapshot_excludes_only_generation_comments_and_chain_counters():
    before = b'# generated yesterday\n*filter\n:INPUT DROP [12:340]\n-A INPUT -p tcp --dport 443 -j LOG --log-prefix "[1:2]"\nCOMMIT\n'
    after = before.replace(b'yesterday', b'today').replace(b'[12:340]', b'[999:8888]')
    assert exporter.normalized_rules(before) == exporter.normalized_rules(after)
    for changed in (before.replace(b'--dport 443', b'--dport 444'),
                    before.replace(b'"[1:2]"', b'"[3:4]"'),
                    before.replace(b'"[1:2]"', b'"-c"'),
                    before.replace(b'"[1:2]"', b'"--comment"')):
        assert exporter.normalized_rules(before) != exporter.normalized_rules(changed)
    rule_comment = b'-A INPUT -m comment --comment "note one" -j DROP\n'
    assert exporter.normalized_rules(rule_comment) != exporter.normalized_rules(rule_comment.replace(b'one', b'two'))
    commands = []
    def run(command, **kwargs):
        commands.append(command)
        assert kwargs['maximum'] == 4 * 1024 * 1024
        return before
    assert len(exporter.ruleset_fingerprint(deadline=time.monotonic() + 5, run=run)) == 64
    assert commands == [['/usr/sbin/iptables-save'], ['/usr/sbin/ip6tables-save']]


def test_subprocess_helper_caps_output_and_wall_time():
    with pytest.raises(exporter.ExportError, match='subprocess_output_limit'):
        exporter.run_command([sys.executable, '-c', 'print("x" * 1000)'], deadline=time.monotonic() + 2, maximum=10)
    started = time.monotonic()
    with pytest.raises(exporter.ExportError, match='subprocess_deadline'):
        exporter.run_command([sys.executable, '-c', 'import time; time.sleep(3)'], deadline=time.monotonic() + .05, maximum=1024)
    assert time.monotonic() - started < 2


def test_raw_journal_reader_rejects_duplicates_truncated_and_oversized_lines(monkeypatch):
    for raw in (b'{"MESSAGE":1,"MESSAGE":2}\n', b'{"MESSAGE":1}', b'x' * 65537 + b'\n'):
        monkeypatch.setattr(exporter, 'command_chunks', lambda *a, **k: iter_chunks(raw))
        with pytest.raises(exporter.ExportError):
            list(exporter.journal_records(['unused'], deadline=time.monotonic() + 1))


def iter_chunks(raw):
    yield raw


def test_secure_configuration_rejects_symlinks_and_weak_file_modes(tmp_path):
    path = tmp_path / 'config.json'
    path.write_text('{}')
    path.chmod(0o666)
    with pytest.raises(exporter.ExportError):
        exporter.secure_file(path, root_owned=False)
    path.chmod(0o600)
    linked = tmp_path / 'linked.json'
    linked.symlink_to(path)
    with pytest.raises((OSError, exporter.ExportError)):
        exporter.secure_file(linked, root_owned=False)
    assert exporter.secure_file(path, root_owned=False, secret=True) == b'{}'
    if os.geteuid() != 0:
        with pytest.raises(exporter.ExportError):
            exporter.secure_file(path, root_owned=True)


def test_export_config_is_exact_and_root_owned_reader_is_used(config, monkeypatch):
    reads = []
    def secure(path, **kwargs):
        reads.append(kwargs)
        return encode(config)
    monkeypatch.setattr(exporter, 'secure_file', secure)
    loaded, enrolled = exporter.load_config(Path('/unused/root/config.json'))
    assert loaded['profile_valid_from_us'] == config['profile_valid_from_us']
    assert enrolled.source_id == source_profile().source_id and reads == [{'root_owned': True}]
    config['relays'] = {}
    with pytest.raises(exporter.ExportError, match='invalid_export_config'):
        exporter.load_config(Path('/unused/root/config.json'))


def test_forced_command_rejects_remote_commands_or_cli_arguments(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['network_export.py'])
    monkeypatch.setenv('SSH_ORIGINAL_COMMAND', 'arbitrary command')
    with pytest.raises(exporter.ExportError, match='remote_commands_disabled'):
        exporter.main()
    monkeypatch.delenv('SSH_ORIGINAL_COMMAND')
    monkeypatch.setattr(sys, 'argv', ['network_export.py', '--some-filter'])
    with pytest.raises(exporter.ExportError, match='remote_commands_disabled'):
        exporter.main()


def test_large_and_byte_array_messages_are_not_lost_to_json_display_defaults(config):
    large = record(MESSAGE=record()['MESSAGE'] + ' ' * 4500)
    assert 4096 < len(large['MESSAGE']) < 8192
    result = page(config, [large])
    assert 'event' in result['entries'][0]
    encoded = record(1, MESSAGE=list(b'[UFW BLOCK] invalid-byte-') + [255])
    result = page(config, [encoded])
    assert result['entries'][0]['rejection']['code'] == 'invalid_record'
    assert 'MESSAGE' not in str(result) and 'invalid-byte-' not in str(result)


def test_vacuum_between_exact_cursor_check_and_read_discards_untrusted_page(config):
    checks = iter([True, False])
    result = page(config, [record()], cursor='previous', exists=lambda _: next(checks))
    assert result['entries'] == [] and result['cursor_after'] == result['cursor_before'] == 'previous'
    assert result['reports'] == ['journal_cursor_unavailable'] and result['caught_up'] is False


def test_exited_parent_cannot_leave_stdout_holding_child_past_deadline():
    command = [sys.executable, '-c',
               'import os,time\npid=os.fork()\nif pid:\n print(pid,flush=True)\n os._exit(0)\ntime.sleep(30)']
    # Give the interpreter time to start on a busy runner; the assertion tests
    # descendant cleanup at the deadline, not Python startup within 200 ms.
    chunks = exporter.command_chunks(command, deadline=time.monotonic() + 2, maximum=1024)
    child_pid = int(next(chunks).strip())
    try:
        with pytest.raises(exporter.ExportError, match='subprocess_deadline'):
            list(chunks)
        for _ in range(50):
            try:
                if Path(f'/proc/{child_pid}/stat').read_text().split()[2] == 'Z':
                    break
            except (FileNotFoundError, ProcessLookupError):     # It can go between opening and reading.
                break
            time.sleep(.01)
        else:
            pytest.fail('stdout-holding child survived its process group deadline')
    finally:
        try:
            os.kill(child_pid, 9)
        except ProcessLookupError:
            pass


def nft_snapshot():
    return {'nftables': [
        {'metainfo': {'version': 'synthetic', 'release_name': 'test', 'json_schema_version': 1}},
        {'table': {'family': 'inet', 'name': 'authored', 'handle': 10, 'comment': 'keep me'}},
        {'chain': {'family': 'inet', 'table': 'authored', 'name': 'observe', 'handle': 11,
                   'type': 'filter', 'hook': 'input', 'prio': 0, 'policy': 'accept'}},
        {'set': {'family': 'inet', 'table': 'authored', 'name': 'reviewed', 'handle': 12,
                 'type': 'ipv4_addr', 'elem': ['198.51.100.1']}},
        {'rule': {'family': 'inet', 'table': 'authored', 'chain': 'observe', 'handle': 13,
                  'expr': [{'match': {'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}},
                                     'op': '==', 'right': 443}},
                           {'counter': {'packets': 5, 'bytes': 300}},
                           {'log': {'prefix': 'sample:'}}]}},
        {'counter': {'family': 'inet', 'table': 'authored', 'name': 'total', 'handle': 14,
                     'packets': 5, 'bytes': 300}},
    ]}


def test_nft_guard_ignores_only_known_metadata_and_exact_counter_fields():
    from copy import deepcopy
    before = nft_snapshot()
    after = deepcopy(before)
    after['nftables'][0]['metainfo']['version'] = 'next-version'
    after['nftables'][1]['table']['handle'] += 20
    after['nftables'][4]['rule']['expr'][1]['counter']['packets'] += 99
    after['nftables'][5]['counter']['bytes'] += 10000
    assert exporter.normalized_nft_rules(encode(before)) == exporter.normalized_nft_rules(encode(after))
    mutations = [
        lambda x: x[1]['table'].update(comment='changed'),
        lambda x: x[2]['chain'].update(hook='forward'),
        lambda x: x[3]['set']['elem'].append('198.51.100.2'),
        lambda x: x[3]['set'].update(timeout=30),
        lambda x: x[4]['rule']['expr'][0]['match'].update(right=444),
        lambda x: x[4]['rule']['expr'][2]['log'].update(prefix='different:'),
        lambda x: x[4]['rule']['expr'].reverse(),
        lambda x: x[4]['rule']['expr'].append({'quota': {'val': 100, 'used': 20}}),
        lambda x: x[4]['rule']['expr'][1]['counter'].update(unrecognized='preserve'),
    ]
    for mutate in mutations:
        changed = deepcopy(before)
        mutate(changed['nftables'])
        assert exporter.normalized_nft_rules(encode(before)) != exporter.normalized_nft_rules(encode(changed))


@pytest.mark.parametrize('raw', [b'{}', b'{"nftables": []}', b'{"nftables":null}',
    b'{"nftables":[],"nftables":[]}',
    encode({'nftables': [{'metainfo': {'json_schema_version': 2}}]}),
    encode({'nftables': [{'metainfo': {'json_schema_version': True}}]}),
    encode({'nftables': [{'metainfo': {'json_schema_version': 1}}, {'unknown': {}}]}),
    encode({'nftables': [{'metainfo': {'json_schema_version': 1}}, {'rule': {'family': 'inet', 'table': 'x', 'chain': 'x', 'expr': 'bad'}}]}),
])
def test_nft_schema_and_duplicate_key_errors_fail_closed(raw):
    with pytest.raises(exporter.ExportError, match='invalid_nft_rules_snapshot'):
        exporter.normalized_nft_rules(raw)


def test_strong_guard_reads_all_fixed_views_and_binds_each_one(monkeypatch):
    monkeypatch.setattr(exporter.os, 'access', lambda *a: True)
    outputs = {name: (encode(nft_snapshot()) if name == 'nft' else b'*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n')
               for name, _ in exporter.FULL_RULE_COMMANDS}
    calls = []
    def run(command, **limits):
        calls.append(command)
        assert limits['maximum'] == 4 * 1024 * 1024
        assert limits['deadline'] <= time.monotonic() + 2
        name = next(name for name, fixed in exporter.FULL_RULE_COMMANDS if list(fixed) == command)
        return outputs[name]
    baseline = exporter.ruleset_fingerprint(deadline=time.monotonic() + 10, run=run, guard_version='netfilter-full-v1')
    assert calls == [list(command) for _, command in exporter.FULL_RULE_COMMANDS]
    for name, _ in exporter.FULL_RULE_COMMANDS:
        old = outputs[name]
        if name == 'nft':
            changed = nft_snapshot()
            changed['nftables'][3]['set']['elem'].append('198.51.100.2')
            outputs[name] = encode(changed)
        else:
            outputs[name] = old.replace(b'ACCEPT', b'DROP')
        assert exporter.ruleset_fingerprint(deadline=time.monotonic() + 10, run=run, guard_version='netfilter-full-v1') != baseline
        outputs[name] = old
    monkeypatch.setattr(exporter.os, 'access', lambda *a: False)
    with pytest.raises(exporter.ExportError, match='firewall_guard_tool_unavailable'):
        exporter.ruleset_fingerprint(deadline=time.monotonic() + 10, run=run, guard_version='netfilter-full-v1')


@pytest.mark.parametrize('raw', [b'garbage', b'*filter\n:INPUT DROP [0:0]\n', b'COMMIT\n',
                               b'*filter\n:INPUT bad\nCOMMIT\n'])
def test_full_guard_rejects_malformed_iptables_snapshots(raw):
    with pytest.raises(exporter.ExportError, match='invalid_rules_snapshot'):
        exporter.normalized_rules(raw, strict=True)


def strong_config(config):
    from copy import deepcopy
    config = deepcopy(config)
    config['profile'].update(guard_version='netfilter-full-v1', profile_valid_from_us=config['profile_valid_from_us'])
    return config


def test_strong_export_binds_validity_and_passes_guard_to_both_checks(config, monkeypatch):
    config = strong_config(config)
    calls = []
    def rules(**kwargs):
        calls.append(kwargs['guard_version'])
        return 'a' * 64
    result = page(config, [record()], rules=rules)
    assert calls == ['netfilter-full-v1', 'netfilter-full-v1']
    assert result['entries'][0]['event']['parser_version'] == 'netfilter-kernel-v2'
    config['profile_valid_from_us'] += 1
    with pytest.raises(exporter.ExportError, match='profile_validity_mismatch'):
        page(config, rules=rules)
    monkeypatch.setattr(exporter, 'secure_file', lambda *a, **k: encode(config))
    with pytest.raises(exporter.ExportError, match='invalid_export_config'):
        exporter.load_config()


@pytest.mark.parametrize('on_second', [False, True])
def test_full_guard_failure_never_releases_page(config, on_second):
    config = strong_config(config)
    calls = []
    def rules(**kwargs):
        calls.append(True)
        if not on_second or len(calls) == 2:
            raise exporter.ExportError('firewall_guard_snapshot_failed')
        return 'a' * 64
    with pytest.raises(exporter.ExportError, match='firewall_guard_snapshot_failed'):
        page(config, [record()], cursor='previous', rules=rules)
    assert len(calls) == (2 if on_second else 1)


def terminal_config(config):
    config = strong_config(config)
    config['profile'].update(guard_version='netfilter-terminal-v2',
                             dynamic_terminal_sets=['inet/synthetic/denied_sources'])
    return config


def test_terminal_export_binds_allowlist_to_both_checks_and_validity(config, monkeypatch):
    config = terminal_config(config)
    calls = []
    def rules(**kwargs):
        calls.append(kwargs)
        return 'a' * 64
    result = page(config, [record()], rules=rules)
    assert len(calls) == 2 and calls[0] == calls[1]
    assert calls[0]['guard_version'] == 'netfilter-terminal-v2'
    assert calls[0]['dynamic_terminal_sets'] == ('inet/synthetic/denied_sources',)
    event = result['entries'][0]['event']
    assert event['parser_version'] == 'netfilter-kernel-v3' and 'dynamic_terminal_filtering' in event['coverage']
    config['profile_valid_from_us'] += 1
    with pytest.raises(exporter.ExportError, match='profile_validity_mismatch'):
        page(config, rules=rules)
    monkeypatch.setattr(exporter, 'secure_file', lambda *a, **k: encode(config))
    with pytest.raises(exporter.ExportError, match='invalid_export_config'):
        exporter.load_config()


@pytest.mark.parametrize('on_second', [False, True])
@pytest.mark.parametrize('failure', ['unsafe_dynamic_terminal_set', 'firewall_guard_tool_unavailable',
                                   'subprocess_deadline', 'invalid_nft_rules_snapshot'])
def test_terminal_review_failure_never_releases_partial_page(config, on_second, failure):
    config = terminal_config(config)
    calls = []
    def rules(**kwargs):
        calls.append(True)
        if not on_second or len(calls) == 2:
            raise exporter.ExportError(failure)
        return 'a' * 64
    with pytest.raises(exporter.ExportError, match=failure):
        page(config, [record()], rules=rules)
    assert len(calls) == (2 if on_second else 1)


def test_terminal_guard_only_unbinds_reviewed_members_across_all_seven_fixed_views(monkeypatch):
    from copy import deepcopy
    from test_network_guard import snapshot, IDENTITIES
    monkeypatch.setattr(exporter.os, 'access', lambda *a: True)
    items = snapshot()
    def nft(items):
        return encode({'nftables': [{'metainfo': {'json_schema_version': 1}}, *items]})
    outputs = {name: (nft(items) if name == 'nft' else b'*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n')
               for name, _ in exporter.FULL_RULE_COMMANDS}
    calls = []
    def run(command, **limits):
        calls.append(command)
        assert limits['maximum'] == 4 * 1024 * 1024
        assert limits['deadline'] <= time.monotonic() + 2
        return outputs[next(name for name, fixed in exporter.FULL_RULE_COMMANDS if list(fixed) == command)]
    def digest(**kwargs):
        return exporter.ruleset_fingerprint(deadline=time.monotonic() + 10, run=run,
                                            guard_version='netfilter-terminal-v2', dynamic_terminal_sets=IDENTITIES, **kwargs)
    baseline = digest()
    assert calls == [list(command) for _, command in exporter.FULL_RULE_COMMANDS]
    changed = deepcopy(items)
    changed[2]['set']['elem'] = ['198.51.100.45', '203.0.113.9']
    outputs['nft'] = nft(changed)
    assert digest() == baseline
    outputs['nft'] = nft(items)
    full_before = exporter.ruleset_fingerprint(deadline=time.monotonic() + 10, run=run, guard_version='netfilter-full-v1')
    outputs['nft'] = nft(changed)
    assert exporter.ruleset_fingerprint(deadline=time.monotonic() + 10, run=run, guard_version='netfilter-full-v1') != full_before
    assert baseline != full_before
    outputs['nft'] = nft(items)
    for name, _ in exporter.FULL_RULE_COMMANDS:
        old = outputs[name]
        changed = deepcopy(items)
        changed[4]['rule']['expr'][0]['log']['prefix'] = '[CHANGED]'
        outputs[name] = nft(changed) if name == 'nft' else old.replace(b'ACCEPT', b'DROP')
        assert digest() != baseline
        outputs[name] = old
    changed = deepcopy(items)
    changed[3]['rule']['expr'].insert(1, {'log': {'prefix': '[UNSAFE]'}})
    outputs['nft'] = nft(changed)
    with pytest.raises(exporter.ExportError, match='unsafe_dynamic_terminal_set'):
        digest()
    outputs['nft'] = nft(items)
    monkeypatch.setattr(exporter.os, 'access', lambda *a: False)
    with pytest.raises(exporter.ExportError, match='firewall_guard_tool_unavailable'):
        digest()


@pytest.mark.parametrize('guard', ['iptables-v1', 'netfilter-full-v1'])
def test_older_guard_cannot_silently_ignore_a_dynamic_allowlist(guard):
    with pytest.raises(exporter.ExportError, match='unsafe_dynamic_terminal_set'):
        exporter.ruleset_fingerprint(deadline=time.monotonic() + 2, guard_version=guard,
                                     dynamic_terminal_sets=('inet/synthetic/denied_sources',))


def fake_journal_process(tmp_path, monkeypatch, program):
    """Run a real bounded child while keeping the production journal argv."""
    fake = tmp_path / 'fake-journalctl'
    fake.write_text('#!' + sys.executable + '\n' + program + '\n')
    fake.chmod(0o700)
    popen = exporter.subprocess.Popen
    calls = []
    def launch(command, **kwargs):
        assert tuple(command[:len(exporter.JOURNAL_COMMAND_PREFIX)]) == exporter.JOURNAL_COMMAND_PREFIX
        calls.append(command)
        return popen([str(fake), *command[1:]], **kwargs)
    monkeypatch.setattr(exporter.subprocess, 'Popen', launch)
    return calls


@pytest.mark.parametrize('status', [0, 1])
def test_empty_filtered_journal_is_a_valid_first_and_repeated_heartbeat(config, tmp_path, monkeypatch, status):
    config = strong_config(config)
    calls = fake_journal_process(tmp_path, monkeypatch, f'raise SystemExit({status})')
    guards = []
    def rules(**kwargs):
        guards.append(kwargs['guard_version'])
        return 'a' * 64
    for cursor in (None, None, 'previous', 'previous'):
        result = page(config, cursor=cursor, read=exporter.journal_records, rules=rules)
        assert result['entries'] == [] and result['caught_up']
        assert result['cursor_before'] == result['cursor_after'] == cursor
        assert result['reports'] == ([] if cursor else ['coverage_start', 'profile_boundary'])
    assert len(calls) == 4 and guards == ['netfilter-full-v1'] * 8


@pytest.mark.parametrize('status, stdout, stderr, reason', [
    (2, b'', b'', 'subprocess_failed'),
    (1, b'', b'synthetic private diagnostic', 'subprocess_failed'),
    (0, b'', b'synthetic private diagnostic', 'subprocess_failed'),
    (1, encode(record()) + b'\n', b'', 'subprocess_failed'),
    (1, encode(record()), b'', 'subprocess_failed'),
    (0, encode(record()), b'', 'partial_journal_line'),
    (1, b'-- No entries --\n', b'', 'invalid_json'),
])
def test_real_journal_child_errors_and_truncation_never_become_empty_pages(
        config, tmp_path, monkeypatch, capsys, status, stdout, stderr, reason):
    program = ('import os\n'
               f'os.write(1, {stdout!r})\nos.write(2, {stderr!r})\n'
               f'raise SystemExit({status})')
    fake_journal_process(tmp_path, monkeypatch, program)
    with pytest.raises(exporter.ExportError, match='^' + reason + '$') as error:
        page(config, cursor='previous', read=exporter.journal_records)
    assert str(error.value) == reason
    captured = capsys.readouterr()
    assert captured.out == captured.err == ''


def test_real_journal_child_successful_records_are_still_normalized(config, tmp_path, monkeypatch):
    fake_journal_process(tmp_path, monkeypatch,
        f'import os\nos.write(1, {encode(record()) + bytes([10])!r})')
    result = page(config, cursor='previous', read=exporter.journal_records)
    assert result['caught_up'] and len(result['entries']) == 1
    assert result['cursor_after'] == 'opaque-cursor-0'
    assert b'MESSAGE' not in encode(result)


def test_real_journal_stderr_is_bounded_and_not_printed(config, tmp_path, monkeypatch, capsys):
    fake_journal_process(tmp_path, monkeypatch,
        "import os\nos.write(2, b'x' * 32768)\nraise SystemExit(1)")
    with pytest.raises(exporter.ExportError, match='^subprocess_output_limit$'):
        page(config, cursor='previous', read=exporter.journal_records)
    captured = capsys.readouterr()
    assert captured.out == captured.err == ''


def test_real_journal_child_with_no_exit_is_not_an_empty_result(tmp_path, monkeypatch):
    fake_journal_process(tmp_path, monkeypatch, 'import time\ntime.sleep(30)')
    command = exporter.journal_command(source_profile(), None, valid_cursor=False, since_us=NOW)
    began = time.monotonic()
    with pytest.raises(exporter.ExportError, match='^subprocess_deadline$'):
        list(exporter.journal_records(command, deadline=began + .1))
    assert time.monotonic() - began < 2


def test_exit_one_remains_failure_for_general_commands_even_journal_argv(config, tmp_path, monkeypatch):
    calls = fake_journal_process(tmp_path, monkeypatch, 'raise SystemExit(1)')
    command = exporter.journal_command(source_profile(), None, valid_cursor=False, since_us=NOW)
    with pytest.raises(exporter.ExportError, match='^subprocess_failed$'):
        exporter.run_command(command, deadline=time.monotonic() + 2, maximum=1024)
    assert len(calls) == 1


@pytest.mark.parametrize('command', [['/usr/bin/ssh'], ['/usr/sbin/iptables-save'],
    ['/usr/sbin/nft', '--json', 'list', 'ruleset'], ['/usr/bin/journalctl', '--quiet']])
def test_empty_journal_exception_rejects_nonfixed_command_shapes(command):
    with pytest.raises(exporter.ExportError, match='^invalid_journal_command$'):
        list(exporter.command_chunks(command, deadline=time.monotonic() + 2,
                                     maximum=1024, _empty_journal=True))


def log_rule_config(config):
    from copy import deepcopy
    config = deepcopy(config)
    config['profile'].update(guard_version='netfilter-log-rules-v4', profile_valid_from_us=config['profile_valid_from_us'])
    return config


def test_log_rule_export_binds_the_start_time(config, monkeypatch):
    config = log_rule_config(config)
    monkeypatch.setattr(exporter, 'secure_file', lambda *a, **k: encode(config))
    assert exporter.load_config()[1].guard_version == 'netfilter-log-rules-v4'
    config['profile_valid_from_us'] += 1
    with pytest.raises(exporter.ExportError, match='profile_validity_mismatch'):
        page(config)
    with pytest.raises(exporter.ExportError, match='invalid_export_config'):
        exporter.load_config()


@pytest.mark.parametrize('rejection,local', [(['[UFW BLOCK]'], ['[UFW BLOCK]']), ([], ['[UFW BLOCK]']), (['[UFW BLOCK]'], []),
                                             (['[UFW BLOCK]'], ['[OTHER]']), ([], [])])
def test_log_rule_guard_passes_labels_and_claims_to_both_checks_and_marks_every_event(config, rejection, local):
    calls = []
    config['profile'].update(log_labels=['[UFW BLOCK]', '[OTHER]'], rejection_labels=rejection, local_input_labels=local,
                             local_input_interfaces=['eth0'] if local else [])
    def rules(**kwargs):
        calls.append({key: kwargs[key] for key in kwargs if key != 'deadline'})
        return 'a' * 64
    result = page(log_rule_config(config), [record()], rules=rules)
    assert [(call['guard_version'], call['log_labels'], set(call['claimed_labels'])) for call in calls] == [
        ('netfilter-log-rules-v4', ('[UFW BLOCK]', '[OTHER]'), {*rejection, *local})] * 2 and all(len(call) == 3 for call in calls)
    event = result['entries'][0]['event']
    assert event['parser_version'] == 'netfilter-kernel-v3' and event['rejection_related'] is bool(rejection)
    assert event['direction'] == ('local_input' if '[UFW BLOCK]' in local else 'unknown')
    assert 'dynamic_terminal_filtering' in event['coverage']


@pytest.mark.parametrize('first', [[], ['a' * 64]])
@pytest.mark.parametrize('code', ['log_rule_missing', 'log_rule_unsupported', 'log_rule_unreadable'])
def test_a_log_rule_code_instead_of_a_digest_is_drift_and_keeps_the_cursor(config, first, code):
    answers = [*first, code]
    result = page(log_rule_config(config), [record()], cursor='previous', rules=lambda **_: answers.pop(0))
    assert not answers and result['reports'] == ['profile_drift'] and result['entries'] == [] and result['caught_up'] is False
    assert result['cursor_after'] == result['cursor_before'] == 'previous'


def firewall_commands(firewall, seen=0):
    """Answer the seven fixed commands with an authored firewall."""
    from test_network_guard import printed
    output, names = printed(firewall, seen), {command: name for name, command in exporter.FULL_RULE_COMMANDS}
    return lambda command, **_: output[names[tuple(command)]]


def test_log_rule_guard_through_all_fixed_views(monkeypatch):
    monkeypatch.setattr(exporter.os, 'access', lambda *a: True)
    prefix = {'log': {'prefix': 'sample-seen: '}}
    def nft(*extra, expr=prefix):
        chain = {'family': 'ip', 'table': 'nat', 'name': 'pre', 'handle': 4, 'type': 'nat', 'hook': 'prerouting', 'prio': -100, 'policy': 'accept'}
        return encode({'nftables': [{'metainfo': {'json_schema_version': 1}}, *extra, {'chain': chain},
                                    {'rule': {'family': 'ip', 'table': 'nat', 'chain': 'pre', 'handle': 9, 'expr': [{'counter': {'packets': 5, 'bytes': 9}}, expr]}}]})
    def value(raw, **kwargs):
        return exporter.ruleset_fingerprint(deadline=time.monotonic() + 5, guard_version='netfilter-log-rules-v4', log_labels=('sample-seen:',),
                                            run=lambda command, **_: raw if command[0].endswith('/nft') else b'', **kwargs)
    baseline = value(nft())
    assert baseline == '15788886169fdcecc9715c1923be6844f05400cc7e727bb2702057e6aa6262a8' and value(nft({'table': {'family': 'inet', 'name': 'new'}})) == baseline
    changed = value(nft(expr={'log': {'prefix': 'sample-seen: ', 'level': 'debug'}}))
    assert len(changed) == 64 and changed != baseline
    assert value(nft(expr={'accept': None})) == 'log_rule_missing'
    assert value(nft(expr={'xt': {'type': 'target', 'name': 'LOG'}})) == 'log_rule_unreadable'
    assert value(nft(), claimed_labels=('sample-seen:',)) == 'log_rule_unsupported'
    with pytest.raises(exporter.ExportError, match='unsafe_dynamic_terminal_set'):
        value(nft(), dynamic_terminal_sets=('inet/synthetic/blocked',))
    with pytest.raises(exporter.ExportError, match='invalid_nft_rules_snapshot'):
        value(b'{')


def test_log_rule_guard_reads_all_seven_listings_and_ignores_unrelated_changes(monkeypatch):
    from test_network_guard import BLOCK, FILTER, LOG, NATIVE, change, nft_table, raw_table, six, views
    monkeypatch.setattr(exporter.os, 'access', lambda *a: True)
    ran = []
    def value(firewall, seen=0):
        answer = firewall_commands(firewall, seen)
        def run(command, **limits):
            assert limits['maximum'] == 4 * 1024 * 1024 and limits['deadline'] <= time.monotonic() + 2
            ran.append(command)
            return answer(command)
        return exporter.ruleset_fingerprint(deadline=time.monotonic() + 5, run=run, guard_version='netfilter-log-rules-v4',
                                            log_labels=(NATIVE, BLOCK), claimed_labels=(BLOCK,))
    baseline = value(views())
    assert baseline == '6638682020395e2dccdfe0e8493fc00efb996a673489f8ab3a6060f2991d1946'
    assert ran == [list(command) for _, command in exporter.FULL_RULE_COMMANDS]
    # Handles and counters have moved on, too.
    for harmless in (views(), change('user', '-p tcp --dport 8443 -j ACCEPT'), views(after=nft_table('tool', [{'drop': None}]))):
        assert value(harmless, seen=70) == baseline
    others = [value(firewall) for firewall in (change('track', '-j ACCEPT'), six(), views(legacy=f'*filter\n:INPUT DROP\n-A INPUT {LOG}\nCOMMIT'),
                                               views(legacy6=f'*filter\n:INPUT DROP\n-A INPUT {LOG}\nCOMMIT'))]
    assert len({baseline, *others}) == 5 and all(len(other) == 64 for other in others)
    assert value(views({**FILTER, 'INPUT': []})) == 'log_rule_missing'
    assert value(views(legacy=raw_table('-A PREROUTING ' + LOG))) == 'log_rule_unsupported'
    assert value({**views(), 'iptables-nft': []}) == 'log_rule_unreadable'


@pytest.mark.parametrize('name,answer,code', [
    ('ip6tables-legacy', None, 'firewall_guard_tool_unavailable'), ('iptables-legacy', 'subprocess_failed', 'firewall_guard_snapshot_failed'),
    ('ip6tables-nft', 'subprocess_deadline', 'subprocess_deadline'), ('iptables-nft', 'subprocess_output_limit', 'subprocess_output_limit'),
    ('nft', b'{', 'invalid_nft_rules_snapshot'), ('iptables-nft', b'*filter\n:INPUT DROP [0:0]\n', 'invalid_rules_snapshot'),
])
def test_a_listing_that_cannot_be_read_is_an_error_and_no_changed_log_rule(config, monkeypatch, name, answer, code):
    from test_network_guard import views
    broken = dict(exporter.FULL_RULE_COMMANDS)[name]
    monkeypatch.setattr(exporter.os, 'access', lambda path, mode: answer is not None or path != broken[0])
    complete = firewall_commands(views())
    def run(command, **limits):
        if tuple(command) != broken:
            return complete(command)
        if isinstance(answer, str):
            raise exporter.ExportError(answer)
        return answer
    with pytest.raises(exporter.ExportError, match='^' + code + '$'):
        page(log_rule_config(config), [record()], cursor='previous', rules=functools.partial(exporter.ruleset_fingerprint, run=run))


def test_the_time_limit_stays_an_error_while_the_log_rules_are_selected(config, monkeypatch):
    # The alarm can come at any line. As a code word it would look like a changed rule and lift the limit.
    from app.telemetry import network_guard
    from test_network_guard import views
    monkeypatch.setattr(exporter.os, 'access', lambda *a: True)
    monkeypatch.setattr(network_guard, '_save_tables', lambda view: time.sleep(5))
    began = time.monotonic()
    with pytest.raises(exporter.ExportError, match='^run_deadline$'), exporter.wall_deadline(.1):
        page(log_rule_config(config), [record()], cursor='previous',
             rules=functools.partial(exporter.ruleset_fingerprint, run=firewall_commands(views())))
    assert time.monotonic() - began < 2


def test_the_exporter_runs_from_its_own_files_alone(tmp_path):
    # A source gets only these files. Anything else that one of them imports would be missing there.
    root = Path(exporter.__file__).resolve().parents[1]
    files = ['scripts/network_export.py', 'scripts/journal_export.py', 'backend/app/__init__.py', 'backend/app/telemetry/__init__.py',
             *(f'backend/app/telemetry/network_{name}.py' for name in ('guard', 'parse', 'protocol'))]
    for name in files:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes((root / name).read_bytes())
    program = ('import sys; sys.path[:0] = sys.argv[1:]; import network_export; '
               'print(*(module.__file__ for name, module in list(sys.modules.items()) '
               'if name.split(".")[0] in ("app", "network_export", "journal_export")), sep="\\n")')
    done = subprocess.run([sys.executable, '-I', '-B', '-c', program, str(tmp_path / 'scripts'), str(tmp_path / 'backend')],
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert sorted(done.stdout.split()) == sorted(str(tmp_path / name) for name in files)
