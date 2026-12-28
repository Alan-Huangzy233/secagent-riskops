"""Why the last collection from a network source failed.

A source that stands still sends nothing, so only its collector on this host knows the reason. It reports
every failed run in two words from the closed lists below. Anything else that ssh or the source says is
dropped: it can hold addresses, names, or whatever a source likes to send. The console keeps the last report
in memory only. A collector that still fails says so again within a minute, and an accepted batch ends it.
"""
from __future__ import annotations

import json
import threading

# What the exporter on a source answers instead of a page (scripts/network_export.py, all versions so far).
EXPORTER = frozenset((
    'duplicate_json_field', 'firewall_guard_snapshot_failed', 'firewall_guard_tool_unavailable', 'invalid_export_config',
    'invalid_export_request', 'invalid_journal_command', 'invalid_journal_identity', 'invalid_json',
    'invalid_nft_rules_snapshot', 'invalid_rules_snapshot', 'journal_line_limit', 'network_export_failed',
    'partial_journal_line', 'profile_not_yet_valid', 'profile_validity_mismatch', 'record_exceeds_batch_limit',
    'remote_commands_disabled', 'request_limit', 'run_deadline', 'subprocess_deadline', 'subprocess_failed',
    'subprocess_output_limit', 'unexpected_journal_record', 'unsafe_configuration', 'unsafe_dynamic_terminal_set',
    'unsupported_profile_guard'))
# What ssh itself says, in the order in which it is looked for.
SSH = (
    ('ssh_host_key_unknown', (b'Host key verification failed', b'REMOTE HOST IDENTIFICATION HAS CHANGED')),
    ('ssh_key_unusable', (b'Load key "', b'no such identity: ')),
    ('ssh_key_refused', (b'Permission denied (', b'Too many authentication failures')),
    ('ssh_name_unknown', (b'Could not resolve hostname',)),
    ('ssh_port_refused', (b'Connection refused',)),
    ('ssh_unreachable', (b'timed out', b'No route to host', b'Network is unreachable')),
    ('ssh_broken', (b'Connection closed', b'Connection reset', b'closed by remote host', b'Broken pipe', b'not responding')))
DETAILS = EXPORTER | {word for word, _ in SSH}
# What ends a run of scripts/network_collector.py.
CODES = frozenset((
    'http_rejected', 'invalid_ack', 'invalid_network_ack', 'invalid_network_export', 'invalid_network_spool',
    'invalid_network_state', 'local_network_storage_failed', 'network_spool_capacity', 'network_ssh_mapping_changed',
    'network_state_identity_mismatch', 'run_deadline', 'ssh_export_failed', 'ssh_output_limit', 'ssh_timeout',
    'unsafe_network_lock', 'unsafe_network_spool_entry', 'unsafe_network_ssh_config', 'unsafe_network_state_directory'))


def detail(words: bytes) -> str | None:
    """The known word in what came on the error side of ssh. The exporter's own answer counts most."""
    for line in reversed(words.splitlines()):
        try:
            answer = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if type(answer) is dict and answer.get('status') == 'error' and type(answer.get('code')) is str \
                and answer['code'] in EXPORTER:
            return answer['code']
    return next((word for word, signs in SSH if any(sign in words for sign in signs)), None)


def validate(report: object) -> dict:
    """The report of a collector as it has to be, or ValueError."""
    if (type(report) is not dict or set(report) != {'version', 'source_id', 'code', 'detail'}
            or type(report['version']) is not int or report['version'] != 1 or type(report['source_id']) is not str
            or type(report['code']) is not str or report['code'] not in CODES
            or report['detail'] is not None and (type(report['detail']) is not str or report['detail'] not in DETAILS)):
        raise ValueError('invalid_failure_report')
    return report


class SourceFailures:
    """The last report of every source that has not delivered since."""

    def __init__(self):
        self._rows, self._lock = {}, threading.Lock()

    def record(self, source_id, code, detail, now):
        with self._lock:
            before = self._rows.get(source_id, {})
            same = (before.get('code'), before.get('detail')) == (code, detail)
            self._rows[source_id] = {'code': code, 'detail': detail, 'last': int(now),
                                     'since': before['since'] if same else int(now)}

    def clear(self, source_id):
        with self._lock:
            self._rows.pop(source_id, None)

    def get(self, source_id):
        with self._lock:
            return dict(self._rows[source_id]) if source_id in self._rows else None
