"""Authored firewall graphs only; no captured source rules or host addresses."""
from copy import deepcopy
from pathlib import Path
import shlex
import sys

import pytest

from app.telemetry.network_guard import NetworkGuardError, log_rule_snapshot, terminal_set_snapshot
from app.telemetry.network_protocol import encode, fingerprint

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'scripts'))
import scan_log_rule  # noqa: E402

IDENTITIES = ('inet/synthetic/denied_sources',)


def snapshot(*, ipv6=False):
    return [
        {'table': {'family': 'inet', 'name': 'synthetic'}},
        {'chain': {'family': 'inet', 'table': 'synthetic', 'name': 'entry',
                   'type': 'filter', 'hook': 'input', 'prio': -2, 'policy': 'accept'}},
        {'set': {'family': 'inet', 'table': 'synthetic', 'name': 'denied_sources',
                 'type': 'ipv6_addr' if ipv6 else 'ipv4_addr',
                 'elem': ['2001:db8::8'] if ipv6 else ['192.0.2.8']}},
        {'rule': {'family': 'inet', 'table': 'synthetic', 'chain': 'entry', 'expr': [
            {'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'right': 8443}},
            {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip6' if ipv6 else 'ip', 'field': 'saddr'}}, 'right': '@denied_sources'}},
            {'counter': {}}, {'reject': {'type': 'icmpv6' if ipv6 else 'icmp', 'expr': 3}},
        ]}},
        {'rule': {'family': 'inet', 'table': 'synthetic', 'chain': 'entry',
                  'expr': [{'log': {'prefix': '[SYNTHETIC OBSERVE]'}}]}},
    ]


def digest(items):
    return fingerprint(terminal_set_snapshot(items, IDENTITIES))


@pytest.mark.parametrize('ipv6', [False, True])
def test_only_literal_membership_can_change_and_input_is_immutable(ipv6):
    items = snapshot(ipv6=ipv6)
    original = deepcopy(items)
    baseline = digest(items)
    assert items == original
    for members in ([], ['2001:db8::9', '2001:db8::a'] if ipv6 else ['192.0.2.9', '198.51.100.5']):
        items[2]['set']['elem'] = members
        assert digest(items) == baseline
    del items[2]['set']['elem']
    assert digest(items) == baseline
    assert terminal_set_snapshot(items, IDENTITIES)[2]['set']['type'] == original[2]['set']['type']


@pytest.mark.parametrize('field,value', [('size', 128), ('comment', 'reviewed synthetic limit')])
def test_accepted_definition_fields_are_still_bound(field, value):
    items = snapshot()
    before = digest(items)
    items[2]['set'][field] = value
    assert digest(items) != before


def test_other_members_rules_hooks_and_order_are_still_bound():
    original = snapshot()
    original.append({'set': {'family': 'inet', 'table': 'synthetic', 'name': 'stable_other',
                             'type': 'ipv4_addr', 'elem': ['203.0.113.10']}})
    before = digest(original)
    for target, key, value in [(1, 'hook', 'forward'), (1, 'prio', 3), (3, 'chain', 'other'),
                                (4, 'expr', [{'log': {'prefix': '[OTHER LOG]'}}]),
                                (5, 'elem', ['203.0.113.11'])]:
        items = deepcopy(original)
        next(iter(items[target].values()))[key] = value
        assert digest(items) != before
    items = deepcopy(original)
    items[3], items[4] = items[4], items[3]
    assert digest(items) != before
    items = deepcopy(original)
    items[3]['rule']['expr'][0]['match']['right'] = 8444
    assert digest(items) != before


@pytest.mark.parametrize('identity', [(), [], ('inet/synthetic/missing',), ('inet/synthetic/denied_sources',) * 2,
                                      ('inet/synthetic/../denied_sources',), ('inet/synthetic/denied_sources\n',),
                                      tuple(f'inet/synthetic/name{i}' for i in range(9))])
def test_allowlist_is_nonempty_bounded_exact_and_unique(identity):
    with pytest.raises(NetworkGuardError, match='^unsafe_dynamic_terminal_set$'):
        terminal_set_snapshot(snapshot(), identity)


@pytest.mark.parametrize('changes', [
    {'type': 'inet_service'}, {'type': ['ipv4_addr', 'inet_service']}, {'flags': ['interval']},
    {'flags': []}, {'timeout': 1000}, {'expires': 300}, {'gc-interval': 10}, {'auto-merge': True},
    {'policy': 'memory'}, {'size': True}, {'size': 0}, {'size': 10_000_001}, {'comment': []},
    {'elem': ['192.0.2.0/24']}, {'elem': [{'range': ['192.0.2.1', '192.0.2.2']}]},
    {'elem': [{'elem': {'val': '192.0.2.1', 'timeout': 5000}}]}, {'elem': ['192.0.2.8'] * 2},
    {'elem': ['2001:db8::1']}, {'elem': [['192.0.2.8', 443]]}, {'elem': [True]},
    {'elem': {'set': ['192.0.2.8']}}, {'elem': ['192.000.2.8']},
])
def test_unsupported_set_definitions_or_nonliteral_members_fail_closed(changes):
    items = snapshot()
    items[2]['set'].update(changes)
    with pytest.raises(NetworkGuardError):
        digest(items)


@pytest.mark.parametrize('member', ['2001:0db8::8', '::ffff:192.0.2.8', 'fe80::8%eth0', '192.0.2.8'])
def test_ipv6_members_are_canonical_unmapped_addresses(member):
    items = snapshot(ipv6=True)
    items[2]['set']['elem'] = [member]
    with pytest.raises(NetworkGuardError):
        digest(items)


@pytest.mark.parametrize('expr', [
    {'log': {'prefix': '[SYNTHETIC]'}}, {'jump': {'target': 'next'}}, {'goto': {'target': 'next'}},
    {'dnat': {'addr': '192.0.2.55'}}, {'snat': {'addr': '192.0.2.55'}}, {'counter': 'named'},
    {'counter': {'packets': 0}}, {'limit': {'rate': 1}}, {'accept': None}, {'not_known': None},
    {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': 1}},
])
def test_any_nontrivial_statement_beside_static_matches_counter_and_terminal_is_refused(expr):
    items = snapshot()
    items[3]['rule']['expr'].insert(1, expr)
    with pytest.raises(NetworkGuardError):
        digest(items)


@pytest.mark.parametrize('terminal', [
    {'drop': True}, {'drop': {}}, {'reject': {'type': 'icmp', 'expr': True}},
    {'reject': {'type': 'icmp', 'expr': 256}}, {'reject': {'type': 'icmp', 'expr': 'port-unreachable'}},
    {'reject': {'type': 'tcp reset', 'expr': 3}}, {'reject': {'type': 'tcp reset', 'extra': None}},
    {'reject': {'type': 'unknown', 'expr': 3}}, {'accept': None}, {'return': None}, {'reject': []},
])
def test_terminal_values_are_not_merely_key_matched(terminal):
    items = snapshot()
    items[3]['rule']['expr'][-1] = terminal
    with pytest.raises(NetworkGuardError):
        digest(items)


@pytest.mark.parametrize('terminal', [{'drop': None}, {'reject': None}, {'reject': {'type': 'tcp reset'}},
                                    {'reject': {'type': 'icmpx', 'expr': 1}}])
def test_supported_exact_terminal_shapes(terminal):
    items = snapshot()
    items[3]['rule']['expr'][-1] = terminal
    assert len(digest(items)) == 64


@pytest.mark.parametrize('change', ['unused', 'double_definition', 'map', 'element', 'bare_name', 'nested',
                                   'wrong_op', 'destination', 'duplicate_lookup', 'two_selected_sets',
                                   'unknown_rule_field', 'unknown_match', 'log_after_terminal'])
def test_every_reference_and_definition_is_reviewed_fail_closed(change):
    items = snapshot()
    rule = items[3]['rule']
    identities = IDENTITIES
    if change == 'unused':
        del items[3]
    elif change == 'double_definition':
        items.append(deepcopy(items[2]))
    elif change in ('map', 'element'):
        items.append({change: {'family': 'inet', 'table': 'synthetic', 'name': 'denied_sources', 'elem': []}})
    elif change == 'bare_name':
        items[4]['rule']['expr'].append({'unknown': 'denied_sources'})
    elif change == 'nested':
        rule['expr'].insert(0, {'vmap': {'key': {'meta': {'key': 'mark'}}, 'data': '@denied_sources'}})
    elif change == 'wrong_op':
        rule['expr'][1]['match']['op'] = '!='
    elif change == 'destination':
        rule['expr'][1]['match']['left']['payload']['field'] = 'daddr'
    elif change == 'duplicate_lookup':
        rule['expr'].insert(0, deepcopy(rule['expr'][1]))
    elif change == 'two_selected_sets':
        items.append({'set': {'family': 'inet', 'table': 'synthetic', 'name': 'second', 'type': 'ipv4_addr'}})
        second = deepcopy(rule['expr'][1])
        second['match']['right'] = '@second'
        rule['expr'].insert(0, second)
        identities += ('inet/synthetic/second',)
    elif change == 'unknown_rule_field':
        rule['unknown'] = 'meaning'
    elif change == 'unknown_match':
        rule['expr'].insert(0, {'match': {'op': '==', 'left': {'unknown': 'state'}, 'right': 1}})
    elif change == 'log_after_terminal':
        rule['expr'].append({'log': {'prefix': '[SYNTHETIC]'}})
    with pytest.raises(NetworkGuardError):
        terminal_set_snapshot(items, identities)


def test_same_spelling_in_another_table_is_not_the_selected_set():
    items = snapshot()
    items.append({'map': {'family': 'inet', 'table': 'other', 'name': 'denied_sources', 'elem': []}})
    baseline = digest(items)
    items[-1]['map']['elem'] = [['192.0.2.8', {'jump': {'target': 'elsewhere'}}]]
    assert digest(items) != baseline


def test_multiple_sets_require_independent_terminal_rules_and_allowlist_order_is_stable():
    items = snapshot()
    second_set = deepcopy(items[2])
    second_set['set'].update(name='second', elem=['198.51.100.9'])
    second_rule = deepcopy(items[3])
    second_rule['rule']['expr'][1]['match']['right'] = '@second'
    items.extend([second_set, second_rule])
    identities = (*IDENTITIES, 'inet/synthetic/second')
    baseline = fingerprint(terminal_set_snapshot(items, identities))
    assert fingerprint(terminal_set_snapshot(items, tuple(reversed(identities)))) == baseline
    second_set['set']['elem'] = []
    items[2]['set']['elem'] = []
    assert fingerprint(terminal_set_snapshot(items, identities)) == baseline
    assert fingerprint(terminal_set_snapshot(items, IDENTITIES)) != baseline


NATIVE, BLOCK = 'sample-seen:', '[UFW BLOCK]'
LOG = f'-j LOG --log-prefix "{BLOCK} "'
# The input side of UFW with short names. `user` is where `ufw allow`, `ufw deny` and `ufw limit` write.
FILTER = {'INPUT': ['-j before', '-j noise', '-j logging', '-j reject', '-j track'],
          'FORWARD': ['-j fwdlog', '-i tun0 -j ACCEPT'], 'OUTPUT': [],
          'before': ['-i lo -j ACCEPT', '-m conntrack --ctstate INVALID -j deny', '-m conntrack --ctstate INVALID -j DROP',
                     '-j notlocal', '-j user'],
          'notlocal': ['-m addrtype --dst-type LOCAL -j RETURN', '-m limit --limit 3/min -j deny', '-j DROP'],
          'user': ['-p tcp --dport 8022 -j ACCEPT', '-s 192.0.2.7/32 -j DROP'], 'noise': ['-p udp --dport 137 -j policy'],
          'policy': ['-j DROP'], 'logging': ['-m limit --limit 3/min ' + LOG], 'deny': ['-m limit --limit 3/min ' + LOG],
          'fwdlog': [LOG], 'reject': [], 'track': [],
          'userlimit': ['-m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "', '-j REJECT'], 'userlimitok': ['-j ACCEPT']}
LIMITED = ['-p tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --rsource',
           '-p tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --rsource -j userlimit',
           '-p tcp --dport 22 -j userlimitok']
SIX = {'INPUT': ['-j before6', '-j logging6', '-j track6'], 'FORWARD': [], 'OUTPUT': [],
       'before6': ['-m rt --rt-type 0 -j deny6', '-m rt --rt-type 0 -j DROP', '-j user6'],
       'user6': ['-p tcp --dport 8022 -j ACCEPT'], 'deny6': [LOG], 'logging6': [LOG], 'track6': []}
POLICIES = {'INPUT': 'DROP', 'FORWARD': 'DROP', 'OUTPUT': 'ACCEPT'}


def nft_table(name, *exprs, family='inet', hook='input', prio=-5, kind='filter'):
    chain = {'family': family, 'table': name, 'name': 'c', 'type': kind, 'hook': hook, 'prio': prio, 'policy': 'accept'}
    return [{'table': {'family': family, 'name': name}}, {'chain': chain},
            *({'rule': {'family': family, 'table': name, 'chain': 'c', 'expr': list(expr)}} for expr in exprs)]


def native(*first, prefix=NATIVE + ' '):
    return nft_table('redirect', [*first, {'log': {'prefix': prefix}}], [{'dnat': {'addr': '192.0.2.30'}}],
                     family='ip', hook='prerouting', prio=-100, kind='nat')


def udp(last=45999):
    return {'match': {'op': '==', 'left': {'payload': {'protocol': 'udp', 'field': 'dport'}}, 'right': {'range': [45000, last]}}}


def state(name='new'):
    return {'match': {'op': 'in', 'left': {'ct': {'key': 'state'}}, 'right': name}}


def nft_form(rule, chains):
    """What nft shows for an iptables rule: a match and a target such as LOG by name, but not their options."""
    pairs = list(zip(shlex.split(rule), shlex.split(rule)[1:]))
    return [*({'xt': {'type': 'match', 'name': name}} for word, name in pairs if word == '-m'),
            *({{'-j': 'jump', '-g': 'goto'}[word]: {'target': name}} if name in chains else
              {'xt': {'type': 'target', 'name': name}} if name in ('LOG', 'REJECT') else {name.lower(): None}
              for word, name in pairs if word in ('-j', '-g'))]


def filter_table(family, chains, policies):
    """The same rules as iptables and nft show them."""
    if not chains:
        return [], []
    lines = [['*filter'], *([':' + name, policies.get(name, '-')] for name in chains),
             *(shlex.split(f'-A {name} {rule}') for name, rules in chains.items() for rule in rules), ['COMMIT']]
    return lines, [wrapper for name, rules in chains.items() for wrapper in (
        {'chain': {'family': family, 'table': 'filter', 'name': name}},
        *({'rule': {'family': family, 'table': 'filter', 'chain': name, 'expr': nft_form(rule, chains)}} for rule in rules))]


def views(chains=FILTER, policies=POLICIES, *, six=None, policies6=POLICIES, before=(), after=(), redirect=None, legacy='', legacy6=''):
    lines, shown = filter_table('ip', chains, policies)
    lines6, shown6 = filter_table('ip6', six, policies6)
    return {'nft': [*before, *shown, *shown6, *(native(udp(), state()) if redirect is None else redirect), *after],
            'iptables-nft': lines, 'ip6tables-nft': lines6, 'iptables-default': lines, 'ip6tables-default': lines6,
            'iptables-legacy': [shlex.split(line) for line in legacy.splitlines()],
            'ip6tables-legacy': [shlex.split(line) for line in legacy6.splitlines()]}


def printed(value, seen=0):
    """These rules as the seven fixed commands print them, with handles and counters that no guard compares."""
    def save(lines):
        return ''.join(' '.join(f'"{word}"' if ' ' in word else word for word in line)
                       + (f' [{seen}:{seen * 60}]' if line[0].startswith(':') else '') + '\n' for line in lines)
    items = [{'metainfo': {'version': f'synthetic-{seen}', 'json_schema_version': 1}}]
    for number, (kind, item) in enumerate(pair for wrapper in value['nft'] for pair in wrapper.items()):
        item = {**item, 'handle': seen + number}
        if kind == 'rule':
            item['expr'] = [{'counter': {'packets': seen, 'bytes': seen * 60}}, *item['expr']]
        items.append({kind: item})
    return {name: encode({'nftables': items}) if name == 'nft' else f'# Generated {seen}\n{save(lines)}'.encode()
            for name, lines in value.items()}


def change(chain, *rules, at=None):
    """The filter table with these rules put into one chain, by default at its end."""
    body = list(FILTER.get(chain, ()))
    at = len(body) if at is None else at
    return views({**FILTER, chain: [*body[:at], *rules, *body[at:]]})


def replaced(chain, at, *rules):
    return views({**FILTER, chain: [*FILTER[chain][:at], *rules, *FILTER[chain][at + 1:]]})


def six(policies=POLICIES, **chains):
    """The IPv6 filter table with these chains, beside the unchanged IPv4 table."""
    return views(six={**SIX, **chains}, policies6=policies)


def only_nft(value, chain, at, *expr):
    """Another rule in nft, for which iptables prints the same line as before."""
    value = deepcopy(value)
    [item['rule'] for item in value['nft'] if item.get('rule', {}).get('chain') == chain][at]['expr'] = list(expr)
    return value


def hidden(chain, *expr):
    """A native rule put first into a chain. iptables prints it without its verdict map."""
    return only_nft(change(chain, '-p tcp', at=0), chain, 0, *expr)


def verdicts(verdict):
    return {'vmap': {'key': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, 'data': {'set': [[22, {'accept': None}], [23, verdict]]}}}


def to(name, field='daddr'):
    return {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': field}}, 'right': name}}


SOME, CALL = {'set': ['192.0.2.1', '192.0.2.2']}, {'jump': {'target': 'deny'}}


def raw_table(*rules, declared=(':PREROUTING ACCEPT',)):
    return '\n'.join(('*raw', *declared, *rules, 'COMMIT', ''))


SEEN = f'-A PREROUTING -j LOG --log-prefix "{NATIVE} "'


def without(value, view, start):
    return {**value, view: [line for line in value[view] if not line[0].startswith(start)]}


def nested(calls, *deepest):
    """INPUT calls track, track calls c2 and so on: `calls` nested calls in all."""
    names = ['track', *(f'c{i}' for i in range(2, calls + 1))]
    return views({**FILTER, **{name: [f'-j {after}'] for name, after in zip(names, names[1:])}, names[-1]: list(deepest)})


def kept(value):
    return log_rule_snapshot(value, (NATIVE, BLOCK), (BLOCK,))


def way_in(rows, view='iptables-nft'):
    return next(row[1] for row in rows if len(row) == 2 and row[0] == view)


def test_log_rules_and_the_way_to_a_claimed_one_are_kept_and_nothing_else():
    rows = kept(views())
    text = str(rows)
    assert [row[0] for row in rows].count('nft') == 1 and '45999' in text and "'prio': -100" in text
    way = way_in(rows)
    assert way[:3] == [['-P', 'INPUT', 'DROP'], ['-A', 'INPUT', '-j', 'before', [{'jump': {'target': 'before'}}]],
                       ['-A', 'INPUT', '-j', 'noise', [{'jump': {'target': 'noise'}}]]]
    assert {rule[1] for rule in way} == {'INPUT', 'before', 'notlocal', 'deny', 'logging', 'noise', 'policy', 'reject', 'track'}
    # User rules, chains in front, other hooks and the redirect target stay out.
    assert not any(word in text for word in ('8022', '192.0.2.7', 'tun0', '192.0.2.30'))


@pytest.mark.parametrize('changed', [
    change('user', '-p tcp --dport 8443 -j ACCEPT'), change('user', '-s 192.0.2.9/32 -j DROP', at=0), change('user', *LIMITED), change('user', '-m comment --comment LOG -j DROP'),
    change('INPUT', '-i ts0 -j ACCEPT', '-s 192.0.2.44/32 -j DROP', '-j RETURN', at=0), views({**FILTER, 'new': [], 'INPUT': ['-j new', *FILTER['INPUT']]}),
    change('FORWARD', '-i tun7 -j ACCEPT'), change('FORWARD', '-j ACCEPT', at=0), views(policies={**POLICIES, 'OUTPUT': 'DROP', 'FORWARD': 'ACCEPT'}),
    change('OUTPUT', '-j LOG --log-prefix "[OTHER] "'), views(legacy='*filter\n:INPUT ACCEPT\n-A INPUT -s 192.0.2.4/32 -j DROP\nCOMMIT'),
    # Every table has its own INPUT.
    views(legacy='*mangle\n:INPUT ACCEPT\nCOMMIT\n*filter\n:INPUT ACCEPT\n-A INPUT -j DROP\nCOMMIT'),
    views(before=nft_table('bans', [{'drop': None}], hook='prerouting', prio=-300)), views(after=nft_table('tool', [{'log': {'prefix': 'other: '}}])),
    views(after=[{'set': {'family': 'inet', 'table': 'x', 'name': 's', 'type': 'ipv4_addr', 'elem': [{'elem': {'val': '192.0.2.9', 'expires': 41}}]}}]),
    views(redirect=[*native(udp(), state())[:3], {'rule': {'family': 'ip', 'table': 'redirect', 'chain': 'c', 'expr': [{'dnat': {'addr': '192.0.2.31'}}]}}]),
    views(before=native(udp(), state()), redirect=[]), views(after=nft_table('tool', [{'log': {'prefix': NATIVE + 'x '}}], [{'log': {'prefix': NATIVE}}], [{'log': None}])),
    views(after=nft_table('tool', [{'log': {'prefix': 'see ' + NATIVE + ' '}}])),
    # Native rules in the table of iptables, but none on the way that is compared and none that calls a chain; and a call in another table.
    views(after=nft_table('filter', [{'drop': None}], family='ip', hook='prerouting', prio=-300)), hidden('user', verdicts({'drop': None})),
    only_nft(change('user', '-p tcp -j ACCEPT'), 'user', -1, to(SOME, 'saddr'), {'accept': None}), hidden('INPUT', to('@bans', 'saddr'), verdicts({'drop': None})),
    views(after=nft_table('tool', [verdicts(CALL)], [CALL], family='ip')),
    # The same chain name in another family, and a log rule of another label in another table of iptables.
    views(after=[{'chain': {**native()[1]['chain'], 'family': 'ip6', 'prio': 7}}]),
    {**views(after=[{'rule': {'family': 'ip', 'table': 'raw', 'chain': 'PREROUTING', 'expr': [{'xt': {'type': 'target', 'name': 'LOG'}}]}}]),
     'iptables-nft': [*views()['iptables-nft'], *map(shlex.split, raw_table('-A PREROUTING -j LOG --log-prefix "[OTHER] "').splitlines())]},
])
def test_changes_that_only_decide_which_packets_arrive_keep_the_same_rows(changed):
    assert kept(changed) == kept(views())


@pytest.mark.parametrize('changed', [
    views(redirect=native(udp(46999), state())), views(redirect=native(udp())), views(redirect=native(udp(), state('established'))),
    views(redirect=native(udp(), state(), {'limit': {'rate': 1, 'per': 'second'}})),
    views(redirect=native(udp(), state(), {'counter': {}})), replaced('logging', 0, '-m limit --limit 3/min -m comment --comment x ' + LOG),
    *(views(redirect=[native()[0], {'chain': {**native()[1]['chain'], **changed}}, *native(udp(), state())[2:]])
      for changed in ({'hook': 'input'}, {'prio': 0}, {'type': 'filter'}, {'policy': 'drop'})),
    views(after=nft_table('tool', [{'log': {'prefix': NATIVE + ' '}}])), views(after=nft_table('tool', [{'log': {'prefix': NATIVE + ' v6 '}}], family='ip6')),
    views(legacy=raw_table(SEEN)), views(legacy6=raw_table(SEEN)), views(legacy=raw_table(SEEN) + raw_table(declared=(':OUTPUT ACCEPT',))),
    views(policies={**POLICIES, 'INPUT': 'ACCEPT'}), change('INPUT', '-p tcp --dport 9000 -j ACCEPT'), change('INPUT', '-j ACCEPT', at=3),
    change('logging', '-p tcp --dport 9000 -j ACCEPT'), change('track', '-p tcp -j ACCEPT'), change('reject', '-j REJECT'),
    views({**FILTER, 'track': ['-j extra'], 'extra': ['-j ACCEPT']}), change('user', '-p tcp --dport 9001 -j deny', at=0),
    change('INPUT', '-p tcp --dport 9001 -j deny', at=0), change('INPUT', '-p tcp --dport 9001 -g deny'),
    change('noise', '-p udp --dport 68 -j ACCEPT'), replaced('policy', 0, '-j REJECT'),
    replaced('before', 2), replaced('before', 2, '-m conntrack --ctstate UNTRACKED -j DROP'), replaced('notlocal', 2),
    change('user', '-p tcp --dport 23 ' + LOG), replaced('logging', 0, LOG), replaced('logging', 0, '-m limit --limit 3/min -j LOG --log-prefix "[OTHER] "'),
    views(legacy=f'*filter\n:INPUT ACCEPT\n-A INPUT {LOG}\nCOMMIT'),
    # iptables prints the same lines, but the last DROP or a call holds for some addresses only.
    only_nft(views(), 'notlocal', 2, to(SOME), {'drop': None}), only_nft(views(), 'INPUT', 0, to(SOME), {'jump': {'target': 'before'}}),
])
def test_a_changed_or_second_log_rule_and_what_follows_a_claimed_one_are_noticed(changed):
    assert kept(changed) != kept(views())


@pytest.mark.parametrize('changed,same', [
    (six(user6=['-p tcp --dport 8443 -j ACCEPT', *SIX['user6']]), True), (six(INPUT=['-i ts0 -j ACCEPT', *SIX['INPUT']]), True),
    (six({**POLICIES, 'FORWARD': 'ACCEPT'}, FORWARD=['-i tun7 -j ACCEPT']), True), (six({**POLICIES, 'INPUT': 'ACCEPT'}), False),
    (six(INPUT=[*SIX['INPUT'], '-j ACCEPT']), False), (six(track6=['-p tcp -j ACCEPT']), False), (six(logging6=[LOG, '-j ACCEPT']), False),
    (six(before6=[SIX['before6'][0], SIX['before6'][2]]), False), (six(logging6=['-m limit --limit 3/min ' + LOG]), False),
    (six(user6=['-p tcp --dport 23 ' + LOG]), False), (views(), False),
])
def test_ipv6_listings_are_read_like_the_ipv4_ones(changed, same):
    rows = kept(six())
    assert way_in(rows, 'ip6tables-nft')[0] == ['-P', 'INPUT', 'DROP'] and way_in(rows) == way_in(kept(views()))
    assert (kept(changed) == rows) is same


def test_rows_do_not_depend_on_the_order_of_tables_and_an_extra_chain_behind_the_log_is_followed():
    value = views(after=nft_table('tool', [{'log': {'prefix': NATIVE + ' '}}]))
    turned = sorted(value['nft'], key=lambda wrapper: [item.get('table', item.get('name')) for item in wrapper.values()], reverse=True)
    assert turned != value['nft'] and kept({**value, 'nft': turned}) == kept(value)
    for call in ('-j', '-g'):
        longer = {**FILTER, 'track': [call + ' extra'], 'extra': []}
        assert kept(views({**longer, 'extra': ['-j ACCEPT']})) != kept(views(longer))


@pytest.mark.parametrize('code,value', [
    ('log_rule_missing', views(redirect=[])), ('log_rule_missing', views(redirect=native(udp(), prefix=NATIVE))),
    ('log_rule_missing', views({**FILTER, 'INPUT': []})), ('log_rule_missing', views({**FILTER, 'logging': [], 'deny': [], 'fwdlog': []})),
    ('log_rule_missing', six(INPUT=['-j track6'])),
    # What follows a native rule is not read, so it must not write a claimed label.
    ('log_rule_unsupported', views(after=nft_table('tool', [{'log': {'prefix': BLOCK + ' '}}, {'accept': None}]))),
    ('log_rule_unsupported', views(legacy=raw_table('-A PREROUTING ' + LOG))),
    ('log_rule_unsupported', views(redirect=native({'match': {**udp()['match'], 'right': '@ports'}}))),
    ('log_rule_unsupported', views(redirect=native(udp(), {'limit': 'slow'}))), ('log_rule_unsupported', views(redirect=native(udp(), {'quota': 'daily'}))),
    # The members of a named set decide what the last DROP behind a log rule drops.
    ('log_rule_unsupported', only_nft(views(), 'notlocal', 2, to('@some'), {'drop': None})),
    # An iptables LOG target whose prefix no listing shows.
    ('log_rule_unreadable', views(after=nft_table('tool', [{'xt': {'type': 'target', 'name': 'LOG'}}]))),
    ('log_rule_unreadable', views(after=nft_table('tool', [{'xt': {'type': 'watcher', 'name': 'log'}}], family='bridge'))),
    ('log_rule_unreadable', views(after=nft_table('tool', [{'xt': None}]))), ('log_rule_unreadable', views(after=nft_table('tool', [{'xt': {'type': 'target', 'name': None}}]))),
    # Only nft shows these calls. The packets are logged there and can still be accepted later.
    *(('log_rule_unreadable', views(after=nft_table('filter', [call], family='ip', hook=hook, prio=prio)))
      for call in (CALL, {'goto': {'target': 'deny'}}, verdicts(CALL)) for hook, prio in (('input', -10), ('input', 0), ('prerouting', -300))),
    ('log_rule_unreadable', views(six=SIX, after=nft_table('filter', [{'jump': {'target': 'deny6'}}], family='ip6'))),
    ('log_rule_unreadable', hidden('user', verdicts(CALL))), ('log_rule_unreadable', hidden('INPUT', verdicts({'jump': {'target': 'logging'}}))),
    ('log_rule_unreadable', hidden('INPUT', verdicts({'goto': {'target': 'before'}}))), ('log_rule_unreadable', hidden('track', verdicts({'jump': {'target': 'user'}}))),
    ('log_rule_unreadable', views(after=[{'map': {'family': 'ip', 'table': 'filter', 'name': 'some', 'type': 'inet_service', 'map': 'verdict', 'elem': [[23, CALL]]}}])),
    # A rule or a call that only one of the two listings shows.
    ('log_rule_unreadable', {**views(), 'iptables-nft': change('user', '-j ACCEPT')['iptables-nft']}),
    ('log_rule_unreadable', {**change('user', '-j ACCEPT'), 'iptables-nft': views()['iptables-nft']}),
    ('log_rule_unreadable', only_nft(views(), 'before', 4, {'accept': None})), ('log_rule_unreadable', without(views(), 'iptables-nft', ':track')),
    ('log_rule_unreadable', {**six(), 'ip6tables-nft': []}),
    # The same number of LOG targets in all, but not in every chain; and one that only iptables shows.
    ('log_rule_unreadable', {**views(), 'iptables-nft': views({**FILTER, 'logging': [], 'track': [LOG]})['iptables-nft']}),
    ('log_rule_unreadable', {**views(), 'iptables-nft': change('track', LOG)['iptables-nft']}),
    # INPUT is not listed at all, or its rules come without its policy.
    ('log_rule_unreadable', views({name: rules for name, rules in FILTER.items() if name != 'INPUT'})),
    ('log_rule_unreadable', without(views(), 'iptables-nft', ':INPUT')),
    # A chain without its declaration or with a late one, and a chain or a table shown twice.
    ('log_rule_unreadable', without(views(), 'iptables-nft', ':noise')), ('log_rule_unreadable', views(legacy=raw_table(SEEN, declared=()))),
    ('log_rule_unreadable', views(legacy=raw_table(SEEN, ':PREROUTING ACCEPT', declared=()))),
    ('log_rule_unreadable', views(legacy=raw_table(SEEN, declared=(':PREROUTING ACCEPT', ':PREROUTING DROP')))),
    ('log_rule_unreadable', views(legacy=raw_table(SEEN) + raw_table())),
    ('log_rule_unreadable', {**views(), 'iptables-nft': []}), ('log_rule_unreadable', {**views(), 'nft': [item for item in views()['nft'] if item.get('chain', {}).get('table') != 'redirect']}),
    ('log_rule_unreadable', {name: value for name, value in views().items() if name != 'ip6tables-legacy'}),
    ('log_rule_unreadable', nested(17)), ('log_rule_unreadable', nested(17, '-j ACCEPT')), ('log_rule_unreadable', nested(17, LOG)),
])
def test_a_listing_that_does_not_support_the_labels_has_a_fixed_code_and_never_fewer_rows(code, value):
    with pytest.raises(NetworkGuardError, match='^' + code + '$'):
        kept(value)
    with pytest.raises(NetworkGuardError, match='^log_rule_missing$'):
        log_rule_snapshot(views(), ())


def test_the_place_of_an_iptables_rule_counts_and_only_claimed_labels_have_a_way():
    raw, mangle = (views(redirect=[], legacy=f'*{table}\n:PREROUTING ACCEPT\n-A PREROUTING -j LOG --log-prefix "{NATIVE} "\nCOMMIT') for table in ('raw', 'mangle'))
    assert kept(raw) != kept(mangle)
    listing = change('user', '-j LOG --log-prefix "[OTHER] "')
    rows = log_rule_snapshot(listing, (BLOCK, '[OTHER]'), (BLOCK,))
    assert not any(rule[1] == 'user' for rule in way_in(rows))


def test_every_claimed_label_needs_a_log_rule_that_input_can_reach():
    labels = (BLOCK, '[OTHER]')
    rows = log_rule_snapshot(change('user', '-j LOG --log-prefix "[OTHER] "'), labels, labels)
    assert any(rule[1] == 'user' for rule in way_in(rows))
    only_ipv4 = views({**FILTER, 'user': ['-j LOG --log-prefix "[OTHER] "']}, six=SIX)
    assert way_in(log_rule_snapshot(only_ipv4, labels, labels), 'ip6tables-nft') == way_in(kept(six()), 'ip6tables-nft')
    with pytest.raises(NetworkGuardError, match='^log_rule_missing$'):
        log_rule_snapshot(change('FORWARD', '-j LOG --log-prefix "[OTHER] "'), labels, labels)


@pytest.mark.parametrize('odd', [
    {'INPUT': [*FILTER['INPUT'], '-m comment --comment before -j ACCEPT']}, {'track': ['-m comment --comment before -j extra']},
    # The logging chain has the name of a match that a later rule uses.
    {'before': ['-m conntrack --ctstate INVALID -j limit', '-j DROP'], 'limit': [LOG], 'track': ['-m limit --limit 3/min -j extra']},
])
def test_a_word_equal_to_a_chain_name_does_not_hide_what_follows(odd):
    firewall = {**FILTER, 'track': ['-j extra'], 'extra': [], **odd}
    assert kept(views({**firewall, 'extra': ['-j ACCEPT']})) != kept(views(firewall))
    assert kept(views({**firewall, 'track': [*firewall['track'], '-j ACCEPT']})) != kept(views(firewall))


@pytest.mark.parametrize('deepest', [(), ('-j ACCEPT',), ('-p tcp --dport 9000 -j REJECT --reject-with tcp-reset',), (LOG,)])
def test_the_sixteen_nested_calls_of_nftables_are_followed(deepest):
    way = way_in(kept(nested(16, *deepest)))
    assert [rule for rule in way if rule[1] == 'c16'] == [['-P', 'c16', '-'], *([*shlex.split('-A c16 ' + rule), nft_form(rule, ())] for rule in deepest)]


@pytest.mark.parametrize('view,chains,side', [('iptables-legacy', FILTER, 'track'), ('ip6tables-legacy', SIX, 'track6')])
def test_a_legacy_table_is_compared_like_the_other_ones(view, chains, side):
    def legacy(chains, policies=POLICIES):
        return kept({**views({}), view: filter_table('ip', chains, policies)[0]})
    rows = legacy(chains)
    assert way_in(rows, view)[0] == ['-P', 'INPUT', 'DROP']
    assert legacy({**chains, 'INPUT': ['-i ts0 -j ACCEPT', *chains['INPUT']], 'FORWARD': ['-j ACCEPT']}) == rows
    for changed in (legacy({**chains, side: ['-j ACCEPT']}), legacy({**chains, 'INPUT': [*chains['INPUT'], '-j ACCEPT']}),
                    legacy(chains, {**POLICIES, 'INPUT': 'ACCEPT'})):
        assert changed != rows


def test_labels_without_a_claim_need_no_way_to_the_rule():
    forward_only = views({**FILTER, 'INPUT': []})
    assert len(log_rule_snapshot(forward_only, (BLOCK,))) == 3
    for harmless in (change('INPUT', '-j ACCEPT'), hidden('user', verdicts(CALL)), views(after=nft_table('filter', [CALL], family='ip'))):
        assert log_rule_snapshot(harmless, (BLOCK,)) == log_rule_snapshot(views(), (BLOCK,))


SCAN = '[SCAN]'


def scan_rule(*ports):
    """The rule of scripts/scan_log_rule.py as iptables lists it."""
    text = ' '.join(shlex.quote(word) for word in scan_log_rule.rule(ports)).replace("'", '"')
    return text.replace('--syn', '-m tcp --tcp-flags FIN,SYN,RST,ACK SYN').replace(' --hashlimit-htable-expire 3600000', '')


def test_the_optional_scan_rule_is_part_of_the_fingerprint_and_its_senders_are_not():
    def rows(value):
        return log_rule_snapshot(value, (BLOCK, SCAN), (BLOCK,))
    there = change('noise', scan_rule('443', '20000:20100'), at=0)
    base = rows(there)
    assert fingerprint(base) != fingerprint(kept(views())) and SCAN in str(base)
    # What `ufw allow` writes and what comes behind the rule leaves it alone.
    assert rows(views({**FILTER, 'noise': [scan_rule('443', '20000:20100'), *FILTER['noise']], 'user': [*FILTER['user'], '-p tcp --dport 8080 -j ACCEPT']})) == base
    for other in (change('noise', scan_rule('443'), at=0), change('noise', scan_rule('443', '20000:20100').replace('2/min', '3/min'), at=0),
                  change('user', scan_rule('443', '20000:20100'), at=0)):
        assert rows(other) != base
    with pytest.raises(NetworkGuardError, match='log_rule_missing'):
        rows(views())
