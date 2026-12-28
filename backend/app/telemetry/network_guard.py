"""Narrow review policy for dynamic terminal-denial address sets.

Input is the bounded normalized nft JSON snapshot, not user-selected commands.
Every rule and definition remains fingerprinted. Only literal members of an
explicitly enrolled, fully checked terminal-denial set can vary. This policy
says nothing about final packet outcomes or complete logging coverage.

log_rule_snapshot is the other check here, for netfilter-log-rules-v4: it keeps
only the rules that give the enrolled labels their meaning.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import ipaddress
import json
import re

TERMINAL_GUARD = 'netfilter-terminal-v2'
LOG_RULE_GUARD = 'netfilter-log-rules-v4'
_SET_ID = re.compile(r'(?:ip|ip6|inet)/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\Z')
_MAX_SETS = 8


class NetworkGuardError(ValueError):
    """Fixed rejection code; never carries a ruleset or supplied identifier."""


def _fail():
    raise NetworkGuardError('unsafe_dynamic_terminal_set')


def validate_terminal_set_ids(identities):
    if (type(identities) is not tuple or not 1 <= len(identities) <= _MAX_SETS
            or any(type(item) is not str or not _SET_ID.fullmatch(item) for item in identities)
            or len(set(identities)) != len(identities)):
        _fail()


def _literal_numbers(value, maximum):
    def number(item):
        return type(item) is int and 0 <= item <= maximum
    if number(value):
        return True
    if type(value) is not dict or len(value) != 1:
        return False
    if 'set' in value:
        items = value['set']
        return (type(items) is list and 1 <= len(items) <= 64
                and all(number(item) for item in items) and len(set(items)) == len(items))
    if 'range' in value:
        items = value['range']
        return (type(items) is list and len(items) == 2
                and all(number(item) for item in items) and items[0] <= items[1])
    return False


def _static_match(expr):
    if type(expr) is not dict or set(expr) != {'match'}:
        return False
    match = expr['match']
    if type(match) is not dict or set(match) != {'left', 'op', 'right'} or match['op'] != '==':
        return False
    left = match['left']
    if left in ({'payload': {'protocol': protocol, 'field': field}}
                for protocol in ('tcp', 'udp') for field in ('sport', 'dport')):
        return _literal_numbers(match['right'], 65535)
    if left == {'meta': {'key': 'l4proto'}}:
        return _literal_numbers(match['right'], 255)
    return False


def _terminal(expr):
    if expr == {'drop': None} or expr == {'reject': None}:
        return True
    if type(expr) is not dict or set(expr) != {'reject'} or type(expr['reject']) is not dict:
        return False
    reject = expr['reject']
    if set(reject) - {'type', 'expr'}:
        return False
    if reject.get('type') == 'tcp reset':
        return reject.get('expr') is None
    return (reject.get('type') in ('icmp', 'icmpv6', 'icmpx')
            and type(reject.get('expr')) is int and 0 <= reject['expr'] <= 255)


def _reference_paths(value, name, path=()):
    """Find even unknown uses, including bare names and suspicious @ prefixes.

    A conservative false positive in a comment or a longer name fails closed.
    Only the exact supported lookup position will be authorized by the caller.
    """
    if type(value) is str:
        if value == name or '@' + name in value:
            yield path
    elif type(value) is dict:
        for key, child in value.items():
            if key == name or '@' + name in key:
                yield path + ('<key>', key)
            yield from _reference_paths(child, name, path + (key,))
    elif type(value) is list:
        for index, child in enumerate(value):
            yield from _reference_paths(child, name, path + (index,))


def _review_rule(rule, reference_paths, name, protocol):
    required = {'family', 'table', 'chain', 'expr'}
    if (not required <= rule.keys() or set(rule) - required - {'comment'}
            or type(rule['chain']) is not str
            or ('comment' in rule and (type(rule['comment']) is not str or len(rule['comment']) > 256))):
        _fail()
    exprs = rule.get('expr')
    if type(exprs) is not list or not 2 <= len(exprs) <= 16 or not _terminal(exprs[-1]):
        _fail()
    lookups = []
    expected = {'match': {'left': {'payload': {'protocol': protocol, 'field': 'saddr'}},
                          'op': '==', 'right': '@' + name}}
    for index, expr in enumerate(exprs[:-1]):
        if expr == expected:
            lookups.append(('rule', 'expr', index, 'match', 'right'))
        elif expr != {'counter': {}} and not _static_match(expr):
            _fail()
    if len(lookups) != 1 or reference_paths != lookups:
        _fail()


def terminal_set_snapshot(items, identities):
    """Return a copy with only verified address memberships made nonbinding.

    Unsupported element objects, timeouts, intervals, concatenations, maps,
    unknown expressions, unused sets or an additional reference all fail closed.
    Names are scoped to their exact family/table, as in nftables. A selected
    set's definition is retained, including its configured maximum size.
    """
    validate_terminal_set_ids(identities)
    if (type(items) is not list or len(items) > 100_000
            or any(type(item) is not dict or len(item) != 1
                   or any(type(key) is not str or type(body) is not dict for key, body in item.items())
                   for item in items)):
        _fail()
    result = deepcopy(items)
    for identity in identities:
        family, table, name = identity.split('/')
        found = []
        for index, wrapper in enumerate(items):
            if 'set' in wrapper:
                obj = wrapper['set']
                if (obj.get('family'), obj.get('table'), obj.get('name')) == (family, table, name):
                    found.append((index, obj))
        if len(found) != 1:
            _fail()
        index, definition = found[0]
        required = {'family', 'table', 'name', 'type'}
        if (not required <= definition.keys() or set(definition) - required - {'elem', 'size', 'comment'}
                or definition['type'] not in ('ipv4_addr', 'ipv6_addr')):
            _fail()
        version = 4 if definition['type'] == 'ipv4_addr' else 6
        if family not in ('inet', 'ip' if version == 4 else 'ip6'):
            _fail()
        if 'size' in definition and (type(definition['size']) is not int or not 1 <= definition['size'] <= 10_000_000):
            _fail()
        if 'comment' in definition and (type(definition['comment']) is not str or len(definition['comment']) > 256):
            _fail()
        members = definition.get('elem', [])
        if type(members) is not list or len(members) > 100_000:
            _fail()
        seen = set()
        for member in members:
            if type(member) is not str or len(member) > 45 or '%' in member:
                _fail()
            try:
                address = ipaddress.ip_address(member)
            except ValueError:
                _fail()
            if (address.version != version or str(address) != member
                    or (isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None)):
                _fail()
            if member in seen:
                _fail()
            seen.add(member)
        referenced = 0
        for obj in items:
            kind, body = next(iter(obj.items()))
            owner_table = body.get('name') if kind == 'table' else body.get('table')
            if body.get('family') != family or owner_table != table:
                continue
            paths = list(_reference_paths(obj, name))
            if kind == 'set' and body is definition:
                paths = [path for path in paths if path != ('set', 'name')]
            if not paths:
                continue
            if kind != 'rule':
                _fail()
            _review_rule(body, paths, name, 'ip' if version == 4 else 'ip6')
            referenced += 1
        if not referenced:
            _fail()
        result[index]['set']['elem'] = {'reviewed_dynamic_terminal_membership': True}
    return result


def _save_tables(view):
    """iptables-save lines as {table: rules}. A chain declaration counts as a rule; it comes once, ahead of its rules."""
    tables, table, declared = {}, None, set()
    for tokens in view:
        if tokens[0].startswith('*'):
            table = tokens[0][1:]
            tables.setdefault(table, [])
        elif tokens != ['COMMIT']:
            declares = tokens[0].startswith(':')
            chain = table, tokens[0][1:] if declares else tokens[1]
            if (chain in declared) is declares:
                raise NetworkGuardError('log_rule_unreadable')
            declared.add(chain)
            tables[table].append(['-P', chain[1], *tokens[1:]] if declares else tokens)
    return tables


def _targets(rule):
    """The word behind -j or -g. Any other word, such as a comment, may equal a chain name without calling it."""
    return {name for word, name in zip(rule, rule[1:]) if word in ('-j', '-g')}


def _calls(value):
    """The chains that a part of the nft listing calls, also through a verdict map."""
    if type(value) is dict:
        return {name for key, item in value.items() for name in ([item['target']] if key in ('jump', 'goto') else _calls(item))}
    return {name for item in value for name in _calls(item)} if type(value) is list else set()


def _both_forms(rules, items):
    """Add to every iptables rule the same rule as nft shows it.

    iptables prints a table even if it cannot print all of it: it leaves out sets
    and verdict maps in native rules, and base chains with other names. So the
    kept rules are compared in both forms. A call that only one listing shows
    could lead to a log rule unseen, so it raises a code.
    """
    chains, forms, both = {rule[1] for rule in rules}, {}, []
    for item in reversed(items):
        forms.setdefault(item.get('chain'), []).append(item)
    for rule in rules:
        if rule[0] == '-A':
            form = forms[rule[1]].pop()
            if _calls(form) != _targets(rule) & chains:
                raise NetworkGuardError('log_rule_unreadable')
            rule = [*rule, form['expr']]
        both.append(rule)
    if any(chain in chains or _calls(item) for chain, left in forms.items() for item in left):
        raise NetworkGuardError('log_rule_unreadable')
    return both


def _names_an_object(expressions):
    """A set, map, limit or quota that an nft rule only names could change without the rule."""
    return '"@' in json.dumps(expressions) or any(type(value) is str for expr in expressions for value in expr.values())


def _spread(names, following):
    """Add the names that follow until there are no more. nftables allows 16 nested calls."""
    for _ in range(17):
        new = following(names) - names
        if not new:
            return names
        names = names | new
    raise NetworkGuardError('log_rule_unreadable')


def _way_to_log(rules, writes):
    """What a packet in INPUT can meet from its first step towards a log rule on.

    Kept are the policy and the rules of INPUT from that step on, every chain on
    the way, and the other chains that INPUT calls from there. Rules before that
    step, and side chains such as the user rules of UFW, decide only which packets
    get to the log rule, as long as no logged packet can still enter such a chain.
    The person who enrolls the label has to check that. Forwarded packets are left
    out: a claimed label counts for local input only.
    """
    calls = {rule[1]: set() for rule in rules}
    for rule in rules:
        calls[rule[1]] |= _targets(rule)

    def callers(names):
        return {chain for chain in calls if names & calls[chain]}

    def called(names):
        return {name for chain in names for name in calls[chain] if name in calls}

    way = _spread({rule[1] for rule in rules if writes(rule)}, callers) & _spread({'INPUT'}, called)
    policy, *body = [rule for rule in rules if rule[1] == 'INPUT']
    while body and not writes(body[0]) and not way & _targets(body[0]):
        del body[0]
    kept = way | _spread({name for rule in body for name in _targets(rule) if name in calls} - way, called)
    return [policy, *body, *(rule for rule in rules if rule[1] in kept - {'INPUT'})]


def log_rule_snapshot(views, log_labels, claimed_labels=()):
    """Return only the rules that give the enrolled labels their meaning.

    The kernel starts a line with the prefix of the log rule, so only a rule
    holding text that starts with the label and a space can write it. All such
    rules are kept, an nft rule with its chain. Other rules decide which packets
    arrive, not what a line says. A label claimed for rejected or local input
    also relies on what follows its rule in the iptables listings. nft shows an
    iptables LOG target without its prefix, so both listings must agree on their
    number in every chain. Anything that cannot be read this way raises a fixed
    code instead of returning less.
    """
    def writes(rule, labels=log_labels):
        text = json.dumps(rule)
        return any('"' + label + ' ' in text for label in labels)

    rows, hidden, shown = [], Counter(), Counter()
    try:
        items = [pair for wrapper in views['nft'] for pair in wrapper.items()]
        chains = {(item['family'], item['table'], item['name']): item for kind, item in items if kind == 'chain'}
        for rule in (item for kind, item in items if kind == 'rule'):
            where = rule['family'], rule['table'], rule['chain']
            hidden[where] += sum(expr['xt']['name'].upper() == 'LOG' for expr in rule['expr'] if 'xt' in expr)
            if writes(rule):
                if _names_an_object(rule['expr']) or writes(rule, claimed_labels):
                    raise NetworkGuardError('log_rule_unsupported')
                rows.append(['nft', chains[where], rule])
        for view, family in (('iptables-nft', 'ip'), ('ip6tables-nft', 'ip6'),
                             ('iptables-legacy', None), ('ip6tables-legacy', None)):
            for table, rules in _save_tables(views[view]).items():
                shown.update((family, table, rule[1]) for rule in rules if family and 'LOG' in _targets(rule))
                rows += [[view, table, rule] for rule in rules if writes(rule)]
                claimed = [label for label in claimed_labels if writes(rules, (label,))]
                if claimed:
                    if table != 'filter':
                        raise NetworkGuardError('log_rule_unsupported')
                    if family:
                        rules = _both_forms(rules, [item for _, item in items if (item['family'], item.get('table')) == (family, table)])
                    way = _way_to_log(rules, lambda rule: writes(rule, claimed))
                    if not all(writes(way, (label,)) for label in claimed):
                        raise NetworkGuardError('log_rule_missing')
                    if any(type(rule[-1]) is list and _names_an_object(rule[-1]) for rule in way):
                        raise NetworkGuardError('log_rule_unsupported')
                    rows.append([view, way])
        if +hidden != +shown:
            raise NetworkGuardError('log_rule_unreadable')
    except (KeyError, TypeError, AttributeError, IndexError):
        # No ValueError here: the time limit of the exporter is one, and it must not end as a changed rule.
        raise NetworkGuardError('log_rule_unreadable') from None
    if not log_labels or not all(writes(rows, (label,)) for label in log_labels):
        raise NetworkGuardError('log_rule_missing')
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))
