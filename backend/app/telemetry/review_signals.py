"""Opt-in, bounded read-only candidates alongside the immutable primary rules.

No incident merges, model jobs, notification enqueue or execution path. A
candidate is a queue item for a person, not a verdict on any user or address.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from hashlib import sha256
import ipaddress
import json
import math
from statistics import median

from ..reduction.score import assess_summary
from .host_behavior import unconfirmed_privilege_change
from .network_detection import _eligible, _clock_warnings
from .network_parse import validate_event
from .web_detection import unique_events

RULES = frozenset({"ssh_persistence", "ssh_realm", "http_denial_series",
                   "network_convergence", "network_port_diversity", "linux_privileged_group"})
VERSION = "review-signals-v1"
MAX_ROWS = 200_000
MAX_MATCHES = 2048


@dataclass(frozen=True)
class ReviewPolicy:
    enabled: frozenset[str] = frozenset()
    # Each realm is separately declared. Do not infer one from an IP or name.
    realms: tuple[tuple[str, ...], ...] = ()
    service_accounts: frozenset[str] = frozenset()

    def __post_init__(self):
        if (type(self.enabled) is not frozenset or not self.enabled <= RULES
                or type(self.realms) is not tuple or len(self.realms) > 64
                or any(type(group) is not tuple or not 1 <= len(group) <= 64 for group in self.realms)
                or type(self.service_accounts) is not frozenset):
            raise ValueError("invalid_review_policy")
        sources = [key for group in self.realms for key in group]
        if (not all(type(k) is str and 1 <= len(k) <= 128 for k in (*sources, *self.service_accounts))
                or len(sources) != len(set(sources))):
            raise ValueError("ambiguous_review_policy")


@dataclass(frozen=True)
class Signal:
    channel: str
    rule_id: str
    points: int
    reason: str
    references: tuple[tuple[str, str], ...]
    first_ts: float
    last_ts: float
    version: str = VERSION

    @property
    def evidence_version(self):
        data = [self.version, self.rule_id, self.channel, self.references, self.first_ts, self.last_ts]
        return sha256(json.dumps(data, separators=(",", ":")).encode()).hexdigest()


def _bounded(rows):
    for i, row in enumerate(rows):
        if i >= MAX_ROWS:
            raise ValueError("review_context_limit")
        yield row


def _record(output, channel, rule, points, reason, references, times):
    if len(output) >= MAX_MATCHES:
        raise ValueError("review_candidate_limit")
    output.append(Signal(channel, rule, points, reason, tuple(sorted(set(references))), min(times), max(times)))


def _ssh_unique(rows):
    seen = {}
    for row in _bounded(rows):
        source, event, ts = row.get("source_id"), row.get("event_id"), row.get("event_ts")
        if (type(ts) not in (int, float) or not 0 <= ts < 253402300800 or not math.isfinite(ts)
                or not all(type(k) is str and 1 <= len(k) <= 512 for k in (source, event))):
            raise ValueError("invalid_review_input")
        kind = row.get("event_type")
        if kind not in ("auth_failure", "auth_success", "invalid_user"):
            continue
        account, address = row.get("ssh_user"), row.get("src_ip")
        if (type(account) is not str or not account.strip() or len(account) > 256
                or type(address) is not str or "%" in address):
            continue
        try:
            peer = str(ipaddress.ip_address(address))
        except ValueError:
            continue
        value = (ts, source, event, account, peer, kind)
        if seen.setdefault((source, event), value) != value:
            raise ValueError("conflicting_review_identity")
    return sorted(seen.values())


def _time_windows(data, span, stride):
    """Half-open schedule on event time. Gaps jump directly to the next row."""
    window = deque()
    next_tick = None
    for item in data:
        now = item[0]
        if next_tick is not None and now > next_tick:
            yield list(window)
            next_tick = None
        if next_tick is None:
            next_tick = math.ceil(now / stride) * stride
            while window and window[0][0] < next_tick - span:
                window.popleft()
        window.append(item)
    if window:
        yield list(window)


def _unions(windows, *, limited=False):
    """Coalesce only adjacent qualifying windows that share actual references."""
    active, start = {}, 0
    for window in windows:
        pairs = {(e[1], e[2]): e for e in window}
        separate = active and active.keys().isdisjoint(pairs)
        if active and limited:
            shared = len(active.keys() & pairs.keys())
            separate = shared * 3 < len(active.keys() | pairs.keys()) or window[-1][0] - start > 6*3600
        if separate:
            yield list(active.values())
            active = {}
        if not active:
            start = window[0][0]
        active.update(pairs)
    if active:
        yield list(active.values())


def _realm_support(window):
    counts = Counter(e[4] for e in window)
    sparse = [e for e in window if counts[e[4]] <= 3]
    account_peers = defaultdict(set)
    for _, _, _, account, address, _ in sparse:
        account_peers[account].add(address)
    # Concentration on a single ubiquitous account is a different hypothesis.
    shared = [e for e in sparse if 2 <= len(account_peers[e[3]]) <= 6]
    if (len(shared) >= 10 and len({e[3] for e in shared}) >= 3 and len({e[4] for e in shared}) >= 8
            and len({e[1] for e in shared}) >= 2):
        return shared
    return []


def _ssh(rows, policy, output):
    domains = {source: i for i, group in enumerate(policy.realms) for source in group}
    grouped, realms, successful, invalid = defaultdict(list), defaultdict(list), {}, {}
    for item in _ssh_unique(rows):
        ts, source, _, account, peer, kind = item
        if account == "root" or account in policy.service_accounts:
            continue
        key = source, peer, account
        if kind == "invalid_user":
            invalid[key] = ts
            continue
        if ts - invalid.get(key, -100000) <= 90:
            continue
        if kind == "auth_success":
            successful[key] = ts
            continue
        if "ssh_persistence" in policy.enabled:
            grouped[key].append(item)
        if ("ssh_realm" in policy.enabled and source in domains
                and not 0 < ts - successful.get(key, -100000) <= 86400):
            realms[domains[source]].append(item)
    for key in sorted(grouped):
        events = grouped[key]
        if len(events) < 10:
            continue
        windows = (w for w in _time_windows(events, 12*3600, 1800) if len(w) >= 10
                   and w[-1][0] - w[0][0] >= 4*3600 and len({int(e[0] // 1800) for e in w}) >= 7
                   and median(b[0]-a[0] for a, b in zip(w, w[1:])) >= 180)
        for batch in _unions(windows):
            _ssh_signal(output, batch, "ssh_persistence",
                        "同一来源、地址与账号持续出现认证拒绝，跨多个半小时段。请核对定时任务与正常重试。")
    if "ssh_realm" in policy.enabled:
        for group in sorted(realms):
            windows = (_realm_support(w) for w in _time_windows(realms[group], 4*3600, 1800))
            for batch in _unions((w for w in windows if w), limited=True):
                _ssh_signal(output, batch, "ssh_realm",
                            "明确映射的认证域内，多节点记录了多个地址对重叠账号的拒绝。地址不代表独立行为人。")


def _ssh_signal(output, rows, name, reason):
    times = [r[0] for r in rows]
    assessed = assess_summary(failure_count=len(rows), success_count=0,
                              existing_accounts=len({r[3] for r in rows}), host_count=len({r[1] for r in rows}),
                              span=max(times) - min(times))
    if assessed.surfaced:
        _record(output, "ssh", name, assessed.score, reason, [(r[1], r[2]) for r in rows], times)


def _http(rows, output):
    grouped = defaultdict(list)
    for event in unique_events(_bounded(rows)):
        grouped[(event.source_id, event.service_id, event.client_ip, event.decoded_path)].append(
            (event.event_ts, *event.key, event.status))
    for key in sorted(grouped):
        candidates = []
        for window in _time_windows(grouped[key], 900, 60):
            denied = [item for item in window if item[3] in (401, 403, 429)]
            if (len(denied) >= 12 and len(denied)*100 >= 85*len(window)
                    and denied[-1][0] - denied[0][0] >= 120):
                candidates.append(denied)
        for batch in _unions(candidates):
            _record(output, "http", "http_denial_series", 30,
                    "同一服务与连接对端对同一路径持续出现拒绝或限速。代理、组件重试和正常用户也可能产生此模式。",
                    [(r[1], r[2]) for r in batch], [r[0] for r in batch])


def _network(rows, output, policy):
    unique = {}
    for row in _bounded(rows):
        validate_event(row)
        if unique.setdefault(row.key, row).content_hash != row.content_hash:
            raise ValueError("conflicting_review_identity")
    ordered = sorted(unique.values(), key=lambda e: (e.source_id, e.boot_id, e.journal_monotonic_us, e.event_id))
    uncertain = _clock_warnings(ordered)
    groups, incomplete = defaultdict(list), defaultdict(list)
    for e in ordered:
        if (e.source_id, e.boot_id) in uncertain:
            continue
        # Missing flag layout does not establish a SYN. Port observations are
        # usable only as a separate, lower-confidence, manual-review signal.
        flags_missing = (e.transport == "kernel" and e.direction == e.observation_point == "local_input"
                         and e.rejection_related and e.protocol == "TCP" and e.tcp_flags is None
                         and e.src_port is not None and e.dst_port is not None
                         and not {"truncated_transport_header", "fragmented_packet"}.intersection(e.coverage))
        if flags_missing and "network_port_diversity" in policy.enabled:
            incomplete[e.source_id, e.boot_id, e.source_profile_revision, e.src_ip, e.dst_ip].append(
                (e.journal_monotonic_us / 1e6, *e.key, e.dst_port, e.journal_realtime_us / 1e6))
        if "network_convergence" in policy.enabled and (_eligible(e) or flags_missing):
            groups[e.source_id, e.boot_id, e.source_profile_revision, e.dst_ip, e.dst_port].append(
                (e.journal_monotonic_us / 1e6, *e.key, e.src_ip, e.journal_realtime_us / 1e6))
    for key in sorted(incomplete):
        windows = (w for w in _time_windows(incomplete[key], 300, 30) if len({r[3] for r in w}) >= 12)
        for batch in _unions(windows):
            _record(output, "network", "network_port_diversity", 25,
                    "拒绝相关记录涉及多个本机目标端口。TCP 标志不可核实，无法认定连接类型或最终结果。",
                    [(r[1], r[2]) for r in batch], [r[4] for r in batch])
    for key in sorted(groups):
        candidates = (w for w in _time_windows(groups[key], 300, 30)
                      if len(w) >= 12 and len({r[3] for r in w}) >= 10)
        for batch in _unions(candidates):
            _record(output, "network", "network_convergence", 30,
                    "同一启动周期和配置中，多个表面来源指向同一服务的本机入站拒绝相关记录集中出现。终态未知。",
                    [(r[1], r[2]) for r in batch], [r[4] for r in batch])


def _linux(rows, output, approvals):
    if not isinstance(approvals, (tuple, list)) or len(approvals) > 1000:
        raise ValueError("invalid_approval_context")
    seen = {}
    for event in _bounded(rows):
        if event.key in seen:
            if seen[event.key] != event:
                raise ValueError("conflicting_review_identity")
            continue
        seen[event.key] = event
        if unconfirmed_privilege_change(event, approvals):
            _record(output, "linux", "linux_privileged_group", 40,
                    "已记录特权组新增成员，独立登记中未找到与行为人、目标、组、变更号和有效期均一致的审批。",
                    [event.key], [event.event_ts])


def detect(channel, rows, *, policy=ReviewPolicy(), approvals=()):
    """Consume already normalized records from one trusted, bounded context."""
    if type(policy) is not ReviewPolicy or channel not in ("ssh", "http", "network", "linux"):
        raise ValueError("invalid_review_request")
    if not any(rule.startswith(channel + "_") for rule in policy.enabled):
        return ()
    output = []
    if channel == "ssh":
        _ssh(rows, policy, output)
    elif channel == "http":
        _http(rows, output)
    elif channel == "network":
        _network(rows, output, policy)
    else:
        _linux(rows, output, approvals)
    return tuple(sorted(output, key=lambda r: (r.first_ts, r.rule_id, r.references)))
