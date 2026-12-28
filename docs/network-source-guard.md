# Reviewed firewall sources and native observation prefixes

Real source enrollment explicitly selects `netfilter-full-v1`, the bounded
`netfilter-terminal-v2` guard or the narrower `netfilter-log-rules-v4` check
described below. Each compares against an operator-reviewed snapshot; selecting
a guard does not establish provenance, rule meaning or historical correctness on
its own.
Keep hostnames, credentials, rulesets and enrollment timestamps in private
configuration and acceptance evidence.

## Guarded profile and compatibility

The `SourceProfile` carries these guard fields:

| Field | Contract |
| --- | --- |
| `guard_version` | Legacy default `iptables-v1`, static `netfilter-full-v1`, explicit `netfilter-terminal-v2`, or `netfilter-log-rules-v4` for the [log rules](#log-rule-check) only. |
| `profile_valid_from_us` | Required integer UTC microseconds for every Netfilter guard. Must equal the exporter configuration's outer field of the same name. Legacy profiles must leave this field null/omitted. |
| `dynamic_terminal_sets` | Nonempty exact `family/table/set` allowlist for `netfilter-terminal-v2`; empty for `netfilter-log-rules-v4` and older guards. |

All applicable fields enter the profile's revision. Changing the reviewed snapshot
or validity time creates a new profile revision. The existing API enrollment,
collector mapping and durable receipts continue to bind that revision. Do not
silently update a profile, erase pending batches or reset a checkpoint to make
drift disappear. Review the changed source and perform an explicit profile
handoff while preserving pending evidence and older enrolled revisions.

Legacy profiles retain their **exact original revision calculation** and
`ufw-kernel-v1` event version. Omitting the new fields still decodes old profiles;
legacy collector identity and persisted receipts are unchanged. The default empty
dynamic-set field is also excluded from `netfilter-full-v1` and
`netfilter-log-rules-v4` revisions.
That legacy mode only
guards `iptables-save` and `ip6tables-save`: it cannot justify enrolling a mixed
or native nftables source. Full profiles produce `netfilter-kernel-v2` events,
which use the same typed event schema. Terminal-set and log-rule profiles use
`netfilter-kernel-v3` and require `dynamic_terminal_filtering` in their coverage.
Older deployed binaries do not understand
these new profiles/events; reverting code after enrollment must account for
that compatibility boundary while retaining the current evidence and state.

The exporter rejects events before the reviewed validity time, as before, and
the API separately refuses accepted full-profile events older than that time.
Initial collection covers at most ten minutes and never precedes validity.
The guard cannot detect a change that occurs and is reverted between snapshots,
or prove which rules applied to historical records. Stop collection before
planned rule changes, review the new context and use a new validity boundary.

## Fixed complete Netfilter views

Every Netfilter guard runs these fixed commands before reading the journal and
again before releasing the page:

```text
/usr/sbin/nft --json --handle --numeric list ruleset
/usr/sbin/iptables-save
/usr/sbin/ip6tables-save
/usr/sbin/iptables-nft-save
/usr/sbin/ip6tables-nft-save
/usr/sbin/iptables-legacy-save
/usr/sbin/ip6tables-legacy-save
```

Callers cannot choose paths, families, tables, filters or fallback modes. All
seven commands must be present and succeed. There is no implicit downgrade when
a tool is missing, permission is insufficient or a snapshot is malformed.
Each command has at most two seconds and 4 MiB output; the existing ten-second
export wall deadline covers both snapshots, cursor checks, input and journal
reading together. A full source may therefore time out even if each individual
command could succeed within its own limit. Measure the complete exporter on
the enrolled host before scheduling it.

The nft reader accepts JSON schema version 1, rejects duplicate JSON keys and
unknown top-level object kinds, and caps structure depth at 32 and nodes at
100,000. It preserves the order of rules and expressions, set/map elements,
timeouts, limit/quota configuration, comments and unrecognized nested expression
content. It removes only the top-level version/release metadata, known object
handles, anonymous rule counters consisting exactly of `packets`/`bytes`, and
the packet/byte values of named counter objects. A field called `counter` or
`handle` in arbitrary nested data is not globally erased. Default/nft/legacy
iptables views preserve rule tokens and remove generated comments and chain
packet/byte counters; the full mode also checks the save-format structure.

Under `netfilter-full-v1`, set membership changes, fail2ban changes, quota usage
or dynamic expiry fields cause conservative drift. That mode retains its exact
static-snapshot contract. Frequently changing address sets or unrelated rules
require one of the separate reviewed policies below; no guard replaces its
registered digest by itself.

A changed digest reports `profile_drift`, discards the whole page and preserves
the input cursor. Missing tools report `firewall_guard_tool_unavailable`;
failed command execution reports `firewall_guard_snapshot_failed`; invalid nft
or iptables structure reports `invalid_nft_rules_snapshot` or
`invalid_rules_snapshot`. Deadline/output failures retain their existing fixed
codes. An exception in either snapshot releases no batch and cannot advance a
collector cursor. Error messages never include command output or actual rules.

This is a Netfilter ruleset guard, not comprehensive host attestation. The
operator must still establish that enrolled kernel prefixes have no unrelated
producer, identify all hooks/interfaces that use them, and review other packet
processing or logging mechanisms. A bracketed `BLOCK` label and an empty `OUT`
field are insufficient evidence of local input or a final firewall verdict.

## Native prefixes remain observations

A full profile may enroll a literal native prefix matching
`[A-Za-z][A-Za-z0-9_.-]{0,58}:` (for example `sample-observation:`).
The separating trailing space is supplied by the journal format and is not part
of the configured label. Prefixes containing whitespace, shell/regex syntax,
non-ASCII text or other punctuation are rejected. They are passed through
unchanged; no native message is rewritten to resemble UFW.

Native prefixes cannot appear in `rejection_labels` or `local_input_labels`.
The parser, wire validation and event validation keep those events at
`direction: "unknown"`, `final_outcome: "unknown"` and
`rejection_related: false`. Thus even native TCP SYN records are excluded from
the existing inbound TCP multi-port rule. UDP port hopping remains UDP evidence,
not a scan or a successful connection. Supporting a native prefix adds delivery
and visibility; it does not add a detection rule or NAT attribution.

Full profiles can still enroll reviewed bracketed UFW prefixes with existing
local-input assertions. Review every producer of that prefix, including
forwarding and explicit-deny rules, before making those assertions. Keep log
rate and retention limits explicit. Complete passive comparison, resource and
paired recovery acceptance separately before treating a source as operational.

## Explicit dynamic terminal address sets

`netfilter-terminal-v2` permits membership changes only for exact sets listed in
`dynamic_terminal_sets`. The operator reviews these sets alongside the complete
logging provenance. Every pre/post snapshot validates the set type, definition
and **all** references before normalizing the permitted membership. Only the
supported plain IP address members are eligible. A reference must be a narrow
source-address membership match in a rule ending in DROP or REJECT, with no
logging, jump, NAT or other side effect. Unsupported definitions, elements,
references and expressions fail closed. Maps, verdicts and arbitrary dynamic
firewall state are outside this exception.

The guard still hashes the full rule and hook graph, set definitions, log
producers, other sets and all compatibility views. Changing the allowlist also
changes the profile revision. It never refreshes the expected digest, rewrites
a live profile or discards a pending batch. Existing full-v1 and legacy sources
retain their original behavior. A new guard/profile requires an explicit
enrollment transition; older binaries cannot consume its new event version.

Membership changes can alter which packets reach a logger. Every event under
this policy, and under the log-rule check, therefore carries
`dynamic_terminal_filtering`; the console displays that observation limit as
前置规则或动态封禁可能提前过滤部分流量 (earlier rules or dynamic bans may
already have filtered some traffic). This is neither complete traffic
visibility nor a claim about the final verdict of an unobserved packet. Native
UDP observations remain excluded from the inbound TCP rule.

Timeout-backed and unlisted blocklists remain bound. Their membership, expiry
or rule changes still require review. Include other automatic bans and manual
control operations in source acceptance; this policy does not cover every kind
of dynamic firewall state.

## Log-rule check

`netfilter-log-rules-v4` reads the same seven listings, before and after the
journal, but compares only the rules that give the enrolled labels their
meaning. Rules ahead of the log rule may change without a new review. They
decide which packets are logged, so counts are not comparable across firewall
changes, and a source can fall silent without an error. The console reports that
after 6 hours, see [console notifications](console-notifications.md).

The kernel starts a line with the prefix of the log rule, directly followed by
`IN=`. Only a rule whose prefix starts with a label and a space can therefore
write that label: this is its log rule. A label that is also enrolled in
`rejection_labels` or `local_input_labels` is a claimed label. Compared are:

- every log rule of an enrolled label, in any table, address family and iptables
  variant; a native nftables rule together with the type, hook, priority and
  policy of its chain;
- for claimed labels, in each iptables view that writes one: the policy of
  INPUT, the rules of INPUT from the first one that leads to such a log rule,
  every chain on the way to it, and all other chains these INPUT rules call,
  directly or through others. Each of these rules is compared as iptables shows
  it and, except for iptables-legacy, also as nft shows it: iptables silently
  leaves out some conditions of native rules, such as sets.

A side chain called only from a chain on the way is left out. On UFW that is
where the user rules are. Such a chain can change unnoticed. If a packet can
still enter one after it was logged, do not enroll the label as rejection. The
order inside the compared chains counts, the order of tables does not. The check
only protects against later changes: read the compared rules at enrollment, and
enroll a label as rejection only if they drop every packet that they log under
it.

When the listings do not support this comparison, the check returns a fixed code
instead of a digest. No profile can hold such a code, so the exporter reports
`profile_drift`, releases no record and keeps the cursor. The same holds for the
second reading, which also discards the page.

| Code | Situation |
| --- | --- |
| `log_rule_missing` | A label has no log rule, or INPUT cannot reach a log rule of a claimed label. |
| `log_rule_unsupported` | A native nftables rule, or an iptables rule outside the `filter` table, writes a claimed label. Or a native log rule, or a compared rule of a claimed label, names a set, map, limit or similar object that can change without the rule. |
| `log_rule_unreadable` | The nft and iptables listings show different numbers of LOG targets in a chain, a needed chain is missing, more than 16 chain calls are nested, or a listing has an unexpected structure. Or, in a table that writes a claimed label, only one of the two listings shows a chain call: iptables silently leaves out verdict maps and base chains with other names. |

Missing tools, failed commands, malformed listings and exceeded limits stay the
exporter errors described above. If a log rule was changed by mistake, putting
it back is enough: collection continues and delivers the records logged
meanwhile. A wanted change needs a new review and profile.

Not noticed, on purpose:

- Rules ahead of the log rule that drop, accept, redirect, queue or rewrite
  packets. Fewer or other packets are then logged, but each line is still what
  the kernel logged. If none is logged any more, there is a notice after 6 hours.
  Before that the only sign is an old time at 最近一条日志 (latest log) in the
  console's source list.
- FORWARD and OUTPUT, apart from the log rules there. A forwarded packet can
  carry a claimed label and still be let through; the rejection flag counts only
  together with local input.
- Contents of ipset sets, other network namespaces and packet filters outside
  Netfilter, as under every guard.
- A change that is put back between two checks.

These changes still stop collection:

- Any edit of a log rule, even a comment or an added counter, and a second rule
  with the same label.
- On UFW with a claimed label, hand edits of UFW's own input rules
  (`before.rules`, `after.rules`), `ufw default`, `ufw logging`, `ufw deny log`,
  `ufw reject log`, and rules put directly into INPUT behind `ufw-before-input`.
- A package update that prints a compared rule differently.
- A native nftables rule in a table that iptables uses, if iptables cannot print
  it (for example `meta skuid`, `ct state` or a rule with only a counter) or does
  not show the chain that it calls. Put native rules into a table of their own.
- Native sets with very many entries, although their contents are not compared.
  The limit of 100,000 JSON values is reached at about 20,000 entries with
  time-outs, 25,000 networks or 100,000 plain addresses.

`ufw allow`, `ufw deny`, `ufw limit` and their removal do not stop it, unless a
`ufw deny log` or `ufw reject log` rule existed at enrollment: the user rules
then belong to the compared chains.

## Quiet journals

A fixed filtered journal query may return exit status 1 without stdout or stderr
when there are no matching records. Only that exact empty result is treated as
an empty page. Other nonzero exits, nonempty diagnostics or output are failures;
SSH and firewall commands retain strict success checks. An empty heartbeat can
verify delivery and source health, but does not establish real-event coverage.
