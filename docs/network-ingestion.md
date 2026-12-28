# Network collection and durable ingestion

The second increment of [#120](https://github.com/Alan-Huangzy233/secagent-riskops/issues/120)
is merged. It adds a dedicated UFW journal exporter, retrying collector,
authenticated protocol, separate SQLite store and operator read APIs. `network_ingest` defaults to `null`: no network
store or collector is activated by the existing configuration. This is a
collection foundation. [Continuous analysis, versioned evidence, console views
and notifications](network-analysis.md) are implemented in the next increment
for review; live source enrollment remains pending. The
[offline rule](network-detection.md) remains separately callable.

Implementation, merge, deployment and passive source acceptance are separate
gates. This change does not enable a production detector, change firewall policy
or logging limits, send probes, or call a model.

## Exercise the synthetic path

With development dependencies installed, from the repository root:

```sh
PYTHONPATH=backend python scripts/simulate_network_ingest.py \
  --out runtime-data/network-ingest-simulation/report.json
```

`--out` is optional. The exercise uses 23 authored journal records and disposable
state to drive exporter page logic, the actual collector, in-process API and
store. It retains 22 unique normalized events and one redacted rejection in two
durable batches. It loses the first ACK after commit, verifies identical retry
and restart receipts, and reads the retained events through four bounded pages.
The standalone offline rule then finds two 10-event TCP groups and excludes the
two UDP observations. This delivery exercise does not assert continuous case
or notification results; use the [analysis exercise](network-analysis.md) for
that path.

The exercise reads no host journal, contacts no source host and changes no
production data. Its report is synthetic; it is not a live SSH/TLS,
detection-accuracy, throughput or recovery acceptance result. The separate
`scripts/simulate_network_detection.py` exercises the bounded offline rule.

The focused regression suites can also be run directly:

```sh
python -m pytest backend/tests/test_network_protocol.py \
  backend/tests/test_network_store.py backend/tests/test_network_api.py \
  backend/tests/test_network_export.py backend/tests/test_network_collector.py
```

## Trust and enrollment boundary

A source token authenticates one explicitly configured network source and its
enrolled profile revisions. Tokens must be independent of SSH/auth and HTTP
ingestion tokens. The API checks the supplied source, profile, typed event
fields, hashes and coverage interpretation; arbitrary client JSON cannot
establish that a packet came from the kernel. The dedicated exporter must run
on the trusted log host and obtain journal metadata itself.

The exporter accepts only `source_id` and an opaque cursor on standard input.
Its fixed, root-owned `/etc/secagent-riskops/network-export.json` contains
`version`, `profile` and `profile_valid_from_us`. It rejects caller commands,
extra filters, paths and relay destinations. It reads only enrolled labels from
`_TRANSPORT=kernel` through `journalctl --all`; otherwise JSON fields larger
than 4,096 bytes can become `null`, while non-UTF8 fields are byte arrays.
See the [journalctl output contract](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html).
Raw `MESSAGE`,
MAC values and packet payload are never sent or spooled. A malformed packet
with usable journal identity becomes a redacted rejection; unusable identity
aborts the page without advancing a cursor.

New real sources must explicitly select a [reviewed Netfilter guard](network-source-guard.md):
static `netfilter-full-v1`, `netfilter-terminal-v2` with its narrow explicit
dynamic terminal-set policy, or `netfilter-log-rules-v4`, which compares only
the log rules. Each binds a reviewed validity time and reads the nftables and
default/nft/legacy iptables views before and after a page.
The legacy `iptables-v1` mode
retains its old revision contract but covers only `iptables-save` and
`ip6tables-save`; it does not justify mixed/native source enrollment. Full-guard
native prefixes are retained as unknown-direction, non-rejection observations.

Before real enrollment, the operator must still verify that no unrelated
producer reuses an enrolled label, trace every intended hook/interface, and
establish the profile's valid-from time. A matching complete fingerprint is an
equality check, not automatic attestation of provenance or historical rules.
See the [source guard](network-source-guard.md) and
[enrollment procedure](network-enrollment.md) for drift and compatibility limits.

Do not infer local input from `BLOCK` or an empty `OUT` field alone. If the
operator cannot establish unambiguous provenance, leave local-input profile
assertions empty. A pre/post page snapshot detects changes within the supported
iptables view; drift produces an empty `profile_drift` report and leaves the
cursor unchanged. Records older than `profile_valid_from_us` are rejected with
`profile_context_unavailable`, rather than interpreted under a later profile.
Historical correctness still depends on the operator's profile and time claims.

## Configuration and script prerequisites

The optional live API `network_ingest` object contains:

| Setting | Contract |
| --- | --- |
| `database_path` | Absolute persistent path, separate from SSH and HTTP databases. Foreign tables or an unsupported schema version are refused. |
| `sources` | One to 16 sources, each with `id`, `hostname`, a private token's `token_sha256`, and one to 16 `profiles`. |
| `retention_days` | Default 14; normalized event retention uses server receipt time. |
| `max_receipts` | Default 100,000. Accepts integers from 1 to 10,000,000 inclusive. Caps both durable identities and retained events across all sources. |
| `max_batches` | Default 10,000. Accepts integers from 1 to 1,000,000 inclusive across all sources. |
| `max_storage_bytes` | Default 256 MiB for database/WAL/SHM accounting, with a conservative internal page limit and reserve. |

Keep older enrolled profile revisions while their pending batches may replay.
The collector binds its state to source, profile revision, API endpoint, SSH
alias and the dedicated SSH configuration's path and contents. Changing that
mapping does not silently migrate a checkpoint or retarget pending evidence.
Profile/mapping migration requires a separately reviewed handoff; deleting
state or receipts is not a recovery procedure. Rotating only the ingestion
token preserves the mapping and permits retry.

The private collector configuration uses `version`, `endpoint`, `state_dir`,
`profile`, `ssh_config`, `ssh_host` and `token`, with optional limits listed
below. Use a mode-0600 configuration, a mode-0700 state directory, and trusted
ancestor directories. SSH configuration must be self-contained: executable
conditions/commands and includes are rejected. The fixed SSH command requires
host-key verification and disables interactive authentication, forwarding,
agent forwarding and connection sharing. HTTPS is required for remote API
endpoints; plain HTTP is restricted to loopback. Redirects are not followed.

After a separately reviewed installation/configuration, a single collector run
from the repository checkout is:

```sh
PYTHONPATH=backend python scripts/network_collector.py --once \
  --config /etc/secagent-riskops/network-collector.json
```

For an installed invocation, its Python environment must import `app`, and the
scripts must retain their sibling helpers: the exporter imports
`journal_export.py`; the collector imports `network_export.py` and
`telemetry_collector.py`. The exporter needs Linux/systemd journal access,
`libsystemd`, `/usr/bin/journalctl`, `/usr/sbin/iptables-save` and
`/usr/sbin/ip6tables-save`; the collector needs `/usr/bin/ssh` and Linux locking.
Run the exporter only through its dedicated, reviewed SSH forced command with
no caller-supplied command or forwarding. No exporter account, credential,
systemd schedule or source installation is provisioned by this change.

## Delivery and cursor contract

A version-1 batch binds source/profile, batch ID, `collected_at_us`, before/after
cursors, ordered entries, report codes and `caught_up`. Each entry is a typed
normalized event or a rejection containing only identity, content hash, journal
metadata and a fixed code. Source journal timestamps are preserved separately
from collection and server `received_at_us` timestamps. New collection times
more than five minutes ahead of the server are refused.

The collector fsyncs the complete pending batch before POST. The server uses a
FULL-synchronous SQLite transaction to commit event identities, retained events,
an immutable batch ACK and the source checkpoint together. An ACK binds the
payload hash and every ordered result, including accepted/rejected/duplicate
status. A repeated batch ID with identical content returns the original ACK as
long as it is stored, including its original receipt time, before new-write
capacity or cursor checks.
A reused batch/event identity with conflicting content or interpretation aborts
the entire transaction. A new batch must start at the committed source cursor;
an empty batch cannot invent a new cursor.

Only after validating the complete ACK does the collector atomically fsync its
new state, then remove and fsync the pending file. If it crashes between those
steps, the original pending batch can still replay after restart. Lost ACKs,
rejected credentials and API failures retain pending evidence. A separate
nonblocking lock prevents concurrent runs, and lock/state/spool files reject
unsafe types, permissions and symlinks.

Exact cursor availability is checked before reading and again before releasing
a resumed page. A vacuum race discards that page and reports
`journal_cursor_unavailable`; it cannot silently seek to a nearby record. When
a cursor is already missing, recovery reads a bounded recent window and records
the missing-cursor condition. With no cursor, collection starts from at most the
last ten minutes and no earlier than profile validity. Neither path claims to
recover all older history. A reboot alone is not classified as a history gap.

## Bounds, retention and capacity

| Resource | Implemented bound |
| --- | --- |
| Batch | At most 200 entries and 1 MiB of JSON; the exporter leaves encoding headroom. |
| Export | 10-second CLI wall deadline; each `iptables-save` / `ip6tables-save` subprocess has at most two seconds and 4 MiB. A fingerprint reads both families. |
| Journal input | 64 KiB per JSON line and 4 MiB per exported page's raw input. |
| Collector | At most five pages or 20 seconds per run; SSH and HTTP calls each have at most ten seconds within the remaining run budget. These limits may be lowered. |
| Spool | At most 16 MiB of file content; checks at most 256 existing artifacts per scan. Includes old state and orphan atomic-write temporaries, with room reserved for the next state commit before POST. |
| Operator pages | At most 200 rows, ordered by sequence with a source-scoped snapshot bound. |
| Normalized events | Default 14 days by server receipt time; at most 1,000 expired events removed per new committed batch. Event count is also capped by `max_receipts`. |
| Durable receipts | Default 100,000 event identities and 10,000 batches; removed in small steps one day after their events. |
| SQLite files | Configurable from 1 MiB to 8 GiB, default 256 MiB total accounting; strict `max_page_count` reserves substantial headroom for WAL/SHM. The database cannot consume the entire configured total by itself. |

Subprocess output is bounded while reading, and cleanup terminates the process
group even if the direct child has exited. The collector also applies a wall
deadline around its run. Resource limits are engineering bounds, not measured
production capacity.

An expired record that is replayed is not stored again, because its receipt
stays at least one day longer. A clock that is wrong by more than a day can break
this rule, for after a lost journal position a server reads back ten minutes by
its own clock. If that clock is more than `retention_days` + 1 days behind, or if
the hub clock was that far ahead shortly before, old records are counted and
analyzed a second time. If the batch also waits `retention_days` + 1 days for its
delivery, an error of more than one day is enough.

Once a minute the analysis worker removes a few batch answers, each together with
the receipts it created. An answer goes only when all of this is true:

- it is not one of the two newest answers of its server;
- it was received more than 24 hours before the oldest stored event, more than
  `retention_days` + 1 days ago, and more than 24 hours before its server's
  second newest answer, however long that server stays silent;
- continuous analysis has read it and the receipts it created;
- it created no receipt that the newest answer of its server names, however old:
  the nightly recovery check looks up each of them;
- it does not hold the highest receipt row ID.

Answers that a wrong hub clock dated too late do not hold up the others. They are
passed over until that date, and after it as long as the server's own clock says
that they are old. A settled analysis window leaves when its last change is more
than 24 hours older than the event retention, the oldest stored event and the
oldest analysis context, and when no context of its own is left. One step is one
transaction with at most 30 answers and about 200 receipts per server and 200
windows. Servers, lifetime totals, cases, evidence, notices and the gap index are
never removed. The number of removed receipts is kept in `network_meta` under
`trim.v1`, so that stored plus removed receipts always equal the lifetime totals.
Rejected raw lines are never stored.

A stored batch that arrives again gets exactly its first answer. The same batch
ID with other content is refused with `network_batch_conflict`, a known record
with other content with `network_event_conflict`. An identical batch whose
answer is gone is refused with `network_cursor_conflict`; no collector sends
one, because it keeps only one pending batch. An old empty batch that starts and
ends at the stored cursor is accepted as a new one.

A 14-day event setting does not promise that the row limits last 14 days: they
must hold the receipts and answers of `retention_days` + 1 days.

The network console reads the existing `GET /api/network/status` response.
Expand **防火墙日志容量** to see usage and remaining headroom for retained events,
deduplication receipts, batch receipts, database pages and the combined
SQLite files. Each quota is independent. The page ceiling reserves space
for WAL and SHM, so it can stop growth even with file bytes still available.
These values describe configured limits. Check filesystem space separately.
Database pages exclude free pages: the file never shrinks, but new records fill
its free pages first.

At 70% usage the summary names the affected resources and their remaining
capacity, matching the threshold at which the worker's
[warning](console-notifications.md) starts. It also distinguishes exhausted limits
and missing metrics. A failed status refresh clears the
capacity panel. For incomplete coverage, check the latest source reports and
the historical coverage detail even after collection resumes.

Both row caps require JSON integers. Booleans, strings and fractional values
are rejected. Raising these ceilings leaves the file budget and retention
unchanged. If an explicit value exceeds the old application limit, verify that
the rollback release accepts it before switching releases.

Counts, limits, file/page usage and exhausted capacities are exposed in status.
Quota failures roll back the batch and checkpoint; stored batch ACKs remain
replayable. WAL truncation occurs before a new write. An
external reader holding an old snapshot can prevent truncation and stop new
writes with `network_storage_busy`, while durable replay remains available.
Do not delete pending files or receipts to bypass a capacity or integrity error.

Increasing `max_storage_bytes` raises the storage ceiling without preallocating
the full budget or deleting retained evidence. It does not change row quotas,
retention, or per-run collection limits. Check filesystem headroom before
raising it. A lower budget must still accommodate the existing database under
the reserved-page calculation; after growth, rolling back the application may
require retaining the larger budget and a version that accepts it.

## Inspection and visible uncertainty

Operator authentication protects `GET /api/network/events`,
`GET /api/network/batches`, `GET /api/network/sources` and
`GET /api/network/status`. Event/batch pages accept `source_id`, `after`,
`limit` and `snapshot`; they return `next_after` and `has_more`. An event page
contains retained normalized records; a batch page contains immutable ACKs.
The source Bearer token permits ingestion only. With ingestion omitted, status
reports `enabled: false`; configured status now reports `analysis_enabled: true`
and includes separate `analysis` progress/coverage. This flag indicates the
worker is configured, not that it is caught up or accepted for production.

| Signal | Meaning |
| --- | --- |
| `coverage_start` | First collection begins within the bounded initial window; older history is outside coverage. |
| `journal_cursor_unavailable` | Exact resumption is unavailable or raced journal cleanup; earlier observations may be missing. |
| `profile_drift` | The registered rules differ: the complete snapshot, or under `netfilter-log-rules-v4` the log rules and what follows a claimed one. No page evidence or cursor advancement is released. |
| `profile_boundary` | The profile's validity limits interpretation/history. |
| `catching_up` | The bounded page reached a limit; more history may remain. |
| `invalid_record`, `profile_context_unavailable` | Record rejection reasons retained without raw content. |
| `event_history_expired` / `expired_events` | Previously accepted normalized evidence has expired; the marker persists after cleanup and replay. |
| `event_retention_incomplete` | Expired normalized rows remain because cleanup is bounded or no new batch has run. |

Source status distinguishes `never_seen`, `stale`, `delayed`, `degraded` and
`current`. These describe recent delivery and the latest report; the stored
batch history (`retention_days` + 1 days) is still needed to inspect earlier
gaps. `caught_up` is bounded
collection progress, not a claim that the firewall logged every packet or that
continuous analysis has completed. Source rate limits, unknown retention and
apparent-address attribution remain limitations of the evidence.

While a source delivers nothing, only its collector on the console's host knows
why. Each failed run is reported to `POST /api/network/failures` with the source
token, and `last_failure` in the source status shows it: `code` is what ended the
run, `detail` what the exporter or ssh gave as the reason, `last` the time of the
latest failure and `since` the first of the reports that name this reason without a
break (a restart of the console starts anew). Only words from the closed lists in
`network_failures.py` are passed on; everything else that a source or ssh says is
dropped. The report is kept in memory, repeated by the next failing run and ended by
the next accepted batch, so an entry that no longer gets newer means that the
collector itself does not run, or cannot use its own configuration or state
directory. Runs that cannot reach the console are not reported either, and an older
console ignores the request. The network page leaves out a single failed run of a
source that delivers otherwise.

For a source that has delivered, `last_event_at_us` is the newest journal time
among its retained events, or null without one. Rejections do not count, nor do
events dated more than five minutes after their own delivery. The
console shows it as 最近一条日志 (latest log). An old value next to a recent
`received_at_us` means that collection still runs while nothing new was logged
or delivered; the latest reports tell these apart. After 6 hours there is a
[notice](console-notifications.md). As long as that lasts, `quiet_since` holds its
beginning, and the page says so and counts the source as one that needs a look.

## Next gates

The [continuous analysis and console](network-analysis.md) increment is merged.
[Enrollment preparation](network-enrollment.md) and [paired recovery](network-recovery.md)
are implemented for review; live source acceptance remains separate. Data-quality failures remain separate from attack
candidates. Before any real enrollment, complete the supported-source/profile review,
passive source comparison, resource measurements and paired store/spool/cursor
backup and restore acceptance. Do not extend the existing SSH/HTTP recovery
claim to this new namespace. Keep #120 open; Linux host behavior #121 follows
acceptance of the bounded network increment. HTTP #119 still awaits a real
business service. Existing SSH, HTTP and the bounded manual AI pilot remain
independent.
