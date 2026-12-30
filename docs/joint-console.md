# Joint-case console and explicit observation updates

[Issue #147](https://github.com/Alan-Huangzy233/secagent-riskops/issues/147) adds a
read-only investigation view over the [joint evidence contract](joint-evidence.md).
The console lists saved observations, with exact-IP, asset, association-state and
UTC window filters. Details keep the selected revision's reasons, timeline and
source references together. A shared IP and a matching time window establish an
association to inspect, not an attacker identity or a compromise verdict.

The repository default is off. Explicit mapping and a separately initialized
derived store are required. Optional [bounded continuous refresh](joint-refresh.md)
is also disabled by default. These routes make no model calls and add no response
actions; manual SSH AI review remains separate.

## Configure and prepare an isolated pilot

`LiveConfig.joint_cases` is optional. When present it contains:

| Field | Meaning |
| --- | --- |
| `database_path` | Absolute path of a separate derived SQLite database, the earlier store. With the automatic update the cases are in [the book](joint-refresh.md#the-book), which copies this store once |
| `scope` | Canonical `CaseScope.to_dict()` JSON, including policy versions and expected network producer |
| `catalog_min_seq` | Fixed inclusive network-catalog sequence floor; default 1 |
| `store_limits` | Optional lower `StoreLimits` values of that store; omitted fields retain defaults |
| `refresh` | Optional bounded update cadence; defaults to disabled; see [joint-refresh.md](joint-refresh.md) |

Explicit mappings name each asset's enrolled SSH sources and network source,
exact destination addresses and accepted profile revisions. The compiler checks
those identities against the existing live configuration. Network profiles must
provide the local-input evidence required by the association contract. Neither
source-name prefixes nor IP similarity infer ownership. Paths must be separate
from SSH, HTTP and network storage; the CLI also rejects filesystem aliases.
Configuration validation does not read evidence or create directories.

Use an isolated copy and synthetic records first. Prepare the scope using
`CaseScope` and the actual accepted profile revision and producer identity; do not
copy another deployment's values. Configuration, scope, limits and the fixed
catalog floor must agree with the existing derived store. Changing them requires
an explicitly prepared new store rather than a silent scope rewrite. The book does
not need that: a changed scope counts for the cases that come in afterwards, and
every other case keeps the scope that it was made with. But the commands by hand and
releases without the book stop at such a change.

From the repository root, using the deployment's Python environment:

```sh
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json check
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json init
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json discover
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json refresh
```

`check` is read-only. `init` explicitly creates a new private v2 file and refuses
to overwrite an existing path. Discovery and refresh each perform one bounded
step; inspect the returned progress and repeat the relevant command as needed.
There is no unbounded “run until caught up” command.

These commands concern only the earlier store, and they share its private writer
lock. The automatic update, `tick`, works on the book; see
[bounded refresh](joint-refresh.md). A new installation with the automatic update
needs only `init`: the first `tick` then begins the book. What `discover` and `refresh`
save after that stays in the earlier store. The console only says how many versions that are.

Discovery pins a maximum network sequence for a finite catalog round. Each call
reads at most 50 catalog candidates with a five-second cooperative budget,
then atomically records eligible anchors and its cursor in the derived store.
The source transaction closes before this write. A new round revisits old heads
from the fixed floor, so retractions and revision changes are not hidden by an
“only new sequence” cursor. Newly appended cases wait for the next round.

Refresh freezes the registered worklist and attempts at most five items within a
ten-second cooperative budget, including unchanged network heads so SSH-only
late evidence can change a case. Failed reads preserve the previous valid
observation. A completed attempt cycle is distinct from all items refreshing
successfully; neither discovery nor refresh establishes complete collection.
These budgets do not provide hard OS I/O deadlines.

## Which network cases belong here

For the book the automatic update asks these questions about every network case from
`catalog_min_seq` on, in this order:

| Question | If not |
| --- | --- |
| Is its server (the network source) in the scope? | left out: `server_not_included` |
| Is its destination address in the list of that server in the scope? | left out: `address_not_listed` |
| Does the scope name its registration (the profile revision)? Then the case is judged with the configured scope, and its number is the same as in the earlier store. | next question |
| Is the registration in the server's own list in `network_ingest`, with `local_input_labels` and `local_input_interfaces`? Then the case gets a scope of its own: the same mapping, but with only this registration. | left out: `registration_not_usable` |

So a new registration of a server counts without a change of the joint scope. A case
keeps its scope for ever: no later registration changes its number or makes one of its
versions unreadable. A network record that cannot be judged is left out as
`damaged_record` and does not stop the others. Every look brings the numbers of what is
left out up to date. Nothing of it is lost: the network database keeps its cases, and they
come in as soon as the rule allows it.

## What the page shows

The **联合案件** workspace reads saved cases only: the book, or the earlier store until
the book holds everything of it. Reloading its table
retrieves saved observations; it does not scan source logs or initiate a refresh.
The page distinguishes absent configuration, unavailable storage, empty results and
ongoing work, and for the earlier store source revalidation required after a restore or
failed discovery. Asset filtering belongs to this
page; the global SSH-source selector does not silently narrow joint observations.

Of the book the upper box says what is missing and how large it is:

- how many cases cannot be read at present, by reason. Earlier versions of them, if there
  are any, can still be opened;
- how many network cases do not belong here, by server and reason (see the table above);
- how many versions the earlier store has got since it was taken over, from a
  [release without the book](joint-refresh.md#backup-maintenance-and-recovery) or from the
  commands by hand. They are not shown here;
- how many cases and versions are saved, how much of the size limit they take, and since
  when the book exists. If this date is later than the first start of the automatic
  update, the book was lost and begun again.

The update summary below it says how many changed cases are still to be read, that all
cases have been checked (or all but the unreadable ones), or why they cannot be checked at
the moment, and when the last complete check was. It is highlighted while a problem lasts or
the book is full, and when the last complete check is older than `stale_after_seconds`. That
is normal while the nightly backups run. A pause of more than twelve
hours is reported by a [notice](console-notifications.md#joint-cases). If the disk is so full
that not even the reason can be saved, the page does not name it and only becomes late. A
damaged or foreign file in the place of the book gives an error, not older content.

For the earlier store the summary shows the latest attempt, complete-round success,
delay and pending/failed items. While the workspace is visible, status-only polls
can announce newer observations without replacing the pinned page. Missing or
unreadable refresh metadata cannot establish freshness and does not hide saved
cases. A failed attempt retains the previous success time instead of resetting it.

The first page pins a generation and normalized filters in an opaque snapshot.
Subsequent pages select each case's last revision at or before that generation,
so a newly published revision cannot move rows between those pages. Rows and
counts use the same predicate. Reload to adopt a newer generation. A token from a
different store, restored identity or set of filters requires an explicit reload.
Typed summaries support the list without decoding every stored evidence payload.

Details always request the selected case revision. Its projection and first-read
metadata remain historical; a separate **current** section shows the latest
refresh status. In the book a case is `pending` while it waits to be read again,
`unavailable` if its last reading has failed, and otherwise `fresh`. The last success of
a `fresh` case is its last reading or the last look, whichever was later, because the look
has found it unchanged. Timeline pagination covers only the records actually saved in
that revision. A cap does not create hidden evidence pages: saved and observed
counts and incomplete coverage remain visible. Network references select a fixed
upstream revision; SSH pivots run an exact-IP search across all current SSH
sources over the last 24 hours. Adjust that search window for older observations.
This search does not select a historical canonical incident or claim a durable
historical SSH revision.

Authenticated GET routes are `/api/joint/status`, `/api/joint/cases`,
`/api/joint/cases/{id}?revision=N` and
`/api/joint/cases/{id}/timeline?revision=N`. Lists default to 20 and cap at 50 rows;
timelines cap at 50. Exact-IP filters reject CIDRs and malformed IPs. Time filters
must use UTC (`Z` or `+00:00`) and apply to overlapping association windows. An empty
search result is not a safety verdict. No joint POST or source-refresh route is
provided, and a joint read failure does not disable the existing collection health
endpoint.

## Schema upgrades, snapshots and recovery

This section concerns the earlier store. The book needs none of these commands: put its
file back as described under [recovery](offline-recovery.md#the-book-of-the-joint-cases).
Its next look finds everything that has changed in the sources since then, so there is no
separate revalidation.

Schema v1 stores from the persistence-only increment require an explicit offline
upgrade. Stop all writers to the selected derived file first. The upgrade writes
a new destination; it never changes the v1 source in place:

```sh
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json migrate-v1 --output /absolute/joint-v2.sqlite
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json snapshot --output /absolute/joint-snapshot.sqlite
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json restore --input /absolute/joint-snapshot.sqlite --output /absolute/joint-restored.sqlite
```

The upgrade preserves case/revision identities, pure hashes, first metadata and
work history, and creates typed summaries. The target has a new query identity;
old pagination tokens cannot carry across. Explicit snapshots use SQLite's backup
API to include committed WAL content and produce a verification manifest. Do not
copy only a live main `.sqlite` file. Destinations must not already exist; a
failed operation must leave its input and existing destinations intact. Offline
operations use a 60-second cooperative budget and a 1 GiB database-size ceiling,
and require free space for the temporary copy and verification. These bounds may
reject a large or slow operation; they never permit a partially upgraded file.

Restoration creates a new file and marks it as requiring source revalidation.
Old observations remain readable with that warning. Verify the configured source
producer and mapping, run a complete fresh discovery round, and successfully
refresh all registered items before treating current observations as revalidated.
A missing/regressed network revision or a failed refresh must retain the warning.
The SSH store has no stable producer UUID, so an unchanged network producer alone
cannot prove SSH was not restored; use this explicit recovery flow after any
source restore.

A derived snapshot is not an atomic backup of the network, SSH and collector
state. Existing paired-source disaster recovery rules still apply. The joint
store is not a collector ACK participant. For code rollback, stop explicit joint
updates, remove the new configuration and retain the derived file; do not rewind
source databases, cursors or pending deliveries. Production activation and any
refresh schedule need a concrete reviewed mapping, capacity and recovery plan.

## Local AI summary preview

The detail drawer's **AI摘要** tab has an explicit **生成本地预览** button.
It displays the selected saved revision's aliased SSH and network evidence in a
paginated table, with observed/saved/included counts, missing evidence,
truncation and freshness labels. Original source and incident references expand
locally beside each aliased event. Switching case, revision or tab clears the
preview; a changed snapshot requires a retry.

This is a [local summary preview](joint-ai-contract.md), not a model judgment.
The preview makes no model request, creates no job and performs no response action. The
capture time qualifies every freshness label. An already loaded local alias key
is required; unavailable configuration produces an explicit error instead of
falling back to unaliased evidence.


The optional [local manual workflow](joint-ai-workflow.md) adds explicit offline
submission and result history to this tab. A separately configured queue is
required. Its built-in rehearsal always asks for human review and makes no model
request; merely viewing a case or generating its preview does not enqueue work.
