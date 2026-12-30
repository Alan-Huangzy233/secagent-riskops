# Bounded joint-evidence refresh

Joint refresh keeps the saved joint cases of the [console](joint-console.md) up to
date. It reads enrolled network and SSH evidence; it makes no model calls, changes
no source records and performs no response actions. Console GET requests continue
to read saved observations only.

The feature defaults to off. Omitting `joint_cases.refresh`, setting it to `null`,
or setting `enabled` to `false` disables scheduled work. The service and timer
are optional templates; adding these files does not install or enable them.
The explicit asset mapping and the accepted profiles must already exist, and so must
the earlier store at `joint_cases.database_path` (a new installation creates an empty
one with `init`). `tick` does not infer additional assets.

## The book

`tick` keeps all joint cases in one file, the book: `joint-book.sqlite` in the folder
of the network database (`network_ingest.database_path`), with the fixed lock file
`joint-book.sqlite.refresh.lock` beside it. No configuration field names it.

- The first run begins the book by itself. It copies every version of the earlier
  store with its text, case number, version number, time and scope, 50 of them in one
  transaction. The earlier store is only read and never changed, moved or deleted.
  Until all of its versions are in the book, the console shows the earlier store.
- A saved version never changes and is never deleted; triggers refuse both. A changed
  observation becomes the next version of its case.
- The file may grow to 512 MiB. This is a fixed value in the program (`BOOK_BYTES`).
  There is no limit on the number of cases or versions, and `store_limits` in the
  configuration belongs to the earlier store only. One version
  usually takes some kilobytes, so there is room for tens of thousands of them. A scan that
  goes on for an hour gets a dozen versions, so compare the numbers on the page from time to
  time.
- Which network cases come in is decided by a rule, see
  [the console guide](joint-console.md#which-network-cases-belong-here).
- Progress and versions are in the same file and the same transactions. A run that
  is killed loses at most the case that it was just reading.

## One round: a look, then the reading

**The look** finds out for all cases at once what has changed since the last one. Every
change of a network case adds a version of it. So the look goes on from the last version
that it has seen, compares the revision and update time of the cases with newer ones,
and reads the login lines that were added since then. For every login alarm among them it marks all cases
with the same address whose time window touches the alarm, with the whole time span of
the alarm, because a merge can also move its earlier lines. A look reads no evidence
and saves no version. It reads the network cases, or their new versions, in portions of
500 with a short pause after each, so that the hub can save new firewall lines in
between.

It compares **all** network cases at the first look, once a day, when the mapping, the
usable registrations or `catalog_min_seq` have changed, and when the last version is not
there any more or is another one: then somebody has put back another copy of the network
database. It does the same once after an earlier release has worked with the book. A
record that was deleted or changed by hand without a new version is noticed by the next
such look, or by the second look when the turn of that case comes.

**The reading** then takes the marked cases one by one: it reads both sources
completely, with the limits of the [evidence readers](joint-evidence.md), and saves
the result. If the text is the same as that of the newest version, only the time of
the reading is saved.

- One run takes up new work for ten seconds. The next run goes on where it ended. So
  many changes need several runs.
- A new look begins `interval_seconds` after the last one, and only when no marked case is
  waiting any more. So a round always ends, however much comes in meanwhile. If more than
  20,000 login lines have come in, the next look does not wait for the interval, and after a
  run that has ended with an error it follows after `retry_seconds`.
- A case that cannot be read keeps its earlier versions. It is tried again in the next
  run, and after that in 2, 4, 8 and more rounds, but at least every 288 rounds (once a
  day with the default interval). It does not hold up the round.
- If more cases fail than can be read (and at least three, once any could be read), the
  reason is not the cases, but for example a mistake in the program. Then the state is
  `backoff` with the most frequent problem, no round is complete, and all of them are tried
  again in every round. Problems that concern one case only do not count for this:
  `adapter_limit_exceeded`, `network_observation_not_local_tcp` and
  `network_revision_missing`.
- If two cases in a row fail because a source is busy, away, too slow or of another
  format, the reason is the source. The run ends there and notes nothing against the
  second case. The next try comes after `retry_seconds`.
- A time in the future proves nothing. After a clock that was ahead, the next run looks
  at once.

At the end of every round one more case is read although nothing points to a change:
the one that was read longest ago. This **second look** finds what no comparison can
see. It goes through all cases, one per round: 288 of them in a day with the default
interval.

- Repairs of the login database by hand need it:
  `scripts/rebuild_ssh_detections.py` can merge alarms and
  `scripts/reparse_ssh_telemetry.py` can change saved login lines without adding a new
  line. The cases concerned follow only when their turn comes.
- `"second_look": "published"` in the line of a run means that this case had changed.
  Usually logins came in between the look and the second look; the next look marks the
  case as well. It is no error. Search for the cause only if it happens again and again
  while no logins come in and nobody has repaired anything.
- A later release that gives an unchanged case another text has to mark all cases
  itself.

## Configuration

Add this member to an otherwise valid `joint_cases` configuration:

```json
"refresh": {
  "enabled": true,
  "interval_seconds": 300,
  "stale_after_seconds": 900,
  "retry_seconds": 60
}
```

| Field | Meaning |
| --- | --- |
| `enabled` | Opt in to bounded refresh work; defaults to false |
| `interval_seconds` | Time from one look to the next |
| `stale_after_seconds` | Age after which the last complete round is late |
| `retry_seconds` | Time without reading after a run that has ended with an error |

Durations use whole seconds, and the freshness threshold must be at least the
ordinary interval. The age of a round counts from its look, not from its end: what
happened after the look is not in it.

## One run and its line

The explicit entry point is:

```sh
PYTHONPATH=backend python -m app.telemetry.joint_cli --config /absolute/live.json tick
```

Each call is one run. It prints one line of JSON without addresses and case numbers:

| `state` | Meaning |
| --- | --- |
| `disabled` | There is no automatic update; nothing was opened |
| `taking_over` | Not all versions of the earlier store are in the book yet |
| `running` | Marked cases are waiting, or no round was ever complete |
| `waiting` | Nothing to do until the next look. Cases that cannot be read are in `unreadable` |
| `backoff` | The run has met the problem in `error`, or most cases cannot be read for this reason; later runs try again by themselves |
| `full` | The disk or the book is full (`joint_capacity_exceeded`). Everything saved stays, and the job goes on by itself as soon as there is room |

A saved problem always comes before the other states. `cases`, `versions`, `bytes` and
`byte_limit` describe the book, `waiting` counts the marked cases, `unreadable` the
cases that failed at least twice, by reason, and `left_out` the network cases that do
not belong here, by source and reason. `age_seconds` and `stale` concern the last
complete round, and `read` says what this run has read. These lines have the exit
code 0. `{"ok": false, "error": …}` with the exit code 2 means that the book could not
be begun or opened: another run is at work (`joint_store_busy`), the file or the earlier
store is missing, damaged or has the wrong owner or mode (`joint_store_unavailable`), a
value in one of them is damaged (`joint_store_corrupt`), the disk has no room even for the
tables of a new book (`joint_capacity_exceeded`), or the file in its place belongs to another
program or has a newer format (`joint_store_schema_mismatch`). Such a file is never touched.

The console says when a round is late or has met a problem, and there are
[two notices](console-notifications.md#joint-cases): after 12 hours without a complete
round, and when the book has used 80% of its room.

## Optional systemd scheduling

The [service](../deploy/systemd/secagent-riskops-joint-refresh.service) runs one
`tick` as `riskops:riskops`. The
[timer](../deploy/systemd/secagent-riskops-joint-refresh.timer) offers a run every
15 seconds after the previous invocation ends, with up to one second of
jitter. Application state decides whether work is due. A configured retry shorter
than the timer cadence cannot make that timer fire sooner. Missed opportunities
are not replayed as an accumulated queue. The unit does not require or start the
API service and makes no network requests.

The service uses a 30-second startup timeout, then allows five seconds for
termination before SIGKILL. `KillMode=control-group` covers every service process.
These are OS termination controls in addition to cooperative reader budgets;
uninterruptible kernel I/O can still delay process exit. An interrupted run does
not complete a round; the next invocation uses committed progress.
The template also sets a 256 MiB memory ceiling, a 50% CPU quota and a 24-task
limit. These bounds can cause a large or slow step to fail; they do not authorize
larger input or storage limits.

Use the owner of the source databases; the book, its lock file and the earlier store
have to belong to that account and stay private to it (mode 0600). `tick` refuses to
begin a book as another user, because the service could not open it afterwards. The
configuration must be readable by the account. The default namespace allows writes under
`/var/lib/secagent-riskops`, covering the book and SQLite WAL sidecars.
Source connections use `mode=ro` and `PRAGMA query_only=ON`, but a WAL reader may
need to create or update shared-memory files beside the source database. This
permission is not an OS-level source-data write prohibition. Do not run the
worker as root, use `immutable=1` on live WAL sources, or make the source files
world-readable to bypass access problems. Adapt the namespace explicitly if
configured database paths differ from the template.

## Backup, maintenance and recovery

The outer wrapper takes a **shared, nonblocking** lock on the protected
`/run/secagent-riskops-backup/maintenance.lock` already used exclusively by the
[backup services](backup-serialization.md). Before enabling the optional timer,
verify that existing directory is `0750 root:riskops` and its regular, nonsymlink
lock file is `0660 root:riskops`. The service conditions require an existing
readable/writable regular file and reject symlinks; the protected parent does
not permit the service account to create a replacement. The service does not
initialize or repair that lock. An exclusive holder makes the wrapper exit with status 75 without invoking `tick`;
this deliberate skip is accepted by this service, and the next timer opportunity
can retry. Other worker failures remain failures. The existing backup units keep
their own failure handling unchanged.

The wrapper reduces competition with heavy backups and keeps cooperating
refreshes out of exclusive maintenance. It is not what makes a network/console
backup pair consistent: joint evidence is not a collector ACK participant, and
its sequential source reads are not an atomic cross-database snapshot. A long
exclusive backup can outlast the freshness threshold. The console then shows the
round as late; do not advance success times merely because a tick was skipped.

For manual runs during scheduled operation, use the identical
shared maintenance wrapper around the CLI, or pause and drain the refresh
service before coordinated maintenance. The writer lock beside the book alone does
not coordinate with backup or release operations. Do not delete or replace this lock
file while any writer may use it. Stop the timer and wait for
an active refresh service to exit before changing its unit, mapping, configuration
or source/derived files. Use the same existing maintenance inode for operations
that need exclusive access; do not acquire it twice in one command chain.

A [recovery package](offline-recovery.md#the-book-of-the-joint-cases) with the network
database takes the book along by itself. The earlier store is in a package only if the
package configuration names it. A naked main-file copy of either can omit committed WAL
content.

After a restore no command is needed, whatever was put back: the book, one source or
both. The next look notices an older login database because the last line it knows is
missing there or was received at another time, and older network cases because their
revisions differ, and it has the cases read again. A case whose network
record is gone keeps its versions and counts as unreadable (`network_revision_missing`)
until the record is there again. If the book is lost, the next run begins a new one from
the earlier store. With the same configured scope the cases get their former numbers, but
versions that only the lost book had are gone; the console shows since when the book
exists. Never rewind source databases, collector cursors or pending deliveries to undo a
refresh.

**Going back to a release without the book** needs no step either. That release goes on
with the earlier store and its sidecars `<database_path>.refresh.json` and
`<database_path>.refresh.lock`, and it does not touch the book. When the newer release
returns, the next look finds what has changed meanwhile. The versions that the older release
has saved stay in the earlier store, and the console says how many there are. They are not
merged into the book: from then on the same case can have another text under the same version
number in each of the two files.
