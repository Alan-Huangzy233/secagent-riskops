# Console notifications and daily briefings

The live SSH console has a persistent, shared operator inbox. It shows
attention-worthy incidents, scans and visitors, collection failures and recovery, recent
collection gaps, disk capacity, backup, off-site copy and joint-case warnings, a detection
that stands still, and UTC daily briefings. The notification section also names every
current problem of the disk, the backups, the off-site copies, the joint cases and the two
detections, whether its notice has been read or not. Problems with network collection
or its storage appear as notices and on the network page. This is the first
production notification channel; no email, webhook, external API or model is
called. Reading a notification never acknowledges, resolves or blocks an
incident. A historical notification links to the incident's current detail.

## Delivery and noise control

A background worker runs while the API service is up, even with no browser
open. It normally checks every 30 seconds. Incident candidates enter the outbox
in the same transaction as their new evidence. A bounded, rotating scan of 200
scored incidents per cycle also covers existing history and score backfills.
Before delivery it checks the canonical incident is still pending and its
score is current and attention-worthy. Merged, handled or unscored pending
candidates are cancelled; delivered history stays available. The console labels
incident scores as their value when the notification was generated. Open the
incident for its current assessment after a score correction or new evidence.

The outbox coalesces updates by topic. Unchanged evidence never produces another
notification, including after replay or restart. An incident that goes on is told
again when it gets worse: a higher priority at once, a further server or a successful
login after the one-hour cooldown. It is also told again, with the title 处理过的 SSH
事件又有新日志, when lines from after the handling bring it back: perhaps the block does
not work. If only its numbers change, a reminder with the title SSH 事件仍在继续
comes once a day as long as there are lines from the last six hours. An incident that is
marked as known or handled sends nothing. A pending payload contains the latest summary.

Condition recovery and a fresh failure after recovery are visible immediately. Collection
alerts include source read failure, a heartbeat timeout, a prolonged backlog and gaps
recorded in the last 24 hours. Older gaps remain in the existing collection timeline.
A delivery that is stored already and comes once more does not count as a heartbeat.

A problem that lasts (disk capacity, backups, off-site copies, joint cases, detection of
network lines or visitors, SSH or network collection, network storage) is reported again 24 hours after its last notice,
until it ends. Every notice says since when the problem lasts. A change in
between, such as another failure code, follows the one-hour cooldown as before.
Recovery is reported once. A restart or a second worker does not duplicate a
reminder, and a clock that was days ahead for a moment does not hold one back.

The notice about a silent network source names the reason that its collector has
reported, such as a refused SSH key, and the time of its last delivery, because the
problem as a whole can be older; see
[network ingestion](network-ingestion.md#inspection-and-visible-uncertainty). Another
reason has to hold for an hour before it changes the notice, so a line that fails in
turns in two ways does not send one notice after the other.

A server can also answer every time and still send nothing new: its log service has
stopped, or another firewall rule now stands before the log rule. Nothing fails then, so
no error tells it. A login or firewall log without a new line for more than 6 hours is
therefore a problem as well (`no_recent_records`). Its notice says since when: the time
of the last line, the beginning of the retention if that line has expired, or the first
contact with a server that never sent one. A log that is read hardly ever pauses for
that long by itself: the collector's own logins stand in every login log, and strangers
knock at every server on the Internet all day long. No
line can come during another problem, so silence only counts once the server has worked
for an hour after that, or after the console has stood still for more than an hour. Once
reported, it lasts until there is a new line. The network page and the overview say the
same as the notice (`quiet_since` in both interfaces), and so does the traffic map
(`quiet_since_us`). If the clock of a server is more than 6 hours behind, all lines of
its login log look old, and it gets this notice, too. A clock of the console itself that
is hours ahead does so to all servers, and one that is hours behind ends such a notice
until it is right again.

Five kinds of problem only count once they have lasted for a while: too little disk
space after 6 hours, because the nightly jobs need a lot of it for a while, an outdated
off-site record after 70 minutes, because the next hourly run renews it, joint cases
that are not checked after 12 hours, because the nightly jobs stop them while they run,
network lines that nobody has looked at for 3 hours, because the first start after an
update can have a lot to read, and a look for visitors that fails in every round for an
hour.
Before that there is no notice, and the console does not name a problem. The waiting
time survives a restart and starts again after every check without the problem. Less
than 1 GiB of free space is reported at once.

A network storage problem starts when a limit reaches 70% and ends when every limit is
below 65%. Its notice names the limits that caused it or keep it open, and the highest
step (70, 80, 90, 95 or 100%) that usage has reached. Each new step is one notice. Usage
that moves around a step, 70% included, is not reported again: step and names stay until
usage is ten points lower. Such a fall is one more notice, with the step and names of
that moment. The database counts as full (100%) when less than 0.05% of its pages are
left, because a full batch no longer fits. The network page shows the exact values.

A cycle delivers at most 50 items: 40 by importance and the rest by age. Inbox insertion and delivery acknowledgement
are one SQLite transaction, with a unique topic/revision pair. Failed local
writes roll back and retry from 30 seconds up to one hour; retries and errors
survive restart. This guarantee covers the local console channel. A future
external transport will need its own delivery semantics and authorization.

The number of unread notices stands beside 通知与简报 and in front of the title of the
page, so a tab in the background shows it, too. It asks for the number once a minute.
Scans have a number of their own, which only appears while nothing else is unread. After five
minutes without an answer there is a question mark in place of an old number. It also comes
when the job that makes the notices has not finished a run for ten minutes, because nothing new
could come in then. Its hint names the reason. Some
browsers put a tab to sleep that nobody has looked at for a long time; then the number
stands still until it is opened again. 全部标为已读 marks everything of the chosen kind, but
nothing that has come in since the list was shown. Numbers of notices are used again after the
console database has been restored from a backup: load every open page anew then, or an old one
could mark a new notice as read.

The console displays unread counts, pending/retrying counts, the worker's last
successful run and any error. An API health response alone does not prove that
the notification worker is current. Read state is shared by the existing single
operator identity; this does not implement per-user inboxes or multi-tenancy.

## Scans and visitors

Every scan is told once by a notice of the kind `network_scan`, however long it goes on. Scans
that follow within ten minutes share the next one, which names each of them. The filter
除扫描外 (`kind=not_scans`) shows everything else and stays chosen after a reload.

Notices of the kind `access` tell of a first login from an address, of a private address that
has not been seen before, of the return of either after 14 days, of the first public address at
a server, of the trail of a scanner's scripts at SSH and of several wrong logins at the console.
The rules are in [scan detection](scan-detection.md).

An earlier release shows a waiting notice about scans as one about a network case. Delivered
ones stay in the inbox, but only their titles say something there: address and server, or how
many there were. Of the daily report about scans it shows the title with their number, and
`undefined` in place of the others.

## Daily briefings

This is the report about SSH. [HTTP](#http-daily-briefings) has one of its own, and so have the scans: see
[scan detection](scan-detection.md).

A report covers one completed UTC calendar day. It counts retained log records
by event time, new canonical incidents by creation time, their scores at report
generation, and recorded collection gaps. Counts describe collected data, not
attack counts or detection accuracy. Low and unscored incidents remain visible
in the totals.

The first run summarizes the previous day. After downtime it catches up one day
at a time within raw-log retention, explicitly reporting skipped older days.
Log aggregation reads 1,000 records per page using the existing time index,
without holding a write lock. A received-at cutoff excludes subsequent late
arrivals; a persisted keyset cursor and compare-and-set checkpoint allow restart
and concurrent workers without double counting. A worker with a report in
progress resumes after one second. Query failures do not stop urgent delivery.
The completed briefing is an immutable snapshot: late logs, deletion by retention
and collection gaps can affect completeness. The report states that limitation
and records its data cutoff and generation time.

## Configuration and operational monitoring

Existing configuration files remain valid:

```json
{
  "notifications_enabled": true,
  "notification_backup_directories": []
}
```

These are additional fields on the existing live configuration, not a complete
configuration file. `notifications_enabled=false` stops the worker while
preserving queued and delivered records. Evidence ingestion can still enqueue
candidates so re-enabling does not lose them.

Capacity monitoring checks the database filesystem and reports when free space is
below 1 GiB, or below 10% for 6 hours without a break. The problem ends when at least
10% and 1 GiB are free again. Optional backup directories must be absolute
paths and readable/listable by the API service account. Configure each database's
backup directory separately; subdirectories are not searched. A snapshot counts when
it is a nonempty regular file (no symlink) in one of these forms:

- Compressed: `live-YYYYMMDDTHHMMSSffffff.sqlite.zst` with its
  `live-YYYYMMDDTHHMMSSffffff.sqlite.zst.manifest.json`. The manifest is a JSON
  object of at most 16 KiB with format `riskops-local-sqlite-zstd-v1`, the name
  of this snapshot, its size and both SHA-256 digests. It is published after the
  archive, so an archive without a valid manifest is an unfinished backup.
- Plain: `live-YYYYMMDDTHHMMSSffffff.sqlite`, as `backup_telemetry.py` publishes
  it, but only in a directory without any `.sqlite.zst` file. Next to compressed
  snapshots a plain file is an intermediate or what a failed run left behind.

No such snapshot in 36 hours means stale. A directory or manifest that cannot be
read means unknown, not healthy. The monitor reads names, sizes and manifests; it
never opens or hashes a snapshot and does not prove a successful restore. With no
directories configured the UI explicitly shows that backup monitoring is
unconfigured. No filesystem permissions are changed by this feature.

## Off-site copies

The API account cannot read the recovery packages or the confirmations of the
node that pulls them. `secagent-riskops-offsite-status.timer` therefore runs
`scripts/offsite_status.py` every hour and shortly after boot as `riskops-backup`,
the account that serves the node. The script writes one small file,
`/var/lib/secagent-riskops-status/recovery.json`: the time of the check, the
creation time and the captured and stored size of the newest complete package, the
creation time of the newest package confirmed by at least one peer, the number of
packages, and how many of them it could not read. It contains no names, digests or
addresses. The console draws these conclusions:

| Status file | Result |
| --- | --- |
| Absent | No alarm; the console says that off-site monitoring is not installed |
| Unreadable, malformed or dated in the future | Both checks are unknown, reported at once |
| Last checked over 3 hours ago | Both checks are unknown, reported if the file is still old after another 70 minutes |
| No package, or the newest is older than 36 hours | Problem with the recovery package |
| No confirmed package, or the newest confirmed one is older than 72 hours | Problem with the off-site copy |
| Free space below captured size + stored size + 1.2 GiB for 6 hours | Problem with the room for the next recovery package |

A package is complete when its manifest is valid and not dated in the future and
the stored object has the recorded size; the object itself is never opened. A
confirmation counts only for the digest of that object. It is the node's own
statement, not proof that a restore works.

Rotation keeps the two newest packages and deletes confirmed ones beyond them.
When the node misses a day, no confirmed package may be left on this host although
the node still holds one. The script therefore keeps the newest confirmed time
from its previous record, so that the 72 hours count from the last copy that
really left this host. The very first run has no such record: if none of the packages
that are still here is confirmed, the problem with the off-site copy is reported at
once and ends with the next confirmation.

A build first copies all databases (the captured size) and then writes the encrypted
package (the stored size), so the next one needs about as much space as the newest.
Packages that nobody confirmed pile up and take that space. The free space is that of
the database filesystem, so this check assumes that the packages are kept on it too.
To remove confirmed packages before a build as well, see
[pruning before the build](offline-recovery.md#prune-before-the-build).

The units are optional and not part of a release switch. Install them once, from
the repository checkout:

```sh
install -m 0644 deploy/systemd/secagent-riskops-offsite-status.service \
  deploy/systemd/secagent-riskops-offsite-status.timer /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/secagent-riskops-offsite-status.*
systemctl daemon-reload
systemctl enable --now secagent-riskops-offsite-status.timer
systemctl start secagent-riskops-offsite-status.service
cat /var/lib/secagent-riskops-status/recovery.json
```

The last command matters: if the first run fails there is no file, and the console
keeps saying that off-site monitoring is not installed. To stop monitoring, disable
the timer **and** delete the file; a file that is no longer refreshed is reported
as unknown after a little more than four hours.

## Joint cases

While the [automatic update](joint-refresh.md) of the joint cases is enabled, there are two
more checks. A job that stands still has to report itself: nobody should have to open that
page for it.

| Check | Problem | Reported |
| --- | --- | --- |
| `joint-cases` | The last complete round is older than `stale_after_seconds`, there was none yet, or the book is missing or cannot be read | after 12 hours without a break |
| `joint-room` | The book has used 80% of its size limit | at once |

One complete round ends the first problem. No round is complete while most cases cannot be
read. The joint page shows a late round at once and names the reason if there is one. The
second problem leaves time: what is saved stays, and new versions still fit. Only a release
with a higher limit ends it. A book that cannot be read tells nothing about its size, so the
second check is left out then and reports no recovery either. A mistake in these checks never
holds back the notices about the disk or the backups.

## API and rollout

- `GET /api/notifications?page=1&limit=20&unread=false&kind=briefing` lists the
  inbox. `kind` is optional and accepts incident, http_incident, network_incident,
  network_scan, access, network_collection, collection, health, briefing or not_scans.
- `GET /api/notifications/unread` returns two numbers, for example
  `{"others":1,"scans":12,"late":false}`. `late` says that the job behind them has not finished a
  run for ten minutes.
- `POST /api/notifications/read-all` takes `{"upto":77,"kind":"network_scan"}` and marks the
  unread notices up to this ID. `kind` is optional. The list names the ID as `newest`. The
  same checks apply as for `read`.
- `POST /api/notifications/read` takes `{"ids":[1,2]}` (1–100 IDs). It requires
  operator authentication, the existing CSRF header and same-origin checks.
- Both reading and writing require operator authentication; collector bearer
  tokens cannot access the inbox.

Use the existing new-release, backup and atomic-switch procedure after review.
Include the notification module, store, configuration, dashboard and live API.
The three notification tables and their indexes are additive. An older scoring
release ignores them and can continue collection. Re-upgrading resumes the
queue and scans current eligible history. No destructive migration or raw-log
rewrite is required. Production settings and data stay outside the public repo.

Reminders, waiting times and off-site checks add neither configuration nor schema.
The beginning of a problem and the details of a backup check are extra fields inside
existing notices, and a waiting time is an extra field in the stored health state, so
switching the release back is enough for a rollback. An older release describes
off-site, joint-case and detection notices as an ordinary backup directory and does not
repeat or end them. It shows the word `no_recent_records` as it is and reports the end of that problem
at once, although the log is still silent; after the next upgrade the notice comes again,
an hour after that end at the earliest. The
off-site units and the release can be installed in either order: a release without the
script makes systemd skip the service. After returning from such a release the record
is old, but the next hourly run renews it before that is reported. The first check
after an upgrade sends one new notice for each problem that is already active, now
with its beginning.

Validation covers restart/replay, parallel workers, cooldown and escalation,
handled/merged/stale-score cancellation, partial-write rollback and retries,
collection/health recovery, daily reminders, unfinished and damaged backups,
packages and status files, whole simulated nights of both backup jobs, waiting times,
a clock that was wrong, databases shared with the previous release, UTC totals,
paged aggregation with late arrivals, authentication/CSRF, and safe rendering/read
actions.

## HTTP daily briefings

When HTTP ingestion and console notifications are enabled, the HTTP worker also
produces a separate report for each completed UTC day. Both protocols appear
under the existing **Daily briefings** filter, with `HTTP` explicitly in the
HTTP report title. Existing SSH reports retain their original meaning and shape.
No external notification service or AI call is involved.

HTTP reports count retained requests by event day and response class; review
cases by their UTC hour window, including attention, low, retracted and stale
cases; and collector batches by their locally recorded receipt day, including
rejected records, reported conditions and backlog. One case can match several
rules and adjacent cases can share evidence. Condition counts are reporting
batches, not distinct outages. Missing raw records are explicitly labelled as a
cumulative detector total, not a daily loss estimate. Zero cases do not establish
safety or coverage of services that were never enrolled.

The first report covers yesterday. After downtime, reports catch up within the
raw retention window and disclose skipped days. Each report freezes input
sequence ceilings and a cutoff, uses event-time/receipt-day indexes, and reads
at most 1,000 requests or batches, or 100 cases, per tick. Case totals use the
latest preserved revision at the cutoff, so later retractions do not alter a
partly generated report. Page aggregation holds no writer lock and has a
five-second SQLite work deadline. Progress survives restart; compare-and-set
checkpoints prevent concurrent workers from counting a page twice.

A report notes any outstanding detector work and up to 50 incomplete context
windows at its cutoff, including windows that could not produce a case. This
coverage indicator is explicitly global, not a daily count. Retention during
aggregation can still remove raw logs; late arrivals and later detection are
not added to an already completed report. These are collection snapshots,
not accuracy results or evidence of successful exploitation. Raw paths, IPs,
headers and bodies are not included in the report payload.

Completion and a producer-scoped outbox record commit together. The existing
HTTP-to-console bridge remembers the source revision, including a crash after
the console commit. A completed report is immutable. Failed aggregation is
shown in HTTP status and retried without preventing urgent incident delivery.
Disabling notifications pauses report generation/import while keeping history.
`GET /api/http/status` exposes `briefing_in_progress`, `briefing_last_date` and
`briefing_error`; HTTP reports use the existing authenticated
`GET /api/notifications?kind=briefing` route.

The only schema addition is an index on HTTP batch receipt day. Ingestion data
and SSH collection remain readable by earlier releases. Before rolling back to
a release without HTTP briefings, set `notifications_enabled=false`: its HTTP
bridge cannot interpret pending daily-report payloads. Keep both databases and
all checkpoints; re-enable notifications after returning to a release that
understands the report format. Older dashboards do not render HTTP daily
reports correctly, so inspect those reports after re-upgrading. Do not delete
pending reports to force a rollback. Production should retain the newer code
when continued notification delivery is required.

Backups must continue preserving both HTTP metadata/outbox and console import
checkpoints together; this change does not enroll sources or configure
production recovery mappings.
