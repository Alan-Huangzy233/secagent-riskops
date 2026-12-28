# Serialize local backup jobs

The plain SQLite backup and encrypted recovery package can each create a large
working copy. Calendar times do not prevent their disk usage from overlapping:
a long backup can reach the next timer, and both `Persistent=true` timers can
catch up when the host starts.

The two services now wrap **each** heavy `ExecStart` with the same exclusive
`flock`: telemetry, additional control/AI snapshots, recovery-package `build`,
and recovery-package `prune`. The lock stays with the command until it exits
(`--no-fork`). Commands may interleave between separate `ExecStart` lines, but
normal wrapped command executions cannot overlap. The timers and their randomized delays
are unchanged; neither scheduled nor catch-up execution guarantees plain-first
order. This is process coordination, not a paired database snapshot guarantee.

The plain service still runs as `riskops:riskops`; recovery-package still runs
as root to read components owned by several service accounts. A root-owned local
lock directory (`0750`, group `riskops`) contains a pre-created lock file
(`0660`, `root:riskops`). Neither service manages it with `RuntimeDirectory` or
`StateDirectory`, and the pulling backup account gets no access. `PrivateTmp`
remains enabled: `/tmp` is not a shared lock location. `ProtectSystem=strict`
permits writing **only the existing lock file**, not its parent directory.
Missing files fail unit setup; pre-start checks also refuse symlinks and files
that the service account cannot read and write. The services do not create the
lock or repair its ownership.

## Install or upgrade

Changing a release symlink or the repository templates does **not** update
installed systemd units, drop-ins or tmpfiles configuration. Prepare and review
the following changes as a separate maintenance operation. Commands below are
for a root operator, with the repository checkout as the current directory.

1. Record the effective configuration before editing it:

   ```sh
   systemctl cat secagent-riskops-backup.service secagent-riskops-recovery-package.service
   systemctl show secagent-riskops-backup.service secagent-riskops-recovery-package.service \
     -p User -p Group -p ExecStart -p Environment -p ReadWritePaths -p KillMode -p TimeoutStartUSec
   systemctl is-enabled secagent-riskops-backup.timer secagent-riskops-recovery-package.timer
   systemctl list-timers --all secagent-riskops-backup.timer secagent-riskops-recovery-package.timer
   ```

   Save copies of the installed service files and **all** their drop-ins in a
   private operator-chosen directory. Inventory every `ExecStart`, database path,
   destination, additional permission and retention override. Do not replace
   locally customized paths with the example defaults.

2. Stop **only the timers** so no new scheduled work enters during the change:

   ```sh
   systemctl stop secagent-riskops-backup.timer secagent-riskops-recovery-package.timer
   systemctl show secagent-riskops-backup.service secagent-riskops-recovery-package.service \
     -p ActiveState -p SubState -p Result
   ```

   Wait for both services and any manually started backup command to finish on
   their own. `activating` is normal while a oneshot is working or waiting; do
   not stop/kill a running backup to install the lock. Verify that both services
   are inactive and inspect any previous failure. Do not unlink, truncate or
   recreate a lock file while any holder or waiter exists: a new inode would
   allow two independent locks. Stop and investigate an unexpected existing
   symlink or an incorrectly owned lock directory before installation.

3. Install the tmpfiles rule and create the protected lock before loading the
   services. The `riskops` account and group must already exist:

   ```sh
   install -m 0644 deploy/tmpfiles.d/secagent-riskops-backup.conf \
     /etc/tmpfiles.d/secagent-riskops-backup.conf
   systemd-tmpfiles --create /etc/tmpfiles.d/secagent-riskops-backup.conf
   stat -c '%a %U:%G %n' /run/secagent-riskops-backup \
     /run/secagent-riskops-backup/maintenance.lock
   ```

   Expect `750 root:riskops` for the directory and `660 root:riskops` for the
   regular lock file. The rule uses `f`, not `f+`; it does not truncate an existing
   file. Install the reviewed service templates to their existing unit paths,
   preserving any local adaptations, then migrate the extra commands below.
   Keep the timer calendar values and existing enabled/disabled policy.

4. Update every additional `ExecStart` in the effective plain service. For
   example, an existing `20-manual-control.conf` that adds the control snapshot
   must have its command replaced with this wrapped equivalent:

   ```ini
   [Service]
   ExecStart=/usr/bin/flock --exclusive --timeout 10800 --conflict-exit-code 75 --no-fork /run/secagent-riskops-backup/maintenance.lock /usr/bin/python3 /opt/secagent-riskops/current/scripts/backup_telemetry.py --database /var/lib/secagent-riskops/control.sqlite --directory /var/backups/secagent-riskops/control
   ```

   Replace that existing drop-in; **do not append a second copy** while leaving
   the old command active. The [extra database example](../deploy/systemd/backup-extra-databases.conf.example)
   also shows an optional AI snapshot. Only enable it if that database exists,
   its actual path is correct and `riskops` already has the necessary access.
   A drop-in containing a blank `ExecStart=` clears the base command list: if
   using that approach, explicitly re-list **all** original commands, including
   telemetry, once each with the wrapper. Never lose an existing backup while
   consolidating drop-ins. Recovery-package's `build` **and** `prune` must also
   retain the wrapper when locally overridden.

   Keep retention overrides unchanged. For example, a separate
   `30-retention.conf` containing `Environment=RISKOPS_BACKUP_KEEP=3` still applies
   through `flock` to every plain snapshot; do not reset it to the template's
   default of seven. Preserve all original recovery `build` arguments, recipients
   and `prune --keep 2 --require-confirmations 1 --apply` (or the installation's
   explicitly configured stricter policy).

5. Validate and inspect the effective units before re-enabling scheduled work:

   ```sh
   systemd-analyze verify /etc/systemd/system/secagent-riskops-backup.service \
     /etc/systemd/system/secagent-riskops-recovery-package.service
   systemctl daemon-reload
   systemctl show secagent-riskops-backup.service secagent-riskops-recovery-package.service \
     -p User -p Group -p ExecStartPre -p ExecStart -p Environment -p ReadWritePaths \
     -p KillMode -p TimeoutStartUSec
   ```

   Adapt the validation paths if the installed unit files live elsewhere. Check
   **every expanded command**, including control/AI drop-ins, for the identical
   `/run/secagent-riskops-backup/maintenance.lock` path and bounded wait. Ensure
   `ReadWritePaths` includes that exact file, `KillMode=control-group`, and the
   original service accounts and backup parameters remain intact. No command
   should prefix `-` to ignore failure or list `75` as a success exit status. The
   one exception is the optional [prune before the build](offline-recovery.md#prune-before-the-build).

   Restore only the timers that were previously active/enabled. Starting a
   persistent timer can immediately queue missed work; do so after validation
   and after checking space for one complete backup job. Observe the journal
   and verify newly published outputs. For a manual verification, use
   `systemctl start secagent-riskops-backup.service` or
   `systemctl start secagent-riskops-recovery-package.service` and inspect its
   result. Do not run real backup jobs merely to check whether the lock exists.

## Waiting, failure and retained copies

A command waits at most 10,800 seconds (three hours) for the lock. Timeout exits
with status `75` and runs no backup body. Other command exit statuses propagate
unchanged. A failed `ExecStart` fails the service and prevents later commands,
including recovery pruning, from running. There is no automatic retry added by
this change. The job's overall startup timeout remains explicitly infinite so
waiting plus a legitimately long backup is not killed by a short default;
operators can still inspect a stuck unit and use the stop procedure below.

### Interrupting a stuck job

Normal backup commands synchronously wait for compression/encryption to finish
before returning, so their working sets remain inside the lock lifetime. This
wrapper does **not** guarantee mutual exclusion throughout forced termination:
the Python holder can exit before its `zstd`/`gpg` children finish reacting to
SIGTERM, releasing the lock early. `KillMode=control-group` signals all service
processes, but does not make their exits simultaneous.

For an intentional interruption, first pause both timers. Identify the holder
and any waiting service using `systemctl status` and `lslocks`; cancel the
**waiter first**, then stop the holder. Wait until both service cgroups are empty
and both services have finished stopping before restarting either service or
its timer. Check failed-unit results and leftover temporary files separately.
Do not leave an already waiting successor eligible to start while stopping the
holder. Do not kill only one PID or switch to `KillMode=process`; that can leave
compression/encryption children alive. If the holder/waiter cannot be identified,
keep the timers paused and investigate before interrupting the job.

`Persistent=true` remembers a timer's **last trigger**, not its last success.
It coalesces missed calendar triggers while the timer was inactive into a
catch-up run (subject to the configured randomized delay). It does not promise
an immediate retry after failure or after a machine dies during an already
triggered run. Resolve the failure and explicitly start the service, or wait for
the next scheduled trigger; the other waiting job can continue when the lock is
released. A service already active is not started as a second instance.

Retention is unchanged: plain copies are verified and atomically published
before their existing generation limit rotates old copies. Recovery packages
are built and published before the separate prune command (an optional drop-in runs
the same command before the build as well); pruning still
requires matching independent-copy confirmations and retains its minimum local
generations. Lock contention or backup failure must not delete older verified
copies to make room. Interrupted temporary files are not promoted to verified
backups. `verified_daily.py daily` and `recovery_package.py prune --apply` delete those of
killed runs after six hours; look into others separately without widening the retention
deletion rules.

During normal command execution, the lock removes the **overlapping** working
sets of cooperating commands. A single job can still exhaust space, and normal
ingest continues consuming disk.
Check headroom for the job's snapshots plus compressed/encrypted staging; do not
claim this lock solves all ENOSPC failures. It does not coordinate NAS pulls or
arbitrary commands that bypass the wrapper. A direct invocation of
`backup_telemetry.py` or `recovery_package.py` does not acquire the service lock:
prefer the service entry points, or use the identical `flock` wrapper and
pre-existing protected lock for an explicitly planned manual command.

## Small, verified daily copies

`backup_telemetry.py` keeps plain copies, each as large as the database. The optional
drop-in `deploy/systemd/verified-daily-backup.conf.example` runs `scripts/verified_daily.py
daily` instead, which needs far less room and proves every copy. It needs Linux, `zstd`
and `fallocate` (util-linux), and the maintenance lock in its own process, so keep the
`flock --no-fork` wrapper. The example starts it through the link `current`. Every release that
this link may point to, also after a rollback, must have `scripts/verified_daily.py`; otherwise
every night fails at this command, and the commands after it do not run either. Before going
back to an older release, put the folder of a release that has the program into both paths.

One night goes like this:

1. Remove what an earlier, killed run has left behind (`.incoming-…`, `.compress-…`,
   `.manifest-…`), once nothing has changed in it for six hours.
2. Decode and check all archives that exist. Any trouble stops the night before
   something is written or deleted.
3. Check that there is room: used pages of the database, its WAL, and the larger of
   2 GiB and 1 GiB plus one and a quarter of the largest archive.
4. Make a plain copy with `backup_telemetry.py`. The drop-in sets `RISKOPS_SPARSE_SNAPSHOT=1`;
   without it the program stops with `missing_companion`. The copy is made in steps of 64 MiB,
   and ranges that hold only zeros become holes in the file. The bytes stay the same: each
   step is compared before and after.
5. Compress it to `live-….sqlite.zst`, decode that again, compare it with the copy, and
   write `live-….sqlite.zst.manifest.json` with sizes and SHA-256 digests.
6. Only now delete the plain copy, and then everything beyond the newest three days, also plain
   copies from before. `RISKOPS_BACKUP_KEEP` does not count here; to keep more days, raise
   `--keep` in the drop-in. A copy that is more than ten times as large as the newest one
   stays: the database was emptied or begun anew, and a person has to decide.

When a step fails, everything that existed before stays, and so does a complete plain
copy. Later nights do not compress it: it counts as one of the three days and keeps its size
until it is the oldest. `migrate` (below) archives it at once. The last output line is JSON:
`{"ok": true, …}`, or `"ok": false` with the kind of error and a fixed code, never a path. An
archive that cannot be verified must be looked at by a person; the program does not delete it.

A run that was killed in its last steps (`kill -9`, power cut) can leave one of two states that
stop every later night until a person has cleaned up:

- `duplicate_logical_snapshot`: a day is there as `live-….sqlite` and as `live-….sqlite.zst`. If
  there is no manifest yet, or `sha256sum` of the plain copy gives the `sha256` in it, the plain
  copy is complete: delete the archive and the manifest, and keep the plain copy. If the digest
  is another one, the plain file does not come from this program: move it elsewhere.
- `orphan_manifest`: an old archive has been deleted, its manifest has not. Delete the manifest.

Do not open a snapshot in this directory with SQLite. A reader can leave `-wal` or `-shm`
files beside it, and the next night stops with `snapshot_sidecar_exists`. Once they are six
hours old and the `-wal` file is empty, the next night deletes both itself. To look into an
archive, bring it back to another directory (add the same `flock` wrapper):

```sh
python3 scripts/verified_daily.py restore --database /var/lib/secagent-riskops/live.sqlite \
  --directory /var/backups/secagent-riskops --lock-file /run/secagent-riskops-backup/maintenance.lock \
  --archive /var/backups/secagent-riskops/live-….sqlite.zst --target /some/private/directory/copy.sqlite
```

The copy comes back without holes: it takes as much room as the database is long, and the next
night needs that room, so delete it afterwards. `--database` has to exist. If the live database
itself is lost, unpack by hand (`zstd -d live-….sqlite.zst -o <new file>`) and compare
`sha256sum <new file>` with `sha256` in the `.manifest.json`.

`migrate` with the same options (without `--archive` and `--target`) turns the plain copies
that exist already into archives and deletes none of the days. Run `migrate` and `daily` as the
account that owns the directory (`runuser -u riskops -- /usr/bin/flock …`). Every other account,
also root, gets `directory_ownership_required`, because the service could not read its files. For
the same reason never run `backup_telemetry.py` as root into this directory.

The recovery package can use the same way of copying: set
`Environment=RISKOPS_SPARSE_SNAPSHOT=1` in a drop-in of its service. Then it also
compresses with one thread, stops when less than 1.1 GiB is free while the archive
grows, and compares the archive with the copies before it deletes them.

## Rollback

Pause the two timers, wait for active services/manual backup commands to finish,
restore the saved unit files and drop-ins, reload systemd, inspect the expanded
commands, and restore the prior timer policy. Do not mix wrapped and unwrapped
backup commands while accepting new work. The lock and its tmpfiles rule can
remain when no service uses them; removing them is unnecessary. No backup files,
retention settings or application databases need to change for this rollback.
