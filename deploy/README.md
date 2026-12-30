# SSH telemetry configuration

The independent telemetry entry point is `app.live_api:app`. It uses SQLite,
an authenticated read-only console, and bounded SSH journal polling. The sample
systemd units assume a Linux host with Python 3.12 and systemd. Install the
project dependencies before adapting the units to your installation paths.

All values below are examples. Create real configuration files outside the
checkout and make them readable only by their respective service accounts.
Do not commit credentials, SSH configuration, collected logs, state, or backups.

## API

Set `RISKOPS_CONFIG` to an absolute JSON configuration path:

```json
{
  "database_path": "/var/lib/secagent-riskops/live.sqlite",
  "operator_username": "operator",
  "operator_password_pbkdf2": "<GENERATED_PASSWORD_HASH>",
  "retention_days": 14,
  "heartbeat_timeout_seconds": 300,
  "sources": [
    {
      "id": "source-a",
      "hostname": "host-a",
      "token_sha256": "<SHA256_OF_SOURCE_TOKEN>"
    }
  ]
}
```

Use `app.telemetry.config.hash_operator_password()` to hash a password entered
through a hidden prompt. Each source needs a separate randomly generated token;
the API stores its SHA-256 digest and the collector stores the token itself.
The placeholders above are intentionally invalid until replaced.

The API unit binds to loopback. HTTP Basic credentials require an encrypted
transport when accessed remotely, such as an SSH tunnel or HTTPS reverse proxy.
The optional socket proxy also defaults to loopback; explicitly adapt its address,
interface and access controls before using it on a management network, see below.
Its service only `Wants=` the API. With `Requires=`, systemd gives the socket up when the
API cannot start for a while and an open console page keeps asking, and the socket then
stays closed after the API works again.

### A private interface for the console

The drop-in `deploy/systemd/management-interface.conf.example` binds the socket to a private
address and its interface, for example a WireGuard tunnel. Nothing that arrives through another
interface is answered.

- systemd closes the socket when the interface goes away and opens it when the interface
  appears, at the start of the host and after a restart of the tunnel. The service behind it
  ends with the socket, because systemd does not open a socket while its service still runs.
  Until the tunnel has made new keys, the console can stay away for some seconds longer.
  systemd needs version 254 for `UpheldBy=`. Older versions ignore that line, and the socket can
  then stay closed after a quick restart of the interface.
- Do not order the socket after the service that sets the interface up, and leave it out of
  `sockets.target`. Most of these services, for example wg-quick and NetworkManager, start only
  after this target, so the start of the host would have a circle. systemd breaks a circle by
  leaving something out, and chance decides what: the socket, or the interface with everything
  that needs it. `systemd-analyze verify default.target` finds circles without starting anything
  (`Found ordering cycle`). It does not find a socket that waits for its interface while
  `sockets.target` waits for the socket. That holds up the start for 90 seconds, and
  `DefaultDependencies=no` in the drop-in prevents it.
- To install the drop-in or to change it, also in an installation that exists already: run
  `systemctl disable secagent-riskops-vpn.socket` with the old files, put the new ones in place,
  and run `systemctl daemon-reload`, `systemctl enable secagent-riskops-vpn.socket` and
  `systemctl restart secagent-riskops-vpn.socket`. Without the restart an open socket keeps its
  old address and interface. The restart ends open connections. `systemctl enable` remarks that
  the device unit does not exist; that is right, because systemd makes it when the interface
  appears. Look at `systemctl status secagent-riskops-vpn.socket` afterwards.
- `systemctl disable --now secagent-riskops-vpn.socket` closes the way in, and `systemctl enable
  --now` opens it again. `systemctl stop` alone does not close it: systemd opens the socket again
  as long as the interface is there.
- If another program has the port, systemd goes on trying and writes several lines a second into
  the journal. The socket opens by itself when the port is free; `systemctl disable --now` ends
  the attempts.
- For a name with other characters than letters and digits, `systemd-escape --path
  --suffix=device /sys/subsystem/net/devices/<name>` gives the unit for `WantedBy=` and
  `UpheldBy=`. `BindToDevice=` takes the plain name.

## Collector and exporter

Pass a private configuration file to `scripts/telemetry_collector.py --once --config`:

```json
{
  "endpoint": "http://127.0.0.1:8088/api/telemetry/batches",
  "state_dir": "/var/lib/secagent-riskops-collector",
  "sources": [
    {
      "id": "source-a",
      "hostname": "host-a",
      "token": "<GENERATE_A_PRIVATE_SOURCE_TOKEN>",
      "ssh_command": ["/usr/bin/ssh", "-T", "-F", "/etc/ssh/riskops.conf", "export-source-a"]
    }
  ]
}
```

Source IDs and hostnames must match the API configuration. Only loopback HTTP
or verified HTTPS endpoints are accepted. Configure SSH with pinned host keys,
`StrictHostKeyChecking=yes`, `BatchMode=yes`, and a dedicated identity.

On each source, install `scripts/journal_export.py` as a root-owned forced command
for a restricted SSH key. Its root-owned `/etc/secagent-riskops/export.json` selects
the local source and any fixed relay aliases:

```json
{"local_source_id": "source-a", "relays": {}}
```

Optional `relays` entries map an allowed source ID to `ssh_config` and `host`.
These values come exclusively from the root-owned file. A request cannot select
an arbitrary command, host, file, or journal unit. Configure the key with
`restrict` and a fixed `command`; do not grant shell or forwarding access.

The collector writes pending batches before transmission and advances its
cursor only after durable acknowledgement. Keep its state directory across
restarts. Initial collection covers the recent ten-minute window; unavailable
journal cursors produce a gap report, not a promise of complete history.

When a page comes back full (200 records, or an export cut short near its size
limit) the collector reads further pages in the same run, up to
`max_pages_per_run` (default 5) and `max_seconds_per_source` (default 20). Each
page is still spooled and durably acknowledged on its own.

The API keeps a per-source collection history (`/api/collection-issues`). It
separates **gaps**, where records may be missing, from **delays**, where records
arrive late but are not lost:

- Gaps: the coverage start, a lost cursor, a rotated journal. The interval runs
  from the last record already collected to the start of the recovery window;
  if the window overlaps what was collected, it is a notice, not a gap.
- Delays: an unreadable source, no batch for five minutes, a batch that waited
  in the spool, a backlog.

Gaps are never overwritten. After putting a restored database back into service,
`recovery_package.py mark-restored <database> <package>` records the restore
point.

## Stability and release checks

See [live stability](../docs/production-stability.md) for bounded automatic
retention, prepared-summary response states, safe timing diagnostics, and the
release/rollback acceptance procedure.

## Optional enrichment and maintenance

- `RISKOPS_GEOIP_DIRECTORY` selects offline DB-IP City/ASN databases. Use
  `scripts/update_geoip.py --directory <directory>` and the optional update timer.
  Lookup IPs are not sent to a geolocation API.
- `RISKOPS_ABUSEIPDB_KEY_FILE` points to a private key file readable by the API
  account. Only an explicit operator check sends the selected public IP to
  AbuseIPDB. Dashboard refresh and offline lookup do not make that request.
- Refresh is manual by default, with optional 1/5/15-minute intervals. Pagination
  includes total pages and direct page navigation.
- `scripts/backup_telemetry.py` creates verified SQLite copies (the directory needs
  a file system with hard links, so not FAT or exFAT) and keeps the
  newest seven; `--keep <n>` or `RISKOPS_BACKUP_KEEP=<n>` (one drop-in covers
  every ExecStart line of the unit) changes that. Store backups securely and
  separately from published source code.
- `scripts/verified_daily.py daily` makes the same copy, compresses it, reads it back
  and compares it, and keeps three such archives. The optional drop-in
  `deploy/systemd/verified-daily-backup.conf.example` uses it; see
  [small, verified daily copies](../docs/backup-serialization.md#small-verified-daily-copies).
  `scripts/sqlite_snapshot.py` is the space-saving way of copying that this program and
  the recovery package share.
- `scripts/recovery_package.py build --config <file> --output-dir <directory>`
  bundles what a restore actually needs: consistent snapshots of every
  configured database, the collector cursors that match them, and a manifest
  with SHA-256 digests, schema fingerprints and restore order. See
  `deploy/recovery-package.example.json`. Cursors are captured before the
  snapshots, so a restored cursor can only replay acknowledged events, never
  skip them; collection keeps running while a package is built. Pass
  `--recipient <40-hex-fingerprint>` to encrypt with `gpg` to a key whose
  private half is kept off the host, or `--allow-unencrypted` for a local
  staging copy. `verify <package>` re-checks the stored bytes; `verify
  <package> --deep` decrypts, unpacks and runs `integrity_check` on every
  database; `verify <package> --into <empty-directory>` leaves the verified
  contents behind for a restore drill.
  Recipients can also be listed under `recipients` in the configuration, which
  keeps fingerprints out of unit files; `--recipient` replaces that list.
- `scripts/backup_export.py` is the only thing a backup node's SSH key may run.
  Give the node a dedicated system account whose `~/.ssh/authorized_keys` is
  root-owned, and install the key there with `restrict,command="/usr/bin/python3
  -I .../backup_export.py --store <directory> --peer <name>"`. The store and its
  parents must be root-owned and not group- or world-writable; make the store
  `root:<account group> 0750` and build with `--share-group <account group>` so
  each published package is group-readable and only its `confirmations/`
  directory is group-writable. The peer name comes from the key, never from the
  client; the client may only `list`, `fetch <backup-id> <file> [<offset> [<length>]]`
  for a file that package's own manifest lists (whole, or the part it still lacks),
  and `ack <backup-id> <sha256>` once it holds the published object. It cannot supply
  a path, open a shell or forward a port, and its only write is its own confirmation
  record.
- `deploy/systemd/secagent-riskops-recovery-package.service` and `.timer` build
  one package a day and then prune. Both backup services use the same local
  lock, so overlapping scheduled or boot catch-up runs queue during normal
  command execution; execution order is not guaranteed.
  Install the shared lock and migrate **all** extra database drop-ins using
  [backup serialization](../docs/backup-serialization.md) before enabling them.
  That guide also covers stopping a holder and its waiting job safely. The unit reads
  `/etc/secagent-riskops/recovery-package.json`, encrypts with a public-only
  keyring in `/var/lib/secagent-riskops-recovery/gnupg`, and publishes to
  `/var/backups/secagent-riskops-packages` for the `riskops-backup` group.
- `deploy/systemd/secagent-riskops-offsite-status.service` and `.timer` run
  `scripts/offsite_status.py` every hour as `riskops-backup`. It reads the packages
  and their confirmations and leaves the console a small file with ages and sizes, so
  that a missing package, a node that stopped pulling or too little space for the next
  package raises an alarm. The units are optional; see
  [off-site copies](../docs/console-notifications.md#off-site-copies).
- `deploy/systemd/recovery-package-prune-first.conf.example` is an optional drop-in that
  removes confirmed packages before the build as well, so that one failed build does not
  make every later one fail. See
  [prune before the build](../docs/offline-recovery.md#prune-before-the-build).
- `scripts/pull_recovery_packages.py --target <ssh-destination> --destination
  <directory>` runs on the backup node. It pulls in parts over several connections,
  goes on where it was after a broken line or a restart, checks every file against
  the package's `SHA256SUMS`, publishes the copy only once it verifies, and then
  confirms it. The control node holds no credential for the backup node, so a
  compromised control node cannot delete what the node already pulled. See
  [download on the backup node](../docs/offline-recovery.md#download-on-the-backup-node).
  With `--keep <n>` it also removes
  [old packages](../docs/offline-recovery.md#old-packages-on-the-backup-node). Then a
  compromised control node can push the good copies out, but only two in 20 hours.
- `scripts/recovery_package.py prune <store> --keep <n> --require-confirmations
  <n>` reports which local packages an independent confirmed copy protects, and
  deletes them with `--apply`. It never goes below the retained generations,
  never touches a package whose manifest it cannot read, and refuses any package
  directory holding files it did not publish. Without confirmations it deletes
  no package, which is why a package timer is only safe once a node is pulling. It
  also removes what a killed build has left behind.
- `scripts/reparse_ssh_telemetry.py --database <absolute-path>` defaults to dry-run.
  Applying requires `--apply --backup <new-absolute-path>` and a maintenance pause
  for writers. Raw record identity and existing incident links are protected.

The five-minute incident rule counts abnormal SSH log lines, not distinct
connections. It does not provide a long-window slow-scan detector. Raw event
retention does not automatically remove incident evidence, and receipts leave one
day after their events; plan storage capacity and a matching
database/collector-state recovery strategy.
