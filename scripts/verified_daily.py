#!/usr/bin/env python3
"""Private lossless compression of complete *local* SQLite daily snapshots.

Caller MUST own the existing exclusive maintenance flock in this process (flock
--exclusive --no-fork LOCK python this_script ...). This script never nests that
lock, edits a live DB, changes recovery packages or their copies, or calls a provider.

migrate converts every existing complete snapshot, without retention deletion.
daily runs the original backup helper with plaintext rotation disabled, verifies
and archives its new snapshot, then retains three verified logical snapshots.
Failures retain original plaintext until the new archive is durably verified.
"""
from datetime import datetime
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

FORMAT = 'riskops-local-sqlite-zstd-v1'
NAME = re.compile(r'live-[0-9]{8}T[0-9]{12}\.sqlite\Z', re.ASCII)
# What a killed run leaves behind: the folder of backup_telemetry.py, and the temporary files of archive_snapshot().
UNFINISHED = re.compile(r'\.incoming-[a-z0-9_]{8}\Z|\.(?:compress|manifest)-[a-z0-9_]{8}\.tmp\Z', re.ASCII)
UNFINISHED_SECONDS = 6 * 3600
CHUNK = 1024 * 1024
RESERVE = 512 * 1024 * 1024
ZSTD = '/usr/bin/zstd'
TIMEOUT = 7200
PROC_RETRIES = 50  # 50 x PROC_RETRY_DELAY: about 5 s per unreadable same-UID task, then fail closed
PROC_RETRY_DELAY = 0.1


class BackupError(RuntimeError):
    pass


def require(value, reason):
    if not value:
        raise BackupError(reason)


def fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def identity(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'unsafe_file')
    return {'dev': info.st_dev, 'ino': info.st_ino, 'size': info.st_size,
            'uid': info.st_uid, 'gid': info.st_gid, 'mode': stat.S_IMODE(info.st_mode),
            'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}


def same_file(path, expected):
    require(identity(path) == expected, 'file_changed')


def same_inode(left, right):
    return left['dev'] == right['dev'] and left['ino'] == right['ino']


def process_gone_or_lone_zombie(process):
    # /proc/PID/stat stays world-readable while /proc/PID/fd is root-owned
    # (task exiting, zombie, non-dumpable, or between setresuid and execve).
    # Only two such tasks provably hold no descriptors: a vanished task, and a
    # lone zombie, i.e. state Z (stat field 3) AND num_threads (stat field 20)
    # == 1. A zombie leader whose other threads still run (ps 'Zl', num_threads
    # > 1) keeps their shared descriptor table, possibly with the snapshot open
    # for writing, while its /proc/PID/fd is root-owned and empty; it is never
    # skipped. comm may contain ')', so fields are counted after the last ')':
    # fields[0] is stat field 3 and fields[17] is stat field 20.
    try:
        fields = (process / 'stat').read_bytes().rpartition(b')')[2].split()
    except (FileNotFoundError, ProcessLookupError):
        return True
    return fields[:1] == [b'Z'] and fields[17:18] == [b'1']


def scan_process(process, expected):
    if process.stat().st_uid != expected['uid']:
        return
    for descriptor in (process / 'fd').iterdir():
        try:
            info = descriptor.stat()
            if (info.st_dev, info.st_ino) != (expected['dev'], expected['ino']):
                continue
            lines = (process / 'fdinfo' / descriptor.name).read_text().splitlines()
            flags = [line.split()[1] for line in lines if line.startswith('flags:')]
            require(len(flags) == 1, 'writer_check_unavailable')
            require(int(flags[0], 8) & os.O_ACCMODE == os.O_RDONLY, 'open_writer')
        except (FileNotFoundError, ProcessLookupError):
            continue


def no_writers(path, expected):
    # Least-privileged check: same-UID writers only. Other UIDs cannot write
    # these owner-only/non-group-writable files; privileged root is trusted to
    # honor the maintenance lock. This is not a global writer-proof claim.
    require(expected['uid'] == os.geteuid() and expected['mode'] & 0o022 == 0, 'snapshot_ownership_required')
    for process in Path('/proc').iterdir():
        if not process.name.isdigit():
            continue
        for attempt in range(PROC_RETRIES + 1):
            try:
                scan_process(process, expected)
            except (FileNotFoundError, ProcessLookupError):
                pass
            except PermissionError:
                # Same-UID task whose /proc/PID/fd is root-owned.
                # Skip it only if it is gone or a lone zombie (state Z and
                # num_threads == 1); otherwise retry for about 5 s, then fail
                # closed with writer_check_unavailable.
                if process_gone_or_lone_zombie(process):
                    break
                require(attempt < PROC_RETRIES, 'writer_check_unavailable')
                time.sleep(PROC_RETRY_DELAY)
                continue
            break
    same_file(path, expected)


def validate_name(name):
    require(type(name) is str and NAME.fullmatch(name), 'unrecognized_snapshot')
    datetime.strptime(name[5:-7], '%Y%m%dT%H%M%S%f')


def validate_directory(directory, primary):
    require(directory.is_absolute() and primary.is_absolute(), 'absolute_paths_required')
    require(directory.is_dir() and not directory.is_symlink() and directory.resolve() == directory, 'unsafe_directory')
    require(primary.resolve().parent != directory, 'primary_directory_forbidden')
    info = primary.lstat()
    require(stat.S_ISREG(info.st_mode), 'primary_not_regular')


def assert_snapshot(path, primary):
    validate_name(path.name)
    state = identity(path)
    require(path.resolve() != primary.resolve() and not same_inode(state, identity(primary)), 'primary_database_forbidden')
    require(state['size'] > 0 and state['mode'] & 0o111 == 0, 'unsafe_snapshot')
    for suffix in ('-wal', '-shm', '-journal'):
        require(not os.path.lexists(str(path) + suffix), 'snapshot_sidecar_exists')
    no_writers(path, state)
    return state


def hash_file(path):
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        with os.fdopen(fd, 'rb') as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b''):
                digest.update(chunk)
    except BaseException:
        # fdopen owns the descriptor after successful construction.
        raise
    return digest.hexdigest()


def verify_plain(path, primary):
    state = assert_snapshot(path, primary)
    # This is an encoding change, not a new logical-integrity qualification.
    # The original daily producer quick-checks before publishing a complete
    # snapshot. Avoid repeating its random-I/O scan here: validate only the
    # SQLite header/page alignment, then prove every byte survives compression.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as handle:
        opened = os.fstat(handle.fileno())
        require((opened.st_dev, opened.st_ino) == (state['dev'], state['ino']), 'file_changed')
        header = handle.read(100)
    require(len(header) == 100 and header[:16] == b'SQLite format 3\x00', 'sqlite_header_invalid')
    encoded_page_size = int.from_bytes(header[16:18], 'big')
    page_size = 65536 if encoded_page_size == 1 else encoded_page_size
    require(512 <= page_size <= 65536 and page_size & (page_size - 1) == 0, 'sqlite_page_size_invalid')
    require(state['size'] >= page_size and state['size'] % page_size == 0, 'sqlite_file_size_invalid')
    digest = hash_file(path)
    same_file(path, state)
    return {'state': state, 'sha256': digest}


def stream(command, sink, *, stdin=None, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(command, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, 'codec_timeout')
            readable, _, _ = select.select([process.stdout], [], [], min(1, remaining))
            if not readable:
                continue
            chunk = os.read(process.stdout.fileno(), CHUNK)
            if not chunk:
                break
            sink(chunk)
        require(process.wait(timeout=max(.1, deadline - time.monotonic())) == 0, 'codec_failed')
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()


def verify_stream(archive, expected_size, expected_sha, sink=None):
    digest = hashlib.sha256()
    size = 0
    def receive(chunk):
        nonlocal size
        size += len(chunk)
        require(size <= expected_size, 'decoded_size_exceeded')
        digest.update(chunk)
        if sink is not None:
            sink(chunk)
    stream([ZSTD, '-q', '-d', '--stdout', '--memory=64MB', str(archive)], receive)
    require(size == expected_size and digest.hexdigest() == expected_sha, 'decoded_identity_mismatch')
    return {'size': size, 'sha256': digest.hexdigest()}


def manifest_path(archive):
    return archive.with_name(archive.name + '.manifest.json')


def read_manifest(archive):
    path = manifest_path(archive)
    identity(archive)
    state = identity(path)
    require(state['size'] <= 16 * 1024, 'manifest_too_large')
    value = json.loads(path.read_text())
    require(set(value) == {'format', 'original_name', 'size', 'sha256', 'archive_sha256', 'metadata'}, 'manifest_fields')
    require(value['format'] == FORMAT and archive.name == value['original_name'] + '.zst', 'manifest_binding')
    validate_name(value['original_name'])
    require(type(value['size']) is int and value['size'] > 0, 'manifest_size')
    for name in ('sha256', 'archive_sha256'):
        require(type(value[name]) is str and re.fullmatch('[0-9a-f]{64}', value[name]), 'manifest_hash')
    metadata = value['metadata']
    require(type(metadata) is dict and set(metadata) == {'uid', 'gid', 'mode', 'mtime_ns', 'atime_ns'}, 'manifest_metadata')
    require(all(type(item) is int and item >= 0 for item in metadata.values()), 'manifest_metadata_value')
    require(metadata['mode'] <= 0o777 and metadata['mode'] & 0o111 == 0, 'manifest_mode')
    same_file(path, state)
    return value


def verify_archive(archive, primary):
    state = identity(archive)
    require(not same_inode(state, identity(primary)), 'primary_database_forbidden')
    value = read_manifest(archive)
    require(hash_file(archive) == value['archive_sha256'], 'archive_hash_mismatch')
    verify_stream(archive, value['size'], value['sha256'])
    same_file(archive, state)
    # Bind manifest to the same verified bytes even if another process edited it.
    require(read_manifest(archive) == value, 'manifest_changed')
    return {'name': value['original_name'], 'archive': archive, 'manifest': value, 'state': state}


def publish(temporary, destination):
    # link gives atomic create-if-absent semantics, unlike replacing a collision.
    os.link(temporary, destination, follow_symlinks=False)
    temporary.unlink()


def archive_snapshot(path, primary, *, reserve=RESERVE):
    atime_ns = path.lstat().st_atime_ns
    proof = verify_plain(path, primary)
    original = proof['state']
    archive = path.with_name(path.name + '.zst')
    manifest = manifest_path(archive)
    require(not os.path.lexists(archive) and not os.path.lexists(manifest), 'archive_collision')
    temporaries = []
    published = []
    try:
        fd, name = tempfile.mkstemp(prefix='.compress-', suffix='.tmp', dir=path.parent)
        temporary = Path(name)
        temporaries.append(temporary)
        with os.fdopen(fd, 'wb') as output:
            source_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                source_info = os.fstat(source_fd)
                require((source_info.st_dev, source_info.st_ino) == (original['dev'], original['ino']), 'file_changed')
                def write(chunk):
                    capacity = os.statvfs(path.parent)
                    require(capacity.f_bavail * capacity.f_frsize >= reserve + len(chunk), 'free_space_reserve')
                    output.write(chunk)
                stream([ZSTD, '-q', '--single-thread', '-3', '--stdout'], write, stdin=source_fd)
            finally:
                os.close(source_fd)
            output.flush()
            os.fsync(output.fileno())
        same_file(path, original)
        verify_stream(temporary, original['size'], proof['sha256'])
        value = {'format': FORMAT, 'original_name': path.name, 'size': original['size'],
                 'sha256': proof['sha256'], 'archive_sha256': hash_file(temporary),
                 'metadata': {key: original[key] for key in ('uid', 'gid', 'mode', 'mtime_ns')}}
        value['metadata']['atime_ns'] = atime_ns
        fd, name = tempfile.mkstemp(prefix='.manifest-', suffix='.tmp', dir=path.parent)
        temporary_manifest = Path(name)
        temporaries.append(temporary_manifest)
        with os.fdopen(fd, 'w') as handle:
            json.dump(value, handle, sort_keys=True)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        publish(temporary, archive)
        published.append((archive, identity(archive)))
        publish(temporary_manifest, manifest)
        published.append((manifest, identity(manifest)))
        fsync_dir(path.parent)
        verify_archive(archive, primary)
        no_writers(path, original)
        same_file(path, original)
        # Last potentially destructive operation: a durably published, decoded,
        # byte-for-byte copy already exists and the immutable original is intact.
        path.unlink()
        fsync_dir(path.parent)
        return {'name': path.name, 'size': value['size'], 'sha256': value['sha256'],
                'archive_bytes': archive.stat().st_size}
    except BaseException:
        # Once plaintext is gone, retain the verified archive under every error.
        if path.exists():
            for destination, published_identity in reversed(published):
                try:
                    same_file(destination, published_identity)
                    destination.unlink()
                except (FileNotFoundError, BackupError):
                    pass
        raise
    finally:
        for temporary in temporaries:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def inventory(directory, primary):
    validate_directory(directory, primary)
    result = {}
    for path in sorted(directory.iterdir()):
        if NAME.fullmatch(path.name):
            validate_name(path.name)
            require(path.name not in result, 'duplicate_logical_snapshot')
            result[path.name] = {'path': path, 'kind': 'plain'}
        elif path.name.endswith('.sqlite.zst') and NAME.fullmatch(path.name[:-4]):
            name = path.name[:-4]
            require(name not in result, 'duplicate_logical_snapshot')
            result[name] = {'path': path, 'kind': 'archive'}
        elif path.name.startswith('live-') and (path.name.endswith(('-wal', '-shm', '-journal')) or '.manifest.json' in path.name):
            if path.name.endswith('.sqlite.zst.manifest.json'):
                archive = path.with_name(path.name[:-len('.manifest.json')])
                require(archive.exists(), 'orphan_manifest')
            else:
                raise BackupError('snapshot_sidecar_exists')
    return result


def verified_inventory(directory, primary):
    result = inventory(directory, primary)
    for record in result.values():
        if record['kind'] == 'archive':
            record['proof'] = verify_archive(record['path'], primary)
        else:
            record['proof'] = verify_plain(record['path'], primary)
    return result


def rotate(directory, primary, *, newest, keep=3):
    require(type(keep) is int and keep >= 3, 'minimum_three_snapshots')
    rows = verified_inventory(directory, primary)
    ordered = sorted(rows, reverse=True)
    require(ordered and newest == ordered[0] and rows[newest]['kind'] == 'archive', 'newest_verified_archive_required')
    removed = []
    # All kept snapshots have verified content before any removal begins.
    sizes = {name: (row['proof']['manifest'] if row['kind'] == 'archive' else row['proof']['state'])['size'] for name, row in rows.items()}
    for name in ordered[keep:]:
        if sizes[name] > 10 * sizes[newest]:  # The database was emptied or begun anew: a person decides about the last copies of the old one.
            continue
        for kept_name in ordered[:keep]:
            kept = rows[kept_name]
            same_file(kept['path'], kept['proof']['state'])
            if kept['kind'] == 'archive':
                require(read_manifest(kept['path']) == kept['proof']['manifest'], 'retained_manifest_changed')
        record = rows[name]
        path = record['path']
        same_file(path, record['proof']['state'])
        if record['kind'] == 'plain':
            no_writers(path, record['proof']['state'])
            path.unlink()
        else:
            require(read_manifest(path) == record['proof']['manifest'], 'manifest_changed')
            path.unlink()
            manifest_path(path).unlink()
        fsync_dir(directory)
        removed.append(name)
    return removed


def migrate(directory, primary):
    # Validate the entire set before converting the first original. No rotation.
    rows = verified_inventory(directory, primary)
    require(bool(rows), 'no_complete_snapshots')
    converted = []
    for name in sorted(rows, reverse=True):
        row = rows[name]
        if row['kind'] == 'plain':
            same_file(row['path'], row['proof']['state'])
            converted.append(archive_snapshot(row['path'], primary))
    after = verified_inventory(directory, primary)
    require(set(after) == set(rows), 'logical_snapshot_set_changed')
    return {'converted': len(converted), 'retained': len(after), 'retention_deleted': 0}


def remove_unfinished(directory):
    """Delete what killed runs have left behind. It can be as large as the database, and nothing uses it again.

    The caller holds the maintenance lock. A copy that somebody makes without it
    keeps writing, so only what has not changed for hours is removed.
    """
    removed = 0
    for path in sorted(directory.iterdir()):
        if not UNFINISHED.fullmatch(path.name) or path.is_symlink():
            continue
        try:
            parts = [path, *path.iterdir()] if path.is_dir() else [path]
            if time.time() - max(part.lstat().st_mtime for part in parts) < UNFINISHED_SECONDS:
                continue
            shutil.rmtree(path) if path.is_dir() else path.unlink()
        except (FileNotFoundError, PermissionError):  # Somebody is at work in there, or it belongs to another account.
            continue
        removed += 1
    for wal in sorted(directory.glob('live-*.sqlite-wal')):  # Left by a reader. An empty one holds nothing, and -shm is only its index.
        state = wal.lstat()
        if (NAME.fullmatch(wal.name[:-4]) and stat.S_ISREG(state.st_mode) and state.st_size == 0
                and time.time() - state.st_mtime >= UNFINISHED_SECONDS):
            wal.with_name(wal.name[:-3] + 'shm').unlink(missing_ok=True)
            wal.unlink()
    return removed


def daily(directory, primary, backup_script, *, keep=3):
    require(backup_script.is_absolute() and backup_script.is_file() and not backup_script.is_symlink(), 'unsafe_backup_script')
    require(type(keep) is int and keep >= 3, 'minimum_three_snapshots')
    backup_script = backup_script.resolve()  # Now: a link such as "current" can point elsewhere once the checks below are done.
    require(backup_script==Path(__file__).resolve().with_name('backup_telemetry.py'), 'unexpected_companion')
    unfinished = remove_unfinished(directory)
    before = verified_inventory(directory, primary)
    # Existing helper counts only plain files. Prevent all of its rotation;
    # logical retention runs here only after the new archive verifies.
    plaintext_count = sum(row['kind'] == 'plain' for row in before.values())
    require(os.environ.get('RISKOPS_SPARSE_SNAPSHOT')=='1', 'missing_companion')
    import runpy
    snapshot=runpy.run_path(str(backup_script.with_name('sqlite_snapshot.py')))
    largest=max((x['proof']['state']['size'] for x in before.values() if x['kind']=='archive'),default=0)
    required=snapshot['sparse_daily_requirement'](primary,largest)
    capacity = os.statvfs(directory)
    require(capacity.f_bavail * capacity.f_frsize >= required, 'snapshot_free_space_reserve')
    copy = subprocess.run([sys.executable, str(backup_script), '--database', str(primary),
                           '--directory', str(directory), '--keep', str(max(keep, plaintext_count + 1))],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if copy.returncode:  # Its last words, if they are only words: for example that the database is damaged or the disk full.
        words = copy.stderr.decode(errors='replace').strip().rpartition(': ')[2]
        require(not re.fullmatch('[a-z_ ]{1,60}', words), f'copy_failed: {words}')
        copy.check_returncode()
    after = inventory(directory, primary)
    require(set(before) < set(after) and len(after) == len(before) + 1, 'unexpected_backup_output')
    for name, row in before.items():
        require(after[name]['kind'] == row['kind'], 'previous_backup_changed')
        same_file(row['path'], row['proof']['state'])
    newest = next(iter(set(after) - set(before)))
    require(newest == max(after) and after[newest]['kind'] == 'plain', 'new_snapshot_not_latest')
    archive_snapshot(after[newest]['path'], primary, reserve=1024 * 1024 * 1024)
    removed = rotate(directory, primary, newest=newest, keep=keep)
    return {'created': 1, 'retained': len(inventory(directory, primary)), 'rotated': len(removed), 'unfinished_removed': unfinished}


def restore(archive, target, primary):
    require(target.is_absolute() and not os.path.lexists(target), 'restore_target_collision')
    require(target.resolve() != primary.resolve(), 'primary_database_forbidden')
    proof = verify_archive(archive, primary)
    value = proof['manifest']
    capacity = os.statvfs(target.parent)  # The copy comes back without holes: it needs its whole length.
    require(capacity.f_bavail * capacity.f_frsize >= value['size'] + RESERVE, 'free_space_reserve')
    fd, name = tempfile.mkstemp(prefix='.restore-', suffix='.tmp', dir=target.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as output:
            verify_stream(archive, value['size'], value['sha256'], output.write)
            output.flush()
            os.fsync(output.fileno())
            metadata = value['metadata']
            os.fchown(output.fileno(), metadata['uid'], metadata['gid'])
            os.fchmod(output.fileno(), metadata['mode'])
        os.utime(temporary, ns=(metadata['atime_ns'], metadata['mtime_ns']))
        sync_fd = os.open(temporary, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(sync_fd)
        finally:
            os.close(sync_fd)
        publish(temporary, target)
        fsync_dir(target.parent)
        return {'restored': True, 'size': value['size'], 'sha256': value['sha256']}
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def assert_lock_owned(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), 'unsafe_lock')
    device = (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
    found = False
    for line in Path('/proc/locks').read_text().splitlines():
        fields = line.split()
        if len(fields) < 8 or fields[1:4] != ['FLOCK', 'ADVISORY', 'WRITE'] or fields[4] != str(os.getpid()):
            continue
        parts = fields[5].split(':')
        if len(parts) == 3 and (int(parts[0], 16), int(parts[1], 16), int(parts[2])) == device:
            found = True
    require(found, 'exclusive_maintenance_lock_not_owned')


def interrupted(_signal, _frame):
    raise InterruptedError('backup_interrupted')


def main():
    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['migrate', 'daily', 'restore'])
    parser.add_argument('--database', required=True, type=Path)
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--lock-file', required=True, type=Path)
    parser.add_argument('--backup-script', type=Path)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--target', type=Path)
    parser.add_argument('--keep', type=int, default=3)
    args = parser.parse_args()
    os.umask(0o077)
    assert_lock_owned(args.lock_file)
    validate_directory(args.directory, args.database)
    # Files of another account would stop every later night of the service.
    require(args.action == 'restore' or args.directory.stat().st_uid == os.geteuid(), 'directory_ownership_required')
    if args.action == 'migrate':
        result = migrate(args.directory, args.database)
    elif args.action == 'daily':
        require(args.backup_script is not None, 'backup_script_required')
        result = daily(args.directory, args.database, args.backup_script, keep=args.keep)
    else:
        require(args.archive is not None and args.target is not None and args.archive.parent == args.directory, 'restore_arguments')
        result = restore(args.archive, args.target, args.database)
    print(json.dumps({'ok': True, **result}))


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        # Class name, fixed require() code and errno only: no paths or contents.
        number = getattr(error, 'errno', None)
        print(json.dumps({'ok': False, 'action': 'inspect_private_backup_record',
                          'error': type(error).__name__,
                          'code': str(error) if isinstance(error, BackupError) else None,
                          'errno': number if type(number) is int else None}))
        sys.exit(1)
