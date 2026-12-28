#!/usr/bin/env python3
"""Record how old the newest recovery package and the newest confirmed copy of one are.

The API account may not read the package directory, so the account that serves the
backup node runs this script and leaves the console a small file with creation times,
the two sizes that tell how much space the next package needs, and counts: no names,
digests or addresses.

The package directory is only read, and the stored object is never opened: its size
is compared with the manifest. ``recovery_package.py verify`` checks the bytes.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time

# The unit runs python3 -I, which does not add this directory to the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from recovery_package import BACKUP_ID_RE, PackageError, read_confirmations, read_manifest  # noqa: E402

FORMAT = 'riskops-offsite-status-v1'
# Anything a damaged file can cause; PackageError and RecursionError are RuntimeErrors.
UNREADABLE = (RuntimeError, OSError, ValueError, LookupError, TypeError)


def measure(package: Path, manifest: dict, now: int) -> tuple[int, int, int]:
    """Creation time, captured and stored bytes. Refuse a package that lacks its sizes or the
    whole stored object, or that is dated in the future."""
    sealed = manifest.get('encryption') or manifest['archive']
    captured = manifest['archive']['captured_bytes']
    stored = (package / manifest['stored_object']).lstat()
    created = int(datetime.fromisoformat(manifest['created_at']).timestamp())
    if (not stat.S_ISREG(stored.st_mode) or stored.st_size != sealed['bytes'] or created > now
            or type(captured) is not int or captured < 0):
        raise PackageError('package is incomplete or dated in the future')
    return created, captured, stored.st_size


def last_confirmed(output: Path, now: int) -> list[int]:
    """What the previous run recorded, because the package itself may be gone.

    Rotation keeps the two newest packages and deletes confirmed ones beyond them. When
    the node misses a day, only unconfirmed packages are left here for a while.
    """
    try:
        value = json.loads(output.read_text(encoding='utf-8'))['newest_confirmed_at']
    except UNREADABLE:
        return []
    return [value] if type(value) is int and value <= now else []


def survey(store: Path, confirmed: list[int], now: int) -> dict:
    complete, unreadable = [], 0
    for package in store.iterdir():
        if package.is_symlink() or not package.is_dir() or not BACKUP_ID_RE.fullmatch(package.name):
            continue
        try:
            manifest = read_manifest(package)
            complete.append(measure(package, manifest, now))
        except UNREADABLE:
            if package.exists():  # Rotation may delete a package while it is being read.
                unreadable += 1
            continue
        try:
            if read_confirmations(package, manifest):
                confirmed = [*confirmed, complete[-1][0]]
        except UNREADABLE:
            pass  # A damaged confirmation proves nothing; the package itself is fine.
    created, captured, stored = max(complete, default=(None, None, None))
    return {'format': FORMAT, 'checked_at': now, 'newest_package_at': created,
            'newest_captured_bytes': captured, 'newest_stored_bytes': stored,
            'newest_confirmed_at': max(confirmed, default=None),
            'packages': len(complete) + unreadable, 'unreadable': unreadable}


def write_status(output: Path, status: dict) -> None:
    handle, temporary = tempfile.mkstemp(dir=output.parent, prefix=f'.{output.name}.', suffix='.tmp')
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            json.dump(status, stream, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)  # The API account reads it.
        os.replace(temporary, output)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--store', required=True, type=Path, help='directory with the published packages')
    parser.add_argument('--output', required=True, type=Path, help='status file to replace')
    args = parser.parse_args(argv)
    now = int(time.time())
    try:
        status = survey(args.store, last_confirmed(args.output, now), now)
        write_status(args.output, status)
    except OSError as error:
        # The last record stays; the console reports it as unknown once it is too old.
        print(f'offsite_status: {type(error).__name__}', file=sys.stderr)
        return 1
    print(json.dumps(status, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
