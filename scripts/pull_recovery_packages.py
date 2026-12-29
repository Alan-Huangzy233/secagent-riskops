#!/usr/bin/env python3
"""Pull finished recovery packages from a RiskOps control node onto this machine.

This runs on the backup node, not on the control node. The node opens the
connection, takes copies, verifies them and only then tells the control node a
copy exists; the control node holds no credential for this machine and cannot
reach in to delete what has already been pulled.

    pull_recovery_packages.py --target backup@control-node --destination /srv/riskops-backups

The control node's reply is data from another machine, so every identifier it
sends is checked against a pattern before it is used as a path, and every file
is checked against the package's own SHA256SUMS before it is published locally.
No finished package is ever deleted, unless --keep says how many are enough.

A package is fetched in parts, over several connections at once, and what has
arrived is kept: after a broken line, a stopped run or a restart of this machine
the download goes on where it was. A control node whose program is older sends
whole files only; it is asked for the whole file, over one connection.
"""
from __future__ import annotations

import argparse
from collections import deque
import contextlib
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import time

BACKUP_ID_RE = re.compile(r'rp-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z')
FILE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
DIGEST_RE = re.compile(r'[0-9a-f]{64}\Z')
# Trying these again changes nothing and could get this node banned.
LOCKED_OUT_RE = re.compile(r'Permission denied \(|Host key verification failed|Too many authentication failures')
CHECKSUM_NAME, MANIFEST_NAME = 'SHA256SUMS', 'manifest.json'
READ_CHUNK = 1 << 18
PART = 16 << 20                   # what one connection is asked for
SHORT_REPLY = 4 << 20             # the longest list, manifest or receipt that is accepted
RESERVE = 64 << 20                # room that stays free on this machine
STALL_SECONDS = 180               # a connection that is silent for so long is dead
QUIET_SECONDS = 60                # without a byte for so long the line itself is taken to be down
START_GAP = 0.5                   # sshd turns connections away when too many begin at once
FIRST_PAUSE, LAST_PAUSE = 5, 300  # seconds between two attempts while the line is down
SAVE_SECONDS = 15                 # how often the progress is written down
TELL_SECONDS = 600                # how often it is logged
FORGET_SECONDS = 7 * 86400        # unfinished packages that are no longer offered
DAY = 86400
FEWEST = 3                        # the smallest number that --keep takes
LEAVING, PACE = 2, 20 * 3600      # so many old packages are removed in so many seconds at most
LEDGER = 'removed.log'            # a line for every package that was removed; the pace is read from it


class PullError(RuntimeError):
    """The transfer was refused or could not be trusted."""


class LineError(PullError):
    """The connection failed. The same request may work a little later."""


class LockedOut(PullError):
    """The control node refuses this node, or it is not the one that is known here."""


class WholeFilesOnly(PullError):
    """The program of the control node is older and does not know parts."""


class Stopped(BaseException):
    """Somebody ended this run."""


def utc_now() -> str:
    return datetime.fromtimestamp(time.time(), timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'


def say(message: str) -> None:
    """A line for the log. Standard output carries the report and nothing else."""
    with contextlib.suppress(OSError):
        print(f'{utc_now()} {message}', file=sys.stderr, flush=True)


def ssh_command(args: argparse.Namespace, request: str) -> list[str]:
    # ssh uses the first value it is given, so --ssh-option can replace what comes after it. Connections
    # that share one line underneath would undo the gain of having several.
    return [args.ssh, '-o', 'BatchMode=yes', '-o', f'ConnectTimeout={args.connect_timeout}', *args.ssh_option,
            '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=6', '-o', 'LogLevel=INFO',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none', args.target, request]


class Stream:
    """One request on a connection of its own."""

    def __init__(self, args: argparse.Namespace, request: str) -> None:
        self.process = subprocess.Popen(ssh_command(args, request), stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        os.set_blocking(self.process.stderr.fileno(), False)
        self.heard, self.words = time.monotonic(), b''

    def fileno(self) -> int:
        return self.process.stdout.fileno()

    def read(self, limit: int) -> bytes:
        self.heard = time.monotonic()
        return os.read(self.fileno(), limit)

    def listen(self) -> None:
        """Take what ssh says on the side; it would stand still if nobody did."""
        with contextlib.suppress(BlockingIOError):
            while words := os.read(self.process.stderr.fileno(), READ_CHUNK):
                self.words = (self.words + words)[-2048:]

    def failure(self) -> PullError | None:
        """Why the stream has ended; None when the control node says that this was all."""
        try:
            code = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            return LineError('ssh does not end')
        self.listen()
        if code == 0:
            return None
        words = self.words.decode('utf-8', 'replace').strip()
        text = ''.join(c if c.isprintable() else '?' for c in words.splitlines()[-1])[:300] if words else f'ssh ended with {code}'
        if code == 2:  # The answer of the export program itself; ssh reports its own trouble with 255.
            return (WholeFilesOnly if 'not understood' in words or 'usage:' in words else PullError)(text)
        return (LockedOut if LOCKED_OUT_RE.search(words) else LineError)(text)

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process.wait()
        self.process.stdout.close()
        self.process.stderr.close()

    def gone(self) -> bool:
        """Whether a connection that has delivered everything has ended; it gets ten seconds for that."""
        if self.process.poll() is None and time.monotonic() - self.heard < 10:
            return False
        self.close()
        return True


def answer(args: argparse.Namespace, request: str) -> bytes:
    """The reply to a short request, asked again while the line is down."""
    began, pause = time.monotonic(), FIRST_PAUSE
    words = request.split()
    what = f'fetching {words[2]}' if words[0] == 'fetch' else words[0]
    while True:
        stream, data = Stream(args, request), bytearray()
        try:
            while select.select([stream], [], [], STALL_SECONDS)[0]:
                stream.listen()
                chunk = stream.read(READ_CHUNK)
                data += chunk
                if len(data) > SHORT_REPLY:
                    raise PullError(f'{what}: the reply is too long')
                if not chunk:
                    problem = stream.failure()
                    break
            else:
                problem = LineError(f'silent for {STALL_SECONDS} s')
        finally:
            stream.close()
        if problem is None:
            return bytes(data)
        if not isinstance(problem, LineError) or time.monotonic() - began + pause > args.patience * 60:
            raise type(problem)(f'{what} failed: {problem}')
        say(f'{what} failed: {problem}; trying again in {pause} s')
        time.sleep(pause)
        pause = min(2 * pause, LAST_PAUSE)


def ask(args: argparse.Namespace, request: str) -> dict:
    try:
        reply = json.loads(answer(args, request).decode('utf-8'))
    except (ValueError, RecursionError) as error:
        raise PullError(f'{request.split()[0]} returned something that is not JSON') from error
    if not isinstance(reply, dict):
        raise PullError(f'{request.split()[0]} returned an unexpected reply')
    return reply


def sync_directory(path: Path) -> None:
    handle = os.open(path, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def write_file(path: Path, data: bytes) -> None:
    """Either the old content or the new one is there afterwards, also after a power failure."""
    temporary = path.with_name(f'.{path.name}.tmp')
    with temporary.open('wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def digest_file(path: Path) -> str:
    """The digest of what the disk holds, not of what memory remembers."""
    sha = hashlib.sha256()
    with path.open('rb') as handle:
        os.fsync(handle.fileno())
        if hasattr(os, 'posix_fadvise'):
            os.posix_fadvise(handle.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        while chunk := handle.read(1 << 20):
            sha.update(chunk)
    return sha.hexdigest()


class Download:
    """The object of one package on its way: a file that is filled in several places at once.

    ``done[n]`` bytes of part n have arrived, always counted from the beginning
    of the part. The record is written after the bytes it counts have reached
    the disk, so it is never ahead of them, whatever happens to this machine.
    """

    def __init__(self, entry: dict, path: Path, record: Path) -> None:
        self.name, self.size, self.record = entry['backup_id'], entry['stored_bytes'], record
        self.mark = {'format': 1, 'object': entry['stored_object'], 'sha256': entry['sha256'],
                     'bytes': self.size, 'part': PART}
        self.file = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        self.done = self.recorded()
        self.have = self.kept = self.told_have = self.saved_have = sum(self.done)
        self.heard = self.saved = self.told = time.monotonic()
        self.trouble, self.unsure = '', False

    def length(self, part: int) -> int:
        return min(PART, self.size - part * PART)

    def recorded(self) -> list[int]:
        """What an earlier run wrote down, or nothing if that does not fit this object in every point."""
        count = -(-self.size // PART)
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError):
            record = json.loads(self.record.read_text(encoding='utf-8'))
            done = record.pop('done')
            end = max([part * PART + n for part, n in enumerate(done) if n], default=0)
            if (record == self.mark and len(done) == count and os.fstat(self.file).st_size >= end
                    and all(type(n) is int and 0 <= n <= self.length(part) for part, n in enumerate(done))):
                return done
        self.record.unlink(missing_ok=True)  # Or a later run could believe it, once the file has grown again.
        os.ftruncate(self.file, 0)
        return [0] * count

    def missing(self) -> list[int]:
        return [part for part, n in enumerate(self.done) if n < self.length(part)]

    def store(self, at: int, chunk: bytes) -> None:
        """Keep what is new. Bytes that are here already are passed over when a whole file is sent again."""
        self.heard = time.monotonic()
        view = memoryview(chunk)
        while view:
            part, inside = divmod(at, PART)
            piece, known = view[:PART - inside], self.done[part] - inside
            if known < 0:
                raise PullError('a part of the object would be left out')
            fresh = piece[known:]
            while fresh:
                written = os.pwrite(self.file, fresh, part * PART + self.done[part])
                self.done[part] += written
                self.have += written
                fresh = fresh[written:]
            at += len(piece)
            view = view[len(piece):]

    def save(self) -> None:
        if self.unsure:
            return
        try:
            os.fsync(self.file)
        except OSError:
            self.unsure = True  # The next attempt would succeed, although the disk lacks some of the bytes.
            raise
        write_file(self.record, json.dumps({**self.mark, 'done': self.done}).encode('utf-8'))
        self.saved, self.saved_have = time.monotonic(), self.have

    def tell(self, connections: int) -> None:
        now = time.monotonic()
        rate = (self.have - self.told_have) / max(now - self.told, 0.001) / 1000
        say(f'{self.name}: {100 * self.have // self.size} % of {self.size / 1e6:.0f} MB, {rate:.0f} KB/s, '
            f'{connections} connections' + (f', last trouble: {self.trouble}' if self.trouble else ''))
        self.told, self.told_have, self.trouble = now, self.have, ''

    def housekeeping(self, connections: int) -> None:
        now = time.monotonic()
        if self.have != self.saved_have and now - self.saved >= SAVE_SECONDS:
            self.save()
        if now - self.told >= (15 if sys.stderr.isatty() else TELL_SECONDS):
            self.tell(connections)

    def close(self) -> None:
        try:
            self.save()
        finally:
            os.close(self.file)


class Slot:
    """The place of one connection. After a failure it rests before the next one, longer every time."""

    def __init__(self) -> None:
        self.stream: Stream | None = None
        self.alone = False  # Whether the connection was begun as the only one, to see if the line is back.
        self.part = self.at = self.left = 0
        self.pause, self.ready = FIRST_PAUSE, 0.0


def fetch_missing(args: argparse.Namespace, entry: dict, download: Download, whole: bool) -> None:
    """Fetch every part that is missing, or the whole file over a single connection.

    One connection goes ahead and the others follow when data flows. So a line
    that is down, a refused key or an older control node meets a single attempt
    at a time, with a growing pause after each, and not one from every slot.
    """
    request = f'fetch {entry["backup_id"]} {entry["stored_object"]}'
    slots = [Slot() for _ in range(1 if whole else args.connections)]
    waiting = deque([0] if whole else download.missing())
    leaving: list[Stream] = []
    start, pause, flowed = 0.0, FIRST_PAUSE, -QUIET_SECONDS
    try:
        while waiting or any(slot.stream for slot in slots):
            now, wake = time.monotonic(), 0.5
            flowing = now - flowed < QUIET_SECONDS
            for slot in slots:
                if slot.stream or not waiting or not flowing and any(other.stream for other in slots):
                    continue
                due = max(slot.ready, start) if flowing else start
                if now < due:
                    wake = min(wake, due - now)
                    continue
                slot.part = waiting.popleft()
                slot.at, slot.left = 0, download.size
                if not whole:
                    slot.at = slot.part * PART + download.done[slot.part]
                    slot.left = download.length(slot.part) - download.done[slot.part]
                slot.stream = Stream(args, request if whole else f'{request} {slot.at} {slot.left}')
                start, slot.alone = now + START_GAP, not flowing
            busy = {slot.stream: slot for slot in slots if slot.stream}
            ready = select.select(list(busy), [], [], wake)[0]
            for stream, slot in busy.items():
                stream.listen()
                if stream in ready:
                    chunk = stream.read(min(READ_CHUNK, slot.left))
                    if chunk:
                        download.store(slot.at, chunk)
                        slot.at, slot.left = slot.at + len(chunk), slot.left - len(chunk)
                        flowed, pause, slot.pause = stream.heard, FIRST_PAUSE, FIRST_PAUSE
                        if not slot.left:
                            slot.stream = None
                            leaving.append(stream)
                        continue
                    problem = stream.failure() or PullError('the control node sent less than it announced')
                elif time.monotonic() - stream.heard > STALL_SECONDS:
                    problem = LineError(f'silent for {STALL_SECONDS} s')
                else:
                    continue
                stream.close()
                slot.stream = None
                now = time.monotonic()
                if whole or not isinstance(problem, LineError) or now - download.heard + pause > args.patience * 60:
                    raise type(problem)(f'fetching {entry["stored_object"]} failed: {problem}')
                download.trouble = str(problem)
                waiting.appendleft(slot.part)
                if slot.alone and now - flowed >= QUIET_SECONDS:
                    start, pause = now + pause, min(2 * pause, LAST_PAUSE)
                else:  # Connections that were lost together are one trouble; their pauses must not add up.
                    slot.ready, slot.pause = now + slot.pause, min(2 * slot.pause, LAST_PAUSE)
            leaving = [stream for stream in leaving if not stream.gone()]
            download.housekeeping(sum(1 for slot in slots if slot.stream))
    finally:
        for stream in leaving + [slot.stream for slot in slots if slot.stream]:
            stream.close()


def fetch_object(args: argparse.Namespace, entry: dict, download: Download) -> None:
    whole, pause = False, FIRST_PAUSE
    while download.have < download.size:
        have, heard = download.have, download.heard
        try:
            fetch_missing(args, entry, download, whole)
        except WholeFilesOnly:
            if whole:
                raise
            if pause == FIRST_PAUSE:
                say(f'{entry["backup_id"]}: the control node cannot send parts yet; asking for the whole file')
            whole = True
        except LineError as error:
            # A whole file that breaks off before the point that was reached already is left to the next run.
            in_vain = download.heard > heard and download.have == have
            if not whole or in_vain or time.monotonic() - download.heard + pause > args.patience * 60:
                raise
            say(f'{error}; trying again in {pause} s')
            time.sleep(pause)
            whole, pause = False, min(2 * pause, LAST_PAUSE)  # It may have been updated in the meantime.


def checksum_lines(path: Path) -> dict[str, str]:
    listed = {}
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition('  ')
        if not DIGEST_RE.fullmatch(digest) or not FILE_RE.fullmatch(name):
            raise PullError(f'{CHECKSUM_NAME} is malformed')
        listed[name] = digest
    if not listed:
        raise PullError(f'{CHECKSUM_NAME} is empty')
    return listed


def validated(entry: object) -> dict:
    """Treat the control node's listing as input, not as instructions."""
    if not isinstance(entry, dict):
        raise PullError('listing holds an unexpected entry')
    backup_id, stored = entry.get('backup_id'), entry.get('stored_object')
    files, digest, size = entry.get('files'), entry.get('sha256'), entry.get('stored_bytes')
    if not isinstance(backup_id, str) or not BACKUP_ID_RE.fullmatch(backup_id):
        raise PullError('listing holds an unusable backup id')
    if not isinstance(stored, str) or not FILE_RE.fullmatch(stored) or stored in (CHECKSUM_NAME, MANIFEST_NAME):
        raise PullError(f'{backup_id}: listing holds an unusable object name')
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise PullError(f'{backup_id}: listing holds an unusable digest')
    if type(size) is not int or not 0 < size < 1 << 50:
        raise PullError(f'{backup_id}: listing holds an unusable size')
    if not isinstance(files, list) or stored not in files:
        raise PullError(f'{backup_id}: listing does not offer its own object')
    for name in files:
        if not isinstance(name, str) or not FILE_RE.fullmatch(name):
            raise PullError(f'{backup_id}: listing holds an unusable file name')
    return {'backup_id': backup_id, 'stored_object': stored, 'files': list(files), 'sha256': digest,
            'stored_bytes': size, 'confirmed_by_you': bool(entry.get('confirmed_by_you'))}


def untouched_seconds(path: Path) -> float:
    """How long nothing has changed in a directory of unfinished files."""
    times = [path.stat().st_mtime, *(item.stat().st_mtime for item in path.iterdir())]
    return time.time() - max(times)


def collect(args: argparse.Namespace, entry: dict, destination: Path) -> dict:
    """Bring the parts together in a hidden directory and publish it only once everything verifies."""
    backup_id, stored = entry['backup_id'], entry['stored_object']
    parts, record = destination / f'.{backup_id}.parts', destination / f'.{backup_id}.parts.json'
    parts.mkdir(mode=0o700, exist_ok=True)
    digests = {}
    for name in entry['files']:
        if name != stored:
            data = answer(args, f'fetch {backup_id} {name}')
            write_file(parts / name, data)
            digests[name] = hashlib.sha256(data).hexdigest()
    if CHECKSUM_NAME not in digests:
        raise PullError(f'{backup_id}: the package published no {CHECKSUM_NAME}')
    listed = checksum_lines(parts / CHECKSUM_NAME)
    for name, digest in listed.items():
        if name not in entry['files']:
            raise PullError(f'{backup_id}: {name} is listed but was not offered')
        if digest != (entry['sha256'] if name == stored else digests[name]):
            raise PullError(f'{backup_id}: {name} does not match {CHECKSUM_NAME}')
    download = Download(entry, parts / stored, record)
    try:
        short = download.size - download.have + RESERVE - shutil.disk_usage(parts).free
        if short > 0:
            raise PullError(f'{backup_id}: this machine lacks {short / 1e6:.0f} MB of free space for it')
        say(f'{backup_id}: {download.size / 1e6:.0f} MB, {download.have / 1e6:.0f} MB of it already here')
        fetch_object(args, entry, download)
    finally:
        download.close()
    say(f'{backup_id}: complete, now read back and compared')
    if digest_file(parts / stored) != entry['sha256']:
        # Nobody can say which part is wrong, so nothing of it can be kept.
        shutil.rmtree(parts)
        record.unlink(missing_ok=True)
        raise PullError(f'{backup_id}: {stored} does not match {CHECKSUM_NAME}')
    for path in parts.iterdir():
        if path.name not in entry['files']:
            path.unlink()
    with contextlib.suppress(OSError):
        os.utime(parts)  # When it came, not when the download began. Only --keep looks at that.
    sync_directory(parts)
    os.replace(parts, destination / backup_id)
    record.unlink(missing_ok=True)
    return {'backup_id': backup_id, 'bytes': download.size, 'sha256': entry['sha256'],
            'files': sorted(set(entry['files'])), 'kept_from_earlier_runs': download.kept}


def already_held(destination: Path, entry: dict) -> bool:
    folder = destination / entry['backup_id']
    if not os.path.lexists(folder):
        return False
    stored = folder / entry['stored_object']
    if not stored.is_file() or stored.stat().st_size != entry['stored_bytes']:
        raise PullError(f'{entry["backup_id"]}: the folder of this name holds no complete copy; '
                        'move it away to have the package fetched again')
    return True


def intact(folder: Path, entry: dict | None = None) -> bool:
    """Whether every file of a copy that was here before is right, read back from the disk."""
    try:
        listed = checksum_lines(folder / CHECKSUM_NAME)
        return ((entry is None or listed.get(entry['stored_object']) == entry['sha256'])
                and all(digest_file(folder / name) == digest for name, digest in listed.items()))
    except (PullError, FileNotFoundError):
        return False


def seconds(text: str, form: str) -> float | None:
    """A time in UTC as seconds, or None if there is no such time."""
    try:
        return datetime.strptime(text, form).replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def looked_at(folder: Path) -> tuple[float, str]:
    """When a finished package came, and why it counts as no copy, if it does. What is in its files was compared then."""
    try:
        if any((folder / name).stat().st_size > SHORT_REPLY for name in (CHECKSUM_NAME, MANIFEST_NAME)):
            return 0, 'its manifest or its list of files is too long'
        listed = checksum_lines(folder / CHECKSUM_NAME)
        try:
            # Reading a number with a million digits would take very long.
            manifest = json.loads((folder / MANIFEST_NAME).read_text(encoding='utf-8'), parse_int=lambda digits: int(digits[:20]))
            stored, size = str(manifest['stored_object']), (manifest.get('encryption') or manifest['archive'])['bytes']
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return 0, 'its manifest cannot be understood'
        if (stored not in listed or not all((folder / name).is_file() for name in listed)
                or (folder / stored).stat().st_size != size):
            return 0, 'something of it is missing'
        written, came = seconds(folder.name[3:19], '%Y%m%dT%H%M%SZ'), folder.stat().st_mtime
    except (FileNotFoundError, PullError):
        return 0, 'something of it is missing'
    if written is None:
        return 0, 'its name holds no possible time'
    if max(written, came) > time.time() + DAY:
        return 0, ('its name' if written > came else 'the time of its folder') + ' lies in the future, or the clock of this machine is behind'
    return came, ''


def judged(destination: Path, offered: set[str], keep: int) -> tuple[list[tuple[Path, str]], list[Path], list[Path]]:
    """Every finished package here with the reason why it stays, or none if it is old; the good ones, the newest first; and
    those that count as no copy and stay for somebody to look at.

    There are ``keep`` places. They are given in turn to the newest by name and to the one that came last. As long as packages
    come in the order of their names, these are the newest ones. A wrong clock, here or on the control node, spoils only one of
    the two orders, and so about half of the places.
    """
    found = {}
    for folder in destination.glob('rp-*'):
        if BACKUP_ID_RE.fullmatch(folder.name):
            try:
                if stat.S_ISDIR(folder.lstat().st_mode):  # Links and files of somebody else are none of our business.
                    found[folder] = looked_at(folder)
            except OSError as error:
                found[folder] = 0, f'it cannot be read: {error.strerror}'
    order = sorted(found, reverse=True)
    good = [folder for folder in order if not found[folder][1]]
    last = sorted(good, key=lambda folder: found[folder][0], reverse=True)
    newest = list(dict.fromkeys(folder for pair in zip(good, last) for folder in pair))[:keep]
    return [(folder, found[folder][1] or ('it is one of the newest' if folder in newest else 'the control node still offers it'
                                          if folder.name in offered else '')) for folder in order
            ], good, [folder for folder in order if found[folder][1]]


def old_packages(args: argparse.Namespace, offered: set[str], report: dict) -> tuple[list[tuple[Path, str]], list[Path], list[Path]]:
    """What the rule says of every package here; the old ones, the oldest first; and the good ones, the newest first."""
    packages, good, odd = judged(args.destination, offered, args.keep)
    for folder, why in packages:
        if folder in odd:
            told(report, 'look_at', folder.name, f'{why}; it counts as no copy, please look at it')
    return packages, [folder for folder, why in reversed(packages) if not why], good


def read_back(newest: Path) -> None:
    """Before anything goes, the newest copy has to be right on the disk."""
    try:
        right = intact(newest)
    except OSError:
        right = False
    if not right:
        raise PullError(f'{newest.name}, the newest copy on this machine, is damaged, so nothing goes in this run; please look at this disk, '
                        'move the copy away today and start the program again, then it is fetched anew')


def places(destination: Path) -> int:
    """How many old packages may go now. A mistake, or a control node in wrong hands, must not empty this machine at once."""
    now, recent = time.time(), 0
    with contextlib.suppress(FileNotFoundError):
        for line in (destination / LEDGER).read_text(encoding='utf-8', errors='replace').splitlines():
            at = seconds(line.partition(' ')[0], '%Y-%m-%dT%H:%M:%S.%fZ')
            recent += at is not None and abs(now - at) < PACE  # Also when the clock was put back meanwhile.
    return max(0, LEAVING - recent)


def told(report: dict, kind: str, backup_id: str, problem: str) -> None:
    report[kind].append({'backup_id': backup_id, 'problem': f'{backup_id}: {problem}'})
    say(f'{backup_id}: {problem}')


def noted(destination: Path, backup_id: str, words: str, again: bool) -> bool:
    """Add a line to the ledger, or none if it names the package and ``again`` is not wanted. Of a line that does not
    fit on the disk nothing stays."""
    with contextlib.suppress(OSError):
        handle = os.open(destination / LEDGER, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            size, line = os.fstat(handle).st_size, f'{utc_now()} {backup_id} {words}\n'.encode('utf-8')
            if not again and backup_id.encode('ascii') in os.pread(handle, size, 0):
                return True
            if size and os.pread(handle, 1, size - 1) != b'\n':
                line = b'\n' + line  # Somebody has edited it, or the power has failed.
            with contextlib.suppress(OSError):
                if os.write(handle, line) == len(line):
                    os.fsync(handle)
                    return True
            os.ftruncate(handle, size)
        finally:
            os.close(handle)
    return False


def discard(destination: Path, hidden: Path, report: dict, again: bool) -> bool:
    """Delete an old package that has its hidden name already. False if the ledger cannot tell of it; the pace depends on that."""
    backup_id, written = hidden.name[1:].partition('.')[0], False
    try:
        size = sum(item.lstat().st_size for item in hidden.iterdir())
        words = f'{size} bytes, old, no longer kept'
        written = noted(destination, backup_id, words, again)
        shutil.rmtree(hidden)
    except OSError as error:
        told(report, 'failed', backup_id, f'it is old, but cannot be deleted: {error.strerror}; what is left is in {hidden.name}')
        return written
    report['removed'].append(backup_id)
    say(f'{backup_id}: old, removed, {size / 1e6:.0f} MB')
    return written or noted(destination, backup_id, words, again)  # A full disk has room only now.


def remove_old(args: argparse.Namespace, offered: set[str], report: dict) -> None:
    """Let old packages go. This comes before the fetching, because a new package may need the room."""
    destination = args.destination
    _, old, good = old_packages(args, offered, report)
    if not offered:
        return  # A control node that offers nothing at all is in trouble itself. Then every copy counts.
    left, waiting = places(destination) if old else 0, len(old)
    if left:
        read_back(good[0])
        try:
            os.close(os.open(destination / LEDGER, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600))
        except OSError as error:
            if error.errno not in (errno.ENOSPC, errno.EDQUOT):  # Without its lines there would be no pace. Room comes with the first removal.
                raise PullError(f'nothing goes, because {LEDGER} cannot be written: {error.strerror}') from None
    for folder in old:
        if not left:
            break
        hidden = destination / f'.{folder.name}.old'
        try:
            os.replace(folder, hidden)  # From here on it is gone; the next run finishes what is cut off now.
        except OSError as error:
            told(report, 'failed', folder.name, f'it is old, but cannot be removed: {error.strerror}')
            continue
        left, waiting = left - 1, waiting - 1
        sync_directory(destination)
        if not discard(destination, hidden, report, again=True):
            raise PullError(f'nothing more goes in this run, because {LEDGER} cannot be written')
    if waiting:
        say(f'{waiting} more old packages here; {LEAVING} in {PACE // 3600} hours go at most')


def confirm(args: argparse.Namespace, entry: dict, destination: Path) -> None:
    """After this the control node may delete its own copy, so ours has to be safe on the disk first."""
    sync_directory(destination)
    ask(args, f'ack {entry["backup_id"]} {entry["sha256"]}')


def forget(destination: Path, offered: set[str], report: dict) -> None:
    """Remove beginnings that nobody will finish: of packages that the control node stopped offering, and
    those of an earlier version of this program, which always starts again. And the rest of an old package
    whose removal was cut off."""
    for folder in destination.glob('.rp-*'):
        backup_id, _, kind = folder.name[1:].partition('.')
        if BACKUP_ID_RE.fullmatch(backup_id) and kind == 'old':
            discard(destination, folder, report, again=False)
        if not BACKUP_ID_RE.fullmatch(backup_id) or kind not in ('parts', 'partial') or kind == 'parts' and backup_id in offered:
            continue
        try:
            if untouched_seconds(folder) > (3600 if kind == 'partial' else FORGET_SECONDS):
                shutil.rmtree(folder)
                (destination / f'{folder.name}.json').unlink(missing_ok=True)
        except OSError as error:
            say(f'cannot remove {folder.name}: {error}')


@contextlib.contextmanager
def alone(destination: Path):
    """Two runs at once would fetch the same package twice over the same line."""
    handle = os.open(destination, os.O_RDONLY)
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PullError('another run is still at work here; it also fetches what has been added since') from None
        except OSError as error:
            say(f'cannot find out whether another run is at work here: {error.strerror}')
        yield
    finally:
        os.close(handle)


def offered_ids(packages: list) -> set[str]:
    """What the control node offers, also when the rest of an entry is unusable."""
    return {raw['backup_id'] for raw in packages
            if isinstance(raw, dict) and isinstance(raw.get('backup_id'), str) and BACKUP_ID_RE.fullmatch(raw['backup_id'])}


def listing(args: argparse.Namespace) -> list:
    packages = ask(args, 'list').get('packages')
    if not isinstance(packages, list):
        raise PullError('the control node did not return a package list')
    return packages


def show_old(args: argparse.Namespace, report: dict) -> None:
    """Say what the rule means for every package here, and change nothing."""
    offered = offered_ids(listing(args))
    packages, old, good = old_packages(args, offered, report)
    if old and offered:
        try:
            read_back(good[0])
        except PullError as error:
            old = []
            report['failed'].append({'backup_id': None, 'problem': f'old packages: {error}'})
    else:
        old = []
    ledger = args.destination / LEDGER
    known = ledger.read_text(encoding='utf-8', errors='replace') if ledger.exists() else ''
    rest = sum(folder.name[1:-4] not in known for folder in args.destination.glob('.rp-*.old'))  # The next run counts them first.
    now = old[:max(0, places(args.destination) - rest)]
    report['packages'] = [
        {'backup_id': folder.name, 'goes': folder in old, 'why': why or (
            'nothing goes while the control node offers nothing' if not offered else 'nothing goes while the newest copy is damaged' if not old
            else 'it is old and would go now' if folder in now else f'it is old and goes later, {LEAVING} in {PACE // 3600} hours at most')}
        for folder, why in packages]


def pull(args: argparse.Namespace, report: dict) -> None:
    seen: set[str] = set()
    first = True
    while True:
        packages = listing(args)
        entries = []
        for raw in packages:
            try:
                entries.append(validated(raw))
            except PullError as error:  # One unusable entry must not keep the others from being fetched.
                trouble = {'backup_id': None, 'problem': str(error)}
                if trouble not in report['failed']:
                    report['failed'].append(trouble)
                    say(str(error))
        if first:
            forget(args.destination, {entry['backup_id'] for entry in entries}, report)
            if args.keep:
                try:
                    remove_old(args, offered_ids(packages), report)
                except (PullError, OSError) as error:  # No reason not to fetch.
                    report['failed'].append({'backup_id': None, 'problem': f'old packages: {error}'})
                    say(f'old packages: {error}')
        first = fetched = False
        for entry in entries:
            backup_id = entry['backup_id']
            if backup_id in seen:
                continue
            seen.add(backup_id)
            try:
                if already_held(args.destination, entry):
                    if not entry['confirmed_by_you'] and not args.no_confirm:
                        if not intact(args.destination / backup_id, entry):
                            raise PullError(f'{backup_id}: the copy on this machine is damaged; '
                                            'move it away to have the package fetched again')
                        confirm(args, entry, args.destination)
                    report['skipped'].append(backup_id)
                    continue
                if args.limit and len(report['pulled']) >= args.limit:
                    report['skipped'].append(backup_id)
                    continue
                collected = collect(args, entry, args.destination)
                report['pulled'].append(collected)
                fetched = True
                if not args.no_confirm:
                    confirm(args, entry, args.destination)
                    collected['confirmed'] = True
            except (PullError, OSError, subprocess.SubprocessError) as error:
                report['failed'].append({'backup_id': backup_id, 'problem': str(error)})
                say(str(error))
                # Trouble with one package must not keep the others from being fetched. A refusal or a dead line concerns all.
                if isinstance(error, LockedOut) or isinstance(error, LineError) and not args.keep_going:
                    raise
        if not fetched:
            return
        # Hours may have passed. What the control node has finished since then is fetched as well.


def enough(text: str) -> int:
    if not text.isdecimal() or int(text) < FEWEST:
        raise argparse.ArgumentTypeError(f'must be a whole number, at least {FEWEST}')
    return int(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--target', required=True, help='ssh destination of the control node, e.g. backup@host')
    parser.add_argument('--destination', required=True, type=Path)
    parser.add_argument('--ssh', default='ssh')
    parser.add_argument('--ssh-option', action='append', default=[], metavar='OPTION',
                        help='extra argument passed to ssh, e.g. -i or a key path; repeatable')
    parser.add_argument('--connect-timeout', type=int, default=30)
    parser.add_argument('--connections', type=int, default=8, choices=range(1, 17), metavar='1-16',
                        help='how many parts are fetched at the same time (default 8); on a line that loses '
                             'packets several connections carry far more than one')
    parser.add_argument('--patience', type=float, default=1380, metavar='MINUTES',
                        help='give up after so long without a single byte (default 1380, that is 23 hours)')
    parser.add_argument('--limit', type=int, default=0, help='stop after this many new packages (0 = no limit)')
    parser.add_argument('--no-confirm', action='store_true',
                        help='do not tell the control node a copy exists; its rotation then keeps the package')
    parser.add_argument('--keep-going', action='store_true',
                        help='try the next package even after the line was dead for the whole patience')
    parser.add_argument('--keep', type=enough, default=0, metavar='N',
                        help='remove old packages from this machine: the newest N stay, and so does everything that the control node still '
                             f'offers; at most {LEAVING} go in {PACE // 3600} hours. N is {FEWEST} or more, and the disk needs room for '
                             'N + 2 packages at least. Without this option no package becomes old. Use a directory of its own for each control node')
    parser.add_argument('--show-old', action='store_true',
                        help='only say what --keep would do now; fetch, confirm and remove nothing')
    args = parser.parse_args(argv)
    if args.show_old and not args.keep:
        parser.error('--show-old needs --keep')
    if args.show_old and not args.destination.is_dir():
        parser.error('--show-old: there is no such destination')
    os.umask(0o077)
    report = {'target': args.target, 'started_at': utc_now(), 'pulled': [], 'skipped': [], 'removed': [], 'failed': [], 'look_at': []}
    try:
        args.destination.mkdir(mode=0o700, parents=True, exist_ok=True)
        with alone(args.destination):
            (show_old if args.show_old else pull)(args, report)
    except (PullError, OSError, subprocess.SubprocessError) as error:
        report['error'] = str(error)
    except Stopped as error:
        report['error'] = f'stopped by {error}; the next run goes on from here'
    report['finished_at'] = utc_now()
    report['ok'] = 'error' not in report and not report['failed'] and not report['look_at']
    print(json.dumps(report, indent=2, sort_keys=True), flush=True)
    trouble = ([report['error']] if 'error' in report else []) + [
        row['problem'] for row in report['failed'] + report['look_at'] if row['problem'] != report.get('error')]
    say(f'finished: {len(report["pulled"])} fetched, everything is right' if report['ok'] else
        f'finished with trouble: {trouble[0]}' + (f' (and {len(trouble) - 1} more)' if trouble[1:] else ''))
    return 0 if report['ok'] else 1


STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def stop(number: int, _frame: object) -> None:
    for each in STOP_SIGNALS:
        signal.signal(each, signal.SIG_IGN)  # What has arrived is written down now; that must not be cut off.
    raise Stopped(signal.Signals(number).name)


if __name__ == '__main__':
    for each in STOP_SIGNALS:
        if signal.getsignal(each) != signal.SIG_IGN:  # nohup asks for exactly that.
            signal.signal(each, stop)
    raise SystemExit(main())
