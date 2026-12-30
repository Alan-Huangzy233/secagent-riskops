"""One book for all joint cases: every saved observation, for years.

Which network cases belong here is a rule, see ``case_scope``: a registration of a server counts as soon as it stands
in the server's own list in the configuration. Every observation names the scope it was made with, so a new
registration never touches an earlier one. A case is read again when something it was made from has changed; one short
look finds that out for all cases at once. Cases and progress share this file and its transactions: a kill loses at
most the case that was just being read.

The store before (``joint_cases.database_path``) is copied once and never written: earlier releases need it.

Rules for later releases. They may add tables here, but never change one, so that every release that knows the book can
use it. They go on reading the scopes and texts that are in it. And the look (``_look``) has to change first if network
cases, the newest of their versions or login lines are ever deleted, if a case may ever change without a new version, or
if an unchanged case would get another text.
"""
from __future__ import annotations

from contextlib import closing, contextmanager, suppress
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from types import SimpleNamespace
import zlib

from .joint_case_contract import AnchorRequest, CaseScope, CaseStoreError, validate_read
from .joint_case_query import QUERY_SECONDS, JointCaseQuery, open_query
from .joint_case_store import SCOPE, _connect, _identity, _path, _storage_error, _summary_values
from .joint_config import compile_joint_config
from .joint_evidence import JointProjection
from .joint_reader import JointRead, read_joint_evidence
from .joint_reader_io import EvidenceReadError, ReadBudget, snapshot
from .joint_refresh_state import writer_lock
from .network_store import APPLICATION_ID as NETWORK_ID, SCHEMA_VERSION as NETWORK_FORMAT

NAME = 'joint-book.sqlite'
APPLICATION_ID, FORMAT = 0x4A4E5432, 1
# Room for tens of thousands of versions. A scan that goes on for an hour gets a dozen of them, so this has to be
# watched. The limits in the configuration belong to the store before.
BOOK_BYTES = 512 * 1024 * 1024
WORK_SECONDS = 10.0             # A run takes up new work for so long; systemd ends it after 30 seconds.
PORTION = 50                    # old versions in one transaction
HEADS = 500                     # network cases in one short read; the next one goes on
FULL_SECONDS = 86_400           # All network cases are compared at least so often, otherwise only those with a new version.
LOGIN_LINES = 20_000            # in one short read; the next one goes on
MAX_SKIP = 288                  # rounds: a case that cannot be read is tried at least once a day
SOURCE_CODES = frozenset({'source_busy', 'source_unavailable', 'source_schema_unavailable', 'query_deadline_exceeded'})
# The words that concern one case only. Any other one can mean that reading itself does not work.
CASE_CODES = frozenset({'adapter_limit_exceeded', 'network_observation_not_local_tcp', 'network_revision_missing'})
_SCHEMA = """
CREATE TABLE book(singleton INTEGER PRIMARY KEY CHECK(singleton=1),store_id TEXT NOT NULL,query_epoch TEXT NOT NULL,
    begun_at TEXT NOT NULL);
CREATE TABLE progress(singleton INTEGER PRIMARY KEY CHECK(singleton=1),taken_over INTEGER NOT NULL,to_take_over INTEGER NOT NULL,
    round INTEGER NOT NULL,login_row INTEGER NOT NULL,login_key TEXT,attempt_at REAL,compared_at REAL,complete_at REAL,
    error TEXT,left_out TEXT NOT NULL);
CREATE TABLE scopes(id INTEGER PRIMARY KEY,sha256 TEXT NOT NULL UNIQUE,scope_json TEXT NOT NULL);
CREATE TABLE cases(seq INTEGER PRIMARY KEY,network_id TEXT NOT NULL UNIQUE,case_id TEXT UNIQUE,
    scope INTEGER NOT NULL REFERENCES scopes(id),peer_ip TEXT NOT NULL,network_revision INTEGER NOT NULL,network_updated REAL,
    current_revision INTEGER NOT NULL,read_at REAL,error TEXT,tries INTEGER NOT NULL,todo INTEGER);
CREATE INDEX cases_peer ON cases(peer_ip);
CREATE INDEX cases_todo ON cases(todo) WHERE todo IS NOT NULL;
CREATE TABLE joint_revision_summaries(case_id TEXT NOT NULL,revision INTEGER NOT NULL,publish_generation INTEGER NOT NULL UNIQUE,
    asset_id TEXT NOT NULL,peer_ip TEXT NOT NULL,association_state TEXT NOT NULL,network_incident_id TEXT NOT NULL,
    network_revision INTEGER NOT NULL,network_source_id TEXT NOT NULL,window_start_us INTEGER,window_end_us INTEGER,
    temporal_available INTEGER NOT NULL,network_count INTEGER NOT NULL,ssh_count INTEGER NOT NULL,saved_count INTEGER NOT NULL,
    observed_count INTEGER NOT NULL,timeline_complete INTEGER NOT NULL,PRIMARY KEY(case_id,revision));
CREATE INDEX joint_summary_history ON joint_revision_summaries(case_id,publish_generation DESC);
CREATE TABLE bodies(generation INTEGER PRIMARY KEY REFERENCES joint_revision_summaries(publish_generation),
    scope INTEGER NOT NULL REFERENCES scopes(id),sha256 TEXT NOT NULL,text_bytes INTEGER NOT NULL,projection BLOB NOT NULL,
    metadata_json TEXT NOT NULL,observed_at TEXT NOT NULL)
"""
# Added later, so a book may be without them until its next look. An earlier release leaves them alone and looks at all cases.
# Its look raises the round in progress like every look. So another round there says that the place is no longer the right one.
_LOOKS = ("CREATE TABLE IF NOT EXISTS network_place(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version_row INTEGER NOT NULL,"
          "version_key TEXT NOT NULL,rules TEXT NOT NULL,full_at REAL NOT NULL,round INTEGER NOT NULL)",
          'CREATE TABLE IF NOT EXISTS network_left_out(seq INTEGER PRIMARY KEY,source_id TEXT NOT NULL,reason TEXT NOT NULL)')
_KEPT = ('book', 'scopes', 'joint_revision_summaries', 'bodies')  # These rows never change and never go.
_STATEMENTS = (*_SCHEMA.split(';'), *(
    f"CREATE TRIGGER {table}_no_{verb.lower()} BEFORE {verb} ON {table} BEGIN SELECT RAISE(ABORT,'kept_for_ever'); END"
    for table in _KEPT for verb in ('UPDATE', 'DELETE')))
# Marked cases that were not read yet, or only failed once: a short disturbance is usually over at the next run.
_WAITING = 'todo IS NOT NULL AND tries<2'


def _error(code):
    raise CaseStoreError(code)


def _stamp(seconds):
    return None if seconds is None else (datetime.fromtimestamp(seconds, timezone.utc)
                                         .isoformat(timespec='microseconds').replace('+00:00', 'Z'))


def book_path(spec):
    try:
        return _path(Path(spec.network_database_path).with_name(NAME))
    except CaseStoreError:      # A link lies in its place. The console must not call that a mistake in the question.
        raise CaseStoreError('joint_store_unavailable') from None


@contextmanager
def _book(path, *, write=False):
    """One connection. Whatever SQLite says becomes one of the fixed words."""
    db = None
    try:
        _identity(path)
        db = _connect(path, write=write)
        if write:
            db.execute(f"PRAGMA max_page_count={BOOK_BYTES // db.execute('PRAGMA page_size').fetchone()[0]}")
        yield db
    except sqlite3.Error as error:
        if getattr(error, 'sqlite_errorcode', 0) == sqlite3.SQLITE_INTERRUPT:   # The time of a reader is up.
            raise CaseStoreError('joint_store_busy') from None
        raise _storage_error(error) from None
    except OSError:
        raise CaseStoreError('joint_store_unavailable') from None
    except (OverflowError, TypeError, ValueError):      # A value in the file is not of the kind that this job writes.
        raise CaseStoreError('joint_store_corrupt') from None
    finally:
        if db is not None:
            db.close()


@contextmanager
def _transaction(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        yield
        db.execute('COMMIT')
    except BaseException:
        with suppress(sqlite3.Error):
            db.execute('ROLLBACK')
        raise


def _marks(db):
    return tuple(db.execute(f'PRAGMA {name}').fetchone()[0] for name in ('application_id', 'user_version'))


def _begun(db):
    """False: a kill has cut off its beginning. Another format is an error."""
    try:
        marks = _marks(db)
    except sqlite3.Error as error:
        if getattr(error, 'sqlite_errorcode', 0) != sqlite3.SQLITE_READONLY_ROLLBACK:
            raise
        return False    # Cut off in its very first write. A reader cannot clear that up, the next run does.
    if marks == (0, 0) and db.execute('SELECT 1 FROM sqlite_master LIMIT 1').fetchone() is None:
        return False
    if marks != (APPLICATION_ID, FORMAT):
        _error('joint_store_schema_mismatch')
    return True


def _begin(db, spec, now):
    """All tables in one transaction. A file without tables is begun again.

    The book goes on under the two names of the store before. They are part of the key of an AI review, so a review
    of an unchanged version stays valid. The key holds the hash of the text as well: nothing can be mixed up.
    """
    with closing(_connect(_path(spec.database_path), write=False)) as old:
        names = old.execute('SELECT store_id,query_epoch FROM joint_meta,joint_runtime').fetchone()
    if names is None or not all(type(name) is str and re.fullmatch('[0-9a-f]{32}', name) for name in names):
        _error('joint_store_corrupt')
    with _transaction(db):
        for statement in _STATEMENTS:
            db.execute(statement)
        db.execute(f'PRAGMA application_id={APPLICATION_ID}')
        db.execute(f'PRAGMA user_version={FORMAT}')
        db.execute('INSERT INTO book VALUES(1,?,?,?)', (*names, _stamp(now)))
        db.execute("INSERT INTO progress VALUES(1,0,-1,0,0,NULL,NULL,NULL,NULL,NULL,'[]')")


# ---- which network cases belong here ------------------------------------------------------------------------------
def usable_registrations(config):
    """From each server's own list: the registrations that say how incoming TCP is recognised."""
    from .network_protocol import profile_from_dict
    return {source.id: {profile.revision for profile in map(profile_from_dict, source.profiles)
                        if profile.local_input_labels and profile.local_input_interfaces}
            for source in config.network_ingest.sources}


def case_scope(spec, registrations, source_id, revision, address):
    """The whole rule: the scope that judges a new case for ever, or the word for why the case is left out.

    A registration that the configured scope names is judged with that scope, so its cases have the numbers of the
    store before. Every other usable one counts without a further question, because the registration itself was
    approved. It gets a scope of its own, which no further registration changes.
    """
    for asset in spec.scope.mappings:
        for binding in asset.network_bindings:
            if binding.source_id != source_id:
                continue
            if address not in binding.destination_ips:
                return 'address_not_listed'
            if revision in binding.profile_revisions:
                return spec.scope
            if revision not in registrations.get(source_id, ()):
                return 'registration_not_usable'
            own = replace(binding, profile_revisions=(revision,))
            return replace(spec.scope, mappings=(replace(asset, network_bindings=(own,)),))
    return 'server_not_included'


def _rules(spec, registrations):
    """All that ``case_scope`` goes by, as a hash. With other rules every case has to be judged again."""
    return hashlib.sha256(json.dumps([spec.scope.sha256, spec.catalog_min_seq, sorted(
        (source, sorted(revisions)) for source, revisions in registrations.items())]).encode()).hexdigest()


# ---- what is kept -------------------------------------------------------------------------------------------------
def _scope_id(db, scope):
    db.execute('INSERT OR IGNORE INTO scopes(sha256,scope_json) VALUES(?,?)', (scope.sha256, scope.to_json()))
    return db.execute('SELECT id FROM scopes WHERE sha256=?', (scope.sha256,)).fetchone()[0]


def _versions(db):
    """How many there are: their numbers have no gaps. Counting the rows would read the whole file."""
    return db.execute('SELECT coalesce(max(generation),0) FROM bodies').fetchone()[0]


def _save(db, case_id, revision, scope, sha256, text, metadata, observed_at):
    generation = _versions(db)+1
    db.execute('INSERT INTO joint_revision_summaries VALUES('+','.join('?'*17)+')',
               _summary_values(case_id, revision, generation, json.loads(text)))
    raw = text.encode('ascii')
    db.execute('INSERT INTO bodies VALUES(?,?,?,?,?,?,?)',
               (generation, scope, sha256, len(raw), zlib.compress(raw, 6), metadata, observed_at))


def _copy(db, meta, rows, done):
    """One portion. Returns the number of the last version that is here now."""
    scope = _scope_id(db, CaseScope.from_json(meta['scope_json']))
    for row in rows:
        done += 1
        text, payload = row['projection_json'], json.loads(row['projection_json'])
        if (row['publish_generation'] != done or row['case_id'] != payload['case_id']
                or hashlib.sha256(text.encode('ascii')).hexdigest() != row['projection_sha256']):
            _error('joint_store_corrupt')
        _save(db, row['case_id'], row['revision'], scope, row['projection_sha256'], text,
              row['first_read_metadata_json'], row['observed_at'])
        db.execute('INSERT INTO cases(network_id,case_id,scope,peer_ip,network_revision,current_revision,tries,todo) '
                   'VALUES(?,?,?,?,?,?,0,NULL) ON CONFLICT(network_id) DO UPDATE SET current_revision=excluded.current_revision',
                   (row['incident_id'], row['case_id'], scope, payload['anchor']['src_ip'],
                    row['requested_network_revision'], row['revision']))
    if not rows and done != meta['revision_count']:
        _error('joint_store_corrupt')
    db.execute('UPDATE progress SET taken_over=?,to_take_over=?', (done, meta['revision_count']))
    return done


def _take_over(db, spec, until):
    """Copy the versions of the store before, unchanged and in their order. Returns whether all of them are here."""
    with closing(_connect(_path(spec.database_path), write=False)) as old:
        while time.monotonic() < until:
            done = db.execute('SELECT taken_over FROM progress').fetchone()[0]
            old.execute('BEGIN')
            meta = old.execute('SELECT scope_json,revision_count FROM joint_meta').fetchone()
            rows = old.execute(
                'SELECT v.*,r.incident_id,r.requested_network_revision FROM joint_case_revisions v JOIN joint_cases c USING(case_id) '
                'JOIN joint_registrations r USING(registration_seq) WHERE v.publish_generation>? '
                'ORDER BY v.publish_generation LIMIT ?', (done, PORTION)).fetchall()
            old.execute('ROLLBACK')
            try:
                with _transaction(db):
                    done = _copy(db, meta, rows, done)
            except (AttributeError, CaseStoreError, KeyError, TypeError, ValueError):   # That store never saves such a thing.
                _error('joint_store_corrupt')
            if done == meta['revision_count']:
                return True
    return False


# ---- one look: what has changed? ----------------------------------------------------------------------------------
_HEAD = 'i.incident_id,i.revision,i.updated_at,i.source_id,i.source_profile_revision,i.src_ip,i.dst_ip,i.seq'


@contextmanager
def _source(path):
    """One short read. A damaged letter in one record must not hide all the others."""
    with snapshot(path, ReadBudget()) as db:
        db.text_factory = lambda raw: raw.decode('utf-8', 'replace')
        yield db


def _version(db, number):
    """The whole row of one version, as a hash. An older copy of the database has another one there, or none."""
    row = db.execute('SELECT incident_id,revision,payload_json FROM network_incident_revisions WHERE rowid=?', (number,)).fetchone()
    return hashlib.sha256(json.dumps(list(row)).encode()).hexdigest() if row else ''


def _network_heads(spec, row=0, key=None):
    """The network cases with a new version after the last one that we saw, only their short columns, in several short
    reads. Without a ``key``, or if that version is not there any more, all of them.

    Returns the cases, the version to go on from, and whether these are all cases. Every change of a case adds a version.
    Each case lies on a page of its own, so reading many of them takes long if the file is not in memory. And the hub
    cannot save new firewall lines while a read is open. What changes in between is found by the next look.
    """
    heads, place = {}, None
    while True:
        with _source(spec.network_database_path) as db:
            if _marks(db) != (NETWORK_ID, NETWORK_FORMAT):
                raise EvidenceReadError('source_schema_unavailable')
            producer = db.execute("SELECT value FROM network_analysis_meta WHERE name='producer_id'").fetchone()
            newest = db.execute('SELECT coalesce(max(rowid),0) FROM network_incident_revisions').fetchone()[0]
            if place is None:   # Before the first case is read: what changes while we read must come again.
                everything = key is None or key != _version(db, row)
                place, at = (newest, _version(db, newest)), spec.catalog_min_seq-1 if everything else row
            if everything:
                part = db.execute(f'SELECT {_HEAD} FROM network_incidents i WHERE seq>? ORDER BY seq LIMIT ?', (at, HEADS)).fetchall()
                end, at = len(part) < HEADS, part[-1]['seq'] if part else at
            else:
                until = db.execute('SELECT max(rowid) FROM (SELECT rowid FROM network_incident_revisions WHERE rowid>? ORDER BY rowid '
                                   'LIMIT ?)', (at, HEADS)).fetchone()[0]
                part = db.execute(f'SELECT DISTINCT {_HEAD} FROM network_incident_revisions r CROSS JOIN network_incidents i '
                                  'ON i.incident_id=r.incident_id WHERE r.rowid>? AND r.rowid<=? AND i.seq>=?',
                                  (at, until, spec.catalog_min_seq)).fetchall() if until else []
                end, at = until is None or until >= place[0], until
        if producer is None or producer[0] != json.dumps(spec.scope.producer_id):
            _error('joint_anchor_mismatch')     # That is the database of another hub, or a new one.
        heads.update((head['seq'], head) for head in part)
        if end:
            return list(heads.values()), place, everything
        time.sleep(.1)      # A writer that waits asks again after a tenth of a second at the latest. Now it gets in.


def _new_logins(spec, row, key):
    """The login alarms that got lines after the last one we saw, the line to go on from, and whether there are more.

    Row numbers only grow and need no clock. If the last line is not there any more, somebody has put back
    another copy of that database: then the alarms are None, and every case has to be read again. The whole line
    counts, with the time when it was received: after an older copy the collector can deliver the same lines again.
    """
    with _source(spec.ssh_database_path) as db:
        def name(number):
            found = db.execute('SELECT source_id,event_id,snapshot_json FROM incident_evidence WHERE rowid=?', (number,)).fetchone()
            return hashlib.sha256(json.dumps(list(found)).encode()).hexdigest() if found else ''
        if key != name(row):        # also the very first look
            row = db.execute('SELECT coalesce(max(rowid),0) FROM incident_evidence').fetchone()[0]
            return None, row, name(row), False
        lines = db.execute('SELECT rowid,incident_id FROM incident_evidence WHERE rowid>? ORDER BY rowid LIMIT ?',
                           (row, LOGIN_LINES)).fetchall()
        # The times of the whole alarm, not only of its new lines: a merge changes earlier lines, too.
        alarms = [db.execute('SELECT src_ip,first_ts,last_ts FROM incidents WHERE incident_id=?', (incident,)).fetchone()
                  for incident in {line['incident_id'] for line in lines}]
        row = lines[-1]['rowid'] if lines else row
        return [alarm for alarm in alarms if alarm], row, name(row), len(lines) == LOGIN_LINES


def _look(db, spec, registrations, now):
    """One short read of each source, then one transaction. Returns whether that was everything.

    The marks, the last version and the last login line belong into the same transaction: otherwise a kill could lose a
    change for ever.
    """
    rules, place = _rules(spec, registrations), None
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='network_place'").fetchone():
        place = db.execute('SELECT version_row,version_key FROM network_place JOIN progress USING(round) '
                           'WHERE rules=? AND full_at<=? AND full_at>?', (rules, now, now-FULL_SECONDS)).fetchone()
    heads, version, everything = _network_heads(spec, *place or ())
    alarms, row, key, more = _new_logins(spec, *db.execute('SELECT login_row,login_key FROM progress').fetchone())
    with _transaction(db):
        for statement in _LOOKS:
            db.execute(statement)
        db.execute('UPDATE progress SET round=round+1')
        number = db.execute('SELECT round FROM progress').fetchone()[0]
        known = {case['network_id']: case for case in db.execute(
            'SELECT network_id,network_revision,network_updated,error IS NOT NULL AND todo IS NULL AS gone FROM cases')}
        if everything:
            db.execute('DELETE FROM network_left_out')
        else:
            db.executemany('DELETE FROM network_left_out WHERE seq=?', [(head['seq'],) for head in heads])

        def leave_out(seq, source, reason):
            db.execute('INSERT INTO network_left_out VALUES(?,?,?)', (seq, str(source), reason))
        for name, revision, updated, source, registration, peer, address, seq in heads:
            case = known.pop(name, None)
            try:
                AnchorRequest(name, revision)
            except CaseStoreError:
                leave_out(seq, source, 'damaged_record')
                continue
            if case:
                if case['gone'] or (revision, updated) != (case['network_revision'], case['network_updated']):
                    db.execute('UPDATE cases SET network_revision=?,network_updated=?,tries=0,todo=? WHERE network_id=?',
                               (revision, updated, number, name))
                continue
            scope = case_scope(spec, registrations, source, registration, address)
            if isinstance(scope, str):
                leave_out(seq, source, scope)
            else:
                db.execute('INSERT INTO cases(network_id,scope,peer_ip,network_revision,network_updated,current_revision,tries,todo) '
                           'VALUES(?,?,?,?,?,0,0,?)', (name, _scope_id(db, scope), peer, revision, updated, number))
        if alarms is None:
            db.execute('UPDATE cases SET tries=0,todo=?', (number,))
        if _broken(db):     # That is not the fault of the cases, so none of them has to wait for its turn.
            db.execute('UPDATE cases SET todo=? WHERE todo IS NOT NULL', (number,))
        for alarm in alarms or ():      # One microsecond of margin, because that database rounds its times.
            db.execute("""UPDATE cases SET tries=0,todo=? WHERE peer_ip=? AND EXISTS(
                SELECT 1 FROM joint_revision_summaries s WHERE s.case_id=cases.case_id AND s.revision=cases.current_revision
                AND s.window_start_us<=?*1e6+1 AND s.window_end_us>=?*1e6-1)""",
                (number, alarm['src_ip'], alarm['last_ts'], alarm['first_ts']))
        for name, case in known.items():
            if everything or case['gone']:      # Their network records are gone, for example after an older copy was put back.
                db.execute("UPDATE cases SET error='network_revision_missing',tries=2,todo=NULL WHERE network_id=?", (name,))
        db.execute('INSERT INTO network_place VALUES(1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET version_row=excluded.version_row,'
                   'version_key=excluded.version_key,rules=excluded.rules,round=excluded.round,'
                   'full_at=CASE WHEN ? THEN excluded.full_at ELSE full_at END', (*version, rules, now, number, everything))
        left_out = [list(line) for line in db.execute(
            'SELECT source_id,reason,count(*) FROM network_left_out GROUP BY 1,2 ORDER BY 1,2')]
        db.execute('UPDATE progress SET login_row=?,login_key=?,left_out=?,error=NULL,attempt_at=?,'
                   'compared_at=CASE WHEN ? THEN compared_at ELSE ? END', (row, key, json.dumps(left_out), now, more, now))
    return not more


# ---- one case -----------------------------------------------------------------------------------------------------
def _observe(spec, case):
    """Read both sources, each in its own short transaction. Returns the observation or the word for the problem."""
    try:
        scope, request = CaseScope.from_json(case['scope_json']), AnchorRequest(case['network_id'], case['network_revision'])
        value = validate_read(scope, request, read_joint_evidence(
            spec.network_database_path, spec.ssh_database_path, scope.mappings, request.incident_id, request.revision,
            window_seconds=scope.window_seconds, max_timeline_records=scope.max_timeline_records, ssh_coverage=scope.ssh_coverage))
    except (EvidenceReadError, CaseStoreError) as error:
        return None, error.code
    except Exception:       # A mistake that only this case brings out must not keep the job from all the others.
        return None, 'joint_result_invalid'
    if value.state == 'rejected':
        return None, value.rejection_code
    if case['case_id'] not in (None, value.case_id):
        return None, 'joint_anchor_mismatch'
    return value, None


def _read(db, spec, seq, now, before=None):
    """Read one case and save what is new. ``before`` is the problem of the case before it.

    Returns how it ended, and the problem if there was one.
    """
    case = db.execute('SELECT c.*,s.scope_json FROM cases c JOIN scopes s ON s.id=c.scope WHERE seq=?', (seq,)).fetchone()
    value, problem = _observe(spec, case)
    if {problem, before} <= SOURCE_CODES:
        raise EvidenceReadError(problem)    # Two in a row: that is the source, not the case.
    with _transaction(db):
        if problem:
            tries = case['tries']+1
            db.execute('UPDATE cases SET error=?,tries=?,todo=(SELECT round FROM progress)+? WHERE seq=?',
                       (problem, tries, 0 if tries == 1 else min(2**(tries-1), MAX_SKIP), seq))
            return 'failed', problem
        saved = db.execute('SELECT b.sha256 FROM bodies b JOIN joint_revision_summaries s ON s.publish_generation=b.generation '
                           'WHERE s.case_id=? AND s.revision=?', (value.case_id, case['current_revision'])).fetchone()
        new = saved is None or saved[0] != value.projection_sha256
        if new:
            _save(db, value.case_id, case['current_revision']+1, case['scope'], value.projection_sha256, value.projection_json,
                  value.metadata_json, _stamp(now))
            db.execute('UPDATE cases SET case_id=?,current_revision=current_revision+1 WHERE seq=?', (value.case_id, seq))
        db.execute('UPDATE cases SET read_at=?,error=NULL,tries=0,todo=NULL WHERE seq=?', (now, seq))
        db.execute('UPDATE progress SET error=NULL WHERE error IS NOT NULL')    # Reading works again.
    return 'published' if new else 'unchanged', None


def _broken(db):
    """The most frequent problem if reading itself does not work: more cases fail than can be read, and at least three
    if any could be read so far.

    A few unreadable cases say nothing about the others. But a mistake that hits most of them must not look like a
    good run: then no round is complete, and all of them are tried again in every round.
    """
    found = dict(db.execute('SELECT error,count(*) FROM cases WHERE error IS NOT NULL OR read_at IS NOT NULL GROUP BY error').fetchall())
    good = found.pop(None, 0)
    failed = {word: count for word, count in found.items() if word not in CASE_CODES}
    enough = max(3, good+1) if good else 1
    return max(failed, key=failed.get) if sum(failed.values()) >= enough else None


# ---- one run of the job -------------------------------------------------------------------------------------------
def tick(spec, registrations, *, now=None, seconds=WORK_SECONDS):
    """Go on where the last run ended, for at most so many seconds and one more case."""
    settings = spec.refresh
    if settings is None or not settings.enabled:
        return {'enabled': False, 'state': 'disabled'}
    now, until = time.time() if now is None else now, time.monotonic()+seconds
    path, done, code = book_path(spec), {}, None
    try:    # Before any file is made: another user would leave one behind that the service cannot open.
        _identity(path if path.exists() else _path(spec.database_path))     # No book without the store before.
    except OSError:
        _error('joint_store_unavailable')
    with writer_lock(replace(spec, database_path=str(path))):
        if not path.exists():
            # Never by hand later on: closing the file would drop the locks that SQLite holds on it.
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600))
        with _book(path, write=True) as db:
            begun = _begun(db)
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
                _error('joint_store_unavailable')
            if not begun:
                _begin(db, spec, now)
            progress = db.execute('SELECT * FROM progress').fetchone()
            if not progress['error'] or not 0 <= now-progress['attempt_at'] < settings.retry_seconds:
                try:
                    if progress['taken_over'] == progress['to_take_over'] or _take_over(db, spec, until):
                        _advance(db, spec, registrations, progress, now, until, done)
                except (CaseStoreError, EvidenceReadError, sqlite3.Error) as error:
                    code = error.code if hasattr(error, 'code') else _storage_error(error).code
                    with suppress(sqlite3.Error), _transaction(db):     # On a full disk this fails as well.
                        db.execute('UPDATE progress SET error=?,attempt_at=?', (code, now))
            return {'enabled': True, **_numbers(db, spec, now, code)[1], 'read': done}


def _advance(db, spec, registrations, progress, now, until, done):
    """A new look only when every case of the last one was read: so a round always ends, however much comes in."""
    def waiting():
        return db.execute(f'SELECT 1 FROM cases WHERE {_WAITING} LIMIT 1').fetchone() is not None
    at = progress['attempt_at']
    if not waiting() and (at is None or not 0 <= now-at < spec.refresh.interval_seconds or progress['compared_at'] != at):
        while not _look(db, spec, registrations, now) and time.monotonic() < until:
            pass
    problem = None
    for seq, in db.execute('SELECT seq FROM cases WHERE todo<=(SELECT round FROM progress) '
                           'ORDER BY tries,current_revision>0,seq').fetchall():
        if time.monotonic() >= until:
            break
        outcome, problem = _read(db, spec, seq, now, problem)
        done[outcome] = done.get(outcome, 0)+1
    if waiting() or _broken(db):
        return
    with _transaction(db):
        finished = db.execute('UPDATE progress SET complete_at=compared_at WHERE complete_at IS NOT compared_at').rowcount
    # Once per round, read the case that was read longest ago. This slow second look finds what no comparison can see.
    # A time in the future proves nothing, so such a case comes first.
    oldest = db.execute('SELECT seq FROM cases WHERE todo IS NULL AND error IS NULL '
                        'ORDER BY CASE WHEN read_at<=? THEN read_at END LIMIT 1', (now,)).fetchone()
    if finished and oldest and time.monotonic() < until:
        done['second_look'] = _read(db, spec, oldest[0], now, problem)[0]


def _numbers(db, spec, now, error=None):
    """What the job prints, the console shows and the notices need, all from the same facts.

    ``error`` is one that this run has met: perhaps it could not even be saved.
    """
    p = db.execute('SELECT * FROM progress').fetchone()
    error = error or p['error'] or _broken(db)
    cases, waiting = db.execute(f'SELECT count(case_id),coalesce(sum({_WAITING}),0) FROM cases').fetchone()
    size = db.execute('PRAGMA page_count').fetchone()[0]*db.execute('PRAGMA page_size').fetchone()[0]
    known = p['complete_at'] is not None and p['complete_at'] <= now    # A time in the future proves nothing.
    age = int(now-p['complete_at']) if known else None
    # An error comes first: a take-over that cannot go on must not look like a good run.
    state = ('full' if error == 'joint_capacity_exceeded' else 'backoff' if error else
             'taking_over' if p['taken_over'] != p['to_take_over'] else
             'running' if waiting or p['complete_at'] is None else 'waiting')
    return p, {'state': state, 'error': error, 'age_seconds': age,
               'stale': age is None or spec.refresh is None or age > spec.refresh.stale_after_seconds,
               'cases': cases, 'versions': _versions(db), 'waiting': waiting, 'unreadable': dict(db.execute(
                   'SELECT error,count(*) FROM cases WHERE error IS NOT NULL AND tries>=2 GROUP BY error ORDER BY error').fetchall()),
               'left_out': json.loads(p['left_out']), 'bytes': size, 'byte_limit': BOOK_BYTES}


# ---- what the console reads ---------------------------------------------------------------------------------------
def _not_taken_over(spec, taken):
    """How many versions the store before has got since the take-over, from an older release or by hand.

    They stay there: the book may have other texts under the same numbers. But the page has to say that they exist.
    """
    try:
        path = _path(spec.database_path)
        _identity(path)
        with closing(_connect(path, write=False)) as old:
            return max(0, old.execute('SELECT revision_count FROM joint_meta').fetchone()[0]-taken)
    except (CaseStoreError, OSError, sqlite3.Error, TypeError):     # The book does not need that store any more.
        return 0


class BookQuery(JointCaseQuery):
    """List, search and pages are those of the store before. The frame, the status and the saved text differ."""

    def __init__(self, spec, now=None):
        self.path, self.scope, self.spec, self.now = book_path(spec), spec.scope, spec, now
        self.limits = SimpleNamespace(registration_limit=2**63-1)   # The book has no limit on the number of cases.

    def _time(self):
        return time.time() if self.now is None else self.now

    @contextmanager
    def _connection(self, *, until=None):
        deadline = time.monotonic()+QUERY_SECONDS
        if until is not None:
            deadline = min(deadline, until)
        with _book(self.path) as db:
            db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            db.execute('BEGIN')
            if not _begun(db):
                _error('joint_store_unavailable')
            meta = {**dict(db.execute('SELECT * FROM book').fetchone()), 'committed_generation': _versions(db)}
            yield db, meta, meta
            if time.monotonic() >= deadline:
                _error('joint_store_busy')

    def _status(self, db, meta, runtime):
        p, numbers = _numbers(db, self.spec, self._time())
        settings = self.spec.refresh
        enabled = settings is not None and settings.enabled
        return {'enabled': True, 'state': 'ready' if numbers['versions'] else 'empty', 'store_id': meta['store_id'],
            'query_epoch': meta['query_epoch'], 'generation': meta['committed_generation'], 'begun_at': meta['begun_at'],
            'catalog_min_seq': self.spec.catalog_min_seq, 'assets': [{'asset_id': asset.asset_id} for asset in self.scope.mappings],
            'discovery': None, 'cycle': None, 'error': None, 'revalidation_pending': False,
            'capacity': {'registrations': numbers['cases'], 'revisions': numbers['versions'],
                         'file_bytes': numbers['bytes'], 'file_byte_limit': numbers['byte_limit']},
            'not_taken_over': _not_taken_over(self.spec, p['taken_over']),
            'left_out': [dict(zip(('source_id', 'reason', 'cases'), item)) for item in numbers['left_out']],
            'unreadable': [{'reason': reason, 'cases': count} for reason, count in numbers['unreadable'].items()],
            'scope': SCOPE, 'evidence_scope': 'retained_incident_evidence_only',
            'refresh': {'enabled': enabled, 'state': numbers['state'] if enabled else 'disabled', 'error': numbers['error'],
                'age_seconds': numbers['age_seconds'], 'stale': numbers['stale'], 'pending': numbers['waiting'],
                'last_attempt_at': _stamp(p['attempt_at']), 'last_success_at': _stamp(p['complete_at']),
                'stale_after_seconds': settings.stale_after_seconds if settings else None}}

    def _case_detail(self, db, case_id, revision):
        row = db.execute('SELECT b.*,x.scope_json,c.current_revision,c.read_at,c.error,c.todo,p.compared_at '
                         'FROM joint_revision_summaries s JOIN bodies b ON b.generation=s.publish_generation '
                         'JOIN scopes x ON x.id=b.scope JOIN cases c ON c.case_id=s.case_id JOIN progress p '
                         'WHERE s.case_id=? AND s.revision=?', (case_id, revision)).fetchone()
        if row is None:
            return None
        try:
            text = zlib.decompress(row['projection']).decode('ascii')
            projection = json.loads(text)
            anchor = projection['anchor']
            checked = validate_read(CaseScope.from_json(row['scope_json']), AnchorRequest(anchor['incident_id'], anchor['revision']),
                JointRead(JointProjection(projection['case_id'], projection['state'], row['sha256'], text), row['metadata_json']))
            if checked.case_id != case_id or row['current_revision'] < revision:
                _error('joint_store_corrupt')
        except (zlib.error, KeyError, TypeError, ValueError, RecursionError, CaseStoreError):
            _error('joint_store_corrupt')
        # The last look has found a case without a mark unchanged, so that counts like a reading. A time in the future does not.
        quiet = row['todo'] is None and row['error'] is None
        times = (row['read_at'], row['compared_at'] if quiet else None)
        seen = max((at for at in times if at is not None and at <= self._time()), default=None)
        state = 'unavailable' if row['error'] else 'fresh' if quiet and seen is not None else 'pending'
        return checked, {'case_id': case_id, 'revision': revision, 'projection': projection,
            'first_read_metadata': json.loads(row['metadata_json']), 'current': {'revision': row['current_revision'],
                'refresh_state': state, 'last_success': _stamp(seen), 'error': row['error']}}

    def _saved_bytes(self, db, key):
        return db.execute('SELECT b.text_bytes+length(b.metadata_json) FROM bodies b JOIN joint_revision_summaries s '
                          'ON s.publish_generation=b.generation WHERE s.case_id=? AND s.revision=?', key).fetchone()

    def ai_snapshot(self, case_id, revision):
        saved = super().ai_snapshot(case_id, revision)
        if saved is None:
            return None
        with self._connection() as (db, _, __):     # The scope of a version never changes, so it may be read afterwards.
            scope = db.execute('SELECT x.scope_json FROM joint_revision_summaries s JOIN bodies b ON b.generation=s.publish_generation '
                               'JOIN scopes x ON x.id=b.scope WHERE s.case_id=? AND s.revision=?', (case_id, revision)).fetchone()[0]
        return replace(saved, scope=CaseScope.from_json(scope))


def open_cases(spec, *, now=None):
    """What the console reads: the book as soon as it holds everything of the store before, until then that store."""
    path = book_path(spec)
    if path.exists():
        with _book(path) as db:
            db.execute('BEGIN')     # One moment for all questions: the first run may be making the tables just now.
            if _begun(db) and db.execute('SELECT taken_over=to_take_over FROM progress').fetchone()[0]:
                return BookQuery(spec, now)
    return open_query(spec.database_path, spec.scope, spec.limits, catalog_min_seq=spec.catalog_min_seq)


def health(config, now):
    """For the notices: whether there is no recent complete look, and the used share of the limit.

    None: there is no automatic update. The share is None if the book cannot be read.
    """
    try:
        spec = compile_joint_config(config)
        if spec is None or spec.refresh is None or not spec.refresh.enabled:
            return None
        with BookQuery(spec)._connection() as (db, _, __):
            numbers = _numbers(db, spec, now)[1]
        return numbers['stale'], numbers['bytes']/BOOK_BYTES
    except Exception:       # Missing, damaged, or a mistake in here: it must not take the other notices along.
        return True, None
