"""The book of the joint cases over made-up databases: real login ingestion, real network cases, no server."""
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import signal
import sqlite3
import time
from types import SimpleNamespace
import zlib

from fastapi.testclient import TestClient
import pytest

from app.investigation import cases as investigation
from app.live_api import create_app
from app.telemetry import joint_ai_preview, joint_ai_service, joint_book as book, joint_case_store, joint_cli, joint_refresh
from app.telemetry import network_incidents as analysis, store as login_store
from app.telemetry.ai_summary import Aliases
from app.telemetry.config import hash_operator_password, load_config
from app.telemetry.joint_case_contract import CaseScope, CaseStoreError
from app.telemetry.joint_case_query import JointCaseQuery, WindowLimit
from app.telemetry.joint_config import compile_joint_config
from app.telemetry.joint_evidence import AssetMapping, NetworkBinding
from app.telemetry.joint_reader import read_joint_evidence
from app.telemetry.joint_reader_io import EvidenceReadError, ReadBudget
from app.telemetry.joint_refresh_state import stamp, writer_lock
from app.telemetry.network_detection import detect_network
from app.telemetry.network_store import NetworkStore
from app.telemetry.store import TelemetryStore
from test_dashboard_control import run_dashboard
from test_joint_dashboard import FIXTURE as DASHBOARD
from test_network_detection import REALTIME_US, event, profile
from test_soc_search import ALL

START = 1_790_000_000.0         # the clock of the job, apart from that of the logs
PASSWORD: str = secrets.token_urlsafe(24)
ALIASES = Aliases(b'made-up-alias-material-for-the-book')
ADDRESS = {'a': '192.0.2.10', 'b': '192.0.2.20'}
RULES = {('a', 0): 'a', ('b', 0): 'b', ('a', 1): 'c', ('a', 2): 'd'}     # server and number of its registration
WORDS = {'observations_are_lower_bounds', 'apparent_source_not_identity', 'monotonic_hour_review_bucket'}


def enrolled(host, number=0, **changes):
    """One registration of a server."""
    return profile(source_id='net-'+host, ruleset_sha256=RULES[host, number]*64, **changes)


def peer(number):
    return f'198.51.100.{number}'


class World:
    """The databases and config.json of one hub in one folder, and the job with a clock of its own."""

    def __init__(self, root):
        self.root, self.path, self.now, self.batches = root, root/'joint-book.sqlite', START, itertools.count()
        self.login_time = datetime.fromtimestamp(REALTIME_US/1e6, timezone.utc)

    # ---- the sources, changed by the functions that change them in the hub ----
    def case(self, number, *, host='a', registration=0, records=12, expired=False):
        """Make a network case, let it grow (more records) or let its logs expire. Case N begins N minutes after the start."""
        source, address, base = enrolled(host, registration), peer(number), number*60_000_000
        rows = [event(number*1000+i, source_profile=source, src_ip=address, dst_ip=ADDRESS[host], dst_port=1000+i,
                      offset_us=base+i*1_000_000) for i in range(records)]
        key = (source.source_id, rows[0].boot_id, source.revision, address, ADDRESS[host],
               rows[0].journal_monotonic_us//analysis.HOUR_US*analysis.HOUR_US)
        with self.open('network.sqlite') as db:
            db.execute('BEGIN IMMEDIATE')
            analysis._save_case(db, key, set(WORDS), [] if expired else rows, () if expired else detect_network(rows).findings,
                                self.now, unavailable=expired)
            db.execute('COMMIT')
        return 'NET-'+analysis.fingerprint([analysis.CORRELATION_VERSION, *key])[:32]

    def logins(self, number, seconds, *, host='a', count=3):
        """Failed logins from the address of case N, so many seconds after its first record."""
        at, batch = datetime.fromtimestamp(REALTIME_US/1e6+number*60+seconds, timezone.utc), next(self.batches)
        self.login_time = max(at, self.login_time)+timedelta(minutes=5)
        TelemetryStore(self.root/'live.sqlite').ingest('ssh-'+host, host+'.invalid', f'batch-{batch}', [
            {'event_id': f'login-{batch}-{i}', 'timestamp': (at+timedelta(seconds=i)).isoformat(), 'identifier': 'sshd',
             'message': f'Failed password for invalid user example from {peer(number)} port 42000 ssh2'} for i in range(count)])

    def head(self, **changes):
        """One more network case with its version: a copy of the first one with other short columns."""
        with self.open('network.sqlite') as db:
            row = {**dict(db.execute('SELECT * FROM network_incidents ORDER BY seq LIMIT 1').fetchone()), **changes}
            del row['seq']
            db.execute(f"INSERT INTO network_incidents({','.join(row)}) VALUES({','.join('?'*len(row))})", tuple(row.values()))
            db.execute('INSERT INTO network_incident_revisions VALUES(?,?,?)', (row['incident_id'], row['revision'], row['payload_json']))

    @property
    def config(self):
        return load_config(str(self.root/'config.json'))

    @property
    def spec(self):
        return compile_joint_config(self.config)

    def configure(self, change):
        value = json.loads((self.root/'config.json').read_text())
        change(value)
        (self.root/'config.json').write_text(json.dumps(value))

    def register(self, *profiles, host='a'):
        """What a new registration of a server changes: the list of that server, never the joint scope."""
        def change(value):
            source, = (item for item in value['network_ingest']['sources'] if item['id'] == 'net-'+host)
            source['profiles'] = [asdict(item) for item in profiles]
        self.configure(change)

    # ---- the job ----
    def run(self, units=None):
        """One run. With ``units`` it has time for so many portions or cases."""
        config = self.config
        spec, usable = compile_joint_config(config), book.usable_registrations(config)
        if units is None:
            return book.tick(spec, usable, now=self.now, seconds=60)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(book, 'time', SimpleNamespace(monotonic=itertools.count().__next__))
            return book.tick(spec, usable, now=self.now, seconds=units+.5)

    def settle(self, minutes=5):
        """The next round: runs 15 seconds apart until nothing is left to do."""
        self.now += minutes*60
        for _ in range(9):
            result = self.run()
            if result['state'] not in ('taking_over', 'running'):
                return result
            self.now += 15
        raise AssertionError(result)

    def old_job(self):
        """The job of an older release: one round over the store before."""
        for _ in range(9):
            result = joint_refresh.tick(self.spec, now=datetime.fromtimestamp(self.now, timezone.utc))
            self.now += 1
            if result['phase'] == 'idle' and result['state'] != 'running':
                return result
        raise AssertionError(result)

    # ---- what is there ----
    @contextmanager
    def open(self, name):
        with closing(sqlite3.connect(self.root/name, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            yield db

    def ask(self, sql, *args, file='joint-book.sqlite'):
        with self.open(file) as db:
            return [tuple(row) for row in db.execute(sql, args)]

    def saved(self):
        """All versions, (case, version) -> text. What is in here may never change or go. The file has to be sound."""
        rows = self.ask('SELECT s.case_id,s.revision,s.publish_generation,b.sha256,b.text_bytes,b.projection '
                        'FROM joint_revision_summaries s JOIN bodies b ON b.generation=s.publish_generation ORDER BY 3')
        texts, versions = {}, Counter()
        for number, (case, revision, generation, digest, size, packed) in enumerate(rows, 1):
            text = zlib.decompress(packed)
            versions[case] += 1
            assert (generation, revision) == (number, versions[case]), 'a gap in the numbers'
            assert (size, digest) == (len(text), hashlib.sha256(text).hexdigest())
            texts[case, revision] = text
        assert self.ask('PRAGMA integrity_check') == [('ok',)] and not self.ask('PRAGMA foreign_key_check')
        assert dict(self.ask('SELECT case_id,current_revision FROM cases WHERE case_id IS NOT NULL')) == versions
        return texts

    def newest(self):
        return dict(self.ask('SELECT c.network_id,b.sha256 FROM cases c JOIN joint_revision_summaries s ON s.case_id=c.case_id '
                             'AND s.revision=c.current_revision JOIN bodies b ON b.generation=s.publish_generation'))

    def everything(self):
        """What a complete reading of both sources gives now, without the look and without the book's own reading."""
        spec, scopes = self.spec, dict(self.ask('SELECT c.network_id,x.scope_json FROM cases c JOIN scopes x ON x.id=c.scope'))
        return {name: read_joint_evidence(spec.network_database_path, spec.ssh_database_path, CaseScope.from_json(scopes[name]).mappings,
                                          name, revision).projection.sha256
                for name, revision in self.ask('SELECT incident_id,revision FROM network_incidents', file='network.sqlite')
                if name in scopes}

    def right(self, before=(), gone=()):
        """Nothing saved has changed or gone, and the newest version of every case is what its sources say.

        A case whose network record is ``gone`` keeps what it had."""
        saved, newest = self.saved(), self.newest()
        assert saved.items() >= dict(before).items() and {n: h for n, h in newest.items() if n not in gone} == self.everything()
        return saved

    def old_versions(self):
        return {(case, revision): text.encode() for case, revision, text in self.ask(
            'SELECT case_id,revision,projection_json FROM joint_case_revisions', file='cases.sqlite')}

    def number(self, name):
        return self.ask('SELECT case_id FROM cases WHERE network_id=?', name)[0][0]

    def errors(self):
        return dict(self.ask('SELECT network_id,error FROM cases WHERE error IS NOT NULL'))

    def files(self, *names):
        return {name: (self.root/name).read_bytes() for name in names}

    def put_back(self, files):
        for name, content in files.items():
            for tail in ('', '-wal', '-shm'):
                (self.root/(name+tail)).unlink(missing_ok=True)
            (self.root/name).write_bytes(content)
            (self.root/name).chmod(0o600)


@contextmanager
def clocks(world):
    """The login store and the store before take the times of this world."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(login_store, '_now', lambda: world.login_time)
        patch.setattr(joint_case_store, '_now', lambda: stamp(datetime.fromtimestamp(world.now, timezone.utc)))
        yield


@pytest.fixture(scope='module')
def origin(tmp_path_factory):
    """Cases 1 to 3 with five versions in the store before. Case 4 is of a newer registration, so it is missing there."""
    world = World(tmp_path_factory.mktemp('origin'))
    NetworkStore(world.root/'network.sqlite')
    with world.open('network.sqlite') as db:
        producer = json.loads(db.execute("SELECT value FROM network_analysis_meta WHERE name='producer_id'").fetchone()[0])
    scope = CaseScope(tuple(AssetMapping('asset-'+host, ('ssh-'+host,), (
        NetworkBinding('net-'+host, (ADDRESS[host],), (enrolled(host).revision,)),)) for host in 'ab'), producer)
    lists = {'a': [enrolled('a'), enrolled('a', 1)], 'b': [enrolled('b')]}
    (world.root/'config.json').write_text(json.dumps({
        'database_path': str(world.root/'live.sqlite'), 'notifications_enabled': False, 'operator_username': 'operator',
        'operator_password_pbkdf2': hash_operator_password(PASSWORD),
        'sources': [{'id': 'ssh-'+host, 'hostname': host+'.invalid', 'token_sha256': host*64} for host in 'ab'],
        'network_ingest': {'database_path': str(world.root/'network.sqlite'), 'sources': [
            {'id': 'net-'+host, 'hostname': host+'.invalid', 'token_sha256': token*64, 'profiles': [asdict(item) for item in lists[host]]}
            for host, token in (('a', 'c'), ('b', 'd'))]},
        'joint_cases': {'database_path': str(world.root/'cases.sqlite'), 'scope': json.loads(scope.to_json()), 'refresh': {'enabled': True}}}))
    with clocks(world):
        world.now -= 600
        for number, host in ((1, 'a'), (2, 'a'), (3, 'b')):
            world.case(number, host=host)
        world.logins(1, 20)
        joint_cli.run(world.config, 'init')
        world.old_job()
        world.now += 300
        world.case(2, records=15)
        world.logins(3, 40, host='b')
        world.case(4, registration=1)
        assert world.old_job()['state'] == 'waiting' and len(world.old_versions()) == 5
    return world


@pytest.fixture
def world(origin, tmp_path):
    root = tmp_path/'hub'
    shutil.copytree(origin.root, root)
    (root/'config.json').write_text((root/'config.json').read_text().replace(str(origin.root), str(root)))
    world = World(root)
    world.batches = itertools.count(100)
    with clocks(world):
        yield world


def damage_store_before(world, sql):
    """Change what never changes there."""
    with world.open('cases.sqlite') as db:
        triggers = db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'").fetchall()
        for trigger in triggers:
            db.execute('DROP TRIGGER '+trigger['name'])
        db.execute(sql)
        for trigger in triggers:
            db.execute(trigger['sql'])


# ---- 1. the beginning ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize('cut', ['only the lock', 'an empty file', 'in the middle of a write', 'only the WAL mark'])
def test_a_beginning_that_was_cut_off_is_begun_again(world, cut):
    Path(str(world.path)+'.refresh.lock').touch(0o600)
    if cut != 'only the lock':
        world.path.touch(0o600)
    if cut == 'in the middle of a write':
        child = os.fork()
        if not child:
            signal.alarm(60)
            try:
                db = sqlite3.connect(world.path, isolation_level=None)
                for sql in ('PRAGMA cache_size=1', 'BEGIN', 'CREATE TABLE t(x)', 'INSERT INTO t VALUES(zeroblob(99999))'):
                    db.execute(sql)
            finally:
                os.kill(os.getpid(), signal.SIGKILL)
        os.waitpid(child, 0)
        assert world.path.stat().st_size and Path(str(world.path)+'-journal').stat().st_size
    if cut == 'only the WAL mark':
        with world.open(world.path.name) as db:
            assert db.execute('PRAGMA journal_mode=WAL').fetchone()[0] == 'wal'
        assert world.path.stat().st_size
    assert type(book.open_cases(world.spec)) is JointCaseQuery
    assert world.settle()['state'] == 'waiting' and len(world.right(world.old_versions())) == 6
    assert world.path.stat().st_mode & 0o777 == 0o600
    assert world.ask('PRAGMA journal_mode') == [('wal',)]
    assert (world.ask('PRAGMA application_id'), world.ask('PRAGMA user_version')) == ([(0x4A4E5432,)], [(1,)])


@pytest.mark.parametrize('kind,word', [('another program', 'joint_store_schema_mismatch'), ('no database', 'joint_store_unavailable'),
                                       ('cut off', 'joint_store_unavailable'), ('newer format', 'joint_store_schema_mismatch')])
def test_a_foreign_damaged_or_newer_file_is_never_touched(world, kind, word):
    if kind in ('cut off', 'newer format'):
        world.settle()
    if kind == 'cut off':
        world.path.write_bytes(world.path.read_bytes()[:8192])
    elif kind == 'no database':
        world.path.write_bytes(b'not a database'*1000)
    else:
        with world.open(world.path.name) as db:
            db.execute('PRAGMA user_version=2' if kind == 'newer format' else 'CREATE TABLE theirs(x)')
    world.path.chmod(0o600)
    before = world.path.read_bytes()
    world.now += 400
    with pytest.raises(CaseStoreError, match=word):
        world.run()
    with pytest.raises(CaseStoreError, match=word):
        book.open_cases(world.spec).status()
    assert book.health(world.config, world.now) == (True, None)
    assert world.path.read_bytes() == before


@pytest.mark.parametrize('target', ['theirs', 'nothing'])
def test_a_link_in_the_place_of_the_book(world, client, target):
    (world.root/'theirs').write_bytes(b'their content')
    world.path.symlink_to(world.root/target)
    with pytest.raises(CaseStoreError, match='joint_store_unavailable'):
        world.run()
    for path in ('status', 'cases'):        # Not 422: the page would say that the conditions of the search are wrong.
        assert answer(client, path, 503) == {'detail': 'joint_store_unavailable'}
    assert client.get('/health').json() == {'status': 'ok'}
    assert world.path.is_symlink() and (world.root/'theirs').read_bytes() == b'their content' and not (world.root/'nothing').exists()


@pytest.mark.parametrize('problem', ['missing', 'open to others', 'of another user', 'of another program', 'names damaged'])
def test_no_book_without_the_store_before(world, problem):
    store = world.root/'cases.sqlite'
    if problem == 'missing':
        store.unlink()
    elif problem == 'open to others':
        store.chmod(0o640)
    elif problem == 'of another user':
        if os.geteuid():
            pytest.skip('only root can give a file away')
        os.chown(store, 65534, 65534)
    elif problem == 'of another program':
        store.write_bytes(b'')
    else:
        damage_store_before(world, "UPDATE joint_meta SET store_id='made-up'")
    with pytest.raises(CaseStoreError, match='joint_store_corrupt' if problem == 'names damaged' else 'joint_store_unavailable'):
        world.run()
    left = {path.name for path in world.root.glob('joint-book*')}
    if problem in ('of another program', 'names damaged'):      # A file without tables. The next run looks at the store before again.
        assert left == {'joint-book.sqlite', 'joint-book.sqlite.refresh.lock'} and not world.ask('SELECT * FROM sqlite_master')
    else:       # Not even the lock: made by root, for example, it would keep the service out for good.
        assert not left


def test_a_lost_book_is_begun_again_under_the_same_names_and_numbers(world):
    world.settle()
    world.case(4, registration=1, records=16)
    world.settle()
    numbers, first = dict(world.ask('SELECT network_id,case_id FROM cases')), world.ask('SELECT * FROM book')[0]
    world.path.unlink()
    assert type(book.open_cases(world.spec)) is JointCaseQuery
    world.settle()
    assert len(world.right(world.old_versions())) == 6      # Only a version in between is gone. The new date shows it.
    assert dict(world.ask('SELECT network_id,case_id FROM cases')) == numbers
    again = world.ask('SELECT * FROM book')[0]
    assert again[:3] == first[:3] and again[3] == stamp(datetime.fromtimestamp(world.now, timezone.utc)) > first[3]


def test_a_new_installation_begins_with_an_empty_store(world):
    for path in world.root.glob('cases.sqlite*'):
        path.unlink()
    joint_cli.run(world.config, 'init')
    result = world.settle()
    assert (result['state'], result['cases'], result['versions']) == ('waiting', 4, 4)
    world.right()


def test_a_copy_in_another_journal_mode_is_put_right(world):
    world.settle()
    with world.open(world.path.name) as db:
        assert db.execute('PRAGMA journal_mode=DELETE').fetchone()[0] == 'delete'
    world.settle()
    assert world.ask('PRAGMA journal_mode') == [('wal',)]


def test_only_one_run_at_a_time_and_never_on_a_source(world):
    with writer_lock(replace(world.spec, database_path=str(world.path))):
        with pytest.raises(CaseStoreError, match='joint_store_busy'):
            world.run()
    assert not world.path.exists()
    world.configure(lambda value: value['network_ingest'].update(database_path=str(world.path)))
    with pytest.raises(CaseStoreError, match='joint_source_alias'):
        world.run()


# ---- 2. kept rows -------------------------------------------------------------------------------------------------
def test_what_is_kept_can_neither_change_nor_go(world):
    world.settle()
    before = world.saved()
    with world.open(world.path.name) as db:
        for table in ('book', 'scopes', 'joint_revision_summaries', 'bodies'):
            column = db.execute(f'SELECT * FROM {table}').description[-1][0]
            for sql in (f'UPDATE {table} SET {column}={column}', f'DELETE FROM {table}'):
                with pytest.raises(sqlite3.IntegrityError, match='kept_for_ever'):
                    db.execute(sql)
    assert world.saved() == before


# ---- 3. the take-over ---------------------------------------------------------------------------------------------
def test_every_version_is_taken_over_as_it_is(world):
    before = world.files('cases.sqlite', 'cases.sqlite.refresh.json')
    world.run()
    old = world.ask('SELECT v.publish_generation,v.case_id,v.revision,v.projection_sha256,v.first_read_metadata_json,v.observed_at,'
                    'm.scope_json FROM joint_case_revisions v,joint_meta m ORDER BY 1', file='cases.sqlite')
    assert world.ask('SELECT b.generation,s.case_id,s.revision,b.sha256,b.metadata_json,b.observed_at,x.scope_json FROM bodies b '
                     'JOIN joint_revision_summaries s ON s.publish_generation=b.generation JOIN scopes x ON x.id=b.scope '
                     'WHERE b.generation<=5 ORDER BY 1') == old
    summaries = 'SELECT * FROM joint_revision_summaries WHERE publish_generation<=5 ORDER BY publish_generation'
    assert world.ask(summaries) == world.ask(summaries, file='cases.sqlite')
    assert world.saved().items() >= world.old_versions().items()
    assert world.ask('SELECT store_id,query_epoch FROM book') == world.ask(
        'SELECT store_id,query_epoch FROM joint_meta,joint_runtime', file='cases.sqlite')
    assert world.files('cases.sqlite', 'cases.sqlite.refresh.json') == before


def test_a_take_over_goes_on_after_each_portion_also_with_versions_added_meanwhile(world, monkeypatch):
    monkeypatch.setattr(book, 'PORTION', 2)
    first = world.run(units=1)
    assert (first['state'], first['versions'], first['read']) == ('taking_over', 2, {})
    assert type(book.open_cases(world.spec)) is JointCaseQuery
    # The release is taken back: the older one goes on with its own store. Then the newer one comes again.
    world.case(1, records=14)
    world.now += 400
    world.old_job()
    assert len(world.old_versions()) == 6
    for versions in (4, 6):
        assert type(book.open_cases(world.spec)) is JointCaseQuery
        assert world.run(units=1)['versions'] == versions
    assert type(book.open_cases(world.spec)) is book.BookQuery
    world.settle(0)
    assert len(world.right(world.old_versions())) == 7


@pytest.mark.parametrize('sql', [
    """UPDATE joint_case_revisions SET projection_json=replace(projection_json,'"dst_port":1003,','"dst_port":1004,') WHERE publish_generation=4""",
    "UPDATE joint_case_revisions SET projection_json=projection_json||char(228) WHERE publish_generation=4",
    "UPDATE joint_case_revisions SET projection_json=x'00ff' WHERE publish_generation=4",
    """UPDATE joint_case_revisions SET revision=9,case_id=(SELECT case_id FROM joint_case_revisions WHERE publish_generation=1)
        WHERE publish_generation=4""",
    "UPDATE joint_case_revisions SET publish_generation=40 WHERE publish_generation=4",
    "UPDATE joint_meta SET revision_count=6",
    "UPDATE joint_meta SET scope_json='{}'",
], ids=['a changed text', 'a strange letter', 'no text', 'the number of another case', 'a gap', 'a wrong count', 'no scope'])
def test_a_damaged_store_before_stops_the_take_over_for_good(world, sql, monkeypatch):
    monkeypatch.setattr(book, 'PORTION', 2)
    damage_store_before(world, sql)
    good = 5 if 'revision_count' in sql else 0 if 'scope_json' in sql else 2
    for seconds in (0, 15, 15, 32, 15):     # Whoever looks at any of these lines sees the error.
        world.now += seconds
        result = world.run()
        assert (result['state'], result['error'], result['versions']) == ('backoff', 'joint_store_corrupt', good)
    if good == 2:
        assert type(book.open_cases(world.spec)) is JointCaseQuery
    else:       # The page says what it says today about such a store.
        with pytest.raises(CaseStoreError, match='joint_store_corrupt|joint_scope_mismatch'):
            book.open_cases(world.spec)


# ---- 4. the rule --------------------------------------------------------------------------------------------------
def test_what_does_not_belong_here_is_counted_by_server_and_word(world):
    without_labels = enrolled('a', 2, local_input_labels=(), local_input_interfaces=())
    world.register(enrolled('a'), enrolled('a', 1), without_labels)
    world.head(incident_id='NET-'+'1'*32, source_id='net-c')
    world.head(incident_id='NET-'+'2'*32, dst_ip='192.0.2.99')
    world.head(incident_id='NET-'+'3'*32, source_profile_revision='9'*64)
    world.head(incident_id='NET-'+'4'*32, source_profile_revision=without_labels.revision)
    world.head(incident_id='not a name')
    world.head(incident_id='NET-'+'5'*32, revision='no number')
    with world.open('network.sqlite') as db:
        db.execute("UPDATE network_incidents SET incident_id=CAST(x'4e45542dff' AS TEXT) WHERE incident_id='not a name'")
    behind = world.case(5)
    result = world.settle()
    assert result['left_out'] == [['net-a', 'address_not_listed', 1], ['net-a', 'damaged_record', 2],
                                  ['net-a', 'registration_not_usable', 2], ['net-c', 'server_not_included', 1]]
    assert behind in world.newest() and (result['cases'], result['state']) == (5, 'waiting')
    assert world.settle()['left_out'] == result['left_out']     # counted anew, not added up


def test_a_later_registration_changes_no_number_no_scope_and_no_version(world):
    world.settle()
    joint = json.loads((world.root/'config.json').read_text())['joint_cases']
    before, scopes = world.saved(), world.ask('SELECT * FROM scopes')
    numbers = dict(world.ask('SELECT network_id,case_id FROM cases'))
    newer = world.case(5, registration=2)
    assert world.settle()['left_out'] == [['net-a', 'registration_not_usable', 1]]
    world.register(enrolled('a'), enrolled('a', 1), enrolled('a', 2))
    assert world.settle()['left_out'] == [] and world.right(before).keys() - before.keys() == {(world.number(newer), 1)}
    assert json.loads((world.root/'config.json').read_text())['joint_cases'] == joint
    assert dict(world.ask('SELECT network_id,case_id FROM cases')).items() >= numbers.items()
    assert world.ask('SELECT * FROM scopes')[:2] == scopes
    # The number of a case depends on its own registration only, never on the others in the list.
    alone = AssetMapping('asset-a', ('ssh-a',), (NetworkBinding('net-a', (ADDRESS['a'],), (enrolled('a', 2).revision,)),))
    assert read_joint_evidence(world.spec.network_database_path, world.spec.ssh_database_path, (alone,), newer, 1
                               ).projection.case_id == world.number(newer)


def test_a_registration_that_is_taken_back_keeps_its_cases(world):
    world.settle()
    before = world.saved()
    world.register(enrolled('a'))
    world.case(4, registration=1, records=14)
    world.case(5, registration=1)
    result = world.settle()
    assert result['left_out'] == [['net-a', 'registration_not_usable', 1]] and result['read']['published'] == 1
    world.right(before)


def test_an_address_that_joins_the_scope_later(world, monkeypatch):
    """What was left out comes in then. All other cases keep the scope and the number that they have."""
    with monkeypatch.context() as patch:
        patch.setitem(ADDRESS, 'a', '192.0.2.99')
        later = world.case(5)
    assert world.settle()['left_out'] == [['net-a', 'address_not_listed', 1]]
    before, scopes = world.saved(), world.ask('SELECT case_id,scope FROM cases ORDER BY seq')
    world.configure(lambda value: value['joint_cases']['scope']['mappings'][0]['network_bindings'][0]['destination_ips'].append('192.0.2.99'))
    assert world.settle()['left_out'] == [] and world.right(before).keys() - before.keys() == {(world.number(later), 1)}
    assert world.ask('SELECT case_id,scope FROM cases ORDER BY seq')[:-1] == scopes
    query = book.open_cases(world.spec, now=world.now)
    for case, revision in world.saved():
        assert query.case_detail(case, revision)['current']['refresh_state'] == 'fresh'


# ---- 5. the look --------------------------------------------------------------------------------------------------
def test_a_merge_outside_of_the_window_changes_a_case(world):
    world.case(5)
    world.logins(5, 2400)       # after the window of the case, which ends about 1811 seconds after its first record
    world.logins(5, 1750)       # inside, another alarm
    world.settle()
    before = world.right()
    world.logins(5, 2050, count=6)      # Outside. It joins both alarms: the lines inside belong to the older one from now on.
    assert world.ask("SELECT count(*) FROM incidents WHERE status='merged'", file='live.sqlite') == [(1,)]
    assert world.settle()['read'] == {'published': 1, 'second_look': 'unchanged'}
    world.right(before)


def test_a_random_life_misses_nothing(world):
    """After every round the book is what a complete reading of the sources gives."""
    rng, sizes, done, saved = random.Random(4), {}, Counter(), {}
    for _ in range(14):
        for _ in range(3):
            kind = 'case' if len(sizes) < 3 else rng.choices(('case', 'growth', 'expired logs', 'logins'), (2, 2, 1, 7))[0]
            number = rng.choice(list(sizes)) if kind != 'case' else 5+len(sizes)
            if kind == 'logins':
                seconds = rng.choice((-3900, -2100, -1850, -1700, 0, 900, 1700, 1850, 2100, 3900))+rng.randint(-60, 60)
                world.logins(number, seconds, host=rng.choice('aab'), count=rng.randint(2, 6))
            else:
                sizes[number] = sizes.get(number, 11)+rng.randint(1, 5)
                world.case(number, host='ab'[number % 2], registration=0 if number % 4 else 1, records=sizes[number],
                           expired=kind == 'expired logs')
            done[kind] += 1
        read = world.settle()['read']
        assert read.get('second_look') == 'unchanged' and 'failed' not in read
        saved = world.right(saved)
    done['merged'], = world.ask("SELECT count(*) FROM incidents WHERE status='merged'", file='live.sqlite')[0]
    assert min(done.values()) >= 3 and len(saved) > 25, done


def test_many_network_cases_are_read_in_short_portions(world, monkeypatch):
    """One long read could run into its time limit, and the hub could not save new firewall lines meanwhile."""
    class SlowDisk(ReadBudget):
        def progress(self):     # The time is up after so many steps of SQLite: enough for a portion, not for all.
            self.progress_calls += 1
            return int(self.progress_calls > 5)
    with world.open('network.sqlite') as db:
        db.execute("""WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1200)
            INSERT INTO network_incidents SELECT NULL,'NET-'||printf('%032x',i),'net-c',boot_id,source_profile_revision,src_ip,dst_ip,
            monotonic_hour_us,revision,score,surfaced,active,stale,updated_at,payload_json FROM n,(SELECT * FROM network_incidents LIMIT 1)""")
    pauses, later = [], []

    def pause(seconds):
        with world.open('network.sqlite') as db:
            assert db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0] == 0, 'no read is open now'
        pauses.append(seconds)
        if len(pauses) == 1:
            later.append(world.case(5))
    monkeypatch.setattr(book, 'HEADS', 100)
    monkeypatch.setattr(book, 'ReadBudget', SlowDisk)
    monkeypatch.setattr(book.time, 'sleep', pause)
    result = world.settle()
    assert (result['state'], result['cases'], result['left_out']) == ('waiting', 5, [['net-c', 'server_not_included', 1200]])
    assert len(pauses) >= 12 and later[0] in world.newest()
    world.right(world.old_versions())


@pytest.fixture
def looks(monkeypatch):
    """Of every look: how many network cases it has read, and whether those were all."""
    seen, heads = [], book._network_heads

    def reading(*args):
        found = heads(*args)
        seen.append((len(found[0]), found[2]))
        return found
    monkeypatch.setattr(book, '_network_heads', reading)
    return seen


def test_only_cases_with_a_new_version_are_read_and_all_of_them_once_a_day(world, looks, monkeypatch):
    world.settle()
    world.settle()
    before = world.right()
    with world.open('network.sqlite') as db:    # The program always adds a version. This stands for a change that was missed.
        db.execute('UPDATE network_incidents SET updated_at=updated_at+1 WHERE src_ip=?', (peer(1),))
    world.case(2, records=16)
    world.case(2, records=17)
    assert world.settle()['read'] == {'published': 1, 'second_look': 'unchanged'}
    monkeypatch.setattr(book, 'HEADS', 2)
    monkeypatch.setattr(book.time, 'sleep', lambda seconds: None)
    for number, records in ((3, 18), (5, 12), (6, 12), (7, 12), (5, 20)):
        world.case(number, host='b' if number == 3 else 'a', records=records)
    assert world.settle()['read'] == {'published': 4, 'second_look': 'unchanged'}
    assert looks == [(4, True), (0, False), (1, False), (4, False)]
    begun, = world.ask('SELECT full_at FROM network_place')[0]
    while world.now+300 < begun+book.FULL_SECONDS:
        world.now = min(world.now+7200, begun+book.FULL_SECONDS-301)
        assert world.settle()['read'] == {'second_look': 'unchanged'} and looks[-1] == (0, False)
    assert world.settle()['read'] == {'unchanged': 1, 'second_look': 'unchanged'} and looks[-1] == (7, True)
    world.right(before)


def test_with_thousands_of_cases_a_look_reads_only_what_is_new(world, looks, monkeypatch):
    with world.open('network.sqlite') as db:
        db.execute("""WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5000)
            INSERT INTO network_incidents SELECT NULL,'NET-'||printf('%032x',i),'net-c',boot_id,source_profile_revision,src_ip,dst_ip,
            monotonic_hour_us,revision,score,surfaced,active,stale,updated_at,payload_json FROM n,(SELECT * FROM network_incidents LIMIT 1)""")
        db.execute("INSERT INTO network_incident_revisions SELECT incident_id,revision,payload_json FROM network_incidents WHERE source_id='net-c'")
    pauses = []
    monkeypatch.setattr(book.time, 'sleep', pauses.append)
    left_out = [['net-c', 'server_not_included', 5000]]
    assert world.settle()['left_out'] == left_out and looks == [(5004, True)] and len(pauses) == 10
    before = world.right()
    world.case(2, records=16)
    assert world.settle()['left_out'] == left_out and looks[1:] == [(1, False)] and len(pauses) == 10
    world.right(before)


@pytest.mark.parametrize('everything', [True, False])
def test_a_case_that_changes_while_the_others_are_read_comes_with_the_next_look(world, looks, monkeypatch, everything):
    if not everything:
        world.settle()
        for number in (1, 2, 4):
            world.case(number, registration=int(number == 4), records=20)
    monkeypatch.setattr(book, 'HEADS', 1)
    grown = []
    monkeypatch.setattr(book.time, 'sleep', lambda seconds: grown or grown.append(world.case(1, records=30)))
    world.settle()
    assert grown and looks[-1] == ((4, True) if everything else (3, False))
    world.settle()
    assert looks[-1] == (1, False)
    world.right()


def test_a_kill_between_the_look_and_its_end_loses_no_change(world, looks, monkeypatch):
    """The place to go on from is saved together with the marks."""
    world.settle()
    before = world.right()
    world.case(2, records=16)
    with monkeypatch.context() as patch:
        patch.setattr(book, '_broken', lambda db: 1/0)
        world.now += 300
        with pytest.raises(ZeroDivisionError):
            world.run()
    world.settle()
    assert looks[-2:] == [(1, False), (1, False)]
    world.right(before)


def test_after_an_earlier_release_nothing_is_missed(world, looks):
    """It looks at all cases and leaves the place alone, also if it has made the book."""
    world.settle()
    before, place = world.right(), world.ask('SELECT * FROM network_place')
    world.case(2, records=16)
    world.head(incident_id='NET-'+'1'*32, source_id='net-c')
    world.settle()
    with world.open(world.path.name) as db:
        db.execute('UPDATE network_place SET version_row=?,version_key=?,round=?', (*place[0][1:3], place[0][5]))
        db.execute('DELETE FROM network_left_out')
    assert world.settle()['left_out'] == [['net-c', 'server_not_included', 1]] and looks[-1] == (5, True)
    with world.open(world.path.name) as db:
        db.executescript('DROP TABLE network_place;DROP TABLE network_left_out')
    assert world.settle()['left_out'] == [['net-c', 'server_not_included', 1]] and looks[-1] == (5, True)
    world.right(before)


def test_a_clock_that_was_wrong_at_the_last_full_look(world, looks):
    world.now += 10*book.FULL_SECONDS
    world.settle()
    world.now -= 10*book.FULL_SECONDS
    world.settle()
    world.settle()
    assert looks == [(4, True), (4, True), (0, False)]


def test_an_older_network_copy_in_which_the_same_versions_are_made_again(world, looks):
    """Then the last known version is there again under its number, but with another text."""
    world.settle()
    older = world.files('network.sqlite')
    world.case(2, records=16)
    world.settle()
    before = world.right()
    world.put_back(older)
    world.case(2, records=17)
    world.settle()
    assert looks[-1] == (4, True)
    world.right(before)


def test_another_first_case_is_a_change_of_the_rules(world, looks):
    """Cases before it are left alone, also if they get a new version."""
    world.settle()
    first, = world.ask('SELECT seq FROM network_incidents WHERE src_ip=?', peer(3), file='network.sqlite')[0]
    world.configure(lambda value: value['joint_cases'].update(catalog_min_seq=first))
    assert world.settle()['unreadable'] == {'network_revision_missing': 2} and looks[-1] == (2, True)
    world.case(1, records=20)
    assert world.settle()['unreadable'] == {'network_revision_missing': 2} and looks[-1] == (0, False)


def test_a_left_out_case_with_a_new_version_is_counted_once_or_comes_in(world, looks):
    world.case(5, registration=2)
    world.head(incident_id='NET-'+'5'*32, revision='no number')
    left_out = [['net-a', 'damaged_record', 1], ['net-a', 'registration_not_usable', 1]]
    assert world.settle()['left_out'] == left_out
    world.case(5, registration=2, records=16)
    result = world.settle()
    assert (result['left_out'], result['error']) == (left_out, None) and looks[-1] == (1, False)
    with world.open('network.sqlite') as db:    # The damaged record gets a good version.
        db.execute('UPDATE network_incidents SET revision=2 WHERE incident_id=?', ('NET-'+'5'*32,))
        db.execute('INSERT INTO network_incident_revisions SELECT incident_id,revision,payload_json FROM network_incidents WHERE incident_id=?', ('NET-'+'5'*32,))
    assert world.settle()['left_out'] == left_out[1:]


def test_many_login_lines_are_read_in_several_looks(world, monkeypatch):
    world.settle()
    before = world.saved()
    monkeypatch.setattr(book, 'LOGIN_LINES', 4)
    for number in (1, 2, 4):
        world.logins(number, 60, count=4)
    world.now += 300
    result = world.run(units=0)     # Time for one look: four of the twelve lines.
    assert (result['waiting'], result['age_seconds']) == (1, 300)
    world.now += 15
    result = world.run(units=1)     # The case that it has marked is read, but such a look completes no round.
    assert (result['waiting'], result['read'], result['age_seconds']) == (0, {'published': 1}, 315)
    world.now += 15
    result = world.run()            # The next look does not wait for the end of the interval.
    assert (result['read'], result['age_seconds']) == ({'published': 2, 'second_look': 'unchanged'}, 0)
    world.right(before)


def test_an_empty_login_database_is_not_read_again_in_every_round(world):
    with world.open('live.sqlite') as db:
        db.execute('DELETE FROM incident_evidence')
    world.settle()
    assert world.settle()['read'] == {'second_look': 'unchanged'}
    world.logins(4, 60)
    assert world.settle()['read'] == {'published': 1, 'second_look': 'unchanged'}
    world.right()


def test_a_source_that_is_away_at_the_first_run(world):
    """Everything of the store before is there, and nobody says that it is up to date."""
    (world.root/'network.sqlite').rename(world.root/'away')
    result = world.run()
    assert (result['state'], result['error'], result['cases'], result['stale']) == ('backoff', 'source_unavailable', 3, True)
    query = book.open_cases(world.spec, now=world.now)
    for item in query.list_cases()['items']:
        current = query.case_detail(item['case_id'], item['revision'])['current']
        assert (current['refresh_state'], current['last_success'], current['error']) == ('pending', None, None)
    (world.root/'away').rename(world.root/'network.sqlite')
    assert world.settle(1)['state'] == 'waiting'
    world.right(world.old_versions())


# ---- 6. one case --------------------------------------------------------------------------------------------------
def test_unchanged_changed_gone_and_back_again(world):
    world.settle()
    before = world.saved()
    assert world.settle()['read'] == {'second_look': 'unchanged'} and world.saved() == before
    world.logins(1, 200, host='b')      # An alarm for the same address and time, but of a server that does not belong to the case.
    assert world.settle()['read'] == {'unchanged': 1, 'second_look': 'unchanged'} and world.saved() == before
    name = world.case(2, records=16)
    assert world.settle()['read'] == {'published': 1, 'second_look': 'unchanged'}
    before = world.right(before)
    newer = world.files('network.sqlite')
    with world.open('network.sqlite') as db:
        for table in ('network_incidents', 'network_incident_revisions', 'network_evidence_membership', 'network_evidence'):
            db.execute(f'DELETE FROM {table} WHERE incident_id=?', (name,))
    world.logins(2, 30)         # A case without its record has to stay in peace.
    result = world.settle()
    assert (result['state'], result['unreadable'], result['waiting']) == ('waiting', {'network_revision_missing': 1}, 0)
    world.logins(2, 31)         # Also in a look that reads only what is new.
    assert world.settle()['read'] == {'second_look': 'unchanged'}
    detail = book.open_cases(world.spec, now=world.now).case_detail(world.number(name), 3)
    assert detail['current']['refresh_state'] == 'unavailable' and detail['current']['error'] == 'network_revision_missing'
    assert world.saved() == before
    world.put_back(newer)
    result = world.settle()
    assert (result['unreadable'], result['read']['published']) == ({}, 1)
    world.right(before)


def test_a_rejected_case_and_one_with_too_many_logins_are_named_and_tried_more_and_more_rarely(world):
    udp, busy = world.case(2, records=16), world.case(1, records=16)
    with world.open('network.sqlite') as db:
        db.execute("UPDATE network_evidence SET event_json=json_set(event_json,'$.protocol','UDP') WHERE incident_id=?", (udp,))
    with world.open('live.sqlite') as db:
        db.execute("""WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5000)
            INSERT INTO incident_evidence SELECT source_id,event_id||'-'||i,incident_id,event_ts,
            json_set(snapshot_json,'$.event_id',event_id||'-'||i) FROM n,(SELECT * FROM incident_evidence ORDER BY rowid LIMIT 1)""")
    result = world.settle()
    words = {'adapter_limit_exceeded': 1, 'network_observation_not_local_tcp': 1}
    # The round is complete all the same, and the versions of the store before are still there.
    assert (result['state'], result['stale'], result['unreadable']) == ('waiting', False, words)
    assert world.saved().items() >= world.old_versions().items()
    tried = []
    for number in range(1, 20):
        failed = world.settle()['read'].get('failed', 0)
        assert failed in (0, 2)
        if failed:
            tried.append(number)
    assert tried == [2, 6, 14]          # after 2, 4 and 8 rounds
    assert world.errors() == {udp: 'network_observation_not_local_tcp', busy: 'adapter_limit_exceeded'}


def test_a_damaged_scope_concerns_only_its_own_cases(world):
    world.settle()
    before = world.saved()
    with world.open(world.path.name) as db:
        db.execute('DROP TRIGGER scopes_no_update')
        db.execute("UPDATE scopes SET scope_json='{}' WHERE id=2")
    world.case(2, records=16)
    damaged = world.case(4, registration=1, records=16)
    assert world.settle()['state'] == 'waiting' and world.errors() == {damaged: 'joint_invalid_request'}
    assert len(world.saved()) == len(before)+1


def test_a_case_that_brings_out_a_mistake_does_not_stop_the_others(world, monkeypatch):
    world.settle()
    for number in (1, 2, 5):
        world.case(number, records=16)
    real, broken = book.read_joint_evidence, world.case(2, records=17)

    def read(network, logins, mappings, incident, *args, **options):
        if incident == broken:
            raise ZeroDivisionError('synthetic')
        return real(network, logins, mappings, incident, *args, **options)
    monkeypatch.setattr(book, 'read_joint_evidence', read)
    result = world.settle()
    assert (result['state'], result['unreadable'], world.errors()) == ('waiting', {'joint_result_invalid': 1}, {broken: 'joint_result_invalid'})
    monkeypatch.setattr(book, 'read_joint_evidence', real)
    for _ in range(2):
        world.settle()
    assert not world.errors()
    world.right()


def failing(monkeypatch, problems):
    """The next readings fail with these words. After them everything is well."""
    real, words = book.read_joint_evidence, iter(problems)

    def read(*args, **options):
        for word in words:
            raise EvidenceReadError(word)
        return real(*args, **options)
    monkeypatch.setattr(book, 'read_joint_evidence', read)


def test_one_hiccup_is_no_unreadable_case(world, monkeypatch):
    world.settle()
    for number in (1, 2):
        world.case(number, records=16)
    failing(monkeypatch, ['query_deadline_exceeded'])
    world.now += 300
    result = world.run()
    assert (result['state'], result['waiting'], result['unreadable']) == ('running', 1, {})
    assert result['read'] == {'failed': 1, 'published': 1}
    assert world.settle(.25)['read'] == {'published': 1, 'second_look': 'unchanged'}
    world.right()


def test_a_source_that_is_busy_for_several_runs_makes_no_case_unreadable(world, monkeypatch):
    world.settle()
    before = world.saved()
    for number in range(1, 8):
        world.case(number, registration=int(number == 4), records=16)
    failing(monkeypatch, ['source_busy']*6)
    # Two cases in a row: that is the source. Within a minute after such an end nothing is read.
    for seconds, read in ((300, {'failed': 1}), (15, {}), (46, {'failed': 1}), (61, {'failed': 1})):
        world.now += seconds
        result = world.run()
        assert (result['state'], result['error'], result['unreadable']) == ('backoff', 'source_busy', {})
        assert (result['read'], result['stale']) == (read, False)
    assert world.settle(1)['state'] == 'waiting' and not world.errors()
    world.right(before)


# ---- 7. a round always ends ---------------------------------------------------------------------------------------
def test_a_round_ends_although_more_changes_come_in_than_can_be_read(world):
    world.settle()
    before, complete, ages = world.saved(), [], []
    for turn in range(24):      # Every two minutes all four cases have changed, and there is time to read one.
        with world.open('network.sqlite') as db:
            db.execute('UPDATE network_incidents SET updated_at=updated_at+1')
            db.execute('INSERT INTO network_incident_revisions SELECT incident_id,1000+?,payload_json FROM network_incidents', (turn,))
        world.now += 120
        ages.append(world.run(units=1)['age_seconds'])
        complete.append(world.ask('SELECT complete_at FROM progress')[0][0])
    # Four cases take six minutes. The age counts from the look, so at the end of a round it is six minutes already.
    times = sorted(set(complete))
    assert {later-earlier for earlier, later in zip(times[1:], times[2:])} == {480.0} and len(times) == 6
    assert (min(ages[2:]), max(ages)) == (360, 720)
    world.case(2, records=16)
    world.settle()              # This only ends the round that was under way.
    world.settle(0)
    world.right(before)


def test_unreadable_cases_do_not_hold_a_round_up(world, monkeypatch):
    """They are tried after all others. When the time is up before they are through, the round is complete all the same."""
    names = [world.case(number, records=16) for number in (1, 2)]
    with world.open('network.sqlite') as db:
        for name in names:
            db.execute("UPDATE network_evidence SET event_json=json_set(event_json,'$.protocol','UDP') WHERE incident_id=?", (name,))
    world.settle()
    world.settle()
    world.now += 300
    result = world.run(units=1)     # Two of them are due, there is time for one.
    assert (result['read'], result['state'], result['age_seconds']) == ({'failed': 1}, 'waiting', 0)


@pytest.mark.parametrize('damaged,udp,zero,ends', [
    (3, 0, 0, ('backoff', 'evidence_invalid', True)), (2, 1, 0, ('waiting', None, False)), (0, 3, 0, ('waiting', None, False)),
    (0, 0, 3, ('waiting', None, False)),
], ids=['three of four, as if the program could not read them', 'only two', 'each for a reason of its own', 'scans that ask for port 0'])
def test_most_cases_unreadable(world, damaged, udp, zero, ends):
    names = [world.case(1, records=16), world.case(2, records=16), world.case(4, registration=1, records=16)]
    with world.open('network.sqlite') as db:
        for name, (field, value) in zip(names, [('dst_port', 'none')]*damaged+[('protocol', 'UDP')]*udp+[('dst_port', 0)]*zero):
            db.execute('UPDATE network_evidence SET event_json=json_set(event_json,?,?) WHERE incident_id=?', ('$.'+field, value, name))
    for _ in range(3):
        result = world.settle()
    assert (result['state'], result['error'], result['stale']) == ends and len(world.errors()) == 3
    # As soon as more can be read, the reason is the cases.
    world.case(5)
    world.case(6)
    result = world.settle()
    assert (result['state'], result['error'], result['stale']) == ('waiting', None, False) and len(world.errors()) == 3


def test_a_program_that_can_read_nothing_never_looks_good_and_goes_on_when_it_is_repaired(world, monkeypatch):
    """A mistake that shows only with the data of an installation has to be visible at the first run."""
    def broken(*args, **options):
        raise ZeroDivisionError('synthetic')
    with monkeypatch.context() as patch:
        patch.setattr(book, 'read_joint_evidence', broken)
        result = world.run(units=2)     # There is time for one case, and that is enough to see it.
        assert (result['state'], result['error'], result['read']) == ('backoff', 'joint_result_invalid', {'failed': 1})
        for number, seconds in enumerate((15, 15, *(300, 15)*8)):
            world.now += seconds
            result = world.run()
            assert (result['state'], result['error'], result['age_seconds']) == ('backoff', 'joint_result_invalid', None), number
            # Nobody has to wait for its turn: they are tried in every round, although they have failed so often.
            assert result['read'] == ({'failed': 4} if not number or seconds == 300 else {'failed': 3} if number == 1 else {}), number
        assert result['unreadable'] == {'joint_result_invalid': 4}
        assert (result['cases'], result['versions']) == (3, 5)      # What was there before stays.
        assert book.health(world.config, world.now)[0]
    world.now += 300
    result = world.run()
    assert (result['state'], result['read'], result['unreadable']) == (
        'waiting', {'published': 1, 'unchanged': 3, 'second_look': 'unchanged'}, {})
    world.right(world.old_versions())


# ---- 8. a kill at every commit ------------------------------------------------------------------------------------
def run_until_killed(world, number, after):
    """One run in a process of its own that dies for real just before or just after its so-many-th COMMIT."""
    child = os.fork()
    if not child:
        signal.alarm(60)
        real, commits = book._transaction, itertools.count(1)

        @contextmanager
        def transaction(db):
            last = next(commits) == number
            with real(db):
                yield
                if last and not after:
                    os.kill(os.getpid(), signal.SIGKILL)
            if last:
                os.kill(os.getpid(), signal.SIGKILL)
        book._transaction = transaction
        try:
            world.run()
        finally:
            os._exit(0)
    return os.waitpid(child, 0)[1] == signal.SIGKILL


@pytest.mark.parametrize('fresh', [True, False], ids=['the first run', 'a later run'])
def test_a_kill_at_any_commit_loses_nothing(world, monkeypatch, fresh):
    monkeypatch.setattr(book, 'PORTION', 2)
    if not fresh:
        world.settle()
    book_before = {} if fresh else world.files(world.path.name)
    versions = {} if fresh else world.saved()
    world.logins(1, 60)                     # Only the look at the logins finds this one, and only once.
    world.case(2, records=16)
    world.case(5)
    now = world.now
    world.settle()
    undisturbed = world.right(versions)
    for number in itertools.count(1):
        killed = []
        for after in (False, True):
            world.now = now+300
            world.put_back(book_before or {world.path.name: b''})
            if fresh:
                world.path.unlink()
            killed.append(run_until_killed(world, number, after))
            if world.path.exists() and world.path.stat().st_size and world.ask("SELECT 1 FROM sqlite_master WHERE name='bodies'"):
                assert undisturbed.items() >= world.saved().items() >= versions.items()
            world.settle(.25)
            assert world.right(versions) == undisturbed, (number, after)
        if not any(killed):
            break
    # One more than there are commits: beginning, three portions, look, five cases, end of the round, second look.
    assert number == (13 if fresh else 7)


# ---- 9. clocks and other copies -----------------------------------------------------------------------------------
def test_a_clock_that_jumps_proves_nothing_and_stops_nothing(world):
    world.settle()
    saved, day = world.saved(), 86400
    for records, seconds in enumerate((-30*day, 300, 400*day, 300, -370*day, 300), 16):
        name = world.case(2, records=records)
        round_before = world.ask('SELECT round FROM progress')[0][0]
        world.now += seconds
        result = world.run()
        assert (result['state'], result['stale'], result['age_seconds'], result['waiting']) == ('waiting', False, 0, 0)
        assert world.ask('SELECT round FROM progress')[0][0] == round_before+1
        saved = world.right(saved)
    query = book.open_cases(world.spec, now=world.now-60)
    assert query.status()['refresh']['stale'] and query.status()['refresh']['age_seconds'] is None
    assert query.case_detail(world.number(name), 1)['current']['last_success'] is None
    # An error that was saved ahead of time does not keep the job from its work.
    (world.root/'live.sqlite').rename(world.root/'away')
    world.now += 400*day
    assert world.run()['state'] == 'backoff'
    (world.root/'away').rename(world.root/'live.sqlite')
    world.now -= 400*day
    assert (world.run()['state'], world.run()['age_seconds']) == ('waiting', 0)


def test_what_was_read_with_a_wrong_clock_is_read_again_first(world):
    world.settle()
    world.now += 86400*400
    world.case(4, registration=1, records=16)
    world.settle(0)
    world.now -= 86400*400
    ahead = 'SELECT count(*) FROM cases WHERE read_at>?'
    assert world.ask(ahead, world.now) == [(2,)]        # the changed one, and the second look
    world.settle()
    world.settle()
    assert world.ask(ahead, world.now) == [(0,)]


@pytest.mark.parametrize('names', [('network.sqlite',), ('live.sqlite',), ('network.sqlite', 'live.sqlite')],
                         ids=['network', 'logins', 'both'])
def test_older_copies_of_the_sources_and_the_way_back(world, names):
    world.settle()
    older = world.files('network.sqlite', 'live.sqlite')
    world.case(1, records=16)
    new = world.case(5)
    world.logins(2, 60)
    world.settle()
    saved, newer = world.right(), world.files('network.sqlite', 'live.sqlite')
    world.put_back({name: older[name] for name in names})
    result = world.settle()
    gone = {new: 'network_revision_missing'} if 'network.sqlite' in names else {}
    assert (result['state'], world.errors(), result['unreadable']) == ('waiting', gone, dict.fromkeys(gone.values(), 1))
    saved = world.right(saved, gone)
    # New lines and records on top of the older copy.
    world.logins(3, 90, host='b')
    world.case(2, records=18)
    world.settle()
    saved = world.right(saved, gone)
    world.put_back({name: newer[name] for name in names})
    assert world.settle()['unreadable'] == {}
    world.right(saved)


def test_an_older_copy_that_gets_the_same_lines_again_before_the_next_look(world):
    """Then the last known line is there again under its number, but the alarms were made anew with other names."""
    world.settle()
    older, batch = world.files('live.sqlite'), next(world.batches)
    alarms = []
    for _ in range(2):
        world.batches = itertools.count(batch)
        world.logins(2, 60)
        world.settle()
        alarms.append(world.ask('SELECT incident_id FROM incidents WHERE src_ip=?', peer(2), file='live.sqlite'))
        world.right(world.old_versions())
        if len(alarms) == 1:
            world.put_back(older)
    assert alarms[0] != alarms[1]


@pytest.mark.parametrize('renumbered', [False, True])
def test_a_compacted_login_database(world, renumbered):
    world.settle()
    before = world.saved()
    with world.open('live.sqlite') as db:
        if renumbered:      # Whether VACUUM does this depends on the version of SQLite.
            db.executescript("""CREATE TEMP TABLE kept AS SELECT * FROM incident_evidence WHERE rowid>2 ORDER BY rowid;
                DELETE FROM incident_evidence; INSERT INTO incident_evidence SELECT * FROM kept;""")
        db.execute('VACUUM')
    world.logins(2, 60)
    world.settle()
    world.right(before)


# ---- 10. no room --------------------------------------------------------------------------------------------------
def test_the_size_limit_stops_nothing_for_good(world, monkeypatch):
    result = world.settle()
    before, large = world.saved(), book.BOOK_BYTES
    for number in (5, 6, 7):
        world.case(number, records=60)
    monkeypatch.setattr(book, 'BOOK_BYTES', result['bytes'])
    for seconds in (300, 15, 46, 61):
        world.now += seconds
        result = world.run()
        assert (result['state'], result['error'], result['unreadable']) == ('full', 'joint_capacity_exceeded', {})
        assert result['bytes'] <= result['byte_limit'] and world.saved().items() >= before.items()
    query = book.open_cases(world.spec, now=world.now)
    assert query.list_cases()['total'] >= 4 and query.status()['refresh']['state'] == 'full'
    monkeypatch.setattr(book, 'BOOK_BYTES', large)
    world.settle()
    assert len(world.right(before)) == len(before)+3


@pytest.mark.parametrize('fresh', [True, False], ids=['the first run', 'a later run'])
def test_a_full_disk_at_any_write_is_a_passing_state(world, monkeypatch, fresh):
    monkeypatch.setattr(book, 'PORTION', 2)
    if not fresh:
        world.settle()
    book_before, real = {} if fresh else world.files(world.path.name), book._transaction
    world.logins(1, 60)
    world.case(5)
    now = world.now
    world.settle()
    undisturbed = world.right()
    for room in itertools.count():
        world.now = now+300
        world.put_back(book_before or {world.path.name: b''})
        commits = itertools.count()

        @contextmanager
        def transaction(db):
            with real(db):
                yield
                if next(commits) >= room:
                    error = sqlite3.OperationalError('database or disk is full')
                    error.sqlite_errorcode = sqlite3.SQLITE_FULL
                    raise error
        monkeypatch.setattr(book, '_transaction', transaction)
        if fresh and not room:
            with pytest.raises(CaseStoreError, match='joint_capacity_exceeded'):
                world.run()
        else:
            result = world.run()
            full = next(commits) > room     # The line says it, although not even the error could be saved.
            assert (result['state'], result['error']) == (('full', 'joint_capacity_exceeded') if full else ('waiting', None))
        monkeypatch.setattr(book, '_transaction', real)
        world.settle(.25)
        assert world.right() == undisturbed
        if room and not full:
            break


# ---- 11. the older release ----------------------------------------------------------------------------------------
def page(world):
    """The lines that the page shows now: about the update, and in the box above."""
    status = json.dumps(book.open_cases(world.spec, now=world.now).status())
    return run_dashboard(DASHBOARD+f"jointHealth({status});return ['joint-refresh-health','joint-health'].map(id=>$(id).textContent.split('\\n'));")


def test_the_older_release_goes_on_with_its_own_store_and_the_book_waits(world):
    world.settle()
    before = world.path.read_bytes()
    world.now += 3600
    world.case(1, records=16)
    grown = world.case(4, registration=1, records=16)
    assert world.old_job()['state'] == 'waiting' and len(world.old_versions()) == 6
    assert world.path.read_bytes() == before
    saved = world.saved()
    result = world.settle()     # The newer release comes back. It finds what has changed by itself.
    assert result['read'] == {'published': 2, 'second_look': 'unchanged'} and grown in world.newest()
    assert len(world.right(saved)) == 8
    # What only the older release has saved stays in its store, and the page says so.
    line = '原案件库后来又保存了 1 个版本（由旧版程序或人工命令），未纳入案件簿，此处不显示。'
    assert line in page(world)[1]
    store = world.root/'cases.sqlite'       # The page does not need that store any more, whatever becomes of it.
    store.write_bytes(b'')
    assert line not in page(world)[1]
    store.unlink()
    assert line not in page(world)[1] and not store.exists()


def test_the_commands_by_hand_concern_only_the_store_before(world):
    world.settle()
    before = world.path.read_bytes()
    world.case(1, records=16)
    for command in ('discover', 'refresh'):
        assert joint_cli.run(world.config, command)['enabled']
    assert len(world.old_versions()) == 6 and world.path.read_bytes() == before
    status = book.open_cases(world.spec, now=world.now).status()
    assert (status['generation'], status['not_taken_over']) == (6, 1)
    world.settle()
    world.right()


# ---- 12. what the console reads -----------------------------------------------------------------------------------
@pytest.fixture
def client(world, monkeypatch):
    monkeypatch.setattr('app.telemetry.network_worker.NetworkWorker.start', lambda self: None)
    monkeypatch.setattr('app.telemetry.network_worker.NetworkWorker.close', lambda self: None)
    world.now = time.time()
    with TestClient(create_app(world.config, control=SimpleNamespace(block_listener=None), ai=SimpleNamespace(aliases=ALIASES))) as client:
        client.auth = 'operator', PASSWORD
        yield client


def answer(client, path, code=200, **params):
    response = client.get('/api/joint/'+path, params=params)
    assert response.status_code == code, response.text
    return response.json()


def test_the_console_before_during_and_after_the_take_over(world, client, monkeypatch):
    monkeypatch.setattr(book, 'PORTION', 2)
    before = answer(client, 'status'), answer(client, 'cases')
    assert 'left_out' not in before[0] and before[1]['total'] == 3
    assert world.run(units=1)['state'] == 'taking_over'
    during = answer(client, 'status')
    assert {**during, 'refresh': None} == {**before[0], 'refresh': None} and answer(client, 'cases') == before[1]
    assert world.run(units=9)['state'] == 'waiting'

    status = answer(client, 'status')
    assert (status['state'], status['discovery'], status['cycle'], status['error']) == ('ready', None, None, None)
    assert (status['left_out'], status['unreadable'], status['revalidation_pending']) == ([], [], False)
    assert status['capacity'] == {'registrations': 4, 'revisions': 6, 'file_bytes': world.path.stat().st_size,
                                  'file_byte_limit': 512*1024*1024}
    assert status['refresh'].items() >= {'enabled': True, 'state': 'waiting', 'error': None, 'stale': False, 'pending': 0,
                                         'stale_after_seconds': 900}.items()
    assert status['begun_at'] == status['refresh']['last_success_at'] == stamp(datetime.fromtimestamp(world.now, timezone.utc))
    # The marks for turning pages go on, because the versions have kept their numbers.
    assert answer(client, 'cases', snapshot=before[1]['snapshot'])['items'] == before[1]['items']
    items = [answer(client, 'cases', page=page, limit=1)['items'][0] for page in (1, 2, 3, 4)]
    assert {item['case_id'] for item in items} == {name for name, _ in world.saved()}
    for item in items:
        assert answer(client, 'cases', ip=item['peer_ip'])['items'] == [item]
        for revision in range(1, item['revision']+1):
            detail = answer(client, 'cases/'+item['case_id'], revision=revision)
            assert detail['projection'] == json.loads(world.saved()[item['case_id'], revision])
            assert detail['current']['refresh_state'] == 'fresh' and detail['current']['last_success']
            line = answer(client, f"cases/{item['case_id']}/timeline", revision=revision, limit=50)
            assert line['items'] == detail['projection']['timeline']
    assert answer(client, 'cases', state='linked')['total'] == 2 and answer(client, 'cases', asset_id='asset-b')['total'] == 1
    answer(client, 'cases', 409, snapshot='x')
    answer(client, 'cases/JOINT-'+'0'*32, 404, revision=1)
    for path in ('cases/no-number', 'cases/no-number/timeline', 'cases/no-number/ai/preview'):
        answer(client, path, 422, revision=1)


def test_the_console_asks_about_one_moment(world, monkeypatch):
    """The first run may begin the book just between two questions of the console."""
    world.path.touch(0o600)
    with world.open(world.path.name) as db:
        db.execute('PRAGMA journal_mode=WAL')
    real, runs = book._marks, iter([world.run])

    def marks(db):
        found = real(db)
        for run in runs:
            run()
        return found
    monkeypatch.setattr(book, '_marks', marks)
    assert type(book.open_cases(world.spec)) is JointCaseQuery      # That was right a moment ago ...
    assert type(book.open_cases(world.spec)) is book.BookQuery      # ... and this is right now.


def test_the_page_understands_every_answer_about_the_book(world, monkeypatch):
    """Real answers in the page's own script: both have to use the same names."""
    world.head(incident_id='NET-'+'1'*32, source_id='net-c')
    world.run(units=3)          # The take-over, the look and two of the four cases.
    news, box = page(world)
    assert news[:3] == ['正在读取有变化的案件，还有 2 个。', '首次核对尚未完成；若长时间没有进展，请告知维护人员。', '最近一次完整核对：尚无记录']
    assert '未纳入：net-c 的 1 个网络案件（该服务器未参加联合案件）。' in box and not any('undefined' in line for line in news+box)
    world.settle()
    news, box = page(world)
    assert news[0] == '全部案件已核对；没有变化的案件不需要重读。' and news[1].endswith('（本地时间，5 分 0 秒前）')    # since the look
    assert box[-1].startswith('已保存 4 个案件、6 个版本，占用 0.1 / 512 MiB；案件簿始于 2026/')
    assert not any('原案件库' in line for line in box)
    udp = world.case(2, records=16)
    with world.open('network.sqlite') as db:
        db.execute("UPDATE network_evidence SET event_json=json_set(event_json,'$.protocol','UDP') WHERE incident_id=?", (udp,))
    world.settle()
    news, box = page(world)
    assert news[0] == '除上面列出的无法读取的案件外，其余已核对；没有变化的案件不需要重读。'
    assert '1 个案件现在无法读取（不是本机入站 TCP 观察）；此前保存的版本（如有）仍可查看。' in box
    world.now += 7200
    assert page(world)[0][0] == '后台核对没有按时进行。' and page(world)[0][1].startswith('超过 15 分钟没有完成核对')
    (world.root/'live.sqlite').rename(world.root/'away')
    world.run()
    assert page(world)[0][0] == '暂时无法核对（来源不可用），稍后自动重试。'
    (world.root/'away').rename(world.root/'live.sqlite')
    world.settle()
    # No room even for the names of the new cases: nobody can say how many are waiting.
    monkeypatch.setattr(book, 'BOOK_BYTES', world.path.stat().st_size)
    for number in range(5, 305):
        world.head(incident_id=f'NET-{number:032x}')
    assert (world.settle()['state'], page(world)[0][0]) == ('full', '案件簿暂时写不下。已有内容不受影响，腾出空间后自动继续；请告知维护人员。')
    world.configure(lambda value: value['joint_cases'].pop('refresh'))
    assert page(world)[0][0] == '后台核对未启用，案件簿不会更新；已保存的内容仍可查看。'


def test_a_damaged_book_shows_an_error_and_never_a_wrong_text(world, client):
    world.settle(0)
    case, other = (row[0] for row in world.ask('SELECT case_id FROM cases ORDER BY seq LIMIT 2'))
    generation, packed = world.ask('SELECT generation,projection FROM bodies ORDER BY generation LIMIT 1')[0]
    with world.open(world.path.name) as db:
        db.execute('DROP TRIGGER bodies_no_update')
        text = zlib.decompress(packed).replace(b'"dst_port":1003,', b'"dst_port":1004,')
        db.execute('UPDATE bodies SET projection=? WHERE generation=?', (zlib.compress(text), generation))
    assert answer(client, 'cases/'+case, 503, revision=1) == {'detail': 'joint_store_corrupt'}
    assert answer(client, 'cases/'+other, revision=1)['case_id'] == other
    # The same text with the scope of another version does not fit, either.
    with world.open(world.path.name) as db:
        db.execute('UPDATE bodies SET scope=(SELECT max(id) FROM scopes)')
    assert answer(client, 'cases/'+other, 503, revision=1) == {'detail': 'joint_store_corrupt'}
    world.path.write_bytes(world.path.read_bytes()[:8192])
    for path in ('status', 'cases'):
        assert answer(client, path, 503) == {'detail': 'joint_store_unavailable'}
    assert client.get('/health').json() == {'status': 'ok'}


@pytest.mark.parametrize('sql,job', [
    ("UPDATE progress SET attempt_at='x',error='source_busy'", True), ("UPDATE progress SET left_out='{'", False),
    ('UPDATE progress SET left_out=7', False), ('UPDATE progress SET complete_at=-1e300', False),
], ids=['a text as a time', 'a cut-off list', 'a number as a list', 'a time that never was'])
def test_a_damaged_value_gives_a_fixed_word(world, client, sql, job):
    world.settle(0)
    with world.open(world.path.name) as db:
        db.execute(sql)
    assert answer(client, 'status', 503) == {'detail': 'joint_store_corrupt'}
    if job:         # Otherwise the next look writes the value anew.
        with pytest.raises(CaseStoreError, match='joint_store_corrupt'):
            world.run()
    else:
        world.settle()
        assert answer(client, 'status')['refresh']['state'] == 'waiting'


def test_the_list_has_no_limit_of_cases(world):
    world.settle()
    with world.open(world.path.name) as db:
        db.execute("""WITH RECURSIVE n(i) AS (SELECT 101 UNION ALL SELECT i+1 FROM n WHERE i<1600)
            INSERT INTO joint_revision_summaries SELECT 'JOINT-'||printf('%032x',i),1,i,asset_id,peer_ip,association_state,network_incident_id,
            network_revision,network_source_id,window_start_us,window_end_us,temporal_available,network_count,ssh_count,saved_count,
            observed_count,timeline_complete FROM n,(SELECT * FROM joint_revision_summaries WHERE publish_generation=6)""")
        db.execute('INSERT INTO bodies SELECT 1600,scope,sha256,text_bytes,projection,metadata_json,observed_at FROM bodies WHERE generation=6')
    page = book.open_cases(world.spec).list_cases(page=31, limit=50)
    assert (page['total'], page['total_pages'], len(page['items'])) == (1504, 31, 4)


def test_the_time_of_a_reader_is_limited(world, monkeypatch):
    world.settle()
    query = book.open_cases(world.spec)
    monkeypatch.setattr(book, 'QUERY_SECONDS', 0)
    for ask in (query.status, query.list_cases):
        with pytest.raises(CaseStoreError, match='joint_store_busy'):
            ask()


def test_the_investigation_page_reads_the_book(world):
    world.settle()
    query, newer = book.open_cases(world.spec), world.case(4, registration=1)
    assets, until = {'asset-a'}, time.monotonic()+60
    with query.investigation({'ip': peer(4)}, assets=assets, until=until, byte_limit=8*1024*1024) as window:
        row, = window.list_cases(page=1, limit=6, snapshot=None)['items']
        detail, left = window.detail(row), window.remaining
        assert detail['projection']['anchor']['incident_id'] == newer
    size, = world.ask('SELECT b.text_bytes+length(b.metadata_json) FROM bodies b JOIN joint_revision_summaries s '
                      'ON s.publish_generation=b.generation WHERE s.case_id=?', row['case_id'])[0]
    used = 8*1024*1024-left
    with query.investigation({'ip': peer(4)}, assets=assets, until=until, byte_limit=used-1) as window:
        assert size < used and window.list_cases(page=1, limit=6, snapshot=None)['items'] == [row]
        with pytest.raises(WindowLimit):
            window.detail(row)
    # The page itself, for the login alarm of case 1.
    alarm, = world.ask('SELECT incident_id FROM incidents WHERE src_ip=?', peer(1), file='live.sqlite')[0]
    state = SimpleNamespace(store=TelemetryStore(world.root/'live.sqlite'), network_store=NetworkStore(world.root/'network.sqlite'),
                            ai=None, config=world.config, soc_navigation=SimpleNamespace(key=b'0'*32))
    found, = investigation.detail(state, ALL, investigation.Case(incident_id=alarm))['joint']['items']
    assert (found['case_id'], found['revision'], found['state']) == (world.number(world.case(1)), 1, 'linked')


# ---- the AI preview and the reviews ----
def preview(world, name, revision, *, spec=None, now=None):
    at = datetime.fromtimestamp(world.now if now is None else now, timezone.utc)
    return joint_ai_preview.preview(spec or world.spec, world.number(name), revision, ALIASES, now=at)


def test_the_preview_in_each_freshness(world, monkeypatch):
    world.settle()
    old, newer = world.case(2, records=15), world.case(4, registration=1)
    def words(name, revision, **options):
        result = preview(world, name, revision, **options)
        return result['meta']['snapshot_context']['freshness'], result['case']['review_state']
    assert words(old, 2) == words(newer, 1) == ('current', 'current') and words(old, 1) == ('current', 'historical')
    # The scope that belongs to this version, not that of the configuration.
    assert preview(world, newer, 1)['meta']['scope_sha256'] == world.ask(
        'SELECT x.sha256 FROM cases c JOIN scopes x ON x.id=c.scope WHERE network_id=?', newer)[0][0] != world.spec.scope.sha256
    assert words(newer, 1, now=world.now+900) == ('current', 'current')
    assert words(newer, 1, now=world.now+901) == ('stale', 'stale')
    assert words(newer, 1, now=world.now-1) == ('unknown', 'unavailable')       # a time in the future proves nothing
    assert words(newer, 1, spec=replace(world.spec, refresh=None)) == ('unknown', 'unknown')
    # A look has marked two cases, and they are not read yet. That does not matter to the others.
    world.case(1, records=16)
    world.case(2, records=16)
    world.now += 300
    assert world.run(units=0)['waiting'] == 2
    assert words(newer, 1) == ('current', 'current') and words(old, 2) == ('stale', 'stale')
    # While one preview is being made, another case may be read. This one may not change.
    real = joint_ai_preview.build
    def meanwhile(*args):
        world.now += 1
        assert world.run(units=1)['read'] == {'published': 1}
        return real(*args)
    with monkeypatch.context() as patch:
        patch.setattr(joint_ai_preview, 'build', meanwhile)
        assert words(newer, 1) == ('current', 'current')
        with pytest.raises(joint_ai_preview.JointPreviewError):
            preview(world, old, 2)
    # An error of the case, and one of the job.
    world.case(2, records=17)
    failing(monkeypatch, ['evidence_invalid', 'evidence_invalid'])
    world.settle()
    assert words(old, 3) == ('unknown', 'unavailable') and words(newer, 1) == ('current', 'current')
    (world.root/'live.sqlite').rename(world.root/'away')
    assert world.settle()['error'] == 'source_unavailable'
    assert words(newer, 1) == ('unknown', 'unavailable')


def test_a_review_stays_valid_exactly_as_long_as_its_version(world, monkeypatch):
    """The key of a review that was made with the store before is the same in the book."""
    monkeypatch.setattr(book, 'PORTION', 2)
    world.old_job()
    service = joint_ai_service.Service(world.spec, joint_ai_service.Settings(database_path=world.root/'reviews.sqlite'),
                                       aliases=ALIASES, clock=lambda: world.now)
    cases, jobs = dict(world.ask('SELECT case_id,current_revision FROM joint_cases', file='cases.sqlite')), {}
    for case, revision in cases.items():
        key = service.preview(case, revision)['preview_key']
        jobs[case] = service.enqueue(case, revision, key, 'operator')['id']
        assert service.run_once()

    def words():
        states = {(service.job(job)['stale'], service.job(job)['current_review_state']) for job in jobs.values()}
        assert {(item['stale'], item['current_review_state']) for case in jobs for item in service.history(case)} == states
        return states
    assert words() == {(False, 'current')}
    assert world.run(units=1)['state'] == 'taking_over' and words() == {(False, 'current')}     # still the store before
    keys = {case: service.jobs.get(job)['cache_key'] for case, job in jobs.items()}
    assert world.run(units=9)['state'] == 'waiting' and words() == {(False, 'current')}
    assert {case: service.preview(case, revision)['preview_key'] for case, revision in cases.items()} == keys
    # A new version of one case: only the review of this case is out of date.
    changed = world.number(world.case(1, records=16))
    world.settle()
    assert service.job(jobs.pop(changed))['stale'] and service.history(changed)[0]['current_review_state'] == 'historical'
    assert words() == {(False, 'current')}


# ---- 13. the line of the job --------------------------------------------------------------------------------------
def test_the_line_of_the_job(world, capsys):
    world.head(incident_id='NET-'+'1'*32, source_id='net-c')
    command = ['--config', str(world.root/'config.json'), 'tick']
    assert joint_cli.main(command) == 0
    text = capsys.readouterr().out
    line = json.loads(text)
    assert text.count('\n') == 1 and text.startswith('{')
    assert set(line) == {'ok', 'enabled', 'state', 'error', 'age_seconds', 'stale', 'cases', 'versions', 'waiting', 'unreadable',
                         'left_out', 'bytes', 'byte_limit', 'read'}
    assert line.items() >= {'ok': True, 'enabled': True, 'state': 'waiting', 'error': None, 'age_seconds': 0, 'stale': False, 'cases': 4,
                            'versions': 6, 'waiting': 0, 'unreadable': {}, 'left_out': [['net-c', 'server_not_included', 1]],
                            'read': {'published': 1, 'unchanged': 3, 'second_look': 'unchanged'}}.items()
    assert not any(word in text for word in (*ADDRESS.values(), peer(1)[:-1], 'JOINT-', 'NET-', str(world.root)))
    # Without the automatic update there is no run, and the page still shows the book.
    world.configure(lambda value: value['joint_cases'].pop('refresh'))
    assert joint_cli.main(command) == 0 and json.loads(capsys.readouterr().out) == {'ok': True, 'enabled': False, 'state': 'disabled'}
    status = book.open_cases(world.spec).status()
    assert (status['refresh']['enabled'], status['refresh']['state'], status['generation']) == (False, 'disabled', 6)
    assert book.health(world.config, time.time()) is None


def test_the_line_of_a_run_that_meets_an_error(world, capsys, monkeypatch):
    command = ['--config', str(world.root/'config.json'), 'tick']
    (world.root/'live.sqlite').rename(world.root/'away')
    assert joint_cli.main(command) == 0         # A passing error is a line like any other ...
    assert json.loads(capsys.readouterr().out).items() >= {'ok': True, 'state': 'backoff', 'error': 'source_unavailable'}.items()
    world.path.unlink()
    with monkeypatch.context() as patch:
        patch.setattr(book, 'BOOK_BYTES', 8192)
        assert joint_cli.main(command) == 2     # no room even for the tables
        assert json.loads(capsys.readouterr().out) == {'ok': False, 'error': 'joint_capacity_exceeded'}
    world.path.unlink()
    (world.root/'cases.sqlite').unlink()
    assert joint_cli.main(command) == 2         # ... but without a book there is nothing to go on with.
    assert json.loads(capsys.readouterr().out) == {'ok': False, 'error': 'joint_store_unavailable'}
