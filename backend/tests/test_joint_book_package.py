"""The nightly package takes the book of the joint cases along, without an entry in its configuration."""
from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import sys

import pytest

from test_joint_book import origin as origin, world as world
from test_network_recovery import change_config, deployment as deployment, seed
from test_recovery_package import build, recovery, verify

COUNT = 'SELECT count(*),sum(length(projection)) FROM bodies'


@pytest.fixture(params=[False, True], ids=['plain copies', 'sparse copies'], autouse=True)
def copies(request, monkeypatch):
    if request.param and (sys.platform != 'linux' or not os.access('/usr/bin/fallocate', os.X_OK)
                          or shutil.disk_usage('/').free < 4 << 30):
        pytest.skip('needs Linux, fallocate and 4 GiB of free space')
    monkeypatch.setenv('RISKOPS_SPARSE_SNAPSHOT', str(int(request.param)))


@pytest.fixture
def book(deployment):
    """The package program does not look into the file, so any database will do."""
    seed(deployment)
    path = Path(deployment['network'].path).with_name('joint-book.sqlite')
    with closing(sqlite3.connect(path)) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE bodies(generation INTEGER PRIMARY KEY,projection BLOB NOT NULL)')
        db.executemany('INSERT INTO bodies(projection) VALUES(?)', [(bytes(3000),)]*60)
        db.commit()
    return path


def names(result):
    return [item['name'] for item in result['manifest']['components'] if item['kind'] == 'sqlite']


def test_without_a_book_nothing_changes(deployment):
    seed(deployment)
    assert names(build(deployment, '--allow-unencrypted')) == ['network', 'telemetry']


def test_book_beside_the_network_database_is_packed_and_restored(deployment, book, tmp_path):
    change_config(deployment, lambda c: c['components'][0].update(restore_path='/restored/place/network.sqlite'))
    result = build(deployment, '--allow-unencrypted')
    assert names(result) == ['network', 'telemetry', 'joint-book']      # after the two that it was made from
    entry = result['manifest']['components'][-1]
    assert (entry['source_path'], entry['restore_path']) == (str(book), '/restored/place/joint-book.sqlite')
    restored = tmp_path / 'restored'
    verify(result['package'], '--into', str(restored))
    with closing(sqlite3.connect(book)) as before, closing(sqlite3.connect(restored / 'joint-book.sqlite')) as after:
        assert before.execute(COUNT).fetchone() == after.execute(COUNT).fetchone()


def test_the_job_goes_on_with_what_was_restored(world, deployment, tmp_path):
    """Both databases and the book of one package in a new place: nothing is lost, and what comes later is found."""
    world.settle()
    files = {'network': 'network.sqlite', 'telemetry': 'live.sqlite', 'joint-book': 'joint-book.sqlite'}
    change_config(deployment, lambda c: [item.update(path=str(world.root / files[item['name']])) for item in c['components'][:2]])
    result = build(deployment, '--allow-unencrypted')
    before, numbers = world.right(), world.ask('SELECT network_id,case_id FROM cases ORDER BY seq')
    later = world.case(5)
    world.settle()          # The package does not have this case any more.
    number = world.number(later)
    restored, hub = tmp_path / 'restored', tmp_path / 'other hub'
    verify(result['package'], '--into', str(restored))
    # Only the book is put back: the case comes in again under the same number.
    world.put_back({'joint-book.sqlite': (restored / 'joint-book.sqlite').read_bytes()})
    assert world.saved() == before
    world.settle()
    assert world.number(later) == number and world.right(before).keys() - before.keys() == {(number, 1)}
    # All three in another place.
    hub.mkdir()
    for name, file in files.items():
        shutil.copy(restored / f'{name}.sqlite', hub / file)
    # The store before is not needed any more, only its place in the configuration.
    (hub / 'config.json').write_text((world.root / 'config.json').read_text().replace(str(world.root), str(hub)))
    world.root, world.path = hub, hub / 'joint-book.sqlite'
    assert world.right() == before and world.ask('SELECT network_id,case_id FROM cases ORDER BY seq') == numbers
    assert world.settle()['read'] == {'second_look': 'unchanged'} and world.right() == before
    world.case(2, records=16)
    world.case(6)
    world.logins(4, 60)
    result = world.settle()
    assert (result['state'], result['read'], result['unreadable']) == ('waiting', {'published': 3, 'second_look': 'unchanged'}, {})
    assert len(world.right(before)) == len(before)+3


@pytest.mark.parametrize('damage,message', [
    (lambda raw: raw[:40960]+b'\xff'*8192+raw[49152:], 'joint-book: snapshot failed its integrity check'),
    (lambda raw: b'not a database'*1000, 'joint-book.sqlite: file is not a database'),
    (lambda raw: raw[:20480], 'joint-book.sqlite: database disk image is malformed'),
], ids=['a page', 'the head', 'the end'])
def test_damaged_book_makes_the_package_fail_loudly(deployment, book, capsys, damage, message):
    book.write_bytes(damage(book.read_bytes()))
    assert recovery.main(['build', '--config', str(deployment['config']), '--output-dir', str(deployment['store']),
                          '--allow-unencrypted']) == 2
    assert message in capsys.readouterr().err
    assert not list(deployment['store'].iterdir())


def test_a_book_that_was_just_being_begun_stops_no_package(deployment, book, tmp_path):
    book.write_bytes(b'')
    result = build(deployment, '--allow-unencrypted')
    assert names(result) == ['network', 'telemetry', 'joint-book']
    verify(result['package'], '--deep')


def test_an_entry_of_its_own_is_not_doubled(deployment, book):
    change_config(deployment, lambda c: c['components'].append(dict(name='mine', kind='sqlite', path=str(book))))
    assert names(build(deployment, '--allow-unencrypted')) == ['network', 'telemetry', 'mine']
