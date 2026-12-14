"""The secondary database is disposable. Never return a false negative on staleness."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from app.investigation import network as nx
from app.telemetry.network_search import NetworkSearchUnavailable
from test_network_search import (
    DAY,
    NOW,
    OTHER,
    PEER,
    START,
    event,
    ingest,
    profile,
    stamp,
)
from test_network_store import NetworkStore


@pytest.fixture
def seeded(tmp_path):
    store = NetworkStore(tmp_path / "original.db")
    cursor = ingest(
        store, [event(i, at=START, ip=PEER if i % 2 else OTHER) for i in range(1, 10)]
    )
    index = tmp_path / "index.db"
    return store, cursor, index


def search(store, path, **kwargs):
    return nx.search(
        store,
        path,
        **{
            "source_id": "synthetic-a",
            "ip": PEER,
            "start": stamp(START),
            "end": stamp(START + 500),
            "limit": 2,
            **kwargs,
        },
    )


def test_read_only_build_and_fixed_time_pages_no_duplicate(seeded):
    store, cursor, index = seeded
    prior = Path(store.path).read_bytes()
    result = nx.build(store, index)
    assert (
        result["count"] == 9
        and "SEARCH observations USING PRIMARY KEY" in result["plan"][0]
    )
    assert Path(store.path).read_bytes() == prior
    assert index.stat().st_mode & 0o777 == 0o600
    original = index.read_bytes()
    page = search(store, index, protocol="TCP")
    assert [x["seq"] for x in page["items"]] == [1, 3]
    with pytest.raises(nx.Expired):
        search(store, index, position=page["position"])
    before = ingest(store, [event(10, at=START)], before=cursor, number=2)
    other = profile("another")
    ingest(
        store,
        [event(11, source_profile=other, at=START)],
        source_profile=other,
        number=3,
    )
    ingest(store, [event(12, at=START)], before=before, number=4)
    all_ids = []
    while True:
        all_ids.extend(item["seq"] for item in page["items"])
        if page["position"] is None:
            break
        page = search(store, index, position=page["position"], protocol="TCP")
    assert all_ids == [1, 3, 5, 7, 9]
    assert [r["seq"] for r in search(store, index, limit=10)["items"]] == [
        1,
        3,
        5,
        7,
        9,
        10,
        12,
    ]
    assert search(store, index, protocol="UDP")["items"] == []
    assert index.read_bytes() == original


@pytest.mark.parametrize("indexed", [False, True])
def test_expiration_between_pages_is_explicit(seeded, indexed):
    store, cursor, index = seeded
    if indexed:
        nx.build(store, index)
    else:
        index = None
    page = search(store, index)
    ingest(store, [], before=cursor, number=3, received=NOW + 14 * DAY + 1)
    with pytest.raises(nx.Expired):
        search(store, index, position=page["position"])
    if indexed:
        with pytest.raises(nx.Expired):
            search(store, index)
        nx.build(store, index.parent / "fresh")
        assert not search(store, index.parent / "fresh")["items"]


def test_missing_removed_or_wrong_generation_is_unavailable(seeded, monkeypatch):
    store, cursor, index = seeded
    with pytest.raises(NetworkSearchUnavailable):
        search(store, index)
    assert not index.exists()
    nx.build(store, index)
    original = search(store, index)
    replacement = index.with_name("next")
    nx.build(store, replacement)
    with pytest.raises(nx.Expired):
        search(store, replacement, position=original["position"])
    with pytest.raises(nx.Expired):
        search(NetworkStore(index.parent / "other.db"), index)
    with sqlite3.connect(index) as db:
        db.execute("DELETE FROM observations WHERE seq=3")
    with pytest.raises(nx.Expired):
        search(store, index)
    ingest(store, [event(10, at=START), event(11, at=START)], before=cursor, number=4)
    monkeypatch.setattr(nx, "MAX_TAIL", 1)
    with pytest.raises(nx.Expired):
        search(store, replacement)


def test_ipv6_keys_order_and_snapshot_replay(tmp_path):
    store = NetworkStore(tmp_path / "source")
    address = "2001:0db8:0:0:0:0:0:2"
    ingest(store, [event(2, ip=address), event(3, ip=OTHER), event(1, ip=address)])
    path = tmp_path / "idx"
    nx.build(store, path)
    page = search(store, path, ip=address, limit=1)
    assert page["items"][0]["seq"] == 3
    assert (
        search(store, path, ip="2001:db8::2", limit=1, position=page["position"])[
            "items"
        ][0]["seq"]
        == 1
    )
    with pytest.raises(ValueError):
        search(store, path, ip=address + "%eth0")


def test_private_file_modes_limits_and_unchanged_budget(seeded, monkeypatch):
    store, cursor, index = seeded
    with pytest.raises(ValueError):
        nx.build(store, index, max_rows=3)
    assert not index.exists() and not nx._marker(index).exists()
    with pytest.raises(ValueError):
        nx.build(store, Path(store.path))
    nx.build(store, index)
    with pytest.raises((ValueError, FileExistsError)):
        nx.build(store, index)
    os.chmod(index, 0o644)
    with pytest.raises(NetworkSearchUnavailable):
        search(store, index)
    replacement = index.with_name("next")
    nx.build(store, replacement)
    monkeypatch.setattr(nx.ns, "MAX_JSON_BYTES", 1)
    with pytest.raises(NetworkSearchUnavailable):
        search(store, replacement)
    with pytest.raises(NetworkSearchUnavailable):
        search(store, None)


def test_cli_outputs_safe_summary_and_rejects_damaged_source(seeded):
    store, _, index = seeded

    def run(target):
        return subprocess.run(
            [
                sys.executable,
                "scripts/build_soc_projection.py",
                "--source-copy",
                store.path,
                "--output",
                str(target),
            ],
            capture_output=True,
            text=True,
        )

    good = run(index)
    assert good.returncode == 0 and json.loads(good.stdout)["count"] == 9
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE network_events SET event_json='private-invalid' WHERE seq=5")
    new = index.with_name("invalid")
    bad = run(new)
    assert bad.returncode == 2 and not new.exists()
    assert (
        "private" not in bad.stdout + bad.stderr
        and str(index) not in bad.stdout + bad.stderr
    )
    with pytest.raises(NetworkSearchUnavailable):
        search(store, index, limit=10)
