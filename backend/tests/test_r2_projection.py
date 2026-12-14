"""Real network v2 stores and authenticated investigation requests, all synthetic."""

from __future__ import annotations

from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.investigation import network as nx
from app.investigation.search import search as investigate
from app.telemetry import network_search as ns
from app.telemetry.network_store import NetworkStore
from test_network_api import (
    PASSWORD,
    config as config,
    password_hash as password_hash,
    profile as api_profile,
)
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
from test_network_search_api import client_for
from test_soc_search import ALL, query, source, state as state, window


def append(store, selected, number, first, size, before=None, *, received=NOW):
    for offset in range(0, size, 100):
        rows = [
            event(
                n,
                source_profile=selected,
                at=START + (231 - n) % 13,
                ip=PEER if n % 89 == 0 else OTHER,
            )
            for n in range(first + offset, first + min(size, offset + 100))
        ]
        before = ingest(
            store,
            rows,
            source_profile=selected,
            number=number + offset,
            before=before,
            received=received,
        )
    return before


def lookup(store, path, selected, **options):
    return nx.search(
        store,
        path,
        **dict(
            dict(
                source_id=selected.source_id,
                ip=PEER,
                start=stamp(START),
                end=stamp(START + 500),
                limit=20,
            ),
            **options,
        ),
    )


def client(config, store, path):
    instance = client_for(config, store)
    instance.auth = ("operator", PASSWORD)
    instance.app.state.soc_index = path
    instance.app.state.control = SimpleNamespace(csrf_token="offline-test")
    instance.app.state.ai = None
    options = instance.get("/api/soc")
    assert options.status_code == 200
    instance.headers["X-RiskOps-CSRF"] = options.json()["csrf"]
    return instance


def group(api, **changes):
    req = dict(ip=PEER, channel="network", limit=20, **window("network"))
    response = api.post("/api/soc/search", json={**req, **changes})
    assert response.status_code == 200
    (item,) = response.json()["groups"]
    return item


def test_authenticated_cross_source_and_same_source_255_256_257(tmp_path, config):
    store = NetworkStore(config.network_ingest.database_path)
    path = tmp_path / "projection"
    selected = api_profile()
    other = api_profile("hidden")
    cursor = ingest(
        store,
        [event(n, source_profile=selected, at=START + 7) for n in (1, 2, 3)],
        source_profile=selected,
    )
    initial = nx.build(store, path)
    original = path.read_bytes()
    with closing(client(config, store, path)) as api:
        old_page = group(api, limit=1)
        assert old_page["next"]
        for foreign in (True, False):
            chosen = other if foreign else selected
            before = None if foreign else cursor
            first = 10
            for total in (255, 256, 257):
                before = append(
                    store,
                    chosen,
                    1000 * total,
                    first,
                    10 + total - first,
                    before,
                    received=NOW - 1 if foreign else NOW,
                )
                first = 10 + total
                direct = lookup(store, None, selected)
                page = group(api)
                assert "hidden" not in json.dumps(page)
                assert str(path) not in json.dumps(page)
                public = page["projection"]
                assert set(public) == {
                    "state",
                    "action",
                    "reason",
                    "generation",
                    "backlog",
                    "backlog_at_least",
                }
                assert public["generation"] == initial["generation"][:16]
                assert public["backlog"] == (0 if foreign else total)
                if not foreign and total == 257:
                    assert public["backlog_at_least"]
                    assert public["reason"] == "tail_limit"
                    assert public["action"] == "offline_refresh"
                    assert page["status"] == "expired" and page["items"] == []
                    assert page["next"] is None
                    assert direct["items"]
                    assert (
                        group(api, limit=1, cursor=old_page["next"])["status"] == "ok"
                    )
                    continue
                assert public["state"] == ("ready" if foreign else "tail")
                assert not public["backlog_at_least"]
                assert page["status"] == "ok"
                assert [r["event_id"] for r in page["items"]] == [
                    r["event_id"] for r in direct["items"]
                ]
                assert lookup(store, path, selected)["items"] == direct["items"]
        assert path.read_bytes() == original and not nx.index.stage(path).exists()
        repaired = nx.refresh(store, path)
        assert repaired["kind"] == "incremental" and repaired["added"] == 514
        assert group(api)["projection"]["backlog"] == 0
        assert lookup(store, path, selected)["items"] == direct["items"]
        expired = group(api, limit=1, cursor=old_page["next"])
        assert expired["status"] == "expired"
        assert expired["projection"]["action"] == "restart"
        assert expired["projection"]["reason"] == "cursor_changed"


def test_missing_index_and_timeout_are_read_only(config, tmp_path, monkeypatch):
    path = tmp_path / "unbuilt"
    store = NetworkStore(config.network_ingest.database_path)
    selected = api_profile()
    ingest(store, [event(1, source_profile=selected)], source_profile=selected)
    prior = Path(store.path).read_bytes()
    with closing(client(config, store, path)) as api:
        page = group(api)
        assert page["status"] == "unavailable"
        assert page["projection"]["reason"] == "index_unavailable"
        assert not any(tmp_path.glob("unbuilt*"))
        nx.build(store, path)
        original = path.read_bytes(), nx._marker(path).read_bytes()
        assert (ns.MAX_JSON_BYTES, ns.DEADLINE_SECONDS, ns.MAX_VM_STEPS) == (
            8 * 1024 * 1024,
            2.0,
            1_000_000,
        )
        monkeypatch.setattr(ns, "MAX_JSON_BYTES", 1)
        page = group(api)
        assert page["status"] == "timeout" and page["items"] == []
        assert page["projection"]["reason"] == "budget"
        assert (path.read_bytes(), nx._marker(path).read_bytes()) == original
        assert Path(store.path).read_bytes() == prior


def test_revoked_source_never_gets_projection_or_backlog(state, tmp_path):
    state.soc_index = tmp_path / "index"
    nx.build(state.network_store, state.soc_index)
    other = profile("hidden")
    state.config.network_ingest.sources.insert(0, source("hidden"))
    append(state.network_store, other, 100, 1, 257)
    request = query(channel="network", ip=OTHER, **window("network"))
    hidden, allowed = investigate(state, ALL, request)["groups"]
    assert hidden["projection"]["reason"] == "tail_limit"
    assert allowed["status"] == "ok"
    viewer = replace(ALL, sources=frozenset({"network/synthetic-a"}))
    groups = investigate(state, viewer, request)["groups"]
    assert groups == [allowed] and "hidden" not in json.dumps(groups)
    forbidden = request.model_copy(update={"source": "network/hidden"})
    (page,) = investigate(state, viewer, forbidden)["groups"]
    assert page["status"] == "forbidden" and "projection" not in page


def test_source_specific_cleanup_and_rebuild(tmp_path):
    store = NetworkStore(tmp_path / "net")
    path = tmp_path / "index"
    old, current = profile("earlier"), profile("current")
    cursor = ingest(store, [event(4, source_profile=old)], source_profile=old)
    ingest(
        store,
        [event(n, source_profile=current) for n in (5, 6)],
        source_profile=current,
        received=NOW + DAY,
    )
    nx.build(store, path)
    position = lookup(store, path, current, limit=1)["position"]
    ingest(
        store,
        [],
        before=cursor,
        source_profile=old,
        number=2,
        received=NOW + 14 * DAY + 1,
    )
    with pytest.raises(nx.Expired) as stale:
        lookup(store, path, old)
    assert stale.value.projection["reason"] == "retention_changed"
    assert (
        lookup(store, path, current, limit=1, position=position)["items"][0]["seq"] == 3
    )
    repaired = nx.refresh(store, path)
    assert (repaired["kind"], repaired["reason"], repaired["count"]) == (
        "rebuild",
        "retention_changed",
        2,
    )
    assert lookup(store, path, old)["history_expired"]
    with pytest.raises(nx.Expired):
        lookup(store, path, current, limit=1, position=position)


@pytest.mark.parametrize("already_indexed", [False, True])
def test_out_of_order_cleanup_invalidates_middle_row_and_cursor(
    tmp_path, already_indexed
):
    store = NetworkStore(tmp_path / "net")
    path = tmp_path / "index"
    selected = profile()
    cursor = ingest(store, [event(1, at=START)], received=NOW + DAY)
    if not already_indexed:
        nx.build(store, path)
    cursor = ingest(store, [event(2, at=START)], before=cursor, received=NOW, number=2)
    cursor = ingest(
        store, [event(3, at=START)], before=cursor, received=NOW + DAY, number=3
    )
    if already_indexed:
        nx.build(store, path)
    page = lookup(store, path, selected, limit=1)
    ingest(store, [], before=cursor, received=NOW + 14 * DAY + 1, number=4)
    with pytest.raises(nx.Expired):
        lookup(store, path, selected, limit=1, position=page["position"])
    if already_indexed:
        with pytest.raises(nx.Expired):
            lookup(store, path, selected)
    nx.refresh(store, path)
    assert [r["seq"] for r in lookup(store, path, selected)["items"]] == [1, 3]


def test_ipv6_interleaved_same_time_and_late_receipts(tmp_path):
    store = NetworkStore(tmp_path / "net")
    a, b = profile("one"), profile("two")
    address = "2001:0db8:0:0:0:0:0:42"
    path = tmp_path / "index"
    cursors = {}
    for n, src in enumerate((a, b, a, b, a, b, a, b), 1):
        cursors[src.source_id] = ingest(
            store,
            [event(n, ip=address, at=START + (n % 3), source_profile=src)],
            before=cursors.get(src.source_id),
            number=n,
            source_profile=src,
        )
        if n == 3:
            nx.build(store, path)
    for current in (a, b):
        params = dict(ip="2001:db8::42", protocol="TCP")
        direct = lookup(store, None, current, **params)["items"]
        rows, position = [], None
        while True:
            page = lookup(store, path, current, **params, position=position, limit=1)
            rows.extend(page["items"])
            position = page["position"]
            if not position:
                break
        assert rows == direct and len(rows) == 4
    nx.refresh(store, path)
    assert lookup(store, path, b, **params)["items"] == direct
