"""Transport codes, independent counters and lost ACK replay with real stores."""
from io import BytesIO
import json
from urllib.error import HTTPError

import pytest

from app.telemetry.network_protocol import encode, profile_from_dict
from app.telemetry.network_store import NetworkStore
from test_network_collector import batch, collector as network, config as net_config, NOW  # noqa: F401
from test_telemetry_collector import collector as ssh, config as ssh_config, durable, exported  # noqa: F401


@pytest.mark.parametrize("status", [409, 422, 429, 503, 502, 301])
def test_http_error_is_classified_without_body_or_address(ssh_config, monkeypatch, status):  # noqa: F811
    class Opener:
        def open(self, *args, **kwargs):
            raise HTTPError("https://private.invalid", status, "sensitive", {}, BytesIO(b"secret body"))

    monkeypatch.setattr(ssh, "build_opener", lambda *args: Opener())
    row, = ssh.run_once(ssh_config, lambda *a: exported())
    assert row["code"] == "http_rejected"
    assert not row["caught_up"] and row["delivery"]["upload_failures"] == 1
    expected = f"http_{status}" if status in (409, 422, 429, 503) else "http_other"
    assert row["delivery"]["category"] == expected
    assert row["delivery"]["upload_ms"] >= 0
    assert all(x not in json.dumps(row) for x in ("secret", "private.invalid", ssh_config["sources"][0]["token"]))


def test_delayed_recovery_is_not_a_new_gap_or_failed_upload(ssh_config, monkeypatch):  # noqa: F811
    def failed(*args):
        raise ssh.CollectorError("ssh_timeout")

    invalid, = ssh.run_once(ssh_config, failed, lambda *args: {})
    assert invalid["delivery"]["category"] == "invalid_ack"
    assert invalid["delivery"]["accepted_degraded"] == 0
    monkeypatch.setattr(ssh.time, "time_ns", lambda: 1900000000_000_000_000)
    row, = ssh.run_once(ssh_config, lambda *a: pytest.fail("re-read spool"), durable)
    assert row["status"] == "source_error" and not row["caught_up"]
    assert row["delivery"] == dict(accepted=1, accepted_degraded=1, upload_failures=0, gap_reports=0,
                                   retry_successes=1, delayed_batches=1, category="accepted",
                                   upload_ms=row["delivery"]["upload_ms"])


def test_network_timeout_restart_and_same_durable_ack(net_config, tmp_path):  # noqa: F811
    path = tmp_path / "disposable.sqlite"
    original = batch(net_config)
    source = profile_from_dict(net_config["profile"])
    sent = []

    def deliver(endpoint, token, body, timeout):
        assert body == original
        receipt = NetworkStore(path).ingest(body, source, now_us=NOW)
        sent.append(receipt)
        if len(sent) == 1:
            raise network.CollectorError("http_timeout")
        return receipt

    first = network.run_once(net_config, lambda *a: encode(original), deliver)
    assert first["delivery"]["category"] == "timeout"
    second = network.run_once(net_config, lambda *a: pytest.fail("duplicate read"), deliver)
    assert second["caught_up"] and second["delivery"]["retry_successes"] == 1
    assert len(sent) == 2 and sent[0] == sent[1]
    with NetworkStore(path).connection() as db:
        for table in ("network_batches", "network_receipts", "network_events"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 1


def test_ambiguous_durable_field_never_advances_cursor(ssh_config, monkeypatch):  # noqa: F811
    class Reply(BytesIO):
        status = 200

    class Opener:
        def open(self, req, **kwargs):
            encoded = json.dumps(json.loads(req.data)["batch_id"]).encode()
            return Reply(b'{"durable":false,"durable":true,"batch_id":' + encoded + b'}')

    monkeypatch.setattr(ssh, "build_opener", lambda *args: Opener())
    row, = ssh.run_once(ssh_config, lambda *a: exported())
    assert row["delivery"]["category"] == "invalid_ack" and not row["caught_up"]


def test_server_slow_diagnostics_distinguish_wal_work_and_commit(net_config, tmp_path, monkeypatch, caplog):  # noqa: F811
    from app.telemetry import network_store

    monkeypatch.setattr(network_store, "_SLOW_TRANSACTION_SECONDS", 0)
    store = NetworkStore(tmp_path / "timing.sqlite")
    body = batch(net_config)
    source = profile_from_dict(net_config["profile"])
    store.ingest(body, source, now_us=NOW)
    store.ingest(body, source, now_us=NOW)
    with pytest.raises(network_store.NetworkStoreError):
        store.ingest(dict(body, batch_id="conflicting-batch"), source, now_us=NOW)
    assert caplog.text.count("network_db_slow") == 3 and "outcome=failed" in caplog.text
    assert all(k + "_ms=" in caplog.text for k in ("open", "checkpoint", "wait", "work", "commit", "finish"))
    assert all(x not in caplog.text for x in (source.source_id, body["batch_id"], net_config["token"],
                                               net_config["endpoint"], "conflicting-batch"))
