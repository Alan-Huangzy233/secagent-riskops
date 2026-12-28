"""Transport recovery tests. The public release rehearsal requires the real RC."""

from contextlib import ExitStack, closing, nullcontext
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import r2_continuity as drill


def test_six_fresh_processes_on_the_same_private_storage(monkeypatch):
    # The portable suite exercises real failures in the installed candidate.
    # A run without a pinned release must never claim a cross-version pass.
    worker = subprocess.run
    roots = []

    def checked(argv, **kwargs):
        assert argv[:3] == [sys.executable, "-IB", "-X"]
        assert set(kwargs["env"]) == {"TZ", "LANG", "HOME", "TMPDIR"}
        roots.append(kwargs["cwd"])
        return worker(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", checked)
    result = drill._exercise(None)
    assert len(roots) == 6 and len(set(roots)) == 1 and not roots[0].exists()
    assert result["verified"] and result["mode"] == "current_only"
    assert result["cross_version"] is result["batch_writes"] is False
    assert "rc_tree" not in result["sources"]
    assert result["external_sends"] == result["model_calls"] == 0
    assert not result["old_snapshot_restored"]
    assert result["lost_ack_batches_per_collector"] == 3
    assert result["pending_after_recovery"] == 0
    assert result["losses"] == dict(
        acknowledged=0, pending=0, duplicate_notifications=0
    )
    assert result["possible_loss_window"]["pending_to_confirmed_upper_bound_ms"] > 0
    assert result["possible_loss_window"]["disk_loss_and_pre_spool"] == "not_evaluated"
    assert str(roots[0]) not in json.dumps(result)
    assert "fixture.invalid" not in json.dumps(result)
    steps = result["steps"]
    assert [s["step"] for s in steps] == list(drill.STEPS)
    assert all(s["code"] == "R2" and not s["batch_writes"] for s in steps)
    assert all(s["previous_state_verified"] for s in steps[1:])
    assert all(s["state"]["source_summary_differences"] == 0 for s in steps)
    assert steps[1]["network_notices_imported_pending_ack"] == 1
    assert steps[1]["outbox_pending_before_restart"] == 1
    for s, n in zip(steps, [1, 2, 3, 5, 6, 7], strict=True):
        assert s["state"]["cursor_positions"] == dict(ssh=n * 4, network=n * 10)
    for i in (0, 2, 3):
        assert steps[i]["state"]["pending_status"] == "persisted_before_ack"
    assert steps[4]["state"]["pending_status"] == "not_committed"
    assert steps[4]["blocked_before_network_send"] == 10
    assert steps[4]["uncommitted_ssh_events"] == 4
    assert steps[5]["transaction_rolled_back"]
    assert steps[5]["state"]["pending_status"] == "none"
    assert steps[5]["state"]["http"] == dict(events=7, linked=7, legacy_unknown=0)
    # Seven SSH incidents, a briefing and six addresses that were strangers.
    assert steps[5]["notifications"] == 14
    faults = result["faults"]
    assert [(f["exit"], f["acknowledged"], f["pending"]) for f in faults] == [
        (71, 30, 0),
        (72, 90, 14),
    ]
    assert all(
        f["detected"] and f["reconciled"] and f["recovery_ms"] > 0 for f in faults
    )
    assert result["recovery_ms"] == faults[-1]["recovery_ms"]


def test_source_rejected_before_execution(monkeypatch, tmp_path):
    def invalid(*args, **kwargs):
        pytest.fail("an unpinned source must never execute")

    monkeypatch.setattr(subprocess, "run", invalid)
    with pytest.raises(drill.Failure, match="invalid_rc"):
        drill.run(tmp_path)
    with pytest.raises(drill.Failure, match="invalid_switch"):
        drill.run(tmp_path, batch_writes=1)


def test_cli_has_no_database_argument(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        drill.main(["--rc", str(tmp_path), "--db", str(tmp_path / "example.sqlite")])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())
    assert "unrecognized arguments" in capsys.readouterr().err


def test_timeout_cannot_be_reported_as_zero_loss(monkeypatch, capsysbinary):
    def interrupted(*args, **kwargs):
        raise subprocess.TimeoutExpired(["private-path"], 1)

    monkeypatch.setattr(drill, "run", interrupted)
    assert drill.main(["--rc", "unused"]) == 1
    data = capsysbinary.readouterr().out
    assert b"private-path" not in data
    result = json.loads(data)
    assert not result["verified"] and result["error"] == "unverified"
    assert result["losses"] == dict(
        acknowledged=None, pending=None, duplicate_notifications=None
    )
    assert result["recovery_ms"] is None


def test_wrong_exit_or_code_cannot_masquerade_as_expected_crash(monkeypatch, tmp_path):
    control = dict(phase="upgrade", current=True, batch=False)
    step = dict(
        step="upgrade", code="R2", batch_writes=False, previous_state_verified=True
    )

    def launch(status, **override):
        content = drill.encode(dict(report={**step, **override}, fault_ns=1))
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], status, content),
        )
        drill._spawn(tmp_path, control)

    with pytest.raises(drill.Failure, match="upgrade_wrong_exit"):
        launch(0)
    with pytest.raises(drill.Failure, match="upgrade_wrong_exit"):
        launch(71, code="18726ce")
    with pytest.raises(drill.Failure, match="upgrade_wrong_exit"):
        launch(71, batch_writes=True)
    with pytest.raises(drill.Failure, match="invalid_clock"):
        launch(71)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            [], 2, drill.encode(dict(error="/private/checkpoint", line=42))
        ),
    )
    with pytest.raises(drill.Failure, match="^upgrade_invalid_failure$"):
        drill._spawn(tmp_path, control)


def test_worker_permits_only_internal_databases(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for name in drill.proof.FILES:
        path = Path.cwd() / name
        drill._offline("sqlite3.connect", (path,))
        drill._offline("sqlite3.connect", (path.as_uri() + "?mode=ro",))
    drill._offline("sqlite3.connect", (":memory:",))
    for name in (tmp_path / "unrelated", "file:example?mode=rw", "../ssh.sqlite"):
        with pytest.raises(drill.Failure, match="external_database"):
            drill._offline("sqlite3.connect", (name,))
    link = tmp_path / "net.sqlite"
    link.symlink_to(tmp_path / "unrelated")
    with pytest.raises(drill.Failure, match="external_database"):
        drill._offline("sqlite3.connect", (link,))
    for event in (
        "socket.connect",
        "socket.getaddrinfo",
        "subprocess.Popen",
        "os.system",
    ):
        with pytest.raises(drill.Failure, match="external_io"):
            drill._offline(event, ())


def test_spool_pin_detects_tampering_and_old_file_substitution(tmp_path):
    path = tmp_path / "net-state" / "network.pending.json"
    path.parent.mkdir()
    path.write_bytes(b"one")
    path.chmod(0o600)
    pin = drill.proof.collector_pin(tmp_path)
    path.write_bytes(b"two")
    assert drill.proof.collector_pin(tmp_path) != pin
    other = tmp_path / "replacement"
    other.write_bytes(b"one")
    other.chmod(0o600)
    other.replace(path)
    assert drill.proof.collector_pin(tmp_path) != pin
    path.with_name("alias.json").symlink_to(path)
    with pytest.raises(drill.Failure, match="unsafe_artifact"):
        drill.proof.collector_pin(tmp_path)


def test_equal_totals_do_not_mask_loss_of_acknowledged_or_spooled_events():
    sample = drill.proof.Reconciliation()
    sample.report = {}
    with ExitStack() as stack:
        ssh, net, http = [
            stack.enter_context(closing(sqlite3.connect(":memory:"))) for _ in range(3)
        ]
        sample.console = SimpleNamespace(_connection=lambda: nullcontext(ssh))
        sample.net = SimpleNamespace(connection=lambda: nullcontext(net))
        sample.http = SimpleNamespace(connection=lambda: nullcontext(http))
        ssh.execute("CREATE TABLE events(event_id)")
        net.execute("CREATE TABLE network_receipts(journal_cursor)")
        http.execute("CREATE TABLE http_events(event_id)")
        for page in range(7):
            ssh.executemany(
                "INSERT INTO events VALUES (?)",
                [(f"ssh-{page}-{i}",) for i in range(4)],
            )
            net.executemany(
                "INSERT INTO network_receipts VALUES (?)",
                [(f"net-{page}-{i}",) for i in range(10)],
            )
            http.execute("INSERT INTO http_events VALUES (?)", (f"web-{page}",))
        ssh.execute("UPDATE events SET event_id='substituted' WHERE event_id='ssh-0-0'")
        net.execute(
            "UPDATE network_receipts SET journal_cursor='substituted' WHERE journal_cursor='net-6-1'"
        )
        assert sample.losses(duplicate_notifications=2) == dict(
            acknowledged=1, pending=1, duplicate_notifications=2
        )


def test_legacy_http_reconciliation_never_resubmits_or_infers_first_receipt():
    sample = drill.proof.Reconciliation()
    sample.current, sample.cross = False, True
    # No live HttpBatch constructor is available during this historical check.
    sample.http_module = SimpleNamespace(fingerprint=drill.proof.digest)
    payload = sample.web_payload(0)
    event = payload["records"][0]
    receipt = drill.proof.digest(dict(valid=True, record=event))
    batch = drill.proof.digest(payload)
    received = drill.proof.utc(drill.proof.moment(0))
    ack = dict(
        source_id="web",
        service_id="shop",
        batch_id="http-0",
        durable=True,
        accepted=1,
        rejected=0,
        duplicates=0,
        received_at=received,
        collected_at=payload["collected_at"],
    )
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        sample.http = SimpleNamespace(connection=lambda: nullcontext(db))
        db.executescript("""
            CREATE TABLE http_events(seq,source_id,service_id,event_id,record_json);
            CREATE TABLE http_receipts(source_id,service_id,event_id,record_hash);
            CREATE TABLE http_batches(seq,source_id,service_id,batch_id,payload_hash,received_at,response_json);
            CREATE TABLE http_analysis_meta(name,value);
            CREATE TABLE http_streams(source_id,service_id,accepted_total,rejected_total);
            INSERT INTO http_streams VALUES('web','shop',1,0);
        """)
        db.execute(
            "INSERT INTO http_events VALUES(1,'web','shop','web-0',?)",
            (json.dumps(event),),
        )
        db.execute(
            "INSERT INTO http_receipts VALUES('web','shop','web-0',?)", (receipt,)
        )
        db.execute(
            "INSERT INTO http_batches VALUES(1,'web','shop','http-0',?,?,?)",
            (batch, received, json.dumps(ack)),
        )
        assert sample.verify_http(1) == dict(events=1, linked=0, legacy_unknown=1)
        db.execute("UPDATE http_batches SET payload_hash='changed'")
        with pytest.raises(drill.Failure, match="http_receipt"):
            sample.verify_http(1)
        db.execute("UPDATE http_batches SET payload_hash=?", (batch,))
        db.execute(
            "INSERT INTO http_analysis_meta VALUES(?,?)",
            ("event-origin-v1:" + receipt, "fabricated"),
        )
        with pytest.raises(drill.Failure, match="http_inferred_origin"):
            sample.verify_http(1)
