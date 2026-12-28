"""Self-contained recovery exercise. No input paths, network, credentials or paid calls.

Restore only into a new temporary tree. The network and console are a pinned
recovery cohort, SSH cursor capture precedes pinning, joint cases and model
queues are copied with their respective writers quiescent. The owner identity
is deliberately *not* rewritten when a restored clone is rejected.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

from app.core.clock import FixedClock
from app.core.ids import IdFactory
from app.storage.audit_log import AuditLog, first_break
from app.telemetry import joint_case_migration, joint_cli, network_store, network_totals, source_totals, store
from app.telemetry.ai_jobs import Jobs, Ledger
from app.telemetry.joint_case_contract import AnchorRequest, CaseScope, validate_read
from app.telemetry.joint_case_query import open_query
from app.telemetry.joint_case_store import JointCaseStore
from app.telemetry.joint_config import JointRuntimeSpec
from app.telemetry.joint_evidence import AssetMapping, NetworkBinding
from app.telemetry.joint_reader import read_joint_evidence
from app.telemetry.network_protocol import encode, journal_entry
from app.telemetry.network_scans import WAIT, advance
from app.telemetry.network_worker import NetworkWorker
import recovery_package as package
import telemetry_collector as ssh_collector
from simulate_network_workload import profiles, record

network_helper = package.network_helper()
net_collector = network_helper.collector
STAMP = datetime(2026, 10, 15, 12, tzinfo=timezone.utc)
NOW = int(STAMP.timestamp())
US = NOW * 1_000_000
PROFILE = profiles(US)[0]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def dump(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")
    path.chmod(0o600)


def fixture(root):
    for name in ("net-state", "ssh-state", "history", "cases"):
        (root / name).mkdir(mode=0o700)
    alias = root / "fixture.conf"
    alias.write_text("Host fixture\n HostName fixture.invalid\n")
    alias.chmod(0o600)
    network = dict(version=1, endpoint="https://fixture.invalid/api/network/batches",
                   state_dir=str(root / "net-state"), ssh_host="fixture", ssh_config=str(alias),
                   token=secrets.token_urlsafe(32), profile=json.loads(json.dumps(asdict(PROFILE))))
    dump(root / "collector.json", network)
    ssh = dict(state_dir=str(root / "ssh-state"), endpoint="https://fixture.invalid/api/batches",
               ssh_timeout_seconds=2, http_timeout_seconds=2, max_spool_bytes=1_000_000,
               max_pages_per_run=1, max_seconds_per_source=5,
               sources=[dict(id="auth-a", hostname="fixture.invalid", token=secrets.token_urlsafe(32))])
    specs = [dict(name=n, kind="sqlite", path=str(root / (n + ".sqlite")))
             for n in ("network", "console", "owner", "queue")]
    specs.append(dict(name="cases", kind="state_dir", path=str(root / "cases"),
                      patterns=["derived.sqlite", "derived.sqlite.manifest.json"]))
    specs += [dict(name=n, kind="state_dir", path=str(root / n),
                   patterns=["*.state.json", "*.pending.json"] if n != "history" else ["audit.json"])
              for n in ("net-state", "ssh-state", "history")]
    policy = dict(network_database="network", console_database="console", lock_timeout_seconds=1,
                  collectors=[dict(state="net-state", config=str(root / "collector.json"))])
    dump(root / "recovery.json", dict(host_id="offline-drill", components=specs, network_recovery=policy))
    return network, ssh, package.load_config(root / "recovery.json")


def net_fetch(*_):
    records = [record(0, i, 10, US) for i in range(10)]
    return encode(dict(version=1, batch_id="fixture-net", source_id=PROFILE.source_id,
                       profile_revision=PROFILE.revision, cursor_before=None,
                       collected_at_us=US, cursor_after=records[-1]["__CURSOR"],
                       entries=[journal_entry(r, PROFILE) for r in records], reports=[], caught_up=True))


def ssh_fetch(*_):
    lines = [dict(__CURSOR=f"auth-{i}", __REALTIME_TIMESTAMP=str(US - (3580 - i)*1_000_000),
                  MESSAGE="Failed password for example from 198.51.100.9 port 42000 ssh2",
                  SYSLOG_IDENTIFIER="sshd") for i in range(3)]
    return b"\n".join(ssh_collector.encode(line) for line in [*lines, {"__riskops_checkpoint__": "auth-2"}])


def deliver(net, console, network, ssh, *, lose_ack):
    def receive_net(_endpoint, _token, body, _timeout):
        ack = net.ingest(body, PROFILE, now_us=US)
        if lose_ack:
            raise net_collector.CollectorError("http_timeout")
        return ack

    def receive_ssh(_endpoint, _token, body, _timeout):
        ack = console.ingest(body["source_id"], body["hostname"], body["batch_id"], body["records"],
                             reports=body["reports"], collected_at=body["collected_at"])
        if lose_ack:
            raise ssh_collector.CollectorError("http_timeout")
        return ack

    def forbidden(*_):
        raise AssertionError("pending replay must not fetch")

    results = [net_collector.run_once(network, net_fetch if lose_ack else forbidden, receive_net),
               ssh_collector.run_once(ssh, ssh_fetch if lose_ack else forbidden, receive_ssh)[0]]
    for result in results:
        require(result["status"] == ("error" if lose_ack else "acknowledged"), "unexpected delivery state")
        require(result["delivery"]["retry_successes"] == int(not lose_ack), "unexpected retry count")
    worker = NetworkWorker(net, console)
    for _ in range(10):
        if worker.tick(now=NOW)["caught_up"]:
            break
    else:
        raise AssertionError("analysis backlog")
    worker.tick(now=NOW + WAIT)  # A scan is told once most scans are over.
    console.run_notifications([], now=NOW + WAIT)
    return console.list_notifications(kind="network_scan")["total"]


def publish_case(root, net, console):
    case, = net.incidents()["items"]
    mapping = AssetMapping("asset-a", ("auth-a",),
                           (NetworkBinding(PROFILE.source_id, ("192.0.2.20",), (PROFILE.revision,)),))
    evidence = read_joint_evidence(net.path, console.path, (mapping,), case["incident_id"], case["revision"])
    require(evidence.to_dict()["projection"]["state"] == "linked", "joint read not linked")
    producer = evidence.to_dict()["read"]["network_observation"]["producer_id"]
    scope = CaseScope((mapping,), producer)
    anchor = AnchorRequest(case["incident_id"], case["revision"])
    cases = JointCaseStore.create(root / "cases.sqlite", scope)
    value = validate_read(scope, anchor, evidence, limits=cases.limits)
    cases.register((anchor,))
    cases.begin_cycle()
    require(cases.publish(cases.next_item(), value) == "published", "joint publication failed")
    joint_case_migration.snapshot_store(cases.path, root / "cases" / "derived.sqlite")
    return value, cases.scope, cases.limits


def seed_ledger(root, clock):
    owner = Jobs(root / "owner.sqlite", clock=clock)
    owner.set_budget(100, 60)
    queue = Jobs(root / "queue.sqlite", queue_kind="joint", budget_owner=owner, clock=clock)
    job_ids = []
    for n in (1, 2):
        label = f"offline-case-{n}"
        case = dict(incident_id=label, revision="fixture", dossier_version=3)
        bundle = dict(case=case, meta={"execution_mode": "offline"}, local_refs={})
        identity = queue.enqueue(label, bundle, "fixture", hashlib.sha256(label.encode()).hexdigest(), "fixture")
        job = queue.claim(lease_seconds=10)
        require(job["id"] == identity, "job identity mismatch")
        job_ids.append(identity)
        ledger = Ledger(queue, job)
        ledger.reserve(job["call_id"], 20)
        if n == 1:
            ledger.complete(job["call_id"], 12, {"synthetic": True, "response_text": "offline receipt"})
        else:
            ledger.fail(job["call_id"], "synthetic_timeout")
    return job_ids


def rows(path, sql):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(sql).fetchall()


def capture(specs, snapshot):
    snapshot.mkdir(mode=0o700)
    by_name = {s["name"]: s for s in specs["components"]}
    components = [package.capture_state_dir(by_name[n], snapshot) for n in ("ssh-state", "history")]
    paired, cohort = package.capture_network_recovery(specs["network_recovery"], specs["components"], snapshot, True)
    components += paired
    components.append(package.capture_state_dir(by_name["cases"], snapshot))
    for name in ("owner", "queue"):
        components.append(package.snapshot_database(by_name[name], snapshot, True))
    require(all(p.stat().st_mode & 0o077 == 0 for p in snapshot.rglob("*")), "non-private capture")
    return dict(components=components, consistency=dict(network_recovery=cohort))


def rehearse_faults(root, specs, manifest, snapshot):
    with closing(sqlite3.connect(root / "console.sqlite")) as writer:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("DELETE FROM events")
        try:
            with package.pinned_http_databases(
                    [s for s in specs["components"] if s["name"] in ("console", "network")], .05):
                raise AssertionError("competing lock was ignored")
        except package.PackageError:
            pass
        # Closing without a commit simulates interruption during the write.
    require(rows(root / "console.sqlite", "SELECT count(*) FROM events") == [(3,)], "rollback lost data")
    broken = shutil.copytree(snapshot, root / "damaged")
    target = broken / "console.sqlite"
    target.write_bytes(target.read_bytes()[:32])
    component = next(c for c in manifest["components"] if c["name"] == "console")
    require(not package.inspect_component(component, broken)["ok"], "accepted truncated snapshot")
    mixed = shutil.copytree(snapshot, root / "mixed")
    # A valid but older, empty console has no corresponding import checkpoint.
    other = store.TelemetryStore(root / "unrelated.sqlite")
    shutil.copyfile(other.path, mixed / "console.sqlite")
    try:
        package.inspect_network_recovery(manifest, mixed)
    except package.PackageError:
        pass
    else:
        raise AssertionError("different notification generation accepted")
    return ["interrupted_write_rolled_back", "writer_lock_refused", "truncated_snapshot_refused",
            "mixed_notification_checkpoints_refused"]


def resume_queue(root, restored, clock, jobs):
    audit = "SELECT seq,job_id,event,actor,details FROM ai_audit ORDER BY seq"
    before = rows(restored / "queue.sqlite", audit)
    require(before == rows(root / "queue.sqlite", audit), "AI audit changed on restore")
    owner_copy = Jobs(restored / "owner.sqlite", clock=clock)
    try:
        Jobs(restored / "queue.sqlite", queue_kind="joint", budget_owner=owner_copy, clock=clock)
    except ValueError as exc:
        require(str(exc) == "shared_budget_owner_mismatch", "unexpected budget rejection")
    else:
        raise AssertionError("copied owner accepted")
    require(before == rows(restored / "queue.sqlite", audit), "rejection mutated queue")
    # Different branch of the drill: original owner still exists and matches the pinned amounts.
    calls = "SELECT id,day,reserved,charged,status FROM ai_calls ORDER BY id"
    old = rows(root / "owner.sqlite", calls)
    require(old == rows(restored / "owner.sqlite", calls) and len(old) == 2, "accounting mismatch")
    owner = Jobs(root / "owner.sqlite", clock=clock)
    queue = Jobs(restored / "queue.sqlite", queue_kind="joint", budget_owner=owner, clock=clock)
    recovered = queue.claim(recover_only=True)
    require(recovered["id"] == jobs[0] and recovered["attempt_count"] == 1, "paid job was retried")
    receipt = queue.cached_call(recovered)
    require(receipt.get("synthetic") is True, "paid receipt not recovered")
    queue.finish(recovered, "review", record=receipt)
    require(queue.claim() is None and queue.get(jobs[1])["state"] == "uncertain", "uncertain job resent")
    require(rows(root / "owner.sqlite", calls) == old, "replay changed ledger")
    after = rows(restored / "queue.sqlite", audit)
    require(before == after[:len(before)] and [r[0] for r in after] == list(range(1, len(after) + 1)),
            "non-contiguous AI audit")
    budget = owner.budget()
    require(budget["charged_usd"] == .000012 and budget["reserved_usd"] == .000020
            and budget["unresolved_calls"] == 1, "unexpected model balance")
    return dict(copied_owner="shared_budget_owner_mismatch", paid_enabled=False, recorded_calls=len(old),
                synthetic_charged_microusd=round(budget["charged_usd"] * 1e6),
                synthetic_reserved_microusd=round(budget["reserved_usd"] * 1e6),
                unsettled=budget["unresolved_calls"], additional_charges=0,
                audit_before=len(before), audit_after=len(after), continuous=True)


def simulate():
    with TemporaryDirectory(prefix="recovery-exercise-") as directory, \
            patch.object(store, "_now", return_value=STAMP), \
            patch.object(network_store, "_now_us", return_value=US), \
            patch.object(ssh_collector, "utc_now", return_value=STAMP.isoformat()):
        root = Path(directory)
        network, ssh, specs = fixture(root)
        net = network_store.NetworkStore(root / "network.sqlite")
        console = store.TelemetryStore(root / "console.sqlite")
        advance(net, NOW)  # The first look at an empty store: a scan that begins later is told.
        notices = deliver(net, console, network, ssh, lose_ack=True)
        require(notices == 1, "expected one notification")
        incident, = console.list_incidents()
        console.set_triage([incident["incident_id"]], "acknowledged", actor="offline")
        value, scope, limits = publish_case(root, net, console)
        tick = [NOW]

        def clock():
            return tick[0]

        jobs = seed_ledger(root, clock)
        trail = AuditLog(FixedClock(STAMP), IdFactory())
        for kind in ("events_committed", "joint_observed", "ledger_pinned"):
            trail.record(kind, "offline", subject_ref=value.case_id)
        audit = [event.model_dump() for event in trail.events()]
        dump(root / "history" / "audit.json", audit)
        snapshot = root / "snapshot"
        manifest = capture(specs, snapshot)
        require(manifest["consistency"]["network_recovery"]["checkpoints"][0]["pending_committed"],
                "missing pending ACK")
        faults = rehearse_faults(root, specs, manifest, snapshot)
        # One unsnapshotted authoring step, 90 seconds of synthetic exposure.
        tick[0] += 90
        with patch.object(store, "_now", return_value=STAMP + timedelta(seconds=60)):
            console.ingest("auth-a", "fixture.invalid", "after-snapshot", [
                dict(event_id="later", timestamp=(STAMP + timedelta(seconds=60)).isoformat(),
                     identifier="sshd", message="Synthetic service health")])
        start = time.perf_counter()
        restored = shutil.copytree(snapshot, root / "restored")
        for component in manifest["components"]:
            require(package.inspect_component(component, restored)["ok"], "failed component check")
        cohort = package.inspect_network_recovery(manifest, restored)
        # The case, which sends no notice of its own, and its scan.
        require(cohort["imported_topics"] == 2 and cohort["checkpoints"][0]["pending"], "pair mismatch")
        restored_audit = json.loads((restored / "history" / "audit.json").read_text())
        require(first_break(restored_audit) is None and restored_audit == audit, "audit mismatch")
        net = network_store.NetworkStore(restored / "network.sqlite")
        console = store.TelemetryStore(restored / "console.sqlite")
        repeated = deliver(net, console, dict(network, state_dir=str(restored / "net-state")),
                           dict(ssh, state_dir=str(restored / "ssh-state")), lose_ack=False)
        require(repeated == notices, "notification duplication")
        require(not list(restored.rglob("*.pending.json")), "unresolved pending file")
        for name, sensor, expected in [("ssh-state", "auth-a", "auth-2"),
                                       ("net-state", "network", "authored-workload-0-9")]:
            state = json.loads((restored / name / (sensor + ".state.json")).read_text())
            require(state["cursor"] == expected, "unexpected checkpoint")
        require(net.sources()[0]["checkpoint"] == "authored-workload-0-9", "wrong network checkpoint")
        counts = net.status()["counts"]
        require(counts == dict(events=10, receipts=10, batches=1, sources=1), "network duplication")
        totals = [rows(restored / "console.sqlite", f"SELECT count(*) FROM {name}")[0][0]
                  for name in ("events", "event_receipts", "batches", "incident_triage_log")]
        require(totals == [3, 3, 1, 1], "SSH receipts, events or history changed")
        log = "SELECT * FROM incident_triage_log ORDER BY seq"
        require(rows(root / "console.sqlite", log) == rows(restored / "console.sqlite", log), "triage mismatch")
        require(source_totals.verify(console)["differing_groups"] == 0, "source count drift")
        verified = network_totals.verify(net)
        require(verified["differing_groups"] == verified["heartbeat_difference"] ==
                verified["source_receipt_difference"] == 0, "network count drift")
        cases = joint_case_migration.restore_store(restored / "cases" / "derived.sqlite",
            restored / "cases.sqlite", expected_scope=scope, expected_limits=limits)
        query = open_query(cases.path, scope, limits)
        require(query.status()["revalidation_pending"], "old case epoch was reused")
        spec = JointRuntimeSpec(str(cases.path), scope, limits, 1, net.path, console.path, None, "a" * 64)
        require(joint_cli.discover(spec)["discovery"]["complete"], "catalog revalidation failed")
        require(joint_cli.refresh(spec)["outcomes"]["unchanged"] == 1, "evidence revalidation failed")
        require(query.status()["state"] == "ready", "joint case remained pending")
        current = cases.get_case(value.case_id)
        require(current["projection_sha256"] == value.projection_sha256 and current["revision"] == 1,
                "joint evidence drift")
        lost = rows(root / "console.sqlite", "SELECT count(*) FROM events")[0][0] - totals[0]
        require(lost == 1, "unexpected exposure window")
        local_ms = (time.perf_counter() - start) * 1000
        ledger = resume_queue(root, restored, clock, jobs)
        elapsed = (time.perf_counter() - start) * 1000
        return dict(offline=True, model_calls=0, remote_requests=0, simulated_recovery_point=STAMP.isoformat(),
                    simulated_failure_at=(STAMP + timedelta(seconds=90)).isoformat(),
                    possible_loss_seconds=90, unsnapshotted_ssh_rows=lost, components=len(manifest["components"]),
                    restore_and_replay_ms=round(local_ms, 3), through_accounting_checks_ms=round(elapsed, 3),
                    faults=faults, network=counts, ssh_events=totals[0], ssh_receipts=totals[1], ssh_batches=totals[2],
                    triage_rows=totals[3], joint_revision=current["revision"], joint_revalidated=True,
                    chain_entries=len(audit),
                    chain_continuous=True, pending_replayed=2, checkpoints_verified=2, duplicate_events=0,
                    duplicate_notifications=repeated-notices, original_owner_restart=ledger)


if __name__ == "__main__":
    print(json.dumps(simulate(), sort_keys=True))
