"""Process-crash and code-only rollback drill on a newly created synthetic cohort."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import uuid

SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[1]
ENTRY_PAGE = dict(seed=0, upgrade=1, restart=1, rollback=3, forward=5, recover=6)
STEPS = tuple(ENTRY_PAGE)
LEGACY = {"seed", "rollback"}
INTERRUPT = {"upgrade": 71, "forward": 72}
LOSSES = ("acknowledged", "pending", "duplicate_notifications")
COLLECTORS = (
    "journal_export",
    "network_collector",
    "telemetry_collector",
    "network_export",
    "simulate_network_workload",
)


# Load this harness by absolute path. Never put the candidate scripts on
# the old interpreter's import path.
CHECKS = SCRIPT.with_name("r2_continuity_checks.py")
proof = SimpleNamespace(**runpy.run_path(str(CHECKS)))
Failure = proof.Failure
require = proof.require
encode = proof.encode


def _emit(value):
    sys.stdout.buffer.write(encode(value) + b"\n")
    sys.stdout.buffer.flush()


class Exercise(proof.Reconciliation):
    def __init__(self, control):
        # Only the isolated interpreter imports project code.
        import network_collector as net_client
        import telemetry_collector as ssh_client
        from app.telemetry import (
            http_store,
            network_store,
            store,
            network_worker,
            network_incidents,
            network_protocol,
            network_totals,
            source_totals,
        )
        from simulate_network_workload import profiles, record

        self.root = Path.cwd()
        self.source = Path(control["source"])
        self.check_imports()
        self.phase = control["phase"]
        self.current = control["current"]
        self.cross = control["cross"]
        self.batch = control["batch"]
        self.clock(ENTRY_PAGE[self.phase], retry=self.phase in ("restart", "recover"))
        self.report = dict(
            step=self.phase,
            code="R2" if self.current else "18726ce",
            batch_writes=self.batch,
        )
        self.net_client, self.ssh_client = net_client, ssh_client
        self.protocol, self.record = network_protocol, record
        self.worker, self.analysis = network_worker, network_incidents
        self.network_totals, self.source_totals = network_totals, source_totals
        self.http_module = http_store
        self.profile = profiles(int(proof.START.timestamp()) * 1_000_000)[0]
        # The deterministic clock affects only the fixture, never recovery timing.
        exercise = self

        class HttpClock(datetime):
            @classmethod
            def now(cls, tz=None):
                return exercise.now.astimezone(tz)

        http_store.datetime = HttpClock
        store._now = lambda: self.now
        network_store._now_us = lambda: int(self.now.timestamp()) * 1_000_000
        ssh_client.utc_now = lambda: proof.utc(self.now)
        ssh_client.uuid = SimpleNamespace(uuid4=lambda: uuid.UUID(int=self.page + 1))
        self.ssh_cfg = dict(
            state_dir=str(self.root / "ssh-state"),
            endpoint="https://fixture.invalid/api/batches",
            ssh_timeout_seconds=2,
            http_timeout_seconds=2,
            max_spool_bytes=1_000_000,
            max_pages_per_run=1,
            max_seconds_per_source=5,
            sources=[
                dict(id=proof.SSH, hostname=proof.HOST, token=secrets.token_urlsafe(32))
            ],
        )
        self.net_cfg = dict(
            version=1,
            state_dir=str(self.root / "net-state"),
            endpoint="https://fixture.invalid/api/network/batches",
            ssh_config=str(self.root / "synthetic.conf"),
            ssh_host="fixture",
            max_pages_per_run=1,
            token=secrets.token_urlsafe(32),
            profile=json.loads(encode(asdict(self.profile))),
        )
        if control["previous"] is not None:
            require(self.pin() == control["previous"], "before_open_changed")
        self.console = store.TelemetryStore(
            self.root / proof.FILES[0], **({"batch_writes": True} if self.batch else {})
        )
        require(
            getattr(self.console, "batch_writes", False) is self.batch, "writer_mode"
        )
        self.net = network_store.NetworkStore(self.root / proof.FILES[1])
        self.http = http_store.HttpStore(self.root / proof.FILES[2])
        if control["previous"] is not None:
            require(self.pin() == control["previous"], "boundary_changed")
            self.report["previous_state_verified"] = True

    def check_imports(self):
        require(set(COLLECTORS).issubset(sys.modules), "missing_collector")
        for name, module in tuple(sys.modules.items()):
            if name in COLLECTORS or name == "app" or name.startswith("app."):
                base = self.source / ("scripts" if name in COLLECTORS else "backend")
                require(
                    Path(module.__file__).resolve().is_relative_to(base), "mixed_import"
                )

    def clock(self, page, *, retry=False):
        self.page, self.now = page, proof.moment(page, retry=retry)

    def deliver(self, channel, page, *, retry=False, lose=False, blocked=False):
        is_net = channel == "net"
        client = self.net_client if is_net else self.ssh_client
        config = self.net_cfg if is_net else self.ssh_cfg
        expected = self.net_body(page) if is_net else self.ssh_body(page)
        fetches = sends = 0

        def fetch(_, before, _timeout):
            nonlocal fetches
            fetches += 1
            require(
                not retry and before == proof.cursor(channel, page - 1), "wrong_fetch"
            )
            return self.protocol.encode(expected) if is_net else proof.ssh_export(page)

        def send(_endpoint, _token, body, _timeout):
            nonlocal sends
            sends += 1
            require(body == expected, "wrong_delivery")
            if blocked:
                raise client.CollectorError("http_timeout")
            if is_net:
                ack = self.net.ingest(
                    body, self.profile, now_us=int(self.now.timestamp()) * 1_000_000
                )
                require(
                    ack["accepted"] == proof.NET_WIDTH
                    and not ack["duplicates"]
                    and not ack["rejected"]
                    and ack["payload_hash"] == self.protocol.fingerprint(expected),
                    "network_ack",
                )
            else:
                ack = self.console.ingest(**body)
                replay = retry and page in proof.LOST
                require(
                    ack["replayed_batch"] is replay
                    and ack["accepted"] == proof.SSH_WIDTH * int(not replay)
                    and ack["duplicates"] == proof.SSH_WIDTH * int(replay),
                    "ssh_ack",
                )
            require(
                ack["durable"] is True and ack["batch_id"] == expected["batch_id"],
                "not_durable",
            )
            if lose:
                raise client.CollectorError("http_timeout")
            return ack

        result = client.run_once(config, fetch, send)
        if not is_net:
            result = result[0]
        interrupted = lose or blocked
        require(sends == 1 and fetches == int(not retry), "repeated_fetch")
        require(
            result["status"] == ("error" if interrupted else "acknowledged")
            and result["delivery"]["retry_successes"] == int(retry)
            and result["delivery"]["upload_failures"] == int(interrupted),
            "collector_state",
        )

    def send_page(self, page, *, retry=False):
        self.clock(page, retry=retry)
        for channel in ("net", "ssh"):
            self.deliver(
                channel, page, retry=retry, lose=not retry and page in proof.LOST
            )
        ack = self.http.ingest(self.web_body(page))
        require(
            ack["durable"] is True
            and ack["accepted"] == 1
            and ack["duplicates"] == int(page > 0),
            "http_ack",
        )

    def drain(self):
        now = int(self.now.timestamp())
        for _ in range(10):
            if self.analysis.process(self.net, now)["caught_up"]:
                break
        else:
            raise Failure("analysis_backlog")
        self.worker.publish(self.net, self.console, now)
        self.console.run_notifications([], now=now)
        self.console.run_notifications([], now=now)

    def crash(self, reason, pin):
        """Send only the inspection result, then bypass Python and SQLite cleanup."""
        self.check_imports()
        self.report["fault"] = reason
        _emit(dict(report=self.report, pin=pin, fault_ns=time.monotonic_ns()))
        os._exit(INTERRUPT[self.phase])

    def interrupt_notice(self):
        self.report["outbox_pending_before_restart"] = self.partial_import()
        self.report["network_notices_imported_pending_ack"] = 1
        self.crash("notice_import_before_source_ack", self.pin())

    def interrupt_ingest(self):
        prior = proof.db_pin(self.root)
        self.clock(proof.LAST)
        opened = time.monotonic_ns()
        # Network spool is durable but its receiver is deliberately unreachable.
        self.deliver("net", proof.LAST, blocked=True)
        original = self.console._connection

        @contextmanager
        def interrupt(*args, **kwargs):
            with original(*args, **kwargs) as db:
                yield db
                if kwargs.get("operation") == "ingest" and kwargs.get("write"):
                    staged = (proof.LAST + 1) * proof.SSH_WIDTH
                    require(
                        db.in_transaction
                        and db.execute("SELECT count(*) FROM events").fetchone()[0]
                        == staged
                        and db.execute(
                            "SELECT count(*) FROM event_receipts"
                        ).fetchone()[0]
                        == staged
                        and db.execute("SELECT count(*) FROM batches").fetchone()[0]
                        == proof.LAST + 1
                        and db.execute("SELECT sum(n) FROM event_totals").fetchone()[0]
                        == staged,
                        "missing_open_transaction",
                    )
                    self.cursors(proof.LAST, True)
                    self.report.update(
                        blocked_before_network_send=proof.NET_WIDTH,
                        uncommitted_ssh_events=proof.SSH_WIDTH,
                        pending_window_start_ns=opened,
                    )
                    self.report["state"].update(
                        pending_per_collector=1, pending_status="not_committed"
                    )
                    self.crash(
                        "ssh_ingest_before_commit",
                        dict(db=prior, clients=proof.collector_pin(self.root)),
                    )

        self.console._connection = interrupt
        self.deliver("ssh", proof.LAST)
        raise Failure("transaction_fault_not_reached")

    def run(self):
        if self.phase == "seed":
            self.send_page(0)
            self.drain()
            self.verify(1, 1)
            self.verify_notifications(1)
            self.send_page(1)
            self.verify(2, 1, True)
        elif self.phase == "upgrade":
            self.verify(2, 1, True)
            self.send_page(1, retry=True)
            self.verify(2, 2)
            now = int(self.now.timestamp())
            require(self.analysis.process(self.net, now)["caught_up"], "notice_intake")
            self.worker.publish(
                self.net, self.console, now, after_import=self.interrupt_notice
            )
            raise Failure("notice_fault_not_reached")
        elif self.phase in ("restart", "rollback"):
            start = 2 if self.phase == "restart" else 4
            if self.phase == "restart":
                self.clock(1, retry=True)
                self.partial_import()
            else:
                self.verify(4, 3, True)
                self.send_page(3, retry=True)
            self.drain()
            self.verify(start, start)
            self.verify_notifications(start)
            if self.phase == "restart":
                self.report["checked_ns"] = time.monotonic_ns()
            for p in (start, start + 1):
                self.send_page(p)
                self.drain()
                self.verify(p + 1, start + 1, p != start)
                self.verify_notifications(p + 1)
        elif self.phase == "forward":
            self.verify(6, 5, True)
            self.send_page(5, retry=True)
            self.drain()
            self.verify(6, 6)
            self.verify_notifications(6)
            self.interrupt_ingest()
        elif self.phase == "recover":
            self.verify(6, 6, True)
            self.verify_notifications(6)
            self.report["transaction_rolled_back"] = True
            self.clock(proof.LAST, retry=True)
            for channel in ("net", "ssh"):
                self.deliver(channel, proof.LAST, retry=True)
            self.report["pending_released_ns"] = time.monotonic_ns()
            require(
                self.http.ingest(self.web_body(proof.LAST))["accepted"] == 1,
                "final_http",
            )
            self.drain()
            self.verify(7, 7)
            self.report["losses"] = self.losses(self.verify_notifications(7))
            self.report["checked_ns"] = time.monotonic_ns()
        else:
            raise Failure("unknown_phase")
        self.check_imports()
        return dict(report=self.report, pin=self.pin())


def _batch_handle(name):
    # The idle connection opens the existing local SSH database with mode=rw
    # to prevent SQLite from recreating a missing file. Compare the complete
    # URI, including the exact query, before checking the private file.
    path = Path.cwd() / proof.FILES[0]
    if name != path.as_uri() + "?mode=rw":
        return False
    try:
        proof.file_identity(path)
    except (OSError, Failure):
        return False
    return True


def _offline(event, args, *, batch=False):
    if event == "sqlite3.connect":
        name = str(args[0])
        require(
            name == ":memory:"
            or (batch is True and _batch_handle(name))
            or any(
                name in (str(path), path.as_uri() + "?mode=ro")
                and not path.is_symlink()
                for path in (Path.cwd() / file for file in proof.FILES)
            ),
            "external_database",
        )
    if event.startswith("socket.") or event in {
        "subprocess.Popen",
        "os.chdir",
        "os.system",
        "os.exec",
        "os.posix_spawn",
    }:
        raise Failure("external_io")


def _worker(control):
    try:
        batch = control["current"] is True and control["batch"] is True
        sys.addaudithook(lambda event, args: _offline(event, args, batch=batch))
        os.umask(0o077)
        root = Path.cwd()
        require(
            sys.flags.isolated
            and sys.dont_write_bytecode
            and root.stat().st_uid == os.geteuid()
            and not root.stat().st_mode & 0o077
            and proof.file_identity(root / "owner")
            and (root / "owner").read_text() == control["nonce"],
            "worker_boundary",
        )
        _emit(Exercise(control).run())
    except Exception as exc:
        tb = exc.__traceback__
        line = 0
        while tb:
            if tb.tb_frame.f_code.co_filename in (str(SCRIPT), str(CHECKS)):
                line = tb.tb_lineno
            tb = tb.tb_next
        _emit(
            dict(
                error=str(exc) if isinstance(exc, Failure) else type(exc).__name__,
                line=line,
            )
        )
        raise SystemExit(2) from None


# Only stdin supplied by the parent describes the executable, never a database.
BOOT = """
import json,runpy,sys
from pathlib import Path
control=json.load(sys.stdin)
base=Path(control['source'])
sys.path[:0]=[str(base/'backend'),str(base/'scripts')]
runpy.run_path(control['program'],run_name='continuity_worker')['_worker'](control)
"""


def _spawn(root, control):
    started = time.monotonic_ns()
    child = subprocess.run(
        [
            sys.executable,
            "-IB",
            "-X",
            "pycache_prefix=" + str(root / "unused-cache"),
            "-c",
            BOOT,
        ],
        cwd=root,
        env={"TZ": "UTC", "LANG": "C.UTF-8", "HOME": str(root), "TMPDIR": str(root)},
        input=encode(control),
        capture_output=True,
        timeout=90,
        check=False,
    )
    stopped = time.monotonic_ns()
    phase = control["phase"]
    try:
        value = json.loads(child.stdout)
    except ValueError:
        raise Failure(f"{phase}_no_result") from None
    require(isinstance(value, dict), phase + "_invalid_result")
    if "error" in value:
        code, line = value["error"], value.get("line")
        require(
            isinstance(code, str)
            and code.isascii()
            and code.isidentifier()
            and len(code) <= 80
            and type(line) is int
            and 0 <= line < 100_000,
            phase + "_invalid_failure",
        )
        raise Failure(f"{phase}_{code}_L{line}")
    step = value.get("report", {})
    require(
        child.returncode == INTERRUPT.get(phase, 0)
        and step.get("step") == phase
        and step.get("code") == ("R2" if control["current"] else "18726ce")
        and step.get("batch_writes") is control["batch"]
        and (step.get("previous_state_verified") is True) == (phase != "seed"),
        phase + "_wrong_exit",
    )
    if phase in INTERRUPT or phase in ("recover", "restart"):
        instant = value["fault_ns"] if phase in INTERRUPT else step["checked_ns"]
        require(type(instant) is int and started <= instant <= stopped, "invalid_clock")
    return value


def _elapsed(start, end):
    require(
        type(start) is int and type(end) is int and 0 < start < end, "invalid_timing"
    )
    return round((end - start) / 1_000_000, 3)


def _exercise(reference, *, batch_writes=False):
    require(type(batch_writes) is bool, "invalid_switch")
    cross = reference is not None
    plan_path = SCRIPT.with_name("r2_writes_plan.py")
    plan = runpy.run_path(str(plan_path))

    def sources():
        candidate = plan["identity"](ROOT)
        scripts = {
            name: plan["sha_file"](ROOT / "scripts" / (name + ".py"))
            for name in COLLECTORS
        }
        result = dict(
            r2_app=candidate["app_sha256"],
            r2_collectors=proof.digest(scripts),
            program=plan["sha_file"](SCRIPT),
            checks=plan["sha_file"](CHECKS),
            identity_plan=plan["sha_file"](plan_path),
        )
        if cross:
            try:
                old = plan["identity"](reference, baseline=True)
            except (OSError, ValueError, RuntimeError):
                raise Failure("invalid_rc") from None
            result.update(
                rc_tree=plan["RC_SHA256"], rc_app=old["app_sha256"], rc_files=641
            )
        return result

    identities = sources()
    steps = []
    faults = []
    prior = None
    with TemporaryDirectory(prefix="continuity-") as directory:
        root = Path(directory).resolve(strict=True)
        for state in ("net-state", "ssh-state"):
            (root / state).mkdir(mode=0o700)
        (root / "synthetic.conf").write_text(
            "Host fixture\n HostName fixture.invalid\n"
        )
        (root / "synthetic.conf").chmod(0o600)
        nonce = secrets.token_hex(32)
        (root / "owner").write_text(nonce)
        (root / "owner").chmod(0o600)
        for phase in STEPS:
            current = not cross or phase not in LEGACY
            control = dict(
                phase=phase,
                current=current,
                batch=batch_writes and current,
                cross=cross,
                source=str(ROOT if current else reference),
                program=str(SCRIPT),
                nonce=nonce,
                previous=prior,
            )
            reply = _spawn(root, control)
            step = reply["report"]
            prior = reply["pin"]
            if phase in INTERRUPT:
                fault_ns = reply["fault_ns"]
                if phase == "forward":
                    pending_start = step.pop("pending_window_start_ns")
                state = step["state"]
                width = proof.SSH_WIDTH + proof.NET_WIDTH
                faults.append(
                    dict(
                        point=step["fault"],
                        exit=INTERRUPT[phase],
                        detected=True,
                        acknowledged=state["confirmed_batches_per_collector"] * width
                        + state["http"]["events"],
                        pending=state["pending_per_collector"] * width,
                    )
                )
            elif phase in ("restart", "recover"):
                checked_ns = step.pop("checked_ns")
                faults[-1]["recovery_ms"] = _elapsed(fault_ns, checked_ns)
                faults[-1]["reconciled"] = True
                if phase == "recover":
                    pending_end = step.pop("pending_released_ns")
                    require(
                        pending_start < fault_ns < pending_end <= checked_ns,
                        "invalid_exposure",
                    )
                    exposure = _elapsed(pending_start, pending_end)
                    require(
                        all(
                            faults[-1][k] == n
                            for k, n in step["before_final_fault"].items()
                        ),
                        "event_classification",
                    )
            steps.append(step)
    require(sources() == identities, "source_changed")
    losses = steps[-1].pop("losses")
    require(
        losses.keys() == set(LOSSES)
        and all(type(n) is int and n == 0 for n in losses.values()),
        "loss_detected",
    )
    pending = steps[-1]["state"]["pending_per_collector"]
    require(type(pending) is int and pending == 0, "pending_after_recovery")
    return dict(
        verified=True,
        cross_version=cross,
        mode="release_round_trip" if cross else "current_only",
        batch_writes=batch_writes,
        sources=identities,
        steps=steps,
        faults=faults,
        losses=losses,
        recovery_ms=faults[-1]["recovery_ms"],
        possible_loss_window=dict(
            confirmed_process_crash_ms=0,
            not_committed_pending_events=proof.SSH_WIDTH + proof.NET_WIDTH,
            pending_to_confirmed_upper_bound_ms=exposure,
            disk_loss_and_pre_spool="not_evaluated",
        ),
        lost_ack_batches_per_collector=len(proof.LOST),
        pending_after_recovery=pending,
        old_snapshot_restored=False,
        external_sends=0,
        model_calls=0,
    )


def run(rc, *, batch_writes=False):
    """The public drill always requires the pinned, unmodified release."""
    return _exercise(Path(rc).absolute(), batch_writes=batch_writes)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--rc", type=Path, required=True)
    parser.add_argument("--batch-writes", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = run(args.rc, batch_writes=args.batch_writes)
    except Exception as exc:
        _emit(
            dict(
                verified=False,
                batch_writes=args.batch_writes,
                error=str(exc) if isinstance(exc, Failure) else "unverified",
                losses=dict.fromkeys(LOSSES),
                recovery_ms=None,
                steps=[],
            )
        )
        return 1
    _emit(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
