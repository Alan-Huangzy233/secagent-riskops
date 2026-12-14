"""Independent checks for the R2 synthetic soak journal. No application imports."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import resource
import sys

ROOT = Path(__file__).resolve().parents[1]
TICKS_PER_MINUTE = 4
MINUTES_PER_CYCLE = 3
TICKS = TICKS_PER_MINUTE * MINUTES_PER_CYCLE
CADENCE = 60 // TICKS_PER_MINUTE
FORMAL_CYCLES = 30
BASE = 1_799_798_400  # Fixed simulated UTC clock. Only monotonic time measures the run.
SIMULATED_STEP = 180
LIMITS = dict(
    address_bytes=512 * 1024**2,
    rss_bytes=320 * 1024**2,
    workspace_bytes=512 * 1024**2,
    file_bytes=128 * 1024**2,
    wal_bytes=32 * 1024**2,
    spool_bytes=1_000_000,
    child_cpu_seconds=30,
    supervisor_cpu_seconds=600,
    task_seconds=40,
    open_files=128,
)
HOOK_FIELDS = {
    "evidence_switches",
    "evidence_replays",
    "evidence_mismatches",
    "reservations",
    "settlements",
    "receipt_replays",
    "duplicate_charges",
    "charged_microusd",
    "expected_microusd",
    "unresolved",
}
STEPS = (
    "busy",
    "ack_lost",
    "delivery_rollback",
    "net_first",
    "ack_replayed",
    "net_replayed",
    "delivery_retry",
    "tail_limit",
    "caught_up",
    "refresh_paused",
    "refresh_resumed",
    "delivery_replay",
)


class StopRun(RuntimeError):
    """A fixed public failure code, without logs, paths or application data."""


def require(condition, code):
    if not condition:
        raise StopRun(code)


def encode(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, allow_nan=False, separators=(",", ":")
    ).encode("ascii")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def code_manifest():
    files = [ROOT / "pyproject.toml"]
    for folder in ("backend/app", "scripts"):
        files.extend((ROOT / folder).rglob("*.py"))
    table = {}
    for path in sorted(files):
        require(path.is_file() and not path.is_symlink(), "source_identity")
        table[str(path.relative_to(ROOT))] = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
    return table


def restrict(*, worker):
    """Hard per-process limits in the CLI and its disposable workers only."""
    for kind, ceiling in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_AS, LIMITS["address_bytes"]),
        (resource.RLIMIT_FSIZE, LIMITS["file_bytes"]),
        (resource.RLIMIT_NOFILE, LIMITS["open_files"]),
        (
            resource.RLIMIT_CPU,
            LIMITS["child_cpu_seconds" if worker else "supervisor_cpu_seconds"],
        ),
    ):
        old = resource.getrlimit(kind)
        value = min([ceiling, *(v for v in old if v != resource.RLIM_INFINITY)])
        resource.setrlimit(kind, (value, value))

    def offline(event, args):
        if event.startswith("socket.") or event in (
            "os.system",
            "os.exec",
            "os.posix_spawn",
        ):
            raise StopRun("external_io")
        if event == "subprocess.Popen" and (worker or args[1] != worker_command()):
            raise StopRun("external_process")

    sys.addaudithook(offline)


def worker_command():
    return [sys.executable, "-I", "-B", str(ROOT / "scripts" / "soak_r2_worker.py")]


def peak_rss():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024


def cursor(stream, cycle, offset):
    return f"{stream}-{cycle:04d}-{offset:03d}" if cycle else None


def check_hook(values):
    require(
        type(values) is dict
        and set(values) == HOOK_FIELDS
        and all(type(v) is int and v >= 0 for v in values.values()),
        "hook_contract",
    )
    require(
        values["evidence_switches"] > 0
        and values["evidence_replays"] > 0
        and values["reservations"] == values["settlements"] > 0
        and values["receipt_replays"] > 0
        and values["expected_microusd"] == values["charged_microusd"] > 0
        and not any(
            values[k]
            for k in ("unresolved", "duplicate_charges", "evidence_mismatches")
        ),
        "hook_reconciliation",
    )


def _is_hex(value, length=64):
    return (
        type(value) is str
        and len(value) == length
        and all(c in "0123456789abcdef" for c in value)
    )


def check_tick(tick, event, timed):
    """Compare observed responses to the deterministic fault schedule."""
    cycle, step = divmod(tick, TICKS)
    cycle += 1
    require(event["tick"] == tick and event["step"] == STEPS[step], "tick_sequence")
    start, end = event["started_ms"], event["completed_ms"]
    require(0 <= start <= end <= start + 1000 * LIMITS["task_seconds"], "tick_timeout")
    if timed:
        require(
            0 <= start - 1000 * CADENCE * tick < 1000 * CADENCE, "missed_write_interval"
        )
    require(
        type(event["pid"]) is int
        and event["pid"] > 0
        and 0 < event["rss_bytes"] <= LIMITS["rss_bytes"]
        and 0 < event["wal_bytes"] <= LIMITS["wal_bytes"]
        and event["commits_us"]
        and all(type(t) is int and t >= 0 for t in event["commits_us"]),
        "write_or_resource_limit",
    )
    pulse, data = event["pulse"], event["detail"]
    require(
        pulse["status"] == "accepted"
        and pulse["caught_up"] is True
        and pulse["cursor"] == cursor("pulse", tick + 1, 19)
        and pulse["records"] == 20
        and pulse["replay"] is False
        and pulse["retry_successes"] == 0
        and pulse["busy_code"] is None
        and _is_hex(pulse["body_sha256"]),
        "pulse_drift",
    )
    if step in (0, 1, 4, 8):
        expected_cursor = (
            cursor("burst", cycle - 1, 206)
            if step in (0, 1)
            else (cursor("burst", cycle, 199 if step == 4 else 206))
        )
        require(
            data["status"]
            == {0: "http_503", 1: "timeout", 4: "accepted", 8: "accepted"}[step]
            and data["records"] == {0: 0, 1: 200, 4: 200, 8: 7}[step]
            and data["cursor"] == expected_cursor
            and data["caught_up"] is (step == 8)
            and data["retry_successes"] == int(step == 4)
            and data["replay"] is (None if step == 0 else step == 4)
            and (
                data["busy_code"] in (5, 6) if step == 0 else data["busy_code"] is None
            )
            and _is_hex(data["body_sha256"]),
            "collector_drift",
        )
    elif step in (2, 6, 11):
        require(
            data["inbox_writes"] == int(step != 11)
            and data["visible"] == int(step != 2)
            and data["failed"] == int(step == 2)
            and data["delivered"] == int(step == 6)
            and _is_hex(data["identity"]),
            "delivery_drift",
        )
    else:
        require(
            data["status"]
            == {3: "tail", 5: "tail", 7: "tail_limit", 9: "tail_limit", 10: "ready"}[
                step
            ]
            and data["backlog"] == {3: 100, 5: 200, 7: 257, 9: 257, 10: 0}[step],
            "projection_stale",
        )
        if step in (3, 5, 7):
            require(
                data["appended"] == (57 if step == 7 else 100)
                and data["replayed"] is (step == 5),
                "network_replay",
            )
        else:
            require(
                data["resumed"] is (step == 10)
                and _is_hex(data["generation"], 32)
                and data["added"] == (256 if step == 9 else 1)
                and data["high"] == cycle * 257 - int(step == 9),
                "projection_progress",
            )
        if step in (3, 5, 10):
            require(data["matches"] == {3: 2, 5: 3, 10: 4}[step], "projection_matches")
        if step == 10:
            require(data["old_page"] == "cursor_changed", "saved_page")


def write_metrics(ticks):
    durations = [d for tick in ticks for d in tick["commits_us"]]
    return dict(
        commits=len(durations),
        total_us=sum(durations),
        max_us=max(durations),
        peak_wal_bytes=max(tick["wal_bytes"] for tick in ticks),
        peak_worker_rss_bytes=max(tick["rss_bytes"] for tick in ticks),
    )


def check_frame(frame, previous, timed):
    minute = frame["minute"]
    prior_minute = previous["minute"] if previous else 0
    require(
        minute == prior_minute + 1 and len(frame["ticks"]) == TICKS_PER_MINUTE,
        "minute_sequence",
    )
    complete, phase = divmod(minute - 1, MINUTES_PER_CYCLE)
    cycle = complete + 1
    first_tick = (minute - 1) * TICKS_PER_MINUTE
    last = previous["ticks"][-1] if previous else None
    if previous:
        require(
            previous["elapsed_ms"] <= frame["ticks"][0]["started_ms"], "minute_overlap"
        )
    for tick, row in enumerate(frame["ticks"], first_tick):
        check_tick(tick, row, timed)
        if last:
            require(
                row["pid"] != last["pid"] and last["completed_ms"] <= row["started_ms"],
                "worker_restart",
            )
        last = row
    require(
        frame["elapsed_ms"] >= last["completed_ms"]
        and 0 < frame["supervisor_rss_bytes"] <= LIMITS["rss_bytes"]
        and 0 < frame["workspace_bytes"] <= LIMITS["workspace_bytes"],
        "supervisor_limit",
    )
    require(frame["writes"] == write_metrics(frame["ticks"]), "minute_writes")
    if timed:
        require(frame["elapsed_ms"] < minute * 60_000, "late_minute")
    sample = frame["snapshot"]
    counts, queue, cursors = sample["counts"], sample["queue"], sample["cursors"]
    ssh = minute * TICKS_PER_MINUTE * 20 + complete * 207 + (207 if phase == 2 else 200)
    net = complete * 257 + (100 if phase == 0 else 257)
    require(
        counts["events"]
        == counts["event_receipts"]
        == counts["summarized"]
        == counts["source_totals"]
        == ssh
        and counts["batches"]
        == minute * TICKS_PER_MINUTE + complete * 2 + 1 + int(phase == 2)
        and counts["network_total"]
        == counts["network_events"]
        == counts["network_receipts"]
        == net
        and counts["network_batches"] == complete * 3 + (1 if phase == 0 else 3)
        and counts["notification_inbox"] == complete + int(phase > 0)
        and counts["retried_records"] == (complete + int(phase > 0)) * 200,
        "minute_counts",
    )
    require(
        cursors["pulse"] == cursor("pulse", minute * TICKS_PER_MINUTE, 19)
        and cursors["network"] == cursor("net", cycle, 99 if phase == 0 else 256)
        and cursors["burst"]
        == cursor("burst", cycle - int(phase == 0), 199 if phase == 1 else 206),
        "minute_cursors",
    )
    require(
        queue["source_backlog"] == (207, 7, 0)[phase]
        and queue["network_backlog"] == (100, 257, 0)[phase]
        and queue["spool_files"] == queue["notification_pending"] == int(phase == 0)
        and queue["pending_rows"] == (200 if phase == 0 else 0)
        and queue["oldest_pending_simulated_s"]
        == (3 * SIMULATED_STEP if phase == 0 else None)
        and queue["notification_oldest_simulated_s"]
        == (2 * SIMULATED_STEP if phase == 0 else None)
        and (
            0 < queue["spool_bytes"] <= LIMITS["spool_bytes"]
            and queue["oldest_pending_ms"] >= 0
            if phase == 0
            else queue["spool_bytes"] == 0 and queue["oldest_pending_ms"] is None
        ),
        "minute_queues",
    )
    d = [r["detail"] for r in frame["ticks"]]
    if phase == 0:
        require(d[0]["body_sha256"] == d[1]["body_sha256"], "busy_retry_identity")
    else:
        prior = [r["detail"] for r in previous["ticks"]]
        if phase == 1:
            require(
                prior[1]["body_sha256"] == d[0]["body_sha256"]
                and prior[2]["identity"] == d[2]["identity"],
                "lost_ack_identity",
            )
        else:
            require(
                prior[2]["identity"] == d[3]["identity"]
                and d[1]["generation"] == d[2]["generation"],
                "replay_identity",
            )
    if phase == 2:
        check_hook(frame["hooks"])
    else:
        require(frame["hooks"] is None, "unexpected_hook")


def _truth(cycles):
    ssh = sorted(
        (stream, cursor(stream, n, i))
        for stream, numbers, width in (
            ("pulse", cycles * TICKS, 20),
            ("burst", cycles, 207),
        )
        for n in range(1, numbers + 1)
        for i in range(width)
    )
    network = sorted(
        cursor("net", n, i) for n in range(1, cycles + 1) for i in range(257)
    )
    return len(ssh), len(network), digest([ssh, network])


def summarize(manifest, frames, final, elapsed_ms, current_tree):
    """Rebuild all totals from the hash-linked minute records and terminal scan."""
    mode, cycles = manifest["mode"], manifest["cycles"]
    require(
        mode in ("timed", "compressed", "test_double")
        and type(cycles) is int
        and 1 <= cycles <= FORMAL_CYCLES,
        "run_mode",
    )
    timed = mode == "timed"
    require(
        manifest["format"] == 1
        and manifest["limits"] == LIMITS
        and manifest["cadence_seconds"] == (CADENCE if timed else 0)
        and (mode == "test_double" or "scripts/soak_r2_hooks.py" in manifest["files"])
        and manifest["source_sha256"] == digest(manifest["files"]) == current_tree
        and len(frames) == cycles * MINUTES_PER_CYCLE,
        "manifest_mismatch",
    )
    if timed:
        require(
            cycles == FORMAL_CYCLES and 5_400_000 <= elapsed_ms <= 5_460_000,
            "elapsed_not_formal",
        )
    writer = manifest.get("batch_writes", False)
    require(type(writer) is bool, "writer_mode")
    head, previous = digest(manifest), None
    totals = Counter()
    for frame in frames:
        require(frame["previous"] == head, "journal_chain")
        check_frame(frame, previous, timed)
        require(
            all(
                t.get("batch_writes", False) is writer
                and ("batch_writes" in t) == ("batch_writes" in manifest)
                for t in frame["ticks"]
            ),
            "writer_mode",
        )
        if frame["hooks"] is not None:
            totals.update(frame["hooks"])
        head, previous = digest(frame), frame
    require(elapsed_ms >= frames[-1]["elapsed_ms"], "elapsed_order")
    ssh, net, expected = _truth(cycles)
    require(
        final["ssh_verified"] == ssh
        and final["network_verified"] == net
        and final["notifications"] == cycles
        and final["receipts_sha256"] == expected
        and all(
            final[key] == 0
            for key in (
                "confirmed_loss",
                "unexpected_events",
                "duplicate_notifications",
                "unexpected_notifications",
                "missing_notifications",
                "pending_files",
                "mismatches",
            )
        )
        and 0 < final["rss_bytes"] <= LIMITS["rss_bytes"],
        "terminal_reconciliation",
    )
    ticks = [tick for f in frames for tick in f["ticks"]]

    def intervals(first, last):
        return [
            ticks[i + last]["completed_ms"] - ticks[i + first]["completed_ms"]
            for i in range(0, len(ticks), TICKS)
        ]

    steps = Counter(t["step"] for t in ticks)
    require(steps == Counter({s: cycles for s in STEPS}), "fault_coverage")
    durations = [v for t in ticks for v in t["commits_us"]]
    acceptance = dict(
        confirmed_loss=final["confirmed_loss"],
        duplicate_notifications=final["duplicate_notifications"],
        duplicate_charges=totals["duplicate_charges"],
        unexplained_differences=sum(
            final[k]
            for k in (
                "unexpected_events",
                "unexpected_notifications",
                "missing_notifications",
                "mismatches",
                "pending_files",
            )
        )
        + totals["unresolved"]
        + totals["evidence_mismatches"]
        + abs(totals["expected_microusd"] - totals["charged_microusd"]),
    )
    require(not any(acceptance.values()), "acceptance")
    return dict(
        **(dict(batch_writes=writer) if "batch_writes" in manifest else {}),
        mode=mode,
        formal_passed=timed,
        status="passed",
        source_sha256=current_tree,
        head_sha256=head,
        receipt_sha256=digest([head, final, elapsed_ms, current_tree]),
        acceptance=acceptance,
        elapsed_ms=elapsed_ms,
        cycles=cycles,
        minute_records=len(frames),
        ticks=len(ticks),
        worker_restarts=sum(a["pid"] != b["pid"] for a, b in zip(ticks, ticks[1:])),
        stages=dict(steps),
        terminal=final,
        hooks=dict(totals),
        recovery_ms=dict(
            backlog=intervals(0, 8),
            lost_ack=intervals(1, 4),
            projection_expired=intervals(7, 10),
            notification=intervals(2, 6),
        ),
        commit_count=len(durations),
        commit_total_us=sum(durations),
        commit_max_us=max(durations),
        max_wal_bytes=max(t["wal_bytes"] for t in ticks),
        max_rss_bytes=max(
            final["rss_bytes"],
            max(t["rss_bytes"] for t in ticks),
            max(f["supervisor_rss_bytes"] for f in frames),
        ),
        max_workspace_bytes=max(f["workspace_bytes"] for f in frames),
    )
