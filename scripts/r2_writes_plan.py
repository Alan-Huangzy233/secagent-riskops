"""Fixed inputs and independent receipt oracle for the offline R2 write experiment."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from itertools import permutations
import json
from pathlib import Path
import random
import stat

ROOT = Path(__file__).resolve().parents[1]
# Content, relative paths and executable bits. No checkout metadata required.
RC_SHA256 = "c54879369acee71eb192ab7a361bbc49f0b356865d0a76b45e7928ddcf05aba8"
RC_APP_SHA256 = "112553cc74857dad1f3a27e04f3b9abb1ba2aa12a1a296d841fc5dffd0c05d2f"
ARMS = ("no_triggers", "rc", "candidate")
SOURCES = ("alpha", "bravo", "charlie")
WIDTHS = dict(new20=20, empty=0, new200=200, repeat20=20)
SEED = 64731
STAMP = 1798804800
PAGE = 200
HOST = "fixture.invalid"
FIXED_TIME = datetime.fromtimestamp(STAMP, timezone.utc)
TRIGGERS = ("event_total_add", "event_total_edit", "event_total_remove")
TARGETS = dict(
    execute_p50_improvement=15, total_p95_regression=10, read_p50_regression=10
)
MAX_FILE = 256 * 1024**2


class InvalidRun(RuntimeError):
    """A non-sensitive failure code, never an application exception or path."""


def require(condition, code):
    if not condition:
        raise InvalidRun(code)


def encode(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")
    ).encode("ascii")


def digest(value):
    return hashlib.sha256(encode(value)).hexdigest()


def sha_file(path, maximum=MAX_FILE):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= maximum, "invalid_file")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def is_digest(value):
    return (
        type(value) is str
        and len(value) == 64
        and all(x in "0123456789abcdef" for x in value)
    )


def _tree(directory):
    for path in directory.iterdir():
        if path.name in (".git", ".ruff_cache", ".pytest_cache", "__pycache__"):
            continue
        require(not path.is_symlink(), "source_link")
        if path.is_dir():
            yield from _tree(path)
        else:
            yield path


def identity(root, *, baseline=False):
    """The baseline is a clean reference tree. Both arms bind all app sources."""
    require(root.is_dir() and root.resolve() == root, "invalid_root")
    for needed in (
        "pyproject.toml",
        "backend/app/telemetry/store.py",
        "backend/app/telemetry/source_totals.py",
    ):
        path = root / needed
        require(path.is_file() and path.resolve() == path, "source_layout")
    entries = {}
    for path in _tree(root if baseline else root / "backend" / "app"):
        entries[path.relative_to(root).as_posix()] = [
            int(bool(path.stat().st_mode & 0o111)),
            sha_file(path, 16 * 1024**2),
        ]
    if baseline:
        require(len(entries) == 641 and digest(entries) == RC_SHA256, "wrong_rc")
    app = {k: v for k, v in entries.items() if k.startswith("backend/app/")}
    return dict(
        app_sha256=digest(app),
        app_files=len(app),
        store_sha256=app["backend/app/telemetry/store.py"][1],
        totals_sha256=app["backend/app/telemetry/source_totals.py"][1],
        project_sha256=sha_file(root / "pyproject.toml"),
    )


def harness_identity():
    names = (
        "r2_writes.py",
        "r2_writes_plan.py",
        "r2_writes_report.py",
        "r2_writes_worker.py",
    )
    return {name: sha_file(ROOT / "scripts" / name) for name in names}


def design(mode):
    require(mode in ("formal", "smoke"), "unknown_mode")
    formal = mode == "formal"
    return dict(
        mode=mode,
        preload=50_000 if formal else 600,
        sources=list(SOURCES),
        trials=3 if formal else 1,
        seed=SEED,
        stamp=STAMP,
        arms=list(ARMS),
        pairs={
            case: (201 if case == "new20" else 21)
            if formal
            else (6 if case == "new20" else 3)
            for case in WIDTHS
        },
        widths=WIDTHS,
        targets=TARGETS,
        order="balanced_permutations_v1",
        stability="leave_one_trial_out",
    )


def orders(plan, trial, case):
    """Shuffle whole blocks. Balance the final three positions by cyclic rotation."""
    rng = random.Random(SEED + trial * 100 + list(WIDTHS).index(case))
    blocks, extra = divmod(plan["pairs"][case], 6)
    for _ in range(blocks):
        choices = list(permutations(ARMS))
        rng.shuffle(choices)
        yield from choices
    if extra:
        require(extra == 3, "unbalanced_design")
        names = tuple(rng.sample(ARMS, 3))
        choices = [names[i:] + names[:i] for i in range(3)]
        rng.shuffle(choices)
        yield from choices


def _record(i, preload):
    message = "Synthetic service health"
    if preload and i < len(SOURCES) * PAGE and i % PAGE in (0, 1):
        verb = "Failed password" if i % PAGE == 0 else "Accepted publickey"
        peer = 1 + 2 * (i // PAGE) + i % PAGE
        message = f"{verb} for fixture from 198.51.100.{peer} port 2200 ssh2"
    seconds = STAMP - (100_000 if preload else 10_000) + i
    return dict(
        event_id=f"{'p' if preload else 'w'}-{i:06d}",
        timestamp=datetime.fromtimestamp(seconds, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.000000Z"
        ),
        identifier="sshd",
        message=message,
    )


def batch(case, index):
    """One-based index. repeat20 sends existing event IDs under new batch IDs."""
    source = (index - 1) % len(SOURCES)
    preload = case in ("seed", "repeat20")
    width = PAGE if case == "seed" else WIDTHS[case]
    offset = source * PAGE if case == "repeat20" else (index - 1) * width
    return dict(
        source_id=SOURCES[source],
        hostname=HOST,
        batch_id=f"{'p' if case == 'seed' else 'w'}-{case}-{index:04d}",
        records=[_record(offset + j, preload) for j in range(width)],
    )


def expected_receipt(case, body):
    count = len(body["records"])
    repeated = count if case == "repeat20" else 0
    return dict(
        source_id=body["source_id"],
        batch_id=body["batch_id"],
        durable=True,
        replayed_batch=False,
        accepted=count - repeated,
        duplicates=repeated,
    )


def update_hash(hasher, *fields):
    hasher.update(encode(fields) + b"\n")


class Oracle:
    """Compute expected per-source counts and hashes directly from synthetic input."""

    def __init__(self):
        self.sources = {
            sid: dict(
                event_count=0,
                accepted_total=0,
                duplicate_total=0,
                ssh_failure_count=0,
                ssh_success_count=0,
            )
            for sid in SOURCES
        }
        self.events = {sid: hashlib.sha256() for sid in SOURCES}
        self.batches = {sid: hashlib.sha256() for sid in SOURCES}
        self.input = hashlib.sha256()
        self.batch_count = 0

    @classmethod
    def preload(cls, plan):
        expected = cls()
        for i in range(1, 1 + plan["preload"] // PAGE):
            expected.advance("seed", batch("seed", i))
        return expected

    def fork(self):
        copy = Oracle()
        copy.sources = {s: m.copy() for s, m in self.sources.items()}
        copy.events = {s: h.copy() for s, h in self.events.items()}
        copy.batches = {s: h.copy() for s, h in self.batches.items()}
        copy.input = self.input.copy()
        copy.batch_count = self.batch_count
        return copy

    def advance(self, case, body):
        sid = body["source_id"]
        counts = self.sources[sid]
        before = counts.copy()
        update_hash(self.input, body)
        self.batch_count += 1
        hashes = []
        for item in body["records"]:
            record_hash = "sha256:" + digest(dict(item, priority=None, unit=""))
            hashes.append(record_hash)
            if case == "repeat20":
                counts["duplicate_total"] += 1
                continue
            update_hash(self.events[sid], item["event_id"], record_hash)
            counts["event_count"] += 1
            counts["accepted_total"] += 1
            counts["ssh_failure_count"] += int(item["message"].startswith("Failed "))
            counts["ssh_success_count"] += int(item["message"].startswith("Accepted "))
        payload = dict(hostname=HOST, record_hashes=hashes, error=None)
        update_hash(
            self.batches[sid],
            body["batch_id"],
            len(hashes),
            "sha256:" + digest(payload),
        )
        return before, counts.copy()

    def snapshot(self):
        events = sum(count["event_count"] for count in self.sources.values())
        return dict(
            sources={s: m.copy() for s, m in self.sources.items()},
            events=events,
            receipts=events,
            batches=self.batch_count,
            event_sha256={s: h.hexdigest() for s, h in self.events.items()},
            batch_sha256={s: h.hexdigest() for s, h in self.batches.items()},
            input_sha256=self.input.hexdigest(),
        )
