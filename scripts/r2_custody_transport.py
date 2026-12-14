"""Authenticate an external test pin before deserializing any staged database."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
from tempfile import TemporaryDirectory

from scripts.r2_custody_ledger import (
    assemble,
    canonical,
    digest,
    extract,
    inspect_db,
    project,
    require,
    snapshot,
    verify,
)

FILES = ("collaboration", "ssh-1", "ssh-2")
MANIFEST = "manifest.json"
LIMIT = 32 * 1024**2
PUBLIC = "reconciliation.sqlite3"


@dataclass(frozen=True, repr=False)
class Capture:
    contents: dict
    proof: dict
    report: dict
    projection: str


@dataclass(frozen=True, repr=False)
class Trust:
    # Only delivered by the parent. No application key is copied.
    key: str
    anchor: dict
    parcel: list
    manifest: list
    receipt: str
    projection: str
    expected: str


def directory(path):
    info = path.lstat()
    require(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not (info.st_mode & 0o077),
        "directory",
    )
    return [info.st_dev, info.st_ino]


def _stamp(info, writable):
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == (0o600 if writable else 0o400)
        and 0 < info.st_size <= LIMIT,
        "file",
    )
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def read_private(path, *, writable=False):
    directory(path.parent)
    stamp = _stamp(path.lstat(), writable)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        require(stamp == _stamp(os.fstat(descriptor), writable), "identity")
        data = stream.read(stamp[2] + 1)
        require(
            len(data) == stamp[2]
            and stamp
            == _stamp(os.fstat(descriptor), writable)
            == _stamp(path.lstat(), writable),
            "identity",
        )
    return data, stamp


def _store(path, data):
    require(0 < len(data) <= LIMIT, "size")
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "wb") as stream:
        require(stream.write(data) == len(data), "short_write")
        stream.flush()
        os.fchmod(descriptor, 0o400)
        os.fsync(descriptor)
    actual, stamp = read_private(path)
    require(data == actual, "write_mismatch")
    return stamp


def _sync(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _tag(key, message):
    return hmac.digest(
        bytes.fromhex(key), b"secagent-reconciliation-v1\x00" + message, "sha256"
    ).hex()


def seal(folder: Path, captured: Capture, anchor):
    """Create private test transport media; return a separate, ephemeral pin."""
    directory(folder.parent)
    folder.mkdir(mode=0o700)
    parcels = directory(folder)
    require(
        anchor
        == {
            "format": 1,
            "count": captured.report["audit"],
            "head": captured.report["head"],
        },
        "pin",
    )
    key = secrets.token_hex(32)
    files = {}
    for name in FILES:
        identity = _store(folder / name, captured.contents[name])
        files[name] = dict(captured.proof[name], destination=identity)
    message = canonical({"version": 1, "files": files})
    identity = _store(folder / MANIFEST, message)
    _sync(folder)
    return Trust(
        key,
        anchor,
        parcels,
        identity,
        _tag(key, message),
        captured.projection,
        captured.report["sha256"],
    )


def _read(folder, pin):
    require(directory(folder) == pin.parcel, "medium")
    require({p.name for p in folder.iterdir()} == {*FILES, MANIFEST}, "file_list")
    message, identity = read_private(folder / MANIFEST)
    require(
        identity == pin.manifest
        and hmac.compare_digest(_tag(pin.key, message), pin.receipt),
        "manifest",
    )
    body = json.loads(message)
    require(
        canonical(body) == message
        and body.keys() == {"version", "files"}
        and body["version"] == 1
        and set(body["files"]) == set(FILES),
        "format",
    )
    contents = {}
    for name in FILES:
        record = body["files"][name]
        data, stamp = read_private(folder / name)
        require(
            record.keys() == {"layout", "inventory", "source", "sha256", "destination"}
            and stamp == record["destination"]
            and stamp[:2] != record["source"][:2]
            and digest(data) == record["sha256"],
            "identity",
        )
        contents[name] = data
    require(
        directory(folder) == pin.parcel
        and {p.name for p in folder.iterdir()} == {*FILES, MANIFEST},
        "medium",
    )
    return body["files"], contents


def _compare(db, record):
    proof = inspect_db(db)
    require(proof["layout"] == record["layout"], "layout")
    require(record["inventory"].keys() == proof["inventory"].keys(), "table_list")
    for name, expected in record["inventory"].items():
        require(expected == proof["inventory"][name], "table_rows")


def _generations(db, files):
    row = db.execute("SELECT body FROM team_meta WHERE id=1").fetchone()
    meta = json.loads(row[0])
    require(
        meta["file"] == files["collaboration"]["source"][:2]
        and meta["mode"] == "offline"
        and meta["status"] == "ready"
        and meta["shifts"]["ordinal"] == 2,
        "origin",
    )
    lineage = []
    parent = None
    for position, gen in enumerate(
        db.execute("SELECT * FROM team_generations ORDER BY ordinal"), 1
    ):
        data = json.loads(gen["body"])
        name = f"ssh-{position}"
        require(
            name in files
            and data["ordinal"] == gen["ordinal"] == position
            and data["site"] == meta["id"]
            and data["parent"] == parent
            and data["id"] == gen["id"]
            and set(data["files"]) == {"ssh"},
            "chain",
        )
        expected = data["files"]["ssh"]
        require(
            [*expected["file"], expected["size"], expected["mtime"], expected["ctime"]]
            == files[name]["source"]
            and expected["hash"] == files[name]["sha256"],
            "generation",
        )
        lineage.append([position, data["id"], parent, name])
        parent = data["id"]
    require(len(lineage) == 2 and meta["shifts"]["active"] == parent, "chain")
    return lineage


def reconcile(folder, pin):
    files, contents = _read(folder, pin)
    for name in FILES[1:]:
        with closing(snapshot(contents[name])) as db:
            _compare(db, files[name])
    with closing(snapshot(contents["collaboration"])) as db:
        _compare(db, files["collaboration"])
        observed = [r[0] for r in db.execute("SELECT seq FROM team_audit ORDER BY seq")]
        require(
            observed
            and observed == list(range(1, len(observed) + 1))
            and len(observed) == pin.anchor["count"]
            and json.loads(
                db.execute(
                    "SELECT body FROM team_audit WHERE seq=?", (len(observed),)
                ).fetchone()[0]
            )["entry_hash"]
            == pin.anchor["head"],
            "anchor",
        )
        business = extract(db, pin.anchor)
        lineage = _generations(db, files)
    result = project(files, business, lineage)
    require(digest(canonical(result)) == pin.projection, "projection")
    raw = assemble(result)
    report = verify(raw, pin.expected)
    return raw, report


def verify_copy(path, expected):
    require(
        path.name == PUBLIC
        and directory(path.parent)
        and {p.name for p in path.parent.iterdir()} == {PUBLIC},
        "target",
    )
    raw, _ = read_private(path)
    return verify(raw, expected)


def publish(out, data, expected, *, checkpoint=lambda _: None):
    """Publish the fully verified, inert file once. Never replace an output."""
    verify(data, expected)
    parent = directory(out.parent)
    require(out.name not in {"", ".", ".."} and not os.path.lexists(out), "target")
    # Only delete a private temporary directory we created. A concurrent
    # creator of the final directory or file must never lose its work.
    with TemporaryDirectory(prefix=".reconcile-", dir=out.parent) as private:
        tmp = Path(private) / PUBLIC
        stamp = _store(tmp, data)
        checkpoint("flushed")
        initial, observed = read_private(tmp)
        require(stamp == observed and parent == directory(out.parent), "directory")
        verify(initial, expected)
        out.mkdir(mode=0o700)
        dest = directory(out)
        try:
            checkpoint("ready")
            require(
                directory(out) == dest
                and parent == directory(out.parent)
                and not list(out.iterdir())
                and _stamp(tmp.lstat(), False) == stamp,
                "changed",
            )
            os.link(tmp, out / PUBLIC, follow_symlinks=False)
            tmp.unlink()
            _sync(out)
            _sync(out.parent)
            return verify_copy(out / PUBLIC, expected)
        finally:
            if directory(out) == dest and not list(out.iterdir()):
                out.rmdir()
