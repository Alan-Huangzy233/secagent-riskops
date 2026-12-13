"""Verify a newly generated synthetic workspace in a detached process, offline."""

from __future__ import annotations

import argparse
from contextlib import closing
import base64
from copy import deepcopy
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    sys.path.insert(1, str(Path(__file__).resolve().parents[1] / "backend"))
    sys.path.insert(2, str(Path(__file__).resolve().parent))

from scripts.r2_custody_ledger import Refused, canonical, digest, require, verify
from scripts.r2_custody_transport import (
    MANIFEST,
    Trust,
    directory,
    publish,
    reconcile,
    seal,
    verify_copy,
)

ROOT = Path(__file__).resolve().parents[1]
CHILD = """
import sys
from pathlib import Path
base=Path(sys.argv[1])
sys.path[:0]=[str(base),str(base / 'backend')]
from scripts.r2_custody import _receiver
_receiver()
"""
FAULTS = {
    "wrong_key": "manifest",
    "old_head": "anchor",
    "wrong_head": "anchor",
    "truncation": "identity",
    "missing_file": "file_list",
    "mixed_generations": "generation",
    "partial_rows": "table_rows",
    "same_count_changed": "table_rows",
    "identical_replacement": "identity",
    "bad_catalog": "layout",
    "unexpected_sidecar": "file_list",
    "missing_table": "table_list",
    "manifest_substitution": "manifest",
}


def fixture(root):
    """Only generated data can enter the acquisition path."""
    from app.team import audit, generations, migration
    from app.team.base import IntegrityError, transaction
    from scripts import r2_case_recovery as sample
    from scripts.r2_custody_source import capture
    from scripts.r2_fixture import late_config

    data = sample.prepare(root)
    t = sample.reopen(root, data)
    sample.inspect(t, data, upgraded=False)
    sample.install(t)
    sample.extra_writes(t, data)
    sample.inspect(t, data, upgraded=True)
    with transaction(t.site) as db:
        older = audit.anchor(db, t.site)
    late = late_config(t.config, root / "late", source_id="west")
    preview = generations.preview(t.site, late, synthetic=True)
    response = generations.switch(t.site, late, preview["ticket"], synthetic=True)
    require(
        response["applied"] and response["ordinal"] == 2 and response["changed"] == 1,
        "fixture",
    )
    sample.inspect(t, data, upgraded=True)
    with transaction(t.site) as db:
        external = audit.anchor(db, t.site)
    try:
        with transaction(replace(t.site, key=secrets.token_bytes(32))):
            raise Refused("wrong_site_key_accepted")
    except IntegrityError:
        pass
    snap = capture(t.site, external)
    require(migration._inputs(t.config, t.jobs) == data["inputs"], "source")
    return snap, external, older


def _damage(folder, captured, anchor, old, kind):
    if kind in (
        "mixed_generations",
        "partial_rows",
        "same_count_changed",
        "bad_catalog",
        "missing_table",
    ):
        # Test even a valid transfer tag over a mismatched inventory.
        bad = deepcopy(captured)
        if kind == "mixed_generations":
            for values in (bad.proof, bad.contents):
                values["ssh-2"] = values["ssh-1"]
        elif kind in {"partial_rows", "same_count_changed"}:
            # Separate in-memory throwaway, never an existing/staged Site.
            # Simulate a transfer with a fresh byte digest but the wrong rows.
            with closing(sqlite3.connect(":memory:")) as db:
                db.deserialize(captured.contents["collaboration"])
                db.execute("PRAGMA trusted_schema=OFF")
                if kind == "partial_rows":
                    changed = db.execute(
                        "DELETE FROM team_reviews WHERE seq=(SELECT max(seq) FROM team_reviews)"
                    )
                else:
                    changed = db.execute(
                        "UPDATE team_reviews SET body=body||' ' WHERE seq=(SELECT max(seq) FROM team_reviews)"
                    )
                require(changed.rowcount == 1, "fixture_damage")
                db.commit()
                data = db.serialize()
            bad.contents["collaboration"] = data
            bad.proof["collaboration"]["sha256"] = digest(data)
        elif kind == "missing_table":
            del bad.proof["collaboration"]["inventory"]["team_plans"]
        elif kind == "bad_catalog":
            bad.proof["ssh-2"]["layout"] = "0" * 64
        return seal(folder, bad, anchor)
    pin = seal(folder, captured, anchor)
    if kind == "old_head":
        return replace(pin, anchor=old)
    if kind == "wrong_head":
        return replace(pin, anchor=dict(anchor, head=old["head"]))
    if kind == "wrong_key":
        return replace(pin, key=secrets.token_hex(32))
    if kind == "unexpected_sidecar":
        (folder / "collaboration-wal").touch(mode=0o600)
    else:
        path = folder / (MANIFEST if kind == "manifest_substitution" else "ssh-2")
        data = path.read_bytes()
        path.rename(folder / "discard")
        if kind != "missing_file":
            path.write_bytes(
                data[:-1] if kind in ("truncation", "manifest_substitution") else data
            )
            path.chmod(0o400)
        (folder / "discard").unlink()
    return pin


def _receiver():
    from scripts.r2_team_recovery import _offline

    sys.addaudithook(_offline)
    root = Path.cwd()
    directory(root)
    pins = json.load(sys.stdin)
    require(set(pins) == set(FAULTS) | {"good"}, "inputs")
    rejected = {}
    for name, reason in FAULTS.items():
        try:
            reconcile(root / name, Trust(**pins[name]))
        except Refused as exc:
            require(str(exc) == reason, "reason_" + name)
            rejected[name] = reason
        else:
            raise Refused("accepted_" + name)
    data, report = reconcile(root / "good", Trust(**pins["good"]))
    sys.stdout.buffer.write(
        canonical(
            dict(
                data=base64.b64encode(data).decode("ascii"),
                report=report,
                rejected=rejected,
            )
        )
    )


def dispatch(root, pins):
    done = subprocess.run(
        [
            sys.executable,
            "-IB",
            "-X",
            "pycache_prefix=" + str(root / "empty-cache"),
            "-c",
            CHILD,
            str(ROOT),
        ],
        cwd=root,
        env=dict(HOME=str(root), TMPDIR=str(root), LANG="C.UTF-8", TZ="UTC"),
        input=canonical({k: asdict(p) for k, p in pins.items()}),
        timeout=120,
        capture_output=True,
    )
    require(done.returncode == 0, "receiver")
    response = json.loads(done.stdout)
    require(response["rejected"] == FAULTS, "faults")
    return base64.b64decode(response["data"], validate=True), response["report"]


def exercise(out):
    directory(out.parent)
    require(out.is_absolute() and not os.path.lexists(out), "target")
    with TemporaryDirectory(prefix="r2-origin-") as origin:
        capture, anchor, older = fixture(Path(origin).resolve())
    # The original site, application keys and session material are no longer
    # needed. Only the temporary private parcel contains raw snapshot bytes.
    with TemporaryDirectory(prefix="r2-parcels-") as temp:
        root = Path(temp).resolve()
        pins = {
            kind: _damage(root / kind, capture, anchor, older, kind) for kind in FAULTS
        }
        pins["good"] = seal(root / "good", capture, anchor)
        data, observed = dispatch(root, pins)
        require(
            observed == capture.report == verify(data, capture.report["sha256"]),
            "crosscheck",
        )
        for phase in ("flushed", "ready"):

            def interrupt(step):
                if step == phase:
                    raise Refused("halt")

            try:
                publish(
                    root / "partial", data, observed["sha256"], checkpoint=interrupt
                )
            except Refused as exc:
                require(
                    str(exc) == "halt" and not (root / "partial").exists(), "partial"
                )
            else:
                raise Refused("interruption")
    accepted = publish(out, data, observed["sha256"])
    require(accepted == observed, "readback")
    return dict(
        copy=accepted,
        rejected={
            **FAULTS,
            "wrong_site_key": "site_integrity",
            "interrupt_before_publication": "no_copy",
            "interrupt_after_flush": "no_copy",
        },
        independent_process=True,
        site_directory_removed=True,
        external_calls=0,
        scope="temporary_same_host_synthetic",
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--verify", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args(argv)
    if bool(args.verify) != bool(args.sha256):
        parser.error("--verify requires an independent --sha256")
    try:
        result = (
            verify_copy(args.verify, args.sha256)
            if args.verify
            else exercise(args.output)
        )
    except Exception:
        print(json.dumps(dict(verified=False, error="reconciliation_refused")))
        return 2
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    os.umask(0o077)

    def deny_network(event, args):
        if event in {
            "socket.connect",
            "socket.getaddrinfo",
            "socket.bind",
            "socket.sendto",
            "os.system",
        }:
            raise PermissionError("offline_only")

    sys.addaudithook(deny_network)
    raise SystemExit(main())
