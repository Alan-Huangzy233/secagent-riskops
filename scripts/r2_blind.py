"""Throw-away two-person drill. No listener, network, model or external action."""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

if not __package__:
    root_dir = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root_dir), str(root_dir / "backend")]

from app.evaluation import blind
from app.investigation.access import Rejected, encode
from app.team import audit
from app.team.base import Site, private_dir, transaction
from app.team.identity import Directory, Login, Member
from app.team.migration import keys, migrate
from app.telemetry.config import LiveConfig, SourceConfig, hash_operator_password
from app.telemetry.store import TelemetryStore

REVIEWERS = {"reader1": "person-a", "reader2": "person-b"}
START = 1792065600
VERDICTS = ("dismiss", "review", "escalate")
FILES = ("samples", "records", "report")


def _check(condition):
    if not condition:
        raise ValueError("blind_drill_check_failed")


def synthetic(count=30):
    """Small standalone practice set. The mixed replay supplies its own samples."""
    _check(type(count) is int and 1 <= count <= blind.MAX_SAMPLES)
    samples = []
    for number in range(count):
        source = f"ssh/node-{1 + number % 3}"
        events = []
        for i in range(3 + number % 5):
            kind = "failure"
            if i == 2 and number % 4 == 1:
                kind = "success"
            elif i == 0 and number % 5 == 2:
                kind = "missing"
            events.append(
                dict(
                    at=START - 86400 * (number + 1) + i * (number % 8 + 1),
                    source=source,
                    ref=f"event-{number}-{i}",
                    kind=kind,
                    account=f"sample-{(number + i % 2) % 9}",
                    peer=f"192.0.2.{number % 8 + 1}",
                    port=2200 + i,
                )
            )
        samples.append(
            dict(
                key=f"practice-{number}",
                evidence=events,
                rule=VERDICTS[number % 3],
                advice=VERDICTS[(number + 1) % 3] if number % 5 else None,
                truth="unknown",
            )
        )
    return samples


def workspace(root, sources, *, others=None, http_services=()):
    """Create empty synthetic telemetry and a private collaboration database."""
    root = Path(root).absolute()
    private_dir(root)
    _check(not any(root.iterdir()))
    sources = set(sources)
    source_ids = sorted(
        {key.removeprefix("ssh/") for key in sources if key.startswith("ssh/")}
    )
    _check(all(k.startswith(("ssh/", "network/", "http/")) for k in sources))
    _check(len(source_ids) <= 200 and bool(sources))
    # A pilot site needs one registered SSH node, even for a web-only drill.
    source_ids = source_ids or ["empty"]
    network = None
    network_ids = sorted(key[8:] for key in sources if key.startswith("network/"))
    if network_ids:
        from dataclasses import asdict, replace
        from app.telemetry.config import NetworkIngestConfig
        from app.telemetry.network_store import NetworkStore
        from scripts.r2_fixture import PROFILE

        path = root / "network.sqlite3"
        NetworkStore(path)
        os.chmod(path, 0o600)
        network = NetworkIngestConfig(
            database_path=str(path),
            sources=[
                dict(
                    id=name,
                    hostname=f"edge-{i}.example.invalid",
                    token_sha256=secrets.token_hex(32),
                    profiles=[asdict(replace(PROFILE, source_id=name))],
                )
                for i, name in enumerate(network_ids)
            ],
        )
    http = None
    web_ids = {key[5:] for key in sources if key.startswith("http/")}
    if http_services and not isinstance(http_services, dict):
        http_services = {"web": http_services}
    _check(web_ids <= set(http_services))
    if http_services:
        from app.telemetry.config import HttpIngestConfig, HttpSourceConfig
        from app.telemetry.http_store import HttpStore

        path = root / "http.sqlite3"
        HttpStore(path)
        os.chmod(path, 0o600)
        http = HttpIngestConfig(
            database_path=str(path),
            sources=[
                HttpSourceConfig(
                    id=name,
                    hostname=f"web-{i}.example.invalid",
                    token_sha256=secrets.token_hex(32),
                    services=allowed,
                )
                for i, (name, allowed) in enumerate(sorted(http_services.items()))
            ],
        )
    pilot_passphrase = secrets.token_urlsafe(24)
    config = LiveConfig(
        database_path=str(root / "telemetry.sqlite3"),
        notifications_enabled=False,
        operator_username="pilot",
        operator_password_pbkdf2=hash_operator_password(pilot_passphrase),
        http_ingest=http,
        network_ingest=network,
        sources=[
            SourceConfig(
                id=name,
                hostname=f"node-{i}.example.invalid",
                token_sha256=secrets.token_hex(32),
            )
            for i, name in enumerate(source_ids)
        ],
    )
    TelemetryStore(config.database_path)
    os.chmod(config.database_path, 0o600)
    tick = SimpleNamespace(value=START)
    site = Site(
        root / "team",
        "https://blind.example.invalid",
        secrets.token_bytes(32),
        clock=lambda: tick.value,
    )
    enrolled = keys(config)
    roles = {"manager": "admin", **{name: "analyst" for name in REVIEWERS}}
    for name, role in (others or {}).items():
        _check(name not in roles)
        roles[name] = role
    people = {
        name: Member(name, role, enrolled, secrets.token_urlsafe(24))
        for name, role in roles.items()
    }
    migrate(
        site,
        config,
        operator="pilot",
        passphrase=pilot_passphrase,
        members=people.values(),
    )
    return SimpleNamespace(
        site=site, directory=Directory(site, enrolled), people=people, tick=tick
    )


def client(team, name):
    """Simulated individual login. Credentials and session values never leave memory."""
    person = team.people[name]
    session, csrf = team.directory.login(Login(name=name, passphrase=person.passphrase))

    def post(action, **data):
        resource = "blind/" + action
        if blind.POST[resource][2]:
            data.setdefault("passphrase", person.passphrase)
        return blind.call(team.directory, session, csrf, resource, data)

    return post


def _initial(view, number, second):
    # Both scripts see only the evidence. Introduce controlled disagreement
    # independently of any hidden answer, recommendation or other reviewer.
    events = view["evidence"]
    kinds = Counter(e["kind"] for e in events)
    verdict = "dismiss"
    if kinds["failure"] >= 4:
        verdict = "escalate"
    elif kinds["missing"] or kinds["success"]:
        verdict = "review"
    if second and number % 4 == 0:
        verdict = VERDICTS[(VERDICTS.index(verdict) + 1) % 3]
    cited = events[-2:] if second else events[:2]
    return dict(verdict=verdict, evidence=[point["id"] for point in cited])


def _final(view, number, second):
    decision = view["initial"]
    verdict = decision["verdict"]
    if number % (5 if second else 3) == 0:
        verdict = view["advice"] or view["rule"]
    return dict(ticket=view["ticket"], verdict=verdict, evidence=decision["evidence"])


def _rejection(client, submission, reason, attempts, check):
    try:
        client("import", submission=submission)
    except Rejected as exc:
        _check(exc.code == reason)
        attempts.append([check, exc.code])
    else:
        raise ValueError("accepted_invalid_answer")


def _review(team, first, second, number, selector):
    denied = []
    packet = first("export", **selector)["packet"]
    initial_keys = {"sample_id", "version", "simulated", "phase", "evidence", "ticket"}
    _check(set(packet) == initial_keys | {"signature"} and packet["phase"] == "blind")
    public = {k: packet[k] for k in ("sample_id", "version", "evidence", "simulated")}
    team.tick.value += 8 + number % 13
    choice = _initial(packet, number, False)
    sealed = first("seal", packet=packet, **choice)["submission"]
    if number == 0:
        different = {
            **choice,
            "verdict": VERDICTS[(VERDICTS.index(choice["verdict"]) + 1) % 3],
        }
        alternate = first("seal", packet=packet, **different)["submission"]
        _rejection(
            first,
            {**sealed, "verdict": different["verdict"]},
            "invalid_packet",
            denied,
            "tampered",
        )
        _rejection(second, sealed, "invalid_packet", denied, "different_reviewer")
    team.tick.value += 1
    waiting = first("import", submission=sealed)
    _check(
        waiting["phase"] == "waiting"
        and "rule" not in waiting
        and "advice" not in waiting
    )
    if number == 0:
        _rejection(first, sealed, "duplicate", denied, "duplicate")
        _rejection(first, alternate, "conflict", denied, "conflict")

    initial = second("read", **selector)
    _check(set(initial) == initial_keys and initial["phase"] == "blind")
    team.tick.value += 9 + number % 9
    ready2 = second(
        "submit", ticket=initial["ticket"], **_initial(initial, number, True)
    )
    ready1 = first("read", **selector)
    for revealed in (ready1, ready2):
        _check(revealed["phase"] == "reveal" and "comparison" not in revealed)
    team.tick.value += 6
    late = first("submit", **_final(ready1, number, False))
    _check(late["phase"] == "waiting_final" and "comparison" not in late)
    _check(second("read", **selector) == ready2)
    team.tick.value += 4
    done2 = second("submit", **_final(ready2, number, True))
    done1 = first("read", **selector)
    _check(done1["phase"] == done2["phase"] == "complete")
    comparison = done1["comparison"]
    _check(
        done2["initial"] == comparison["peer_initial"]
        and done2["final"] == comparison["peer_final"]
        and done1["initial"] == done2["comparison"]["peer_initial"]
        and done1["final"] == done2["comparison"]["peer_final"]
    )
    record = dict(
        **selector,
        simulated=True,
        denied=denied,
        events=[],
        initial=[done1["initial"], done2["initial"]],
        rule=done1["rule"],
        advice=done1["advice"],
        final=[done1["final"], done2["final"]],
        changed=[comparison["changed"], comparison["peer_changed"]],
        initial_disagreement=comparison["initial_disagreement"],
        final_disagreement=comparison["final_disagreement"],
    )
    return public, record


def _trace(events, records):
    """Project already verified per-sample audit events, excluding identity and timestamps."""
    lookup = {(r["sample_id"], r["version"]): r for r in records}
    for seq, row in enumerate(events, 1):
        tag = row["event_type"]
        if not tag.startswith("blind.") or tag == "blind.loaded":
            continue
        data = row["payload"]
        record = lookup[data["reference"], data["version"]]
        record["events"].append(
            dict(
                seq=seq,
                digest=row["entry_hash"],
                actor=list(REVIEWERS).index(row["actor"]) + 1,
                action=tag.removeprefix("blind."),
                stage=data.get("kind"),
                reason=data.get("reason"),
            )
        )


def _validate_trace(number, record, previous, hashes):
    # The two invalid file proofs fail before writing a decision. Their return
    # codes belong to the caller trace, not to the committed audit sequence.
    attempts = (
        [
            ["tampered", "invalid_packet"],
            ["different_reviewer", "invalid_packet"],
            ["duplicate", "duplicate"],
            ["conflict", "conflict"],
        ]
        if number == 0
        else []
    )
    _check(record["denied"] == attempts)
    expected = [
        [1, "opened", None, None],
        [1, "exported", None, None],
        [1, "sealed", "initial", None],
    ]
    if number == 0:
        expected.append([1, "sealed", "initial", None])
    expected.append([1, "imported", "initial", None])
    if number == 0:
        expected.extend(
            [[1, "rejected", "initial", reason] for reason in ("duplicate", "conflict")]
        )
    expected.extend(
        [
            [2, "opened", None, None],
            [2, "submitted", "initial", None],
            [1, "opened", None, None],
            [1, "submitted", "final", None],
            [2, "submitted", "final", None],
        ]
    )
    _check(len(record["events"]) == len(expected))
    fields = ("actor", "action", "stage", "reason")
    for event, planned in zip(record["events"], expected, strict=True):
        _check(set(event) == {"seq", "digest", *fields})
        _check(encode([event[k] for k in fields]) == encode(planned))
        _check(type(event["seq"]) is int and event["seq"] > previous)
        previous = event["seq"]
        ref = event["digest"]
        _check(re.fullmatch("sha256:[0-9a-f]{64}", ref) and ref not in hashes)
        hashes.add(ref)
    return previous


def _report(records):
    events = Counter(x["action"] for r in records for x in r["events"])
    denied = Counter(label for r in records for label, _ in r["denied"])
    return dict(
        format=2,
        simulated=True,
        samples=len(records),
        simulated_reviewers=2,
        initial_decisions=2 * len(records),
        final_decisions=2 * len(records),
        changed=sum(sum(r["changed"]) for r in records),
        initial_disagreements=sum(r["initial_disagreement"] for r in records),
        final_disagreements=sum(r["final_disagreement"] for r in records),
        exported=events["exported"],
        imported=events["imported"],
        audit_events=dict(events),
        trace_sha256=sha256(
            encode(
                [
                    [r["sample_id"], r["version"], r["events"], r["denied"]]
                    for r in records
                ]
            )
        ).hexdigest(),
        denied=dict(denied),
        real_reviewers=0,
        real_agreement="未评估",
        real_time_saved="未评估",
        real_model_improvement="未评估",
        real_model_calls=0,
        simulated_model_calls=0,
        recorded_model_calls=0,
        supplied_advice=sum(r["advice"] is not None for r in records),
        external_actions=0,
    )


def simulate(samples=None, *, completed=None):
    """Run against synthetic samples. Enroll only their distinct sources and services."""
    samples = synthetic() if samples is None else samples
    _check(
        isinstance(samples, (list, tuple)) and 1 <= len(samples) <= blind.MAX_SAMPLES
    )
    data = [blind.Sample.model_validate(sample) for sample in samples]
    sources = {e.source for sample in data for e in sample.evidence}
    with TemporaryDirectory(prefix="blind-") as temp:
        registrations = {}
        for sample in data:
            for event in sample.evidence:
                if event.source.startswith("http/"):
                    _check(event.service)
                    registrations.setdefault(event.source[5:], set()).add(event.service)
        team = workspace(
            temp,
            sources,
            http_services={
                name: sorted(services) for name, services in registrations.items()
            },
        )
        batch = blind.install(team.site, data, reviewers=REVIEWERS)
        first, second = client(team, "reader1"), client(team, "reader2")
        _check(len(first("list")["items"]) == len(data) == len(second("list")["items"]))
        pairs = []
        # Simulated timings and changes must not encode source order. Assign
        # a rank only after randomizing the study-specific, opaque aliases.
        order = sorted(batch["items"], key=lambda selector: selector["sample_id"])
        for i, selector in enumerate(order):
            pairs.append(_review(team, first, second, i, selector))
        public = [sample for sample, _ in pairs]
        records = [record for _, record in pairs]
        stats = blind.verify(team.site)
        with transaction(team.site) as db:
            trail = audit.export(db, team.site)
        _trace(trail, records)
        report = _report(records)
        events = Counter(entry["event_type"] for entry in trail)
        _check(
            stats["versions"] == stats["completed"] == len(data)
            and stats["initial"] == report["initial_decisions"]
            and stats["final"] == report["final_decisions"]
            and events["blind.exported"] == report["exported"]
            and events["blind.imported"] == report["imported"]
            and events["blind.submitted"] == 3 * len(data)
            and events["blind.rejected"]
            == report["denied"]["conflict"] + report["denied"]["duplicate"]
            and report["exported"] == report["imported"] == len(data)
        )
    result = dict(samples=public, records=records, report=report)
    validate(result)
    if completed is not None:
        # For a separate post-study integrity check. Never put the queue
        # identities, the input order or the answer key in a reviewer packet.
        _check(report["final_decisions"] == 2 * len(data))
        completed(
            [
                dict(candidate=sample.key, **selector)
                for sample, selector in zip(data, batch["items"], strict=True)
            ]
        )
    return result


def validate(result):
    """Recompute counts and links from the sanitized artifacts alone."""
    _check(set(result) == set(FILES))
    samples, records = result["samples"], result["records"]
    _check(0 < len(samples) == len(records) <= blind.MAX_SAMPLES)
    seen = set()
    hashes = set()
    previous = 0
    _check([s["sample_id"] for s in samples] == sorted(s["sample_id"] for s in samples))
    for number, (sample, record) in enumerate(zip(samples, records, strict=True)):
        _check(set(sample) == {"sample_id", "version", "simulated", "evidence"})
        _check(
            set(record)
            == {
                "sample_id",
                "version",
                "simulated",
                "rule",
                "advice",
                "initial",
                "final",
                "changed",
                "initial_disagreement",
                "final_disagreement",
                "events",
                "denied",
            }
        )
        _check(sample["simulated"] is True and record["simulated"] is True)
        previous = _validate_trace(number, record, previous, hashes)
        selector = {"sample_id": sample["sample_id"], "version": sample["version"]}
        blind.Select.model_validate(selector)
        _check(all(record[k] == value for k, value in selector.items()))
        _check(sample["sample_id"] not in seen)
        seen.add(sample["sample_id"])
        points = [blind.Point.model_validate(item) for item in sample["evidence"]]
        refs = {point.id for point in points}
        _check(0 < len(refs) == len(points) <= blind.MAX_POINTS)
        times = [point.offset_s for point in points]
        _check(times[0] == 0 and times == sorted(times))
        _check(record["rule"] in VERDICTS and record["advice"] in (*VERDICTS, None))
        for stage in ("initial", "final"):
            pair = record[stage]
            _check(len(pair) == 2)
            for entry in pair:
                decision = blind.Decision.model_validate(entry)
                cited = decision.evidence
                _check(len(cited) == len(set(cited)) and set(cited) <= refs)
            differs = pair[0]["verdict"] != pair[1]["verdict"]
            _check(record[stage + "_disagreement"] is differs)
        for second in (False, True):
            first = record["initial"][int(second)]
            last = record["final"][int(second)]
            simulated = _initial(sample, number, second)
            later = _final(
                dict(
                    initial=first,
                    ticket=None,
                    rule=record["rule"],
                    advice=record["advice"],
                ),
                number,
                second,
            )
            _check(
                first["elapsed_s"] == (9 + number % 9 if second else 8 + number % 13)
                and last["elapsed_s"] == (10 if second else 6)
                and first["verdict"] == simulated["verdict"]
                and first["evidence"] == sorted(simulated["evidence"])
                and last["verdict"] == later["verdict"]
                and last["evidence"] == later["evidence"]
            )
        changed = [
            record["initial"][i]["verdict"] != record["final"][i]["verdict"]
            for i in range(2)
        ]
        _check(encode(record["changed"]) == encode(changed))
    _check(encode(result["report"]) == encode(_report(records)))
    return result["report"]


def _create(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(data)
        os.fsync(fd)


def write(result, directory):
    """Publish separate redacted sample, decision and count files in a new directory."""
    validate(result)
    root = Path(directory).absolute()
    root.mkdir(mode=0o700)
    private_dir(root)
    hashes = {}
    for key in FILES:
        filename = key + ".json"
        data = (
            json.dumps(
                result[key],
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
                indent=2,
            ).encode("utf-8")
            + b"\n"
        )
        _create(root / filename, data)
        hashes[filename] = sha256(data).hexdigest()
    _create(root / "hashes.json", encode(hashes) + b"\n")
    return verify(root)


def verify(directory):
    root = Path(directory).absolute()
    private_dir(root)

    def read(name):
        path = root / name
        _check(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size <= 16_777_216
        )
        return path.read_bytes()

    def unique(pairs):
        obj = dict(pairs)
        _check(len(obj) == len(pairs))
        return obj

    hashes = json.loads(read("hashes.json"), object_pairs_hook=unique)
    _check(set(hashes) == {key + ".json" for key in FILES})
    items = {}
    for key in FILES:
        name = key + ".json"
        data = read(name)
        _check(sha256(data).hexdigest() == hashes[name])
        items[key] = json.loads(data, object_pairs_hook=unique)
    return validate(items)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--output", type=Path, help="new directory for 30 practice samples"
    )
    mode.add_argument("--verify", type=Path, help="verify a previously generated drill")
    args = parser.parse_args()
    try:
        if args.output:
            _check(not os.path.lexists(args.output))
            report = write(simulate(), args.output)
        else:
            report = verify(args.verify)
    except (ValueError, KeyError, TypeError, OSError, RecursionError, Rejected):
        parser.error("review drill unavailable or invalid artifacts")
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
