"""Frozen observations and independently scored labels, for local replay only.

Only context and observations enter detectors. Cases are distinct workloads,
never windows cut from a shared incident. The two splits use disjoint sensor
names, address blocks, calendars, users and scenario builders.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random

DIRECTORY = Path(__file__).resolve().parents[3] / "examples" / "defensive-quality"


def protocol():
    return json.loads((DIRECTORY / "protocol-v1.json").read_text())


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _time(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def _observe(family, day, positive, ctx, rng, at, subnet, user_prefix):
    rows = []
    node, second = ctx["sources"]
    user = user_prefix + str(day)
    peer = subnet + "11"

    def add(source, raw, service=None):
        rows.append({"source_id": source, "service": service,
                     "event_id": digest([node, len(rows)])[:20], "raw": raw})

    def ssh(t, address=peer, who=user, *, source=node, success=False):
        prefix = "Accepted publickey" if success else "Failed password"
        add(source, dict(timestamp=_time(at + t),
                         message=f"{prefix} for {who} from {address} port 42111 ssh2"))

    def http(i, status, path, step=10, service="portal"):
        add(node, dict(timestamp=_time(at + step*i), client_ip=peer, method="GET",
                       status=status, path=path), service)

    def network(i, address, port, *, boot="a", drift=0):
        message = (f"[UFW BLOCK] IN=eth0 OUT= SRC={address} DST=192.0.2.200 "
                   f"LEN=60 PROTO=TCP SPT=43100 DPT={port} WINDOW=1024 SYN")
        add(node, {"_BOOT_ID": boot * 32, "_TRANSPORT": "kernel", "__CURSOR": f"row-{i}",
                   "__REALTIME_TIMESTAMP": str((at + i + drift) * 1_000_000),
                   "__MONOTONIC_TIMESTAMP": str((900 + i) * 1_000_000), "MESSAGE": message})

    def linux(group, *, actor, approved, outcome="success"):
        raw = dict(version=1, event_ts=at, actor=actor, actor_uid=1010+day, target=user,
                   action="group_member_added", group=group, result=outcome, change_id=f"change-{day}")
        add(node, raw)
        if approved:
            ctx["approved_changes"].append(dict(source_id=node, actor=actor, actor_uid=1010+day,
                target=user, action=raw["action"], group=group, change_id=raw["change_id"],
                valid_from=at-60, valid_until=at+60))

    if family == "credential_transition":
        for i in range(5 if positive else 2):
            ssh(2*i)
        ssh(40, success=True)
    elif family == "many_user_errors":
        for i in range(8):
            ssh(i*90, who=user+str(i % 4) if positive else user)
    elif family == "browser_navigation":
        for i in range(22):
            http(i, 404 if positive else 200, f"/help/page-{i}", service="docs")
    elif family == "repeated_denials":
        for i in range(14):
            http(i, 401 if positive or i < 2 else 200, "/access/check", step=15)
    elif family == "single_edge_sweep":
        for i in range(12):
            network(i, peer, 8000+i if positive else 443)
    elif family == "sudo_membership":
        linux("sudo", actor="local-admin", approved=not positive)
    elif family == "normal_operator":
        ssh(0)
        ssh(12, success=True)
    elif family == "non_privileged_group":
        linux("report-readers", actor="local-admin", approved=False)
    elif family == "mapped_realm":
        if positive and day % 7 == 0:
            ctx["realm_sources"] = [node]
        for i in range(20):
            address = subnet + str(50+i)
            name = user_prefix + str(i % (7 if positive else 20))
            ssh(i*480 + rng.randrange(10), address, name, source=node if i%2 else second)
        rng.shuffle(rows)
    elif family == "shift_boundary":
        for i in range(7 if positive and day % 7 == 0 else 13):
            ssh(18*3600 + i*(1800+rng.randrange(80)), who=user if positive else ctx["service_accounts"][0])
        rows.insert(1, rows.pop())
    elif family == "reordered_session":
        for i in range(4 if positive else 2):
            ssh(i*35, who=user)
        ssh(220, success=True)
        rows.reverse()
        rows.append(rows[-1])
    elif family == "portal_limits":
        for i in range(16):
            code = (401, 429, 403)[i % 3] if i < 15 else 200
            http(i, code, "/identity/session", 18,
                 "member" if positive or i < 6 else "catalog" if i < 11 else "help")
        rng.shuffle(rows)
    elif family == "inventory_paths":
        for i in range(24):
            http(i, 403 if positive or i < 5 else 200, f"/assets/slot-{i%13}", 9)
    elif family == "edge_convergence":
        for i in range(18):
            network(i, subnet + str(90+i), 443 if positive else 4100+i)
        if day % 5 == 0:
            rows.extend(rows[:2])
    elif family == "second_boot":
        for i in range(12):
            network(i, peer, 5000+i, boot="b" if positive or i < 6 else "c")
        rows.reverse()
    elif family == "delegated_membership":
        linux("wheel", actor="svc-provision", approved=True)
        if positive:
            ctx["approved_changes"][0]["target"] += "-old"
            if day % 7 == 0:
                rows[0]["raw"].pop("actor_uid")
    elif family == "service_account_retry":
        for i in range(20):
            ssh(i*1200, who=ctx["service_accounts"][0])
    elif family == "shared_egress":
        for i in range(7):
            ssh(20*i, who=user_prefix + str(i if day % 4 == 0 else i % 2))
        if day % 4 == 0:
            ssh(150, success=True)
    elif family == "missing_fields":
        linux("wheel", actor="operator", approved=False)
        rows[0]["raw"].pop("result" if day%2 else "target")
    elif family == "duplicate_delivery":
        for i in range(3):
            network(i, subnet + str(20+i), 443)
        rows *= 10
    elif family == "clock_discontinuity":
        for i in range(16):
            network(i, subnet + str(120+i), 443, drift=900 if i > 6 else 0)
    elif family == "short_peak":
        for i in range(35):
            http(i, 429, "/identity/session", 1)
    else:
        raise ValueError("unknown authored scenario")
    return rows


def generate(split):
    plan = protocol()
    if split not in plan["families"]:
        raise ValueError("unknown split")
    rng = random.Random(plan["seeds"][split])
    dev = split == "development"
    prefix, subnet, epoch = ("lab", "198.51.100.", 1767225600) if dev else ("east", "203.0.113.", 1775001600)
    families = plan["families"][split]
    controls = plan["controls_only"][split]
    cases, labels = [], []
    for day in range(plan["days"][split]):
        for family, channel in {**families, **controls}.items():
            for positive in ((False, True) if family in families else (False,)):
                identity = f"{rng.getrandbits(96):024x}"
                source = prefix + "-" + identity[:10]
                ctx = {"sources": [source, source+"-b"], "realm_sources": [source, source+"-b"],
                       "service_accounts": [prefix+"-robot"], "approved_changes": []}
                at = epoch + day*86400 + rng.randrange(1, 900)
                rows = _observe(family, day, positive, ctx, rng, at, subnet, prefix+"user")
                cases.append(dict(id=identity, channel=channel, context=ctx, observations=rows))
                labels.append(dict(id=identity, family=family, day=day, positive=positive,
                                   reference_decision="escalate" if positive else "dismiss",
                                   previous_decision="dismiss" if positive and day%6 == 1 else "none"))
    return cases, labels


def manifest():
    plan = protocol()
    result = {"version": plan["version"], "protocol_sha256": digest(plan), "splits": {}}
    for split in plan["days"]:
        cases, labels = generate(split)
        result["splits"][split] = dict(cases=len(cases), rows=sum(len(c["observations"]) for c in cases),
            positives=sum(item["positive"] for item in labels), labels_sha256=digest(labels), inputs_sha256=digest(cases))
    return result


def load(split):
    frozen = json.loads((DIRECTORY / "manifest-v1.json").read_text())
    cases, labels = generate(split)
    checks = frozen["splits"][split]
    if (digest(protocol()) != frozen["protocol_sha256"] or digest(cases) != checks["inputs_sha256"]
            or digest(labels) != checks["labels_sha256"]):
        raise ValueError("evaluation contract drift")
    return cases, {item["id"]: item for item in labels}
