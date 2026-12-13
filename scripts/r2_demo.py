"""One-command synthetic handoff through the actual HTTPS ASGI routes.

No listener. No selected path, environment-derived secret, live provider or action.
Use --walk for a guided terminal walkthrough, --json for a compact test receipt.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

import httpx
from fastapi.testclient import TestClient

from app.investigation import model
from app.investigation.access import Viewer
from app.team import audit, generations, migration
from app.team.base import transaction
from app.telemetry.ai_triage import Service, Settings
from app.telemetry.ai_weekly import WeeklyPolicy
from app.telemetry.store import TelemetryStore
from scripts.r2_fixture import late_config, shift_team

ROOT = Path(__file__).resolve().parents[1]


def _check(ok):
    if not ok:
        raise RuntimeError("demo_verification_failed")


class Analyst:
    """Independent session, anti-forgery token and proof. Only ephemeral fixture identities."""

    def __init__(self, t, name):
        self.client = TestClient(t.app, base_url=t.site.origin)
        self.proof = t.people[name].passphrase
        self.client.headers.update(
            {
                "Origin": t.site.origin,
                "X-RiskOps-CSRF": "login",
                "Sec-Fetch-Site": "same-origin",
            }
        )
        result = self.post("login", dict(name=name, passphrase=self.proof))
        self.client.headers["X-RiskOps-CSRF"] = result["csrf"]

    def post(self, path, body, *, confirm=False, expected=200):
        if confirm:
            body = dict(body, passphrase=self.proof)
        if not path.startswith("/"):
            path = "/api/team/" + path
        reply = self.client.post(path, json=body, follow_redirects=False)
        _check(reply.status_code == expected)
        return reply.json()

    def queue(self, tab):
        return self.post("shifts/list", dict(tab=tab))

    def read(self, iid):
        return self.post("shifts/read", dict(incident_id=iid))

    def act(self, iid, operation, reason, **fields):
        body = dict(
            incident_id=iid,
            version=self.read(iid)["version"],
            request_id=secrets.token_hex(16),
            action=operation,
            reason=reason,
            **fields,
        )
        first = self.post("shifts/action", body, confirm=True)
        if operation == "claim":
            second = self.post("shifts/action", body, confirm=True)
            _check({**first, "replay": True} == second)
        return first


def free_preview(root, source, iid, at, *, known=True):
    """Insufficient synthetic budget. There is no route from this exercise to a model."""
    path = root / "preview.sqlite3"
    migration._duplicate(Path(source.database_path), path, "ssh")
    policy = WeeklyPolicy(
        scope="synthetic",
        unit="micro_usd",
        source="offline-fixture",
        account="synthetic",
        version=1,
        limit=1,
        timezone="UTC",
        reset_weekday=1,
        reset_time="00:00",
    )
    settings = Settings(
        database_path=root / "preview-jobs.sqlite3",
        mode="api",
        weekly=policy if known else None,
        profile_path=ROOT / "examples/model-triage/openai-luna-low.json",
        keys_file=root / "unused-in-memory-only.json",
        allow_external=True,
        approved_summary_version=1,
        daily_budget_usd=1,
        total_budget_usd=5,
    )
    calls = []

    def reject(*args, **kwargs):
        calls.append(True)
        raise RuntimeError("offline_only")

    service = Service(
        TelemetryStore(path),
        settings,
        provider=reject,
        transport=httpx.MockTransport(reject),
        clock=lambda: at,
    )
    before = service.jobs.path.read_bytes()
    projection = service.preview(iid)
    status = model.status(service, Viewer("demo", "", None, True, True))
    reason = "weekly_exhausted" if known else "weekly_unknown"
    _check(
        reason in status["blockers"] and reason in projection["execution"]["blockers"]
    )
    _check(
        status["free_preview"] and not status["paid_available"] and projection["case"]
    )
    try:
        service.enqueue(iid, projection["preview_key"], "demo")
    except ValueError as exc:
        _check(str(exc) == reason)
    else:
        raise RuntimeError("unexpected_queued_job")
    _check(not calls and service.jobs.path.read_bytes() == before)
    with service.jobs.connection() as db:
        counts = {
            table: db.execute("SELECT count(*) FROM " + table).fetchone()[0]
            for table in ("ai_jobs", "ai_calls")
        }
    _check(not any(counts.values()))
    week = status["budget"]["weekly"]
    return dict(
        simulation=True,
        reason=reason,
        weekly_left_micro=week.get("left"),
        worst_case_micro=service.profile.reservation() if known else None,
        free_preview=True,
        queued=counts["ai_jobs"],
        reservations=counts["ai_calls"],
        sends=len(calls),
    )


def _brief_before(t, a, b, iid):
    period = dict(start=t.tick.value - 3600, end=t.tick.value + 1)
    data = b.post("brief/cases", period, confirm=True)
    (wait,) = [entry for entry in data["items"] if "handoff" in entry["flags"]]
    _check(wait["next"] == wait["receiver"] == "self" and wait["owner"] != "self")
    key = dict(reference=wait["link"].split("#")[1])
    _check(b.post("brief/case", key)["incident_id"] == iid)
    _check(
        b.post("brief/cases", dict(period, previous=data["seal"]), confirm=True) == data
    )
    _check(a.post("brief/case", key, expected=404) == dict(code="not_found"))
    return key


def _brief_after(t, b, bookmark):
    period = dict(start=t.tick.value - 3600, end=t.tick.value + 1)
    _check(b.post("brief/case", bookmark, expected=409) == dict(code="version_changed"))
    summary = b.post("brief/cases", period, confirm=True)
    _check(summary["counts"]["recheck"] == summary["counts"]["evidence"] == 1)
    _check(all("reserved_micro" not in item for item in summary["items"]))
    manager = Analyst(t, "manager")
    try:
        archive = manager.post("brief/fees", period, confirm=True)
        (claim,) = archive["items"]
        status = manager.post("brief/fee", dict(reference=claim["link"].split("#")[1]))
        _check(
            status["paid"] is False
            and status["archive"] == "read_only"
            and status["item"] == claim
            and claim["outstanding_micro"] == "20"
            and claim["charged_micro"] is None
            and "counts" not in archive
        )
    finally:
        manager.client.close()


def run(display=lambda _label, _message: None, *, briefs=False):
    steps = []

    def step(label, message, **facts):
        steps.append(dict(step=label, **facts))
        display(label, message)

    with TemporaryDirectory(prefix="r2-demo-") as directory:
        root = Path(directory).resolve()
        t = shift_team(root)
        if briefs is True:
            from app.team.api import create_team_app

            t.app = create_team_app(
                t.site, enabled=True, http_timeline=True, shifts=True, briefs=True
            )
        original = migration._inputs(t.config, t.sample.source.jobs)
        later = late_config(t.config, root / "second")
        upcoming = migration._inputs(later, None)
        a, b, reviewer = (Analyst(t, name) for name in ("alice", "bob", "checker"))
        iid = t.east
        details = a.post("/api/soc/case", dict(incident_id=iid))
        (match,) = details["joint"]["items"]
        rank = t.sample.order.index(match["case_id"]) + 1
        _check(rank == 7 and details["joint"]["status"] == "ok")
        step(
            "find",
            "第 7 位联合案件已核实，前 6 条同地址候选没有独立的 SSH 引用。",
            rank=rank,
            matches=len(details["joint"]["items"]),
        )
        claim = a.act(iid, "claim", "核对来源后认领")
        _check(claim["version"] == 2 and a.read(iid)["owner"] == "alice")
        opts = a.post("shifts/references", dict(incident_id=iid))["items"]
        for kind in ("http", "network", "joint"):
            ref = next(item for item in opts if item["kind"] == kind)
            a.act(
                iid,
                "attach",
                "已核对登记资产、实际观察和时间窗",
                reference=ref["reference"],
            )
        _check(len(a.read(iid)["links"]) == 3)
        step(
            "claim",
            "Alice 认领并核对原回执，已引用 HTTP 案件、网络观察和联合修订。",
            references=3,
            claim_replays=1,
        )
        a.act(iid, "offer", "请接班核对时间差", target="bob")
        _check(
            b.queue("incoming")["counts"]["incoming"] == 1
            and b.read(iid)["owner"] == "alice"
        )
        if briefs is True:
            bookmark = _brief_before(t, a, b, iid)
            step(
                "pending_brief",
                "接班摘要复验一致。Bob 可核对目标版本，其他账号不能借用链接。",
                identical=True,
                other_user_refused=True,
            )
        b.act(iid, "decline", "需说明采集与首次接收时间差")
        a.act(iid, "offer", "已核对首次接收批次", target="bob")
        b.act(iid, "accept", "接班资料已核实")
        _check(b.read(iid)["owner"] == "bob")
        step(
            "handoff",
            "Bob 退回一次。Alice 补充说明后，Bob 接班成为唯一负责人。",
            returns=1,
            owner="bob",
        )
        for owner, subject in ((b, iid), (a, t.west)):
            if subject != iid:
                a.act(subject, "claim", "核对无关案件")
            owner.act(subject, "submit", "依据齐备，请独立复核")
            reviewer.act(subject, "archive", "逐项复核完成")
        _check(b.queue("archived")["counts"]["archived"] == 2)
        step(
            "archive", "第三位成员独立复核并归档 2 件，保留西侧案件做对照。", archived=2
        )
        old = b.read(iid)
        west = b.read(t.west)
        t.tick.value += 60
        preview = generations.preview(t.site, later, synthetic=True)
        _check(
            not preview["applied"]
            and preview["reopened"] == preview["changed"] == 1
            and b.read(iid) == old
        )
        step(
            "preview",
            "预览发现东侧 SSH 证据将增加 1 条，当前归档尚未改变。",
            changed=preview["changed"],
        )
        result = generations.switch(t.site, later, preview["ticket"], synthetic=True)
        replay = generations.switch(t.site, later, preview["ticket"], synthetic=True)
        changed = b.read(iid)
        _check(
            result["applied"]
            and changed["observations"] == 5
            and changed["owner"] == "bob"
            and changed["recheck"]
            and b.read(t.west) == west
            and not replay["applied"]
            and b.queue("recheck")["counts"]["recheck"] == 1
            and replay["changed"] == replay["added"] == 0
        )
        step(
            "switch",
            "切换后 4 条变 5 条，仅东侧 1 件待重审。重复导入零新增。",
            before=old["observations"],
            after=changed["observations"],
            reopened=result["reopened"],
            replay_changes=replay["changed"],
        )
        if briefs is True:
            _brief_after(t, b, bookmark)
            step(
                "updated_brief",
                "旧版本链接已失效。案件摘要列出 1 件重审，预算管理员单独核到 20 微美元未结。",
                stale_link_refused=True,
                reopened=1,
                archive_pending_micro="20",
            )
        money = free_preview(root, later, iid, t.tick.value)
        _check(money["weekly_left_micro"] == 1 and money["worst_case_micro"] > 1)
        step(
            "weekly",
            "模拟周余量 1 微美元，低于单次最坏成本。免费预览可用，新增预留、发送均为零。",
            **money,
        )
        with transaction(t.site) as db:
            events = audit.export(db, t.site)
            ledger = migration.accounting(db)
            sims = db.execute("SELECT count(*) FROM team_simulation").fetchone()[0]
        _check(
            sims == 0
            and ledger["reserved_micro"] == 20
            and ledger["charged_micro"] == 12
        )
        _check(
            migration._inputs(t.config, t.sample.source.jobs) == original
            and migration._inputs(later, None) == upcoming
        )
        _check(sum(e["event_type"] == "evidence.switched" for e in events) == 1)
        return dict(
            status="passed",
            synthetic=True,
            steps=steps,
            source_digests_unchanged=True,
            audit_events=len(events),
            archive_reserved_micro=ledger["reserved_micro"],
            simulated_actions=sims,
            real_model_calls=0,
            external_actions=0,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="只输出脱敏结果")
    mode.add_argument("--walk", action="store_true", help="逐步查看，每一步按回车继续")
    parser.add_argument(
        "--briefs", action="store_true", help="加入两次本地交班摘要和分权限复验"
    )
    args = parser.parse_args()

    def offline(event, values):
        if event in (
            "socket.connect",
            "socket.bind",
            "socket.getaddrinfo",
            "socket.sendto",
        ):
            raise PermissionError("offline_demo")

    sys.addaudithook(offline)

    def show(label, message):
        if not args.json:
            print("✓ " + message, flush=True)
            if args.walk and label != "weekly":
                input("按回车继续演练 ")

    if not args.json:
        print("RiskOps　合成值班演练 · 仅本机进程内操作", flush=True)
    result = run(show, briefs=args.briefs)
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print("验收通过。两代源库摘要保持一致，无外部处置。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
