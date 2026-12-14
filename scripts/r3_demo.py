"""无监听端口的本地合成演练，覆盖写入重投、排班、交接和独立复核。"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

if not __package__:
    root_dir = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root_dir), str(root_dir / "backend")]

from app.team import audit, migration, shift_state
from app.team.base import transaction
from scripts.r2_demo import Analyst, run as previous
from scripts.r2_mixed import offline
from scripts.r3_fixture import desk


def require(ok):
    if not ok:
        raise ValueError("demo_evidence_changed")


def state(t):
    with transaction(t.site) as db:
        return (
            {r["id"]: r["version"] for r in shift_state.rows(db, t.site)},
            len(audit.export(db, t.site)),
            db.execute("SELECT count(*) FROM team_shift_receipts").fetchone()[0],
        )


def plan(person, day, slots):
    args = dict(day_utc=day, remaining_today=slots)
    first = person.post("shifts/plan", args)
    current = first
    jobs = []
    while True:
        require(
            current["as_of"] == first["as_of"]
            and current["projection"]["offset"] == len(jobs)
        )
        jobs.extend(current["items"])
        if not current["next"]:
            break
        current = person.post("shifts/plan", dict(args, cursor=current["next"]))
    visible = first["projection"]["visible"]
    require(len(jobs) == len({r["incident_id"] for r in jobs}) == visible)
    return first, jobs


def run(display=lambda *args: None, *, include_previous=False):
    with TemporaryDirectory(prefix="review-demo-") as scratch:
        t = desk(Path(scratch) / "team")
        require(t.totals == {"accepted": 112, "commits": 6, "replayed": 40})
        display(
            "write", "两来源的 112 条合成记录分 6 批持久写入。重投 40 条，未新增记录。"
        )
        today = t.site.now() // 86400
        alice, bob, checker, limited = [
            Analyst(t, name) for name in ("alice", "bob", "checker", "limited")
        ]
        try:
            before = state(t)
            first, full = plan(alice, today, 4)
            summary = first["projection"]
            require((len(full), summary["eligible"], summary["today"]) == (27, 25, 4))
            require(
                summary["newly_in_time"] == 3 and summary["categories"]["too_late"] == 1
            )
            require(
                full[19]["estimate"]["rank"] == 20
                and full[20]["estimate"]["rank"] == 21
            )
            display(
                "schedule",
                "27 件在办，25 件本人可处理。当天排入 4 件，预计有 3 件可从越限转为按时。",
            )
            gap = summary["shortfall"]
            require(gap["considered"] == 24 and gap["missing"] == 21)
            pressure = alice.post(
                "shifts/plan",
                dict(day_utc=today, remaining_today=4, cursor=gap["target_page"]),
            )
            selected = [
                row
                for row in pressure["items"]
                if row["estimate"].get("rank") == gap["target_rank"]
            ]
            require(
                len(selected) == 1 and selected[0]["estimate"]["category"] == "at_risk"
            )
            display(
                "capacity",
                "24 件有机会按时完成。即使先办最早截止的案件，个人至少还缺 21 个 15 分钟名额。只定位相关项，不改排程。",
            )
            no_capacity, held = plan(alice, today, 0)
            require(
                no_capacity["projection"]["today"] == 0
                and no_capacity["projection"]["shortfall"]["missing"] == 24
                and held[0]["estimate"]["start"] == (today + 1) * 86400 + 21600
            )
            options = no_capacity["projection"]["help_today"]
            gains = [choice["saved"] for choice in options]
            require(gains == [1, 2, 3, 3])
            pair = options[1]
            require(pair["extra"] == pair["today"] == 2 and pair["earlier"] >= 2)
            for slot in pair["slots"]:
                page = alice.post(
                    "shifts/plan",
                    dict(day_utc=today, remaining_today=0, cursor=slot["page"]),
                )
                original = next(
                    r
                    for r in page["items"]
                    if r["estimate"].get("rank") == slot["rank"]
                )
                require(
                    original["status"] == "unclaimed"
                    and "claim" in original["actions"]
                    and original["estimate"]["start"] > slot["start"]
                )
            display(
                "assistance",
                "本人今天没有余量时，假设合格同事另有 1 至 4 个名额，预计分别可挽回 1、2、3、3 件。定位两件未认领案件，未分派。",
            )
            subset, scoped = plan(limited, today, 2)
            require(
                subset["counts"]["all"] == 14
                and all(r["sources"] == ["ssh/east"] for r in scoped)
            )
            require(state(t) == before)
            display(
                "limits",
                "当日零名额时从次日开始。单来源成员只能看到有权查看的 14 件，估算没有修改业务记录。",
            )
            # Every action addresses one current version. A duplicated claim
            # uses the existing immutable receipt in Analyst.act.
            iid = full[20]["incident_id"]
            require(alice.read(iid)["version"] == 1)
            alice.act(iid, "claim", "核对跨页的独立案件")
            expired = alice.post(
                "shifts/plan",
                dict(day_utc=today, remaining_today=4, cursor=first["next"]),
                expected=409,
            )
            require(expired["code"] == "expired")
            alice.act(iid, "offer", "请另一位成员核对当前证据", target="bob")
            offered = bob.post(
                "shifts/plan",
                dict(day_utc=today, remaining_today=1, filters=dict(tab="incoming")),
            )
            require(
                len(offered["items"]) == 1
                and offered["items"][0]["estimate"]["category"] == "too_late"
            )
            require(alice.read(iid)["owner"] == "alice")
            bob.act(iid, "accept", "人工确认接班")
            require(bob.read(iid)["owner"] == "bob")
            display(
                "handoff",
                "第 21 件已认领，重试没有重复写入。旧排程失效，接班人确认后责任才转移。",
            )
            bob.act(iid, "submit", "请独立复核本案")
            require("archive" not in bob.read(iid)["actions"])
            checker.act(iid, "archive", "核对本案原始记录和版本后确认")
            final = checker.read(iid)
            require(
                final["status"] == "archived"
                and final["version"] == 6
                and final["dispatch"] is False
            )
            after = state(t)
            changed = sum(after[0][key] != v for key, v in before[0].items())
            require(changed == 1 and after[2] - before[2] == 5)
            require(migration._inputs(t.config, None) == t.initial)
            display(
                "review",
                "独立复核后只有这 1 件变为版本 6。原始数据摘要一致，没有外部处置。",
            )
        finally:
            for person in (alice, bob, checker, limited):
                person.client.close()
    result = dict(
        synthetic=True,
        status="passed",
        batches=t.totals,
        cases=28,
        open=27,
        eligible=summary["eligible"],
        feasible_deadlines=gap["considered"],
        missing_personal_slots=gap["missing"],
        timely_with_assistance_from_zero=gains,
        today=summary["today"],
        newly_in_time=summary["newly_in_time"],
        categories=summary["categories"],
        restricted_cases=subset["counts"]["all"],
        forecast_writes=0,
        stale_cursor_rejected=True,
        manual_steps=after[2] - before[2],
        changed_cases=changed,
        confirmed_version=final["version"],
        independent_review=True,
        source_digests_unchanged=True,
        external_actions=0,
        real_model_calls=0,
    )
    if include_previous:
        result["previous"] = previous(display, briefs=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--json", action="store_true", help="只输出脱敏结果")
    modes.add_argument("--walk", action="store_true", help="每步按回车继续")
    parser.add_argument(
        "--include-r2", action="store_true", help="追加原七步演练和交班摘要"
    )
    args = parser.parse_args()
    os.umask(0o077)
    sys.addaudithook(offline)

    def show(label, message):
        if not args.json:
            print("✓ " + message, flush=True)
            if args.walk and label not in ("review", "weekly"):
                input("按回车继续 ")

    if not args.json:
        print("RiskOps　合成值班演练 · UTC · 临时副本", flush=True)
    result = run(show, include_previous=args.include_r2)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    else:
        print("演练通过。排班为模拟估算，真实人工效率未经评估。")


if __name__ == "__main__":
    main()
