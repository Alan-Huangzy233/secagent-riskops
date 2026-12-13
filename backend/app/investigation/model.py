"""Free explanations of stored proposals. No call, queue claim or reservation."""

from __future__ import annotations

import json
import sqlite3

from ..telemetry import ai_policy
from ..telemetry.ai_summary import Aliases, build
from ..telemetry.ai_triage import _restore_paid, InvalidAnalysisReceipt
from .search import reader, Limited

UNAVAILABLE = (
    KeyError,
    AttributeError,
    ValueError,
    TypeError,
    sqlite3.Error,
    OSError,
    RecursionError,
    OverflowError,
    InvalidAnalysisReceipt,
    Limited,
    ai_policy.ProfileBusy,
)


def status(service, viewer):
    result = dict(
        mode="disabled",
        model=None,
        blockers=[],
        scheduled=False,
        schedule=None,
        budget=None,
        estimated_usd=None,
        free_preview=True,
        calls=0,
        can_submit_here=False,
        paid_available=False,
    )
    if not service or not service.enabled:
        result["blockers"].append("disabled")
        return result
    if not viewer.budget:
        result.update(mode="restricted", blockers=["budget_restricted"])
        try:
            with service.profile_gate.using():
                if service.settings.mode == "api":
                    money, blocked = ai_policy.admission(service)
                    result["paid_available"] = not blocked and not money["weekly"]["simulation"]
        except UNAVAILABLE:
            pass
        return result
    try:
        with service.profile_gate.using():
            cfg = service.settings
            paid = cfg.mode == "api"
            result.update(
                mode=cfg.mode,
                scheduled=cfg.background_analysis,
                model=service.profile.model if service.profile else "offline-review",
            )
            reasons = result["blockers"]
            if not paid:
                reasons.append("offline_only")
            else:
                reservation = service.profile.reservation()
                money, blocked = ai_policy.admission(service)
                result["paid_available"] = not blocked and not money["weekly"]["simulation"]
                reasons.extend(blocked)
                money = ai_policy.visible_budget(money, blocked)
                if money["weekly"]["known"]:
                    result["estimated_usd"] = reservation / 1_000_000
                    result["budget"] = dict(
                        daily_left_usd=max(
                            0, round(money["daily_usd"] - money["today_committed_usd"], 6)
                        ),
                        period=money.get("period", "lifetime"),
                        left_usd=max(
                            0,
                            round(
                                money["total_usd"]
                                - money["charged_usd"]
                                - money["reserved_usd"],
                                6,
                            ),
                        ),
                        unsettled=money["unresolved_calls"],
                        reserved_usd=money["reserved_usd"],
                        weekly=money["weekly"],
                    )
                else:
                    result["budget"] = dict(weekly=money["weekly"])
            if viewer.sources is None and viewer.budget:
                result["schedule"] = _schedule(service)
            if not cfg.background_analysis:
                result["scheduler_state"] = "disabled"
            elif reasons:
                result["scheduler_state"] = "blocked"
            else:
                result["scheduler_state"] = "configured"
    except UNAVAILABLE:
        result["blockers"].append("unavailable")
    return result


def _schedule(service):
    with reader(service.jobs.path, bytes_limit=524288) as db:
        # No global operator or source information in this projection.
        latest = db.execute("""SELECT created AS at,state,error_code FROM ai_jobs
                WHERE actor='scheduler:ssh' ORDER BY created DESC,id DESC LIMIT 1""").fetchone()
        skipped = db.execute("""SELECT at,details FROM ai_audit WHERE job_id='scheduler'
                AND event='slot_skipped' ORDER BY seq DESC LIMIT 6""").fetchall()
        for row in skipped:
            details = json.loads(row["details"])
            if details.get("channel") == "ssh" and (
                latest is None or row["at"] >= latest["at"]
            ):
                return dict(
                    at=row["at"],
                    state="skipped",
                    error_code=details.get("reason", "unavailable"),
                )
        return dict(latest) if latest else None


def recent(service, allowed):
    """Only disclose a job after checking the complete current incident scope."""
    if not service or not service.enabled:
        return []
    with reader(service.jobs.path, bytes_limit=524288) as db:
        candidates = db.execute("""SELECT id,created,incident_id,state FROM ai_jobs
            WHERE json_extract(dossier_json,'$.kind')='ssh' ORDER BY created DESC,id DESC LIMIT 40""")
        return [dict(row) for row in candidates if allowed(row["incident_id"])][:12]


def preview(state, viewer, snapshot):
    """Even missing credentials or an unavailable queue cannot hide local facts."""
    service = state.ai
    info = status(service, viewer)
    result = dict(
        status=info,
        jobs=[],
        free=True,
        evidence_count=snapshot["evidence_count"],
        sample_count=len(snapshot["records"]),
        revision=snapshot["revision"],
        gaps=snapshot["completeness_reasons"],
        summary=None,
        history="disabled",
    )
    current = None
    if service and service.enabled:
        try:
            current = service._bundle(snapshot["incident_id"], snapshot=snapshot)
        except UNAVAILABLE:
            info["blockers"].append("summary_unavailable")
    try:
        free = current or build(
            snapshot, Aliases(state.soc_navigation.key), [], "local-preview"
        )
        result.update(
            summary=free["case"],
            gaps=free["meta"]["completeness_reasons"],
            sample_count=free["meta"]["observed_included"],
        )
        if free["case"]["evidence_status"] != "complete":
            info["blockers"].append("incomplete_evidence")
    except UNAVAILABLE:
        info["blockers"].append("summary_unavailable")
    if service and service.enabled:
        try:
            # Keep the queue read-only and bounded even on many re-runs.
            family = snapshot["related_incident_ids"]
            with reader(service.jobs.path, bytes_limit=524288) as db:
                rows = db.execute(
                    """SELECT id,incident_id,cache_key,request_sha,state,error_code,
                            created,actor,dossier_json,local_json,result_json
                        FROM ai_jobs WHERE incident_id IN (SELECT value FROM json_each(?))
                        ORDER BY created DESC,id DESC LIMIT 20""",
                    (json.dumps(family),),
                )
                for row in rows:
                    result["jobs"].append(_job(db, service, row, current, viewer))
                result["history"] = "available"
        except UNAVAILABLE:
            result.update(history="unavailable", jobs=[])
    return result


def _job(db, service, row, current, viewer):
    case = json.loads(row["dossier_json"])
    local = json.loads(row["local_json"])
    if case.get("kind") != "ssh" or case["incident_id"] != service.aliases(
        "I", row["incident_id"]
    ):
        raise ValueError("foreign_record")
    if any(
        not viewer.allows("ssh", ref["source_id"])
        for ref in local["local_refs"].values()
        if "source_id" in ref
    ):
        raise ValueError("foreign_source")
    started = db.execute(
        "SELECT at FROM ai_audit WHERE job_id=? AND event='claimed' ORDER BY seq LIMIT 1",
        (row["id"],),
    ).fetchone()
    until = (
        started[0]
        if started
        else service.jobs.clock()
        if row["state"] == "queued"
        else None
    )
    reviews = []
    for item in db.execute(
        """SELECT actor,at,details FROM ai_audit WHERE job_id=? AND event='reviewed'
                            ORDER BY seq DESC LIMIT 10""",
        (row["id"],),
    ):
        details = json.loads(item["details"])
        reviews.append(
            dict(
                actor=item["actor"],
                at=item["at"],
                verdict=details["verdict"],
                note=details["note"],
            )
        )
    result = dict(
        id=row["id"],
        state=row["state"],
        created=row["created"],
        revision=case["revision"],
        stale=not current or current["preview_key"] != row["cache_key"],
        model=local["meta"].get("model"),
        error="budget_restricted"
        if not viewer.budget and row["state"] in ("uncertain", "budget_exhausted")
        else row["error_code"],
        scheduled=row["actor"] == "scheduler:ssh",
        reviews=reviews,
        wait_seconds=round(max(0, until - row["created"]), 3)
        if until is not None
        else None,
        proposal=None,
        validated=None,
        references=[],
        action_authorized=False,
    )
    if row["result_json"]:
        try:
            stored = _restore_paid(json.loads(row["result_json"]))
            checked = service._checked(
                stored, case, row["request_sha"], local["meta"]["execution_mode"]
            )
            validation = checked.metadata["evidence_validation"]
            proposal = validation.get("proposal") or {}
            refs = []
            for ident in checked.evidence_ids[:24]:
                local_ref = local["local_refs"].get(ident, {})
                refs.append(
                    dict(
                        alias=ident,
                        source=local_ref.get("source_id"),
                        event=local_ref.get("event_id"),
                    )
                )
            result.update(
                proposal=dict(
                    verdict=proposal.get("verdict"),
                    rationale=str(proposal.get("rationale", ""))[:2000],
                ),
                validated=dict(
                    verdict=checked.verdict,
                    confidence=checked.confidence,
                    reasons=[r["code"] for r in validation["reasons"][:12]],
                ),
                references=refs,
            )
        except UNAVAILABLE:
            result.update(error="invalid_analysis_record", state="review")
    return result
