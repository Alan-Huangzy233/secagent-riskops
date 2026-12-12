"""Presentation-only evidence checks. Keep signed/source projections untouched."""
from __future__ import annotations

from collections import Counter


def joint_review(detail):
    """Explain one already validated saved revision, with no reads of fresher evidence."""
    p = detail["projection"]
    support, conflicts, missing = [], [], []
    reasons = set(p["reasons"])
    uncertainties = set(p["uncertainties"])
    rows = p["timeline"]
    if "explicit_asset_mapping" in reasons and p.get("mapping_sha256"):
        support.append("已验证配置中的资产、网络来源、目标地址和配置版本。")
    if "mapped_ssh_evidence_in_window" in reasons and p.get("temporal_association_available"):
        support.append("已映射的 SSH 来源在证据时间窗内有同地址观察。只能据此检索。")
    if "ssh_authentication_failure_observed" in reasons:
        support.append("已保留认证失败记录。")
    if "ssh_authentication_success_observed" in reasons:
        support.append("已保留认证成功记录，不能推断由失败者登录。")
    if p.get("state") == "retracted":
        conflicts.append("网络依据已撤回，不能沿用早期结论。")
    if p.get("state") == "rejected":
        conflicts.append("来源、目标、配置或观察方向与资产映射不符。")
    if any(code.endswith("journal_clock_discontinuity") for code in uncertainties):
        conflicts.append("时间戳存在跳变，无法确认各通道的先后关系。")
    if detail["current"]["revision"] != detail["revision"]:
        conflicts.append("当前观察已有新版本，旧结论需复核。")
    if p.get("state") == "unmatched":
        missing.append("时间窗内没有与已映射来源相符的 SSH 告警证据。")
    if not p.get("temporal_association_available"):
        missing.append("缺少可比较的证据时间。")
    if not p.get("timeline_complete") or not p.get("input_complete"):
        missing.append("输入或时间线不完整。")
    if p.get("state") == "stale" or detail["current"]["refresh_state"] != "fresh":
        missing.append("新鲜度未确认，请检查最近刷新。")
    if any("gap" in key or "cursor_unavailable" in key or "expired" in key for key in uncertainties):
        missing.append("采集缺口或历史过期影响可用证据。")
    if p.get("coverage_complete") is not True:
        missing.append("来源全量覆盖未知，未观察到不等于未发生。")
    # Same opaque IDs across two channels can refer to separate observations.
    # Keep both references, but do not claim two independent activities.
    channels = Counter(row["kind"] for row in rows)
    repeated = {row["event_id"] for row in rows if row["kind"] == "ssh"} & {
        row["event_id"] for row in rows if row["kind"] == "network"}
    if repeated:
        missing.append("不同通道出现相同记录编号，无法确认活动是否独立。")
    missing.append("缺少能够跨通道确认人员身份的独立证据。")
    return dict(support=support, conflicts=conflicts, missing=missing, review_required=True,
                observation_counts=dict(channels), shared_reference_count=len(repeated),
                case_revision=detail["revision"], evidence_sha256=p.get("evidence_sha256"),
                action_authorized=False, source_states_changed=False)


def validate_advice(proposal, *, evidence_version, facts, references, incomplete=False,
                    conflicting=False, surfaced=True):
    """A constrained suggestion can inform review, never authorize action.

    Hypotheses or free text are not treated as proof. A fact needs both its
    enumerated name and a reference in that fact's own support set.
    """
    def decision(outcome, reason):
        return dict(verdict=outcome, reason=reason, manual_review=True, action_authorized=False)

    if type(proposal) is not dict or set(proposal) != {"version", "verdict", "claims"}:
        return decision("review", "invalid")
    if not evidence_version or proposal["version"] != evidence_version:
        return decision("review", "superseded")
    verdict = proposal["verdict"]
    if verdict == "abstain":
        return decision("review", "abstain")
    claims = proposal["claims"]
    if verdict not in ("escalate", "dismiss") or type(claims) is not list or not 1 <= len(claims) <= 16:
        return decision("review", "unsupported")
    for claim in claims:
        if (type(claim) is not dict or set(claim) != {"fact", "reference"}
                or not all(type(v) is str and 1 <= len(v) <= 256 for v in claim.values())
                or claim["reference"] not in references
                or claim["reference"] not in facts.get(claim["fact"], ())):
            return decision("review", "unsupported")
    if incomplete or conflicting:
        return decision("review", "evidence_uncertain")
    if surfaced and verdict == "dismiss":
        return decision("review", "downgrade_requires_review")
    return decision(verdict, "grounded")
